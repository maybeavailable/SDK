#include "network_monitor.h"
#include "log/log.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <set>
#include <utility>

#if defined(__linux__)
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <boost/asio/posix/stream_descriptor.hpp>
#elif defined(__APPLE__)
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/stat.h>
#elif defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#pragma comment(lib, "iphlpapi.lib")
#endif

namespace {

bool starts_with(const std::string& text, const char* prefix)
{
    const auto len = std::strlen(prefix);
    return text.size() >= len && text.compare(0, len, prefix) == 0;
}

#if defined(__linux__) || defined(__APPLE__)
NetworkType classify_interface(const std::string& name)
{
#if defined(__linux__)
    struct stat st{};
    const std::string wireless_path = "/sys/class/net/" + name + "/wireless";
    if (stat(wireless_path.c_str(), &st) == 0) {
        return NetworkType::Wifi;
    }
#endif
    if (starts_with(name, "wl") || starts_with(name, "wi")) {
        return NetworkType::Wifi;
    }
    if (starts_with(name, "eth") || starts_with(name, "en")) {
        return NetworkType::Ethernet;
    }
    if (starts_with(name, "ww") || starts_with(name, "rmnet") ||
        starts_with(name, "ccmni") || starts_with(name, "pdp")) {
        return NetworkType::Cellular;
    }
    if (starts_with(name, "tun") || starts_with(name, "tap") ||
        starts_with(name, "wg") || starts_with(name, "utun") ||
        starts_with(name, "ppp")) {
        return NetworkType::Vpn;
    }
    return NetworkType::Unknown;
}
#endif

void normalize_interfaces(std::vector<NetworkInterface>& list)
{
    for (auto& iface : list) {
        if (iface.cost == 0) {
            iface.cost = default_network_cost(iface.type);
        }
    }
    std::sort(list.begin(), list.end(), [](const NetworkInterface& a, const NetworkInterface& b) {
        if (a.cost != b.cost) {
            return a.cost < b.cost;
        }
        if (a.address != b.address) {
            return a.address < b.address;
        }
        return a.name < b.name;
    });
    std::vector<NetworkInterface> deduped;
    std::set<boost::asio::ip::address_v4> seen_ips;
    for (auto& iface : list) {
        if (!iface.address.is_unspecified() && seen_ips.insert(iface.address).second) {
            deduped.push_back(std::move(iface));
        }
    }
    list = std::move(deduped);
}

}  // 匿名命名空间

uint16_t default_network_cost(NetworkType type)
{
    switch (type) {
        case NetworkType::Ethernet: return 10;
        case NetworkType::Wifi:     return 50;
        case NetworkType::Vpn:      return 80;
        case NetworkType::Unknown:  return 100;
        case NetworkType::Cellular: return 500;
    }
    return 100;
}

uint16_t network_local_preference(NetworkType type, std::size_t index)
{
    uint16_t base = 35000;
    switch (type) {
        case NetworkType::Ethernet: base = 65000; break;
        case NetworkType::Wifi:     base = 55000; break;
        case NetworkType::Vpn:      base = 45000; break;
        case NetworkType::Unknown:  base = 35000; break;
        case NetworkType::Cellular: base = 25000; break;
    }
    const auto offset = static_cast<uint16_t>(std::min<std::size_t>(index, 30) * 256);
    return base > offset ? static_cast<uint16_t>(base - offset) : 1000;
}

struct NetworkMonitor::OsWatcher {
#if defined(__linux__)
    explicit OsWatcher(boost::asio::io_context& io, int fd)
        : descriptor(io, fd) {}
    boost::asio::posix::stream_descriptor descriptor;
    std::array<uint8_t, 8192> buffer{};
#elif defined(_WIN32)
    HANDLE handle = nullptr;
    NetworkMonitor* owner = nullptr;
    std::shared_ptr<PendingTaskSafetyFlag> flag;
#endif
};

NetworkMonitor::NetworkMonitor(TaskQueue& network)
    : network_(network), network_checker_(network)
{
}

NetworkMonitor::~NetworkMonitor()
{
    (void)safety_.cancel_and_wait();
    stop_os_watcher();
}

std::vector<NetworkInterface> NetworkMonitor::enumerate_interfaces()
{
    std::vector<NetworkInterface> result;
#if defined(__linux__) || defined(__APPLE__)
    ifaddrs* interfaces = nullptr;
    if (getifaddrs(&interfaces) == 0) {
        for (auto* p = interfaces; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) {
                continue;
            }
            if (!(p->ifa_flags & IFF_UP) || (p->ifa_flags & IFF_LOOPBACK)) {
                continue;
            }
            boost::asio::ip::address_v4::bytes_type bytes;
            std::memcpy(bytes.data(), &reinterpret_cast<const sockaddr_in*>(p->ifa_addr)->sin_addr, bytes.size());
            const std::string name = p->ifa_name ? p->ifa_name : "";
            const auto type = classify_interface(name);
            result.push_back({name, boost::asio::ip::address_v4(bytes), type, default_network_cost(type)});
        }
        freeifaddrs(interfaces);
    }
#elif defined(_WIN32)
    ULONG size = 0;
    GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, nullptr, &size);
    auto buffer = std::make_unique<BYTE[]>(size);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.get());
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, adapters, &size) == NO_ERROR) {
        for (auto* a = adapters; a; a = a->Next) {
            if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->OperStatus != IfOperStatusUp) {
                continue;
            }
            NetworkType type = NetworkType::Unknown;
            if (a->IfType == IF_TYPE_ETHERNET_CSMACD) {
                type = NetworkType::Ethernet;
            } else if (a->IfType == IF_TYPE_IEEE80211) {
                type = NetworkType::Wifi;
            } else if (a->IfType == IF_TYPE_WWANPP || a->IfType == IF_TYPE_WWANPP2) {
                type = NetworkType::Cellular;
            } else if (a->IfType == IF_TYPE_TUNNEL || a->IfType == IF_TYPE_PPP) {
                type = NetworkType::Vpn;
            }
            for (auto* ua = a->FirstUnicastAddress; ua; ua = ua->Next) {
                if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) {
                    continue;
                }
                boost::asio::ip::address_v4::bytes_type bytes;
                std::memcpy(bytes.data(),
                            &reinterpret_cast<const sockaddr_in*>(ua->Address.lpSockaddr)->sin_addr,
                            bytes.size());
                result.push_back({a->AdapterName ? a->AdapterName : "",
                                  boost::asio::ip::address_v4(bytes), type, default_network_cost(type)});
            }
        }
    }
#endif
    normalize_interfaces(result);
    return result;
}

void NetworkMonitor::start(ChangeCallback on_change, TimeDelta poll_interval)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    on_change_ = std::move(on_change);
    poll_interval_ = poll_interval > TimeDelta::Zero() ? poll_interval : TimeDelta::Seconds(2);
    running_ = true;
    if (!manual_mode_) {
        current_ = enumerate_interfaces();
        if (on_change_) {
            auto cb = on_change_;
            cb(current_);
        }
        if (!using_os_events_ && !start_os_watcher()) {
            schedule_poll();
        }
    } else if (on_change_) {
        auto cb = on_change_;
        cb(current_);
    }
}

void NetworkMonitor::stop()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    running_ = false;
    refresh_pending_ = false;
    on_change_ = nullptr;
    stop_os_watcher();
}

void NetworkMonitor::set_interfaces(std::vector<NetworkInterface> interfaces)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    manual_mode_ = true;
    stop_os_watcher();
    normalize_interfaces(interfaces);
    if (interfaces == current_) {
        return;
    }
    current_ = std::move(interfaces);
    if (running_ && on_change_) {
        auto cb = on_change_;
        cb(current_);
    }
}

bool NetworkMonitor::start_os_watcher()
{
#if defined(__linux__)
    const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        RTCLOG_WARNING("Failed to create AF_NETLINK socket, falling back to polling");
        return false;
    }
    sockaddr_nl addr{};
    addr.nl_family = AF_NETLINK;
    addr.nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_LINK;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        RTCLOG_WARNING("Failed to bind AF_NETLINK socket, falling back to polling");
        return false;
    }

    watcher_ = std::make_unique<OsWatcher>(network_.io_context(), fd);
    using_os_events_ = true;

    auto wait_next = std::make_shared<std::function<void()>>();
    *wait_next = [this, wait_next]() {
        if (!running_ || manual_mode_ || !watcher_) {
            return;
        }
        watcher_->descriptor.async_wait(
            boost::asio::posix::stream_descriptor::wait_read,
            SafeTask(safety_.flag(), [this, wait_next](const boost::system::error_code& ec) {
                if (ec || !running_ || manual_mode_ || !watcher_) {
                    return;
                }
                bool relevant = false;
                const int native_fd = watcher_->descriptor.native_handle();
                for (;;) {
                    const ssize_t n = ::recv(native_fd, watcher_->buffer.data(),
                                             watcher_->buffer.size(), MSG_DONTWAIT);
                    if (n < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        }
                        // 异常时回退到轮询
                        stop_os_watcher();
                        schedule_poll();
                        return;
                    }
                    if (n == 0) {
                        break;
                    }
                    std::size_t remaining = static_cast<std::size_t>(n);
                    for (auto* hdr = reinterpret_cast<const nlmsghdr*>(watcher_->buffer.data());
                         NLMSG_OK(hdr, remaining); hdr = NLMSG_NEXT(hdr, remaining)) {
                        if (hdr->nlmsg_type == RTM_NEWADDR || hdr->nlmsg_type == RTM_DELADDR ||
                            hdr->nlmsg_type == RTM_NEWLINK || hdr->nlmsg_type == RTM_DELLINK) {
                            relevant = true;
                        }
                    }
                }
                if (relevant) {
                    schedule_debounced_refresh();
                }
                (*wait_next)();
            }));
    };
    (*wait_next)();
    return true;
#elif defined(_WIN32)
    auto watcher = std::make_unique<OsWatcher>();
    watcher->owner = this;
    watcher->flag = safety_.flag();
    auto callback = [](PVOID ctx, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
        auto* w = static_cast<OsWatcher*>(ctx);
        if (!w || !w->owner || !w->flag) {
            return;
        }
        w->owner->network_.post_task(SafeTask(w->flag, [owner = w->owner] {
            owner->schedule_debounced_refresh();
        }));
    };
    if (NotifyIpInterfaceChange(AF_INET, callback, watcher.get(), FALSE, &watcher->handle) != NO_ERROR) {
        RTCLOG_WARNING("NotifyIpInterfaceChange failed, falling back to polling");
        return false;
    }
    watcher_ = std::move(watcher);
    using_os_events_ = true;
    return true;
#else
    return false;
#endif
}

void NetworkMonitor::stop_os_watcher()
{
    using_os_events_ = false;
    if (!watcher_) {
        return;
    }
#if defined(__linux__)
    boost::system::error_code ec;
    watcher_->descriptor.cancel(ec);
    watcher_->descriptor.close(ec);
#elif defined(_WIN32)
    if (watcher_->handle) {
        CancelMibChangeNotify2(watcher_->handle);
        watcher_->handle = nullptr;
    }
#endif
    watcher_.reset();
}

void NetworkMonitor::schedule_debounced_refresh()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (!running_ || manual_mode_ || refresh_pending_) {
        return;
    }
    refresh_pending_ = true;
    // 合并短时间内连续到达的多个 link/addr 内核事件，在 ~30ms 内完成感知并去抖
    network_.post_delayed_task(
        SafeTask(safety_.flag(), [this] {
            refresh_pending_ = false;
            if (!running_ || manual_mode_) {
                return;
            }
            auto next = enumerate_interfaces();
            if (next != current_) {
                current_ = std::move(next);
                if (on_change_) {
                    auto cb = on_change_;
                    cb(current_);
                }
            }
        }),
        TimeDelta::Millis(30));
}

void NetworkMonitor::schedule_poll()
{
    if (!running_ || manual_mode_ || using_os_events_) {
        return;
    }
    network_.post_delayed_task(SafeTask(safety_.flag(), [this] { poll_once(); }), poll_interval_);
}

void NetworkMonitor::poll_once()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (!running_ || manual_mode_ || using_os_events_) {
        return;
    }
    auto next = enumerate_interfaces();
    if (next != current_) {
        current_ = std::move(next);
        if (on_change_) {
            auto cb = on_change_;
            cb(current_);
        }
    }
    schedule_poll();
}
