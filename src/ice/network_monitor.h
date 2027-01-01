#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include <boost/asio/ip/address_v4.hpp>
#include "common/ice_types.h"
#include "common/timedelta.h"
#include "taskqueue/pending_task_safety_flag.h"
#include "taskqueue/sequence_checker.h"
#include "taskqueue/taskqueue.h"

struct NetworkInterface {
    std::string name;
    boost::asio::ip::address_v4 address;
    NetworkType type = NetworkType::Unknown;
    uint16_t cost = 100;

    bool operator==(const NetworkInterface& other) const
    {
        return name == other.name && address == other.address &&
               type == other.type && cost == other.cost;
    }
    bool operator!=(const NetworkInterface& other) const { return !(*this == other); }
};

uint16_t default_network_cost(NetworkType type);
uint16_t network_local_preference(NetworkType type, std::size_t index = 0);

// 在网络队列上枚举和监听本机活跃 IPv4 网络接口。
// Linux 优先使用 AF_NETLINK 实时事件监听，Windows 优先使用 NotifyIpInterfaceChange；
// 若系统事件监听不可用则自动降级为周期轮询，同时支持手动注入网卡列表。
class NetworkMonitor {
public:
    using ChangeCallback = std::function<void(const std::vector<NetworkInterface>&)>;

    explicit NetworkMonitor(TaskQueue& network);
    ~NetworkMonitor();

    // 枚举当前系统活跃的非回环 IPv4 网卡。
    static std::vector<NetworkInterface> enumerate_interfaces();

    // 启动监听（实时事件不可用时按 poll_interval 降级轮询），首次启动会立即同步当前快照。
    void start(ChangeCallback on_change, TimeDelta poll_interval = TimeDelta::Seconds(2));
    void stop();

    // 手动覆盖当前网卡快照并通知回调（适用于多网卡策略控制或本地模拟网卡热插拔）。
    void set_interfaces(std::vector<NetworkInterface> interfaces);

    const std::vector<NetworkInterface>& interfaces() const { return current_; }
    bool using_os_events() const { return using_os_events_; }

private:
    struct OsWatcher;

    bool start_os_watcher();
    void stop_os_watcher();
    void schedule_debounced_refresh();
    void schedule_poll();
    void poll_once();

    TaskQueue& network_;
    SequenceChecker network_checker_;
    TimeDelta poll_interval_ = TimeDelta::Seconds(2);
    bool running_ = false;
    bool manual_mode_ = false;
    bool using_os_events_ = false;
    bool refresh_pending_ = false;
    std::unique_ptr<OsWatcher> watcher_;
    std::vector<NetworkInterface> current_;
    ChangeCallback on_change_;
    ScopedTaskSafety safety_;
};
