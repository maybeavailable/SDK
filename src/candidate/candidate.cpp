#include "candidate.h"
#include "stun/stun.h"
#include "taskqueue/sequence_checker.h"
#include "turn/turn.h"
#include <cstring>
#include <set>
#include <type_traits>
#include <utility>

#if defined(__linux__) || defined(__APPLE__)
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#elif defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#pragma comment(lib, "iphlpapi.lib")
#endif

namespace {

using Udp = boost::asio::ip::udp;
using Address = boost::asio::ip::address;
using Endpoint = UdpPort::Endpoint;

// 通配绑定只展开同地址族的活动接口，避免把 IPv4 地址发布到 IPv6 端口上。
std::vector<Address> local_addresses(int family)
{
    std::vector<Address> result;
    std::vector<Address> link_local;
    auto append = [&](const sockaddr* sa) {
        if (!sa || sa->sa_family != family) {
            return;
        }
        if (family == AF_INET) {
            boost::asio::ip::address_v4::bytes_type bytes;
            std::memcpy(bytes.data(), &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, bytes.size());
            result.emplace_back(boost::asio::ip::address_v4(bytes));
        } else {
            boost::asio::ip::address_v6::bytes_type bytes;
            std::memcpy(bytes.data(), &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, bytes.size());
            const boost::asio::ip::address_v6 ip(bytes);
            if (ip.is_link_local()) {
                link_local.emplace_back(ip);
            } else if (!ip.is_v4_mapped() && !ip.is_v4_compatible() && !ip.is_site_local()) {
                result.emplace_back(ip);
            }
        }
    };
#if defined(__linux__) || defined(__APPLE__)
    ifaddrs* interfaces = nullptr;
    if (getifaddrs(&interfaces) == 0) {
        for (auto* p = interfaces; p; p = p->ifa_next) {
            if ((p->ifa_flags & IFF_UP) && !(p->ifa_flags & IFF_LOOPBACK)) {
                append(p->ifa_addr);
            }
        }
        freeifaddrs(interfaces);
    }
#elif defined(_WIN32)
    ULONG size = 0;
    GetAdaptersAddresses(family, GAA_FLAG_INCLUDE_PREFIX, nullptr, nullptr, &size);
    auto buffer = std::make_unique<BYTE[]>(size);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.get());
    if (GetAdaptersAddresses(family, GAA_FLAG_INCLUDE_PREFIX, nullptr, adapters, &size) == NO_ERROR) {
        for (auto* a = adapters; a; a = a->Next) {
            if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->OperStatus != IfOperStatusUp) continue;
            for (auto* ua = a->FirstUnicastAddress; ua; ua = ua->Next) {
                append(ua->Address.lpSockaddr);
            }
        }
    }
#endif
    // 有可跨链路使用的 IPv6 地址时不发布链路本地地址。
    if (result.empty()) {
        return link_local;
    }
    return result;
}

// 通配绑定时查询到目标服务器的出站 IP。临时套接字不发包，实际收发仍使用原端口。
Endpoint base_address(UdpPort& port, const Endpoint& server)
{
    auto local = port.local_address();
    if (local.port() && local.address().is_unspecified()) {
        Udp::socket route(port.network().io_context());
        UdpPort::ErrorCode ec;
        route.connect(server, ec);
        if (!ec) {
            local.address(route.local_endpoint(ec).address());
        }
    }
    return local;
}

// RFC 8445 §5.1.1.3 按来源分组。UDP 端口和组件编号均不影响分组。
std::string candidate_foundation(IceCandidateType type, const Address& base, const Address& server)
{
    auto key = std::to_string(static_cast<int>(type)) + "/UDP/" + base.to_string();
    if (type != IceCandidateType::Host) {
        key += "/" + server.to_string();
    }
    return std::to_string(std::hash<std::string>{}(key));
}

uint32_t type_preference(IceCandidateType type)
{
    switch (type) {
        case IceCandidateType::Host:            return 126;
        case IceCandidateType::PeerReflexive:   return 110;
        case IceCandidateType::ServerReflexive: return 100;
        case IceCandidateType::Relay:           return 0;
    }
    return 0;
}

// RFC 8445 §5.1.2：priority = 2^24 × 类型偏好 + 2^8 × 本地偏好 + (256 - 组件编号)
uint32_t candidate_priority(IceCandidateType type, uint16_t local_preference, uint8_t component)
{
    return (1u << 24) * type_preference(type) + 256u * local_preference +
           static_cast<uint32_t>(256 - component);
}

IceGatheringErrorCode gathering_error(StunTransactionState state)
{
    switch (state) {
        case StunTransactionState::TimedOut:       return IceGatheringErrorCode::TimedOut;
        case StunTransactionState::Cancelled:      return IceGatheringErrorCode::Cancelled;
        case StunTransactionState::TransportError: return IceGatheringErrorCode::SendFailed;
        case StunTransactionState::ErrorResponse:  return IceGatheringErrorCode::ErrorResponse;
        default:                                   return IceGatheringErrorCode::InvalidResponse;
    }
}

}  // 匿名命名空间

struct CandidateGatherer::State : std::enable_shared_from_this<CandidateGatherer::State> {
    State(UdpPort& port, Stun& stun, Turn& turn, std::shared_ptr<PendingTaskSafetyFlag> flag)
        : port(port), network_checker(port.network()), flag(std::move(flag)),
          resolver(port.network().io_context()), stun(stun), turn(turn) {}

    void gather_host_candidates(const Endpoint& local);
    template <typename Server>
    void gather_server(const Server& config);
    template <typename Result>
    void on_result(const std::string& url, const Endpoint& base, const Result& result);
    void add_candidate(IceCandidateType type, const Endpoint& address,
                       const Endpoint& related = {}, const Address& server = {},
                       std::optional<Endpoint> turn_server = {});
    void report_error(IceGatheringErrorCode code, const std::string& url = {},
                      std::optional<StunErrorCode> stun_error = {});
    void finish_task();
    void complete_if_done();

    UdpPort& port;
    SequenceChecker network_checker;
    std::shared_ptr<PendingTaskSafetyFlag> flag;
    Udp::resolver resolver;
    Stun& stun;
    Turn& turn;

    GatheredCallback on_gathered;
    CompleteCallback on_complete;
    ErrorCallback on_error;

    // 按当前组件收集，按传输地址与基址去重。
    std::set<std::pair<Endpoint, Endpoint>> published;
    std::size_t pending = 0;
    uint8_t component_id = 1;
    uint16_t next_local_preference = 65535;
};

CandidateGatherer::CandidateGatherer(UdpPort& port, Stun& stun, Turn& turn)
{
    state_ = std::make_shared<State>(port, stun, turn, safety_.flag());
}

uint32_t CandidateGatherer::ComputePriority(IceCandidateType type, uint16_t local_preference, uint8_t component)
{
    return candidate_priority(type, local_preference, component);
}

std::string CandidateGatherer::ComputeFoundation(IceCandidateType type, const boost::asio::ip::address& base,
                                                 const boost::asio::ip::address& server)
{
    return candidate_foundation(type, base, server);
}

bool CandidateGatherer::GatherCandidates(GatherConfig config,
                                         CandidateCallback on_candidate,
                                         CompleteCallback on_complete,
                                         ErrorCallback on_error)
{
    GatheredCallback wrapped;
    if (on_candidate) {
        wrapped = [cb = std::move(on_candidate)](const GatheredCandidate& gathered) {
            cb(gathered.candidate);
        };
    }
    return GatherCandidatesWithMeta(std::move(config), std::move(wrapped),
                                    std::move(on_complete), std::move(on_error));
}

bool CandidateGatherer::GatherCandidatesWithMeta(GatherConfig config,
                                                 GatheredCallback on_gathered,
                                                 CompleteCallback on_complete,
                                                 ErrorCallback on_error)
{
    if (!safety_.flag()->alive() || !on_complete || config.component_id == 0 || started_.exchange(true)) {
        return false;
    }
    auto task = [state = state_, config = std::move(config),
                 on_gathered = std::move(on_gathered), on_complete = std::move(on_complete),
                 on_error = std::move(on_error)]() mutable {
        RTC_DCHECK_RUN_ON(&state->network_checker);
        state->on_gathered = std::move(on_gathered);
        state->on_complete = std::move(on_complete);
        state->on_error = std::move(on_error);
        state->component_id = config.component_id;
        state->next_local_preference = config.local_preference_start;
        const auto local = state->port.local_address();
        if (local.port()) {
            state->gather_host_candidates(local);
            for (const auto& server : config.stun_servers) {
                state->gather_server(server);
            }
            for (const auto& server : config.turn_servers) {
                state->gather_server(server);
            }
        } else {
            state->report_error(IceGatheringErrorCode::BindFailed);
        }
        state->complete_if_done();
    };
    if (!state_->port.network().post_task(SafeTask(state_->flag, std::move(task)))) {
        started_ = false;
        return false;
    }
    return true;
}

void CandidateGatherer::State::gather_host_candidates(const Endpoint& local)
{
    RTC_DCHECK_RUN_ON(&network_checker);
    if (!local.address().is_unspecified()) {
        add_candidate(IceCandidateType::Host, local);
        return;
    }

    const auto addresses = local_addresses(local.protocol().family());
    for (const auto& ip : addresses) {
        add_candidate(IceCandidateType::Host, {ip, local.port()});
    }
    if (published.empty()) {
        report_error(IceGatheringErrorCode::NoUsableInterface);
    }
}

template <typename Server>
void CandidateGatherer::State::gather_server(const Server& config)
{
    RTC_DCHECK_RUN_ON(&network_checker);
    if (!flag->alive()) {
        return;
    }
    constexpr bool is_turn = std::is_same_v<Server, TurnServerConfig>;
    const auto service = std::to_string(config.port);
    const auto host = config.host.find(':') == std::string::npos ? config.host : "[" + config.host + "]";
    const auto url = (is_turn ? "turn:" : "stun:") + host + ":" + service;
    if (config.host.empty() || !config.port) {
        report_error(IceGatheringErrorCode::ResolveFailed, url);
        return;
    }

    // 每台服务器从解析到最终响应只占一个任务，重传和认证重试不增加计数。
    ++pending;
    auto resolved = [weak = weak_from_this(), server = config, url]
        (UdpPort::ErrorCode ec, Udp::resolver::results_type endpoints) mutable {
        auto state = weak.lock();
        if (!state) {
            return;
        }
        if (ec || endpoints.empty()) {
            state->report_error(IceGatheringErrorCode::ResolveFailed, url);
            state->finish_task();
            return;
        }
        const auto remote = endpoints.begin()->endpoint();
        const auto base = base_address(state->port, remote);
        auto complete = SafeTask(state->flag, [weak, base, url](const auto& result) {
            if (auto state = weak.lock()) {
                state->on_result(url, base, result);
            }
        });

        bool started;
        if constexpr (is_turn) {
            if (auto current = state->turn.allocation(remote, server.username)) {
                complete(*current);
                return;
            }
            started = state->turn.allocate(remote, std::move(server.username), std::move(server.password),
                                           std::move(complete));
        } else {
            started = state->stun.request_binding(remote, std::move(complete)).has_value();
        }
        if (!started) {
            state->report_error(IceGatheringErrorCode::SendFailed, url);
            state->finish_task();
        }
    };
    resolver.async_resolve(port.local_address().protocol(), config.host, service,
                           SafeTask(flag, std::move(resolved)));
}

template <typename Result>
void CandidateGatherer::State::on_result(const std::string& url, const Endpoint& base, const Result& result)
{
    RTC_DCHECK_RUN_ON(&network_checker);
    if (result.state == StunTransactionState::Succeeded) {
        const auto& mapped = result.mapped_address;
        const auto& server = result.server.address();
        if (!mapped.port() || mapped.address().is_unspecified()) {
            report_error(IceGatheringErrorCode::InvalidResponse, url);
        } else if (base.address().is_unspecified()) {
            report_error(IceGatheringErrorCode::NoUsableInterface, url);
        } else if (mapped != base) {
            add_candidate(IceCandidateType::ServerReflexive, mapped, base, server);
        }
        if constexpr (std::is_same_v<Result, Turn::Result>) {
            add_candidate(IceCandidateType::Relay, result.relayed_address, mapped, server, result.server);
        }
    } else {
        report_error(gathering_error(result.state), url, result.error_code);
    }
    finish_task();
}

void CandidateGatherer::State::add_candidate(IceCandidateType type, const Endpoint& address,
                                            const Endpoint& related, const Address& server,
                                            std::optional<Endpoint> turn_server)
{
    RTC_DCHECK_RUN_ON(&network_checker);
    // host 和 relay 的基址是自己，srflx 的基址是实际发起查询的本地地址。
    const auto& base = type == IceCandidateType::ServerReflexive ? related : address;
    if (!flag->alive() || address.address().is_unspecified() || !published.emplace(address, base).second) {
        return;
    }
    Candidate candidate(address.address().to_string(), address.port(), "UDP", type,
                        candidate_foundation(type, base.address(), server),
                        candidate_priority(type, next_local_preference--, component_id), component_id,
                        related.port() ? related.address().to_string() : std::string{}, related.port());
    if (on_gathered) {
        on_gathered(GatheredCandidate{std::move(candidate), address, base, std::move(turn_server)});
    }
}

void CandidateGatherer::State::report_error(IceGatheringErrorCode code, const std::string& url,
                                           std::optional<StunErrorCode> stun_error)
{
    if (on_error && flag->alive()) {
        on_error({code, url, stun_error});
    }
}

void CandidateGatherer::State::finish_task()
{
    RTC_DCHECK_RUN_ON(&network_checker);
    --pending;
    complete_if_done();
}

void CandidateGatherer::State::complete_if_done()
{
    RTC_DCHECK_RUN_ON(&network_checker);
    if (pending != 0 || !on_complete || !flag->alive()) {
        return;
    }
    auto complete = std::exchange(on_complete, nullptr);
    if (published.empty()) {
        report_error(IceGatheringErrorCode::NoCandidates);
    }
    if (flag->alive()) {
        complete();
    }
}
