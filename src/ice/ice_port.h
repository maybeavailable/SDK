#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include "candidate/candidate.h"
#include "ice/network_monitor.h"
#include "stun/stun.h"
#include "turn/turn.h"

// 单个 (网卡 IP, component_id) 上独立的 UDP/STUN/TURN/收集器协议栈。
class IcePort {
public:
    using IncomingBindingCallback = std::function<Stun::BindingResponseDecision(
        uint32_t port_id, std::optional<UdpPort::Endpoint> via_turn_server,
        const Stun::IncomingBindingRequest& request)>;

    IcePort(uint32_t port_id, uint8_t component_id, NetworkInterface iface, TaskQueue& network,
            Stun::RetryPolicy stun_policy = {}, Turn::Timings turn_timings = {});
    ~IcePort();

    IcePort(const IcePort&) = delete;
    IcePort& operator=(const IcePort&) = delete;

    uint32_t id() const { return port_id_; }
    uint8_t component_id() const { return component_id_; }
    const NetworkInterface& interface() const { return interface_; }
    bool active() const { return active_; }
    bool bound() const { return port_.local_address().port() != 0; }
    UdpPort::Endpoint local_address() const { return port_.local_address(); }

    void set_local_credentials(std::string ufrag, std::string pwd);
    void set_on_binding_request(IncomingBindingCallback handler);
    void set_on_binding_indication(Stun::BindingIndicationHandler handler);

    // 绑定本地端点并接入统一收包分流（事务响应 -> TURN 解封装 -> 入站 STUN -> 应用数据）。
    bool bind(const UdpPort::Endpoint& local, UdpPort::BindCallback on_bind,
              UdpPort::ReceiveCallback on_app_receive = {});

    // 启动本端口的一轮候选收集（同一时间只允许一轮）。
    bool gather_candidates(GatherConfig config, CandidateGatherer::GatheredCallback on_gathered,
                           CandidateGatherer::CompleteCallback on_complete,
                           CandidateGatherer::ErrorCallback on_error = {});

    // 网卡下线或关闭时停用该端口并立即关闭套接字。
    void deactivate();

    UdpPort& port() { return port_; }
    StunTransactionManager& transactions() { return transactions_; }
    Stun& stun() { return stun_; }
    Turn& turn() { return turn_; }

private:
    void on_relayed_data(Turn::RelayedPacket relayed);

    const uint32_t port_id_;
    const uint8_t component_id_;
    const NetworkInterface interface_;
    SequenceChecker network_checker_;
    UdpPort port_;
    StunTransactionManager transactions_;
    Stun stun_;
    Turn turn_;
    std::unique_ptr<CandidateGatherer> gatherer_;
    bool active_ = true;
    const UdpPort::ReceiveCallback* current_receive_ = nullptr;
    std::optional<UdpPort::Endpoint> incoming_turn_server_;
    ScopedTaskSafety safety_;
};
