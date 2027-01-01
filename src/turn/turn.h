#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "stun/stuntransactionmanager.h"

class TurnAllocation;

// 在网络队列上管理同一 UDP 端口的 TURN 分配、权限、通道和中继数据收发。
// 事务管理器必须比本客户端存活得更久。
class Turn {
public:
    struct Timings {
        TimeDelta permission_lifetime = TimeDelta::Seconds(300); // RFC 8656 §9
        TimeDelta channel_lifetime = TimeDelta::Seconds(600);    // RFC 8656 §12
        TimeDelta refresh_margin = TimeDelta::Seconds(60);
        TimeDelta channel_cooldown = TimeDelta::Seconds(300);    // 通道过期后冷却期
    };

    struct Result {
        StunTransactionState state = StunTransactionState::New;
        UdpPort::Endpoint server;           // TURN 服务监听地址
        UdpPort::Endpoint relayed_address;  // 分配给对端发包的中继地址
        UdpPort::Endpoint mapped_address;   // 服务端看到的客户端地址
        uint32_t lifetime_seconds = 0;
        Timestamp expires_at;
        std::optional<StunErrorCode> error_code;
        UdpPort::ErrorCode transport_error;
    };
    using Callback = std::function<void(Result)>;

    struct OperationResult {
        StunTransactionState state = StunTransactionState::New;
        UdpPort::Endpoint server;
        std::optional<StunErrorCode> error_code;
        UdpPort::ErrorCode transport_error;
    };
    using OperationCallback = std::function<void(OperationResult)>;

    struct ChannelResult {
        StunTransactionState state = StunTransactionState::New;
        UdpPort::Endpoint server;
        UdpPort::Endpoint peer;
        uint16_t channel_number = 0;
        std::optional<StunErrorCode> error_code;
        UdpPort::ErrorCode transport_error;
    };
    using ChannelCallback = std::function<void(ChannelResult)>;

    struct RelayedPacket {
        UdpPort::Endpoint server;    // 来源 TURN 服务器地址
        UdpPort::Endpoint peer;      // 解封装还原的对端地址
        Timestamp received_at;
        UdpPort::Buffer data;        // 内层原始载荷
        uint16_t channel_number = 0; // 经 ChannelData 收到时非零，DataIndication 时为 0
    };
    using RelayedDataCallback = std::function<void(RelayedPacket)>;

    explicit Turn(StunTransactionManager& transactions, StunTransaction::RetryPolicy policy = {});
    Turn(StunTransactionManager& transactions, StunTransaction::RetryPolicy policy, Timings timings);
    ~Turn();

    // 每个服务器端点保留一份分配。启动失败或已有分配时返回 false，不触发回调。
    bool allocate(const UdpPort::Endpoint& server, std::string username, std::string password,
                  Callback on_complete);
    // 重复收集时指定用户名，避免跨用户复用已有分配。
    std::optional<Result> allocation(const UdpPort::Endpoint& server,
                                     std::optional<std::string_view> username = {}) const;

    // 成功分配后自动续期。也可以主动续期，或发送生存期为零的请求释放分配。
    bool refresh(const UdpPort::Endpoint& server, Callback on_complete = {});
    bool release(const UdpPort::Endpoint& server, Callback on_complete = {});
    void set_on_allocation_lost(Callback on_lost);

    // 为一个或多个 IPv4 对端建立/刷新权限（仅使用对端 IP，端口被忽略）。成功后自动续期。
    bool create_permission(const UdpPort::Endpoint& server,
                           const std::vector<UdpPort::Endpoint>& peers,
                           OperationCallback on_complete = {});
    bool create_permission(const UdpPort::Endpoint& server,
                           const UdpPort::Endpoint& peer,
                           OperationCallback on_complete = {});
    bool has_permission(const UdpPort::Endpoint& server,
                        const boost::asio::ip::address& peer_ip) const;

    // 为指定 IPv4 对端（IP:Port）绑定或刷新 TURN 通道。成功同时刷新该 IP 的权限。
    bool bind_channel(const UdpPort::Endpoint& server,
                      const UdpPort::Endpoint& peer,
                      ChannelCallback on_complete = {});
    std::optional<uint16_t> channel_number(const UdpPort::Endpoint& server,
                                           const UdpPort::Endpoint& peer) const;

    // 经指定 TURN 分配向对端转发数据：已绑定有效通道走 ChannelData，否则走 Send Indication。
    bool send_to_peer(const UdpPort::Endpoint& server,
                      const UdpPort::Endpoint& peer,
                      UdpPort::Buffer data,
                      UdpPort::SendCallback on_send = {});

    // 构造供 Stun::BindingRequestOptions::sender / Stun::handle_packet 使用的中继发送器。
    StunTransaction::PacketSender make_sender(const UdpPort::Endpoint& server);

    // 识别并解封装来自已知 TURN 服务器的 Data Indication / ChannelData。
    void set_on_relayed_data(RelayedDataCallback on_data);
    bool handle_packet(const UdpPort::Packet& packet);

private:
    bool start_refresh(const UdpPort::Endpoint& server, bool release, Callback on_complete);
    bool send(TurnAllocation& allocation);
    void received(StunTransaction::Result tx);
    void schedule_refresh(const Result& result);
    void finish(TurnAllocation& allocation, Result result);

    bool send_permission_request(TurnAllocation& allocation,
                                 std::vector<boost::asio::ip::address_v4> peer_ips,
                                 bool retried_nonce,
                                 OperationCallback on_complete);
    void on_permission_response(StunTransaction::Result tx,
                                std::vector<boost::asio::ip::address_v4> peer_ips,
                                bool retried_nonce,
                                OperationCallback on_complete);
    void record_permission(const UdpPort::Endpoint& server, TurnAllocation& allocation,
                           const boost::asio::ip::address_v4& ip, Timestamp now);

    bool send_channel_bind(TurnAllocation& allocation,
                           const UdpPort::Endpoint& peer,
                           uint16_t channel,
                           bool retried_nonce,
                           ChannelCallback on_complete);
    void on_channel_bind_response(StunTransaction::Result tx,
                                  const UdpPort::Endpoint& peer,
                                  uint16_t channel,
                                  bool retried_nonce,
                                  ChannelCallback on_complete);
    void schedule_channel_timers(const UdpPort::Endpoint& server,
                                 const UdpPort::Endpoint& peer,
                                 uint16_t channel,
                                 Timestamp expires);

    TurnAllocation* active_allocation(const UdpPort::Endpoint& server) const;
    void discard_allocation_transactions(TurnAllocation& allocation);

    StunTransactionManager& transactions_;
    const StunTransaction::RetryPolicy policy_;
    const Timings timings_;
    SequenceChecker network_checker_;
    std::map<UdpPort::Endpoint, std::unique_ptr<TurnAllocation>> allocations_;
    Callback on_lost_;
    RelayedDataCallback on_relayed_data_;
    ScopedTaskSafety safety_;
};
