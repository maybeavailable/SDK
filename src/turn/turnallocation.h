#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <vector>
#include "turn.h"

// 单个服务器端点的分配状态。保留地址、认证材料、权限表和通道表，供续期、释放和中继转发使用。
class TurnAllocation {
public:
    enum class Operation { Allocate, Refresh, Release };

    struct ChannelEntry {
        UdpPort::Endpoint peer;
        Timestamp expires_at;
        bool bound = false; // 收到 ChannelBindSuccessResponse 后才用于出站 ChannelData
    };

    TurnAllocation(const UdpPort::Endpoint& server, std::string username, std::string password);

    const std::string& username() const { return username_; }
    bool can_authenticate() const { return !username_.empty() && key_.empty(); }
    bool authenticated() const { return !key_.empty(); }
    bool update_credentials(const StunPacket& challenge);

    bool prepare(StunPacket& request, StunTransaction::ResponseValidator& validate) const;
    bool prepare_permission(const std::vector<boost::asio::ip::address_v4>& peer_ips,
                            StunPacket& request, StunTransaction::ResponseValidator& validate) const;
    bool prepare_channel_bind(const UdpPort::Endpoint& peer, uint16_t channel,
                              StunPacket& request, StunTransaction::ResponseValidator& validate) const;
    bool read_success(const StunPacket& response, Turn::Result& result) const;
    bool read_empty_success(const StunPacket& response) const;

    // 分配可用通道号（复用已有或从未占用且已过冷却期的区间分配），无可用时返回空值。
    std::optional<uint16_t> allocate_channel_number(const UdpPort::Endpoint& peer, Timestamp now);

    Turn::Result current;
    Operation operation = Operation::Allocate;
    std::optional<StunTransaction::TransactionId> pending;
    std::set<StunTransaction::TransactionId> sub_transactions; // 在途的 CreatePermission / ChannelBind
    Turn::Callback on_complete;
    bool retried_nonce = false;

    std::map<boost::asio::ip::address_v4, Timestamp> permissions; // 对端 IP -> 权限到期时刻
    std::map<UdpPort::Endpoint, uint16_t> peer_channels;          // 对端 IP:Port -> 通道号
    std::map<uint16_t, ChannelEntry> channels;                    // 通道号 -> 绑定状态
    std::map<uint16_t, Timestamp> channel_cooldowns;              // 已释放通道号 -> 冷却结束时刻

private:
    bool sign_request(StunPacket& request, StunTransaction::ResponseValidator& validate) const;

    std::string username_;
    std::string password_;
    std::vector<Attributes> credentials_;
    UdpPort::Buffer key_;
    AttributeType integrity_ = AttributeType::MessageIntegrity;
    uint16_t next_channel_ = StunPacket::kMinChannelNumber;
};
