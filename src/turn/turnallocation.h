#pragma once
#include "turn.h"

// 单个服务器端点的分配状态。请求完成后保留地址和认证材料，供后续续期或释放使用。
class TurnAllocation {
public:
    enum class Operation { Allocate, Refresh, Release };

    TurnAllocation(const UdpPort::Endpoint& server, std::string username, std::string password);

    const std::string& username() const { return username_; }
    bool can_authenticate() const { return !username_.empty() && key_.empty(); }
    bool authenticated() const { return !key_.empty(); }
    bool update_credentials(const StunPacket& challenge);
    bool prepare(StunPacket& request, StunTransaction::ResponseValidator& validate) const;
    bool read_success(const StunPacket& response, Turn::Result& result) const;

    Turn::Result current;
    Operation operation = Operation::Allocate;
    std::optional<StunTransaction::TransactionId> pending;
    Turn::Callback on_complete;
    bool retried_nonce = false;

private:
    std::string username_;
    std::string password_;
    std::vector<Attributes> credentials_;
    UdpPort::Buffer key_;
    AttributeType integrity_ = AttributeType::MessageIntegrity;
};
