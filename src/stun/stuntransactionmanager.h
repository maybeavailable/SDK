#pragma once
#include <map>
#include "stuntransaction.h"
#include "taskqueue/sequence_checker.h"

// 同一 UDP 端口上的请求共用事务表，所有操作都在端口的网络队列上执行。
class StunTransactionManager {
public:
    using TransactionId = StunTransaction::TransactionId;

    explicit StunTransactionManager(UdpPort& port);

    UdpPort& port() const { return port_; }

    // 调用方构造请求并指定本次重传策略。启动失败时返回空值，不触发回调。
    std::optional<TransactionId> request(const UdpPort::Endpoint& server, const StunPacket& request,
                                         StunTransaction::Callback on_complete,
                                         StunTransaction::RetryPolicy policy = {},
                                         StunTransaction::ResponseValidator validate = {},
                                         StunTransaction::PacketSender sender = {});
    bool handle_packet(const UdpPort::Packet& packet);
    bool cancel(const TransactionId& id);

    // 客户端销毁时静默移除自己的事务，允许在网络队列外调用。
    void discard(const TransactionId& id);

private:
    UdpPort& port_;
    SequenceChecker network_checker_;
    std::map<TransactionId, StunTransaction> transactions_;
    ScopedTaskSafety safety_;
};
