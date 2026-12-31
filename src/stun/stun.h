#pragma once
#include <set>
#include "stuntransactionmanager.h"

// 在网络队列上查询映射地址。事务管理器由上层持有，必须比客户端存活得更久。
class Stun {
public:
    using TransactionId = StunTransaction::TransactionId;
    using RetryPolicy = StunTransaction::RetryPolicy;

    struct Result {
        StunTransactionState state = StunTransactionState::New;
        UdpPort::Endpoint server;
        UdpPort::Endpoint mapped_address; // 查询成功时有效
        std::optional<StunErrorCode> error_code; // 仅服务端错误响应携带
        UdpPort::ErrorCode transport_error;
        int send_count = 0;
        std::optional<TimeDelta> rtt; // 未重传时从提交发送到接收回包的时间
    };
    using Callback = std::function<void(Result)>;

    explicit Stun(StunTransactionManager& transactions, RetryPolicy policy = {});
    ~Stun();

    // 允许多个查询并行。未能发起时返回空值，不调用回调。
    std::optional<TransactionId> request_binding(const UdpPort::Endpoint& server, Callback on_complete);

    // 主动取消会同步回调一次，销毁客户端则静默放弃尚未完成的查询。
    bool cancel(const TransactionId& id);

private:
    StunTransactionManager& transactions_;
    const RetryPolicy policy_;
    std::set<TransactionId> pending_;
    ScopedTaskSafety safety_;
};
