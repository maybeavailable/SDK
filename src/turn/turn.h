#pragma once
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include "stun/stuntransactionmanager.h"

class TurnAllocation;

// 在网络队列上管理同一 UDP 端口的 TURN 分配。事务管理器必须比本客户端存活得更久。
class Turn {
public:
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

    explicit Turn(StunTransactionManager& transactions, StunTransaction::RetryPolicy policy = {});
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

private:
    bool start_refresh(const UdpPort::Endpoint& server, bool release, Callback on_complete);
    bool send(TurnAllocation& allocation);
    void received(StunTransaction::Result tx);
    void schedule_refresh(const Result& result);
    void finish(TurnAllocation& allocation, Result result);

    StunTransactionManager& transactions_;
    const StunTransaction::RetryPolicy policy_;
    SequenceChecker network_checker_;
    std::map<UdpPort::Endpoint, std::unique_ptr<TurnAllocation>> allocations_;
    Callback on_lost_;
    ScopedTaskSafety safety_;
};
