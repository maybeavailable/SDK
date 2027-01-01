#pragma once
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include "common/ice_types.h"
#include "stuntransactionmanager.h"
#include "taskqueue/sequence_checker.h"

// 在网络队列上执行 STUN Binding 查询、ICE 连通性检查/保活及入站 Binding 应答。
// 事务管理器由上层持有，必须比客户端存活得更久。
class Stun {
public:
    using TransactionId = StunTransaction::TransactionId;
    using RetryPolicy = StunTransaction::RetryPolicy;
    using PacketSender = StunTransaction::PacketSender;
    using IceRole = ::IceRole;

    struct BindingRequestOptions {
        // 短期凭据（ICE 检查 / Consent 必填；全空表示向 STUN 服务器发起匿名查询）
        std::string username; // 例如 "remote_ufrag:local_ufrag"
        std::string password; // 对端 ice-pwd，用于 MESSAGE-INTEGRITY

        // ICE 连通性检查可选属性
        std::optional<uint32_t> priority;
        std::optional<IceRole> role;
        uint64_t tie_breaker = 0;
        bool use_candidate = false;

        // 报文保护与传输控制
        bool use_fingerprint = false;
        std::optional<RetryPolicy> retry_policy; // 为空时使用 Stun 默认重试策略
        PacketSender sender;                     // 为空时直接经本地 UdpPort 发送
    };

    struct Result {
        StunTransactionState state = StunTransactionState::New;
        UdpPort::Endpoint server;
        UdpPort::Endpoint mapped_address; // 查询成功时有效
        std::optional<StunErrorCode> error_code; // 仅服务端错误响应携带
        std::string error_reason;
        std::vector<AttributeType> unknown_attributes; // 420 错误响应携带
        UdpPort::ErrorCode transport_error;
        int send_count = 0;
        std::optional<TimeDelta> rtt; // 未重传时从提交发送到接收回包的时间
    };
    using Callback = std::function<void(Result)>;

    struct IncomingBindingRequest {
        UdpPort::Endpoint remote;
        Timestamp received_at;
        TransactionId transaction_id{};
        std::string username;
        std::string remote_ufrag; // 若 username 为 "local:remote" 形式则解出对端 ufrag
        std::optional<uint32_t> priority;
        std::optional<IceRole> role;
        uint64_t tie_breaker = 0;
        bool use_candidate = false;
        bool authenticated = false;
    };

    struct BindingResponseDecision {
        bool accept = true;
        StunErrorCode error_code = StunErrorCode::ServerError;
        std::string error_reason;
    };
    using IncomingBindingHandler = std::function<BindingResponseDecision(const IncomingBindingRequest&)>;
    using BindingIndicationHandler = std::function<void(const UdpPort::Endpoint& remote, Timestamp received_at)>;

    explicit Stun(StunTransactionManager& transactions, RetryPolicy policy = {});
    ~Stun();

    // 配置本地短期凭据（收到入站 BindingRequest 时用于验证 USERNAME 和 MESSAGE-INTEGRITY）。
    // 应在开始收包前或网络队列上调用；传入空字符串可清除凭据。
    void set_local_credentials(std::string ufrag, std::string pwd);
    void set_on_binding_request(IncomingBindingHandler handler);
    void set_on_binding_indication(BindingIndicationHandler handler);

    // 发起匿名 Binding 查询。允许多个查询并行。未能发起时返回空值，不调用回调。
    std::optional<TransactionId> request_binding(const UdpPort::Endpoint& server, Callback on_complete);

    // 发起带短期凭据/ICE 属性/自定义发送器的 Binding 请求（连通性检查、提名、Consent）。
    std::optional<TransactionId> request_binding(const UdpPort::Endpoint& target,
                                                 const BindingRequestOptions& options,
                                                 Callback on_complete);

    // 发送单向 Binding Indication（空闲路径保活，无响应、不重传）。
    bool send_binding_indication(const UdpPort::Endpoint& target, bool use_fingerprint = true,
                                 PacketSender sender = {});

    // 处理入站 BindingRequest / BindingIndication（直连或经 TURN 解封装后的包）。
    // 仅在消息为 STUN Binding 请求/指示并已被消费时返回 true。
    bool handle_packet(const UdpPort::Packet& packet, PacketSender sender = {});

    // 主动取消会同步回调一次，销毁客户端则静默放弃尚未完成的查询。
    bool cancel(const TransactionId& id);

private:
    StunTransactionManager& transactions_;
    const RetryPolicy policy_;
    SequenceChecker network_checker_;
    std::set<TransactionId> pending_;
    std::string local_ufrag_;
    std::string local_pwd_;
    IncomingBindingHandler on_binding_request_;
    BindingIndicationHandler on_binding_indication_;
    ScopedTaskSafety safety_;
};
