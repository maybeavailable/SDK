#pragma once
#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include "common/timestamp.h"
#include "stunpacket/stunpacket.h"
#include "taskqueue/pending_task_safety_flag.h"
#include "udpport/udpport.h"

// SDK 内部单次请求的状态。重传期间仍为 Pending。
enum class StunTransactionState {
    New,
    Pending,
    Succeeded,
    ErrorResponse,  // 收到错误响应，具体原因见 StunErrorCode
    TransportError, // 本地收发失败
    TimedOut,
    Cancelled,
    InvalidResponse // 响应匹配但缺少必要信息或含有不支持的必选属性
};

// IANA STUN Error Codes，包含 ICE 和 TURN 扩展。
// ERROR-CODE 属性解码后的值为 Class * 100 + Number，成功响应不携带错误码。
enum class StunErrorCode : std::uint16_t {
    TryAlternate                 = 300, // 尝试备用服务器
    BadRequest                   = 400, // 请求格式错误
    Unauthenticated              = 401, // 未通过认证
    Forbidden                    = 403, // 服务器策略禁止
    MobilityForbidden            = 405, // 不允许迁移 TURN 分配
    UnknownAttribute             = 420, // 存在无法识别的必选属性
    AllocationMismatch           = 437, // TURN 分配不匹配
    StaleNonce                   = 438, // Nonce 已失效
    AddressFamilyNotSupported    = 440, // 不支持请求的地址族
    WrongCredentials             = 441, // 凭据与已有分配不符
    UnsupportedTransportProtocol = 442, // 不支持请求的传输协议
    PeerAddressFamilyMismatch    = 443, // 对端地址族与分配不匹配
    ConnectionAlreadyExists      = 446, // 连接已存在
    ConnectionTimeoutOrFailure   = 447, // TURN 服务器连接对端超时或失败
    AllocationQuotaReached       = 486, // 已达到分配配额
    RoleConflict                 = 487, // ICE 控制角色冲突
    ServerError                  = 500, // 服务器内部错误
    InsufficientCapacity         = 508  // 服务器资源不足
};

// 一笔 UDP 请求的发送、重传与完成。事务由管理器按事务 ID 持有。
class StunTransaction {
public:
    using TransactionId = std::array<uint8_t, 12>;

    struct RetryPolicy {
        TimeDelta initial_rto = TimeDelta::Millis(500);
        int max_send_count = 7;         // 包含首次发送
        int final_wait_multiplier = 16; // 最后一次发送后等待初始 RTO 的倍数
    };

    struct Result {
        TransactionId id{};
        StunTransactionState state = StunTransactionState::New;
        UdpPort::Endpoint server;
        std::optional<StunErrorCode> error_code; // 仅服务端错误响应携带
        UdpPort::ErrorCode transport_error;
        StunPacket response; // 收到匹配响应时保留完整报文，供上层处理方法特有的属性
        int send_count = 0;
        std::optional<TimeDelta> rtt; // 未重传时从提交发送到接收回包的时间
    };
    using Callback = std::function<void(Result)>;
    // 已匹配的回包仍须通过业务层认证，失败时继续等待同一事务的响应。
    using ResponseValidator = std::function<bool(const StunPacket&, std::optional<StunErrorCode>)>;

    StunTransaction(UdpPort& port, const UdpPort::Endpoint& server, const StunPacket& request,
                    RetryPolicy policy, Callback on_complete, ResponseValidator validate);

private:
    friend class StunTransactionManager;

    bool send_request();
    void on_timeout();
    bool handle_response(const UdpPort::Packet& packet, StunPacket response);
    void finish(StunTransactionState state);

    UdpPort& port_;
    const StunMessageType request_type_;
    const UdpPort::Buffer request_;
    const RetryPolicy policy_;
    TimeDelta next_wait_;
    Timestamp sent_at_;
    Result result_;
    Callback on_complete_;
    ResponseValidator validate_;
    bool validation_failed_ = false;
    ScopedTaskSafety safety_;
};
