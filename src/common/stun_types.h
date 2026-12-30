#pragma once
#include <cstdint>

// RFC 8489 §5、RFC 8656。候选收集用到的完整消息类型值，按主机字节序表示。
enum class StunMessageType : std::uint16_t {
    BindingRequest         = 0x0001,
    BindingIndication      = 0x0011,
    BindingSuccessResponse = 0x0101,
    BindingErrorResponse   = 0x0111,
    AllocateRequest         = 0x0003,
    AllocateSuccessResponse = 0x0103,
    AllocateErrorResponse   = 0x0113
};

// SDK 内部单次请求的状态。重传期间仍为 Pending。
enum class StunTransactionState {
    New,
    Pending,
    Succeeded,
    ErrorResponse,  // 收到错误响应，具体原因见 StunErrorCode
    TransportError, // 本地收发失败
    TimedOut,
    Cancelled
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
