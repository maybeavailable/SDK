#pragma once
#include <cstdint>

// RFC 8445 §5.1、§7。括号内为 SDP 中的候选类型。
enum class IceCandidateType {
    Host,            // 本地接口地址 (host)
    ServerReflexive, // STUN 或 TURN 服务器观察到的映射地址 (srflx)
    PeerReflexive,   // 在连通性检查中发现的对端反射地址 (prflx)
    Relay            // TURN 分配的中继地址 (relay)
};

// WebRTC RTCIceGatheringState。单个服务器失败时，其他收集任务仍可继续。
enum class IceGatheringState {
    New,
    Gathering,
    Complete // 本轮收集结束，可能没有可用候选
};

// 本地收集错误，不能写入 STUN ERROR-CODE。服务器返回的错误保留原 StunErrorCode。
enum class IceGatheringErrorCode : std::uint16_t {
    NoUsableInterface = 1, // 没有可用的本地网络接口
    BindFailed        = 2, // 本地端口绑定失败
    ResolveFailed     = 3, // STUN/TURN 服务器域名解析失败
    SendFailed        = 4, // 请求发送失败
    TimedOut          = 5, // 单次事务重传后仍未收到有效响应
    InvalidResponse   = 6, // 响应缺少有效的映射地址或中继地址
    NoCandidates      = 7, // 本轮结束时未获得任何候选
    ErrorResponse     = 8, // 收到服务器错误响应，保留原始 STUN 错误码
    Cancelled         = 9, // 收集期间端口被关闭或事务被取消

    // WebRTC icecandidateerror，所有 host 候选均无法到达该服务器时，每轮每个 URL 上报一次。
    ServerUnreachable = 701
};
