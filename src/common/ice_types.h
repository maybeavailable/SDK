#pragma once
#include <cstdint>

// RFC 8445 §5.1、§7。括号内为 SDP 中的候选类型。
enum class IceCandidateType {
    Host,            // 本地接口地址 (host)
    ServerReflexive, // STUN 或 TURN 服务器观察到的映射地址 (srflx)
    PeerReflexive,   // 在连通性检查中发现的对端反射地址 (prflx)
    Relay            // TURN 分配的中继地址 (relay)
};

// RFC 8445 §7：ICE 控制角色，决定提名权与候选对优先级公式中的 G/D。
enum class IceRole {
    Controlled,
    Controlling
};

// 多网卡类型与默认偏好顺序：Ethernet > Wifi > Vpn > Cellular > Unknown。
enum class NetworkType {
    Ethernet,
    Wifi,
    Vpn,
    Cellular,
    Unknown
};

// RFC 8445 §6.1.2.6：单条候选对的检查状态。
enum class IceCandidatePairState {
    Frozen,     // 冻结，等待同组或跨组件解冻
    Waiting,    // 就绪，等待调度器按 Ta 节奏发起检查
    InProgress, // STUN Binding 检查事务在途
    Succeeded,  // 出站检查成功
    Failed      // 超时、传输失败或收到致命错误响应
};

// WebRTC RTCIceConnectionState：单个组件及整条会话的对外连接状态。
enum class IceConnectionState {
    New,          // 初始态，尚未开始检查
    Checking,     // 正在检查，尚无可用路径
    Connected,    // 所有必需组件均已有可用路径（可开始 DTLS / 媒体）
    Completed,    // 收集与检查收敛，所有必需组件均已锁定路径
    Disconnected, // 任一必需组件失去可写性（Consent 超时/403/网卡断开）
    Failed,       // 任一必需组件耗尽所有候选仍无可用路径
    Closed        // 主动关闭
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
