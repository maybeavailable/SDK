#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include "common/ice_types.h"
#include "taskqueue/pending_task_safety_flag.h"
#include "udpport/udpport.h"

class Stun;
class Turn;
enum class StunErrorCode : std::uint16_t;

// 一条候选，对应信令中的一行 a=candidate。
// raddr/rport（related_ip/related_port）只在 srflx、relay 候选上填写。
class Candidate {
public:
    Candidate() = default;
    Candidate(std::string ip, uint16_t port, std::string protocol,
              IceCandidateType type, std::string foundation, uint32_t priority,
              uint8_t component = 1, std::string related_ip = {},
              uint16_t related_port = 0)
        : ip_(std::move(ip)), port_(port), protocol_(std::move(protocol)),
          type_(type), foundation_(std::move(foundation)), priority_(priority),
          component_(component), related_ip_(std::move(related_ip)),
          related_port_(related_port) {}

    const std::string& ip() const { return ip_; }
    uint16_t port() const { return port_; }
    const std::string& protocol() const { return protocol_; }
    IceCandidateType type() const { return type_; }
    // 同类型、基址 IP、传输协议和服务器 IP 的候选共享分组，端口不参与分组。
    const std::string& foundation() const { return foundation_; }
    uint32_t priority() const { return priority_; }
    uint8_t component() const { return component_; }
    const std::string& related_ip() const { return related_ip_; }
    uint16_t related_port() const { return related_port_; }

private:
    std::string ip_;
    uint16_t port_ = 0;
    std::string protocol_;
    IceCandidateType type_ = IceCandidateType::Host;
    std::string foundation_;
    uint32_t priority_ = 0;
    uint8_t component_ = 1;
    std::string related_ip_;
    uint16_t related_port_ = 0;
};

// STUN 服务器：查询映射地址，生成 srflx 候选。
struct StunServerConfig {
    std::string host;  // IP 或域名，收集时解析
    uint16_t port = 3478;
};

// TURN 服务器：申请中继地址，生成 relay 候选。username/password 为 TURN 长期凭据，与 ICE 凭据分开管理。
struct TurnServerConfig {
    std::string host;
    uint16_t port = 3478;
    std::string username;
    std::string password;
};

struct GatherConfig {
    // 本轮 ICE 凭据，由信令与对端交换
    std::string local_ufrag;
    std::string local_pwd;
    uint8_t component_id = 1;            // 1 = RTP, 2 = 独立 RTCP
    uint16_t local_preference_start = 65535; // 多网卡时错开起点以区分网络偏好并保证优先级唯一
    std::vector<StunServerConfig> stun_servers;
    std::vector<TurnServerConfig> turn_servers;
};

// 候选收集器从同一个 UDP 端口获取本地地址和网络队列。
class CandidateGatherer {
public:
    struct Error {
        IceGatheringErrorCode code;
        std::string url; // 本地错误为空，服务器错误只包含协议、主机和端口
        std::optional<StunErrorCode> stun_error;
    };

    struct GatheredCandidate {
        Candidate candidate;
        UdpPort::Endpoint endpoint;                   // 候选自身传输地址
        UdpPort::Endpoint base;                       // 基址（host 为自身，srflx 为本地 host，relay 为自身）
        std::optional<UdpPort::Endpoint> turn_server; // 仅 Relay 候选有效
    };

    using CandidateCallback = std::function<void(const Candidate&)>;
    using GatheredCallback = std::function<void(const GatheredCandidate&)>;
    using ErrorCallback = std::function<void(const Error&)>;
    // 本轮全部收集任务成功、失败或超时后调用一次
    using CompleteCallback = std::function<void()>;

    // 端口和两个客户端由上层持有，必须比本轮收集存活得更久。
    CandidateGatherer(UdpPort& port, Stun& stun, Turn& turn);
    CandidateGatherer(const CandidateGatherer&) = delete;
    CandidateGatherer& operator=(const CandidateGatherer&) = delete;

    // 端口绑定成功后可跨线程调用。返回是否成功发起本轮收集，每个收集器只收集一轮。
    // 候选通过 on_candidate 逐个发布，全部任务结束后在网络队列上调用 on_complete。
    // 单台服务器失败时通过可选的 on_error 通知，其余任务继续。在回调中销毁收集器会取消后续回调。
    bool GatherCandidates(GatherConfig config, CandidateCallback on_candidate,
                          CompleteCallback on_complete, ErrorCallback on_error = {});
    bool GatherCandidatesWithMeta(GatherConfig config, GatheredCallback on_gathered,
                                  CompleteCallback on_complete, ErrorCallback on_error = {});

    // 计算单条候选优先级与分组值（供 ICE 发现 prflx 与配对复用）。
    static uint32_t ComputePriority(IceCandidateType type, uint16_t local_preference, uint8_t component);
    static std::string ComputeFoundation(IceCandidateType type, const boost::asio::ip::address& base,
                                         const boost::asio::ip::address& server = {});

private:
    struct State;

    std::shared_ptr<State> state_;
    std::atomic<bool> started_{false};
    ScopedTaskSafety safety_;
};
