#pragma once
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include "candidate/candidate.h"
#include "common/ice_types.h"
#include "common/timedelta.h"
#include "common/timestamp.h"
#include "ice/ice_port.h"
#include "taskqueue/pending_task_safety_flag.h"
#include "taskqueue/sequence_checker.h"

struct IceConfig {
    bool rtcp_mux = true;                                      // true: 仅 comp=1；false: comp=1(RTP) + comp=2(RTCP)
    IceRole role = IceRole::Controlling;
    TimeDelta ta = TimeDelta::Millis(50);                      // RFC 8445 新事务调度间隔
    TimeDelta backup_ping_interval = TimeDelta::Millis(2500);  // 稳态热备路径保活间隔
    TimeDelta switch_cooldown = TimeDelta::Seconds(2);         // 同级路径切路防抖冷却期
    TimeDelta rtt_switch_threshold = TimeDelta::Millis(20);    // 触发 RTT 择优切换的最小差值
    TimeDelta consent_min = TimeDelta::Seconds(4);             // RFC 7675 许可检查最小随机间隔
    TimeDelta consent_max = TimeDelta::Seconds(6);             // RFC 7675 许可检查最大随机间隔
    TimeDelta consent_timeout = TimeDelta::Seconds(30);        // RFC 7675 许可失效超时
    TimeDelta pac_timeout = TimeDelta::Seconds(5);             // 等待远端候选结束标记的超时
    std::size_t max_candidate_pairs = 100;                     // RFC 8445 Check List 上限
    std::size_t max_backup_pairs = 3;                          // 稳态热备保活路径数量上限
    Stun::RetryPolicy stun_retry_policy{};
    Turn::Timings turn_timings{};
};

struct LocalCandidate {
    uint32_t port_id = 0;
    Candidate candidate;
    UdpPort::Endpoint endpoint;
    UdpPort::Endpoint base;
    std::optional<UdpPort::Endpoint> turn_server;
    NetworkType network_type = NetworkType::Unknown;
    uint16_t network_cost = 100;
};

struct IceCandidatePair {
    uint64_t id = 0;
    uint8_t component_id = 1;
    LocalCandidate local;
    Candidate remote;
    UdpPort::Endpoint remote_endpoint;

    std::string foundation;
    uint64_t priority = 0;
    IceCandidatePairState state = IceCandidatePairState::Frozen;

    bool valid = false;
    bool receiving = false;
    bool nominated = false;
    bool remote_nominated = false;
    uint64_t remote_nomination_seq = 0;
    bool permission_pending = false;
    bool nomination_in_flight = false;

    std::optional<Stun::TransactionId> pending_tx;
    std::optional<TimeDelta> smoothed_rtt;
    Timestamp last_ping_sent;
    Timestamp last_ping_response;
    Timestamp last_data_received;
    int failed_pings = 0;

    bool is_direct() const
    {
        return local.candidate.type() != IceCandidateType::Relay &&
               remote.type() != IceCandidateType::Relay;
    }
};

// 单个媒体组件（component=1 RTP 或 component=2 独立 RTCP）的 ICE 检查、选路热切与保活引擎。
class IceComponent {
public:
    struct Host {
        virtual ~Host() = default;
        virtual TaskQueue& network() = 0;
        virtual const IceConfig& config() const = 0;
        virtual const std::string& local_ufrag() const = 0;
        virtual const std::string& local_pwd() const = 0;
        virtual const std::string& remote_ufrag() const = 0;
        virtual const std::string& remote_pwd() const = 0;
        virtual IceRole role() const = 0;
        virtual uint64_t tie_breaker() const = 0;
        virtual uint64_t generation() const = 0;
        virtual IcePort* find_port(uint32_t port_id) = 0;
        virtual void on_role_conflict() = 0;
        virtual void on_foundation_succeeded(uint8_t component_id, const std::string& foundation) = 0;
        virtual void on_component_state_changed(uint8_t component_id, IceConnectionState state) = 0;
        virtual void on_selected_pair_changed(uint8_t component_id, const IceCandidatePair* pair) = 0;
        virtual void on_schedule_needed() = 0;
    };

    IceComponent(uint8_t component_id, Host& host);
    ~IceComponent();

    IceComponent(const IceComponent&) = delete;
    IceComponent& operator=(const IceComponent&) = delete;

    uint8_t component_id() const { return component_id_; }
    IceConnectionState state() const { return state_; }
    const IceCandidatePair* selected_pair() const;
    bool has_fallback_path() const { return fallback_path_.has_value(); }
    const std::vector<IceCandidatePair>& pairs() const { return pairs_; }
    const std::vector<LocalCandidate>& local_candidates() const { return local_candidates_; }

    // 本地/远端候选接入与收集结束通知
    void add_local_candidate(LocalCandidate candidate);
    bool add_remote_candidate(const Candidate& candidate);
    void set_local_gathering_complete();
    void set_remote_gathering_complete();
    void on_pac_timeout();

    // 网卡下线：立即标记该端口关联候选对失败并在需要时紧急切换路径
    void deactivate_port(uint32_t port_id);

    // 跨组件解冻（component=1 某 foundation 成功后调用 component=2 解冻同 foundation）
    void unfreeze_foundation(const std::string& foundation);

    // 角色冲突切换后重算全部候选对的 64 位优先级并重新排序
    void recompute_pair_priorities();

    // 调度统计与单步检查执行（由 IceAgent 全局 Ta 调度器调用）
    void count_check_states(std::size_t& total, std::size_t& waiting, std::size_t& in_progress) const;
    bool has_pending_check() const;
    bool perform_next_check(TimeDelta rto);

    // 处理入站 STUN Binding 请求（校验角色冲突、学 prflx、Triggered Check、被控提名）
    Stun::BindingResponseDecision on_incoming_binding(uint32_t port_id,
                                                      std::optional<UdpPort::Endpoint> via_turn_server,
                                                      const Stun::IncomingBindingRequest& request);

    // 收到应用数据（DTLS/RTP/RTCP）时更新对应路径活跃时间
    void on_application_data_received(uint32_t port_id, const UdpPort::Endpoint& remote, Timestamp at);

    // 通过当前选中链路发送应用数据（直连走 UdpPort，中继走 Turn::send_to_peer）。
    // 无缝 ICE Restart 过渡期若新路径尚未选定，继续通过旧路径兜底发送，避免断流。
    bool send_application_data(UdpPort::Buffer data, UdpPort::SendCallback on_send = {});

    // 清理本轮检查状态（用于 ICE Restart 或关闭；preserve_selected=true 时启用不断流重启）。
    void reset(bool closed, bool preserve_selected = false);

    // 计算 RFC 8445 64 位候选对优先级（公开供测试验证）
    static uint64_t compute_pair_priority(IceRole role, uint32_t local_priority, uint32_t remote_priority);

private:
    struct FallbackPath {
        uint32_t port_id = 0;
        UdpPort::Endpoint remote_endpoint;
        std::optional<UdpPort::Endpoint> turn_server;
        Timestamp expires_at;
    };

    bool has_valid_fallback(Timestamp now) const;
    void schedule_fallback_expiry(Timestamp deadline, uint64_t generation);
    IceCandidatePair* find_pair(uint64_t pair_id);
    const IceCandidatePair* find_pair(uint64_t pair_id) const;
    IceCandidatePair* find_pair_by_endpoints(uint32_t port_id, const UdpPort::Endpoint& base,
                                             const UdpPort::Endpoint& remote);
    void pair_with_remotes(const LocalCandidate& local);
    void pair_with_locals(const Candidate& remote, const UdpPort::Endpoint& remote_ep);
    void add_or_merge_pair(const LocalCandidate& local, const Candidate& remote,
                           const UdpPort::Endpoint& remote_ep, bool force_waiting);
    void sort_and_prune_pairs();
    void enqueue_triggered(uint64_t pair_id);

    bool start_check(IceCandidatePair& pair, TimeDelta rto, bool nominating);
    void send_binding_for_pair(uint64_t pair_id, TimeDelta rto, bool nominating, uint64_t generation);
    void on_check_response(uint64_t pair_id, bool nominating, uint64_t generation, Stun::Result result);
    void handle_local_prflx(const IceCandidatePair& pair, const UdpPort::Endpoint& mapped);

    bool is_port_active(uint32_t port_id) const;
    bool is_pair_writable(const IceCandidatePair& pair, Timestamp now) const;
    bool is_pair_better(const IceCandidatePair& a, const IceCandidatePair& b, Timestamp now) const;
    void evaluate_selection();
    void switch_selected_pair(uint64_t pair_id, bool send_nomination);
    void send_nomination(uint64_t pair_id);

    void schedule_consent();
    void run_consent_check(uint64_t generation);
    void schedule_consent_watchdog(uint64_t pair_id, Timestamp deadline, uint64_t generation);
    void invalidate_pair(uint64_t pair_id);

    void schedule_backup_ping();
    void run_backup_ping(uint64_t generation);

    void evaluate_connection_state();
    void set_state(IceConnectionState next);

    const uint8_t component_id_;
    Host& host_;
    SequenceChecker network_checker_;

    IceConnectionState state_ = IceConnectionState::New;
    bool local_gathering_complete_ = false;
    bool remote_gathering_complete_ = false;
    bool pac_expired_ = false;

    std::vector<LocalCandidate> local_candidates_;
    std::vector<std::pair<Candidate, UdpPort::Endpoint>> remote_candidates_;
    std::vector<IceCandidatePair> pairs_;
    std::deque<uint64_t> triggered_queue_;
    std::set<std::string> unfrozen_foundations_;

    uint64_t next_pair_id_ = 1;
    uint64_t selected_pair_id_ = 0;
    std::optional<FallbackPath> fallback_path_;
    uint64_t nomination_seq_ = 0;
    uint64_t selected_nomination_seq_ = 0;
    Timestamp last_switch_at_;

    bool consent_scheduled_ = false;
    bool backup_ping_scheduled_ = false;
    uint16_t next_prflx_pref_ = 65500;
    ScopedTaskSafety safety_;
};
