#include "ice_component.h"
#include <algorithm>
#include <cmath>
#include <utility>
#include <openssl/rand.h>

namespace {

bool is_udp_protocol(const std::string& proto)
{
    return proto == "UDP" || proto == "udp";
}

std::optional<UdpPort::Endpoint> parse_ipv4_endpoint(const Candidate& candidate)
{
    if (!is_udp_protocol(candidate.protocol()) || candidate.port() == 0) {
        return std::nullopt;
    }
    boost::system::error_code ec;
    const auto addr = boost::asio::ip::make_address(candidate.ip(), ec);
    if (ec || !addr.is_v4() || addr.is_unspecified()) {
        return std::nullopt;
    }
    return UdpPort::Endpoint(addr, candidate.port());
}

TimeDelta random_interval(TimeDelta min_delay, TimeDelta max_delay)
{
    if (max_delay <= min_delay) {
        return min_delay;
    }
    const auto span = static_cast<uint64_t>((max_delay - min_delay).ms());
    if (span == 0) {
        return min_delay;
    }
    uint32_t rnd = 0;
    if (RAND_bytes(reinterpret_cast<uint8_t*>(&rnd), sizeof(rnd)) != 1) {
        return min_delay + TimeDelta::Millis(static_cast<int64_t>(span / 2));
    }
    return min_delay + TimeDelta::Millis(static_cast<int64_t>(rnd % (span + 1)));
}

void update_smoothed_rtt(std::optional<TimeDelta>& smoothed, std::optional<TimeDelta> sample)
{
    if (!sample || !sample->IsFinite() || *sample < TimeDelta::Zero()) {
        return;
    }
    if (!smoothed) {
        smoothed = *sample;
    } else {
        // 指数加权移动平均：0.75 * srtt + 0.25 * sample
        const int64_t us = (smoothed->us() * 3 + sample->us()) / 4;
        smoothed = TimeDelta::Micros(us);
    }
}

}  // 匿名命名空间

IceComponent::IceComponent(uint8_t component_id, Host& host)
    : component_id_(component_id), host_(host), network_checker_(host.network())
{
}

IceComponent::~IceComponent()
{
    (void)safety_.cancel_and_wait();
}

uint64_t IceComponent::compute_pair_priority(IceRole role, uint32_t local_priority, uint32_t remote_priority)
{
    const uint64_t g = role == IceRole::Controlling ? local_priority : remote_priority;
    const uint64_t d = role == IceRole::Controlling ? remote_priority : local_priority;
    return (std::min(g, d) << 32) + 2ULL * std::max(g, d) + (g > d ? 1ULL : 0ULL);
}

const IceCandidatePair* IceComponent::selected_pair() const
{
    return selected_pair_id_ ? find_pair(selected_pair_id_) : nullptr;
}

IceCandidatePair* IceComponent::find_pair(uint64_t pair_id)
{
    for (auto& pair : pairs_) {
        if (pair.id == pair_id) {
            return &pair;
        }
    }
    return nullptr;
}

const IceCandidatePair* IceComponent::find_pair(uint64_t pair_id) const
{
    for (const auto& pair : pairs_) {
        if (pair.id == pair_id) {
            return &pair;
        }
    }
    return nullptr;
}

IceCandidatePair* IceComponent::find_pair_by_endpoints(uint32_t port_id, const UdpPort::Endpoint& base,
                                                       const UdpPort::Endpoint& remote)
{
    for (auto& pair : pairs_) {
        if (pair.local.port_id == port_id && pair.local.base == base && pair.remote_endpoint == remote) {
            return &pair;
        }
    }
    return nullptr;
}

void IceComponent::add_local_candidate(LocalCandidate candidate)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == IceConnectionState::Closed || candidate.candidate.component() != component_id_ ||
        !candidate.endpoint.address().is_v4() || candidate.endpoint.port() == 0) {
        return;
    }
    for (const auto& existing : local_candidates_) {
        if (existing.port_id == candidate.port_id &&
            existing.endpoint == candidate.endpoint &&
            existing.base == candidate.base &&
            existing.turn_server == candidate.turn_server) {
            return;
        }
    }
    local_candidates_.push_back(std::move(candidate));
    pair_with_remotes(local_candidates_.back());
    evaluate_connection_state();
}

bool IceComponent::add_remote_candidate(const Candidate& candidate)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == IceConnectionState::Closed || candidate.component() != component_id_) {
        return false;
    }
    const auto ep = parse_ipv4_endpoint(candidate);
    if (!ep) {
        return false;
    }
    for (const auto& existing : remote_candidates_) {
        if (existing.second == *ep) {
            return true;
        }
    }
    remote_candidates_.emplace_back(candidate, *ep);
    pair_with_locals(remote_candidates_.back().first, remote_candidates_.back().second);
    evaluate_connection_state();
    return true;
}

void IceComponent::set_local_gathering_complete()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    local_gathering_complete_ = true;
    evaluate_connection_state();
}

void IceComponent::set_remote_gathering_complete()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    remote_gathering_complete_ = true;
    evaluate_connection_state();
}

void IceComponent::on_pac_timeout()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    pac_expired_ = true;
    evaluate_connection_state();
}

void IceComponent::deactivate_port(uint32_t port_id)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    bool affected_selected = false;
    if (fallback_path_ && fallback_path_->port_id == port_id) {
        fallback_path_.reset();
    }
    for (auto& pair : pairs_) {
        if (pair.local.port_id != port_id) {
            continue;
        }
        pair.pending_tx.reset();
        pair.permission_pending = false;
        pair.nomination_in_flight = false;
        pair.valid = false;
        pair.state = IceCandidatePairState::Failed;
        if (pair.id == selected_pair_id_) {
            affected_selected = true;
        }
    }
    if (affected_selected) {
        evaluate_selection();
    }
    evaluate_connection_state();
}

void IceComponent::unfreeze_foundation(const std::string& foundation)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    unfrozen_foundations_.insert(foundation);
    bool unfroze = false;
    for (auto& pair : pairs_) {
        if (pair.foundation == foundation && pair.state == IceCandidatePairState::Frozen &&
            is_port_active(pair.local.port_id)) {
            pair.state = IceCandidatePairState::Waiting;
            unfroze = true;
        }
    }
    if (unfroze) {
        host_.on_schedule_needed();
    }
}

void IceComponent::recompute_pair_priorities()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    for (auto& pair : pairs_) {
        pair.priority = compute_pair_priority(host_.role(), pair.local.candidate.priority(), pair.remote.priority());
    }
    sort_and_prune_pairs();
}

void IceComponent::pair_with_remotes(const LocalCandidate& local)
{
    for (const auto& entry : remote_candidates_) {
        add_or_merge_pair(local, entry.first, entry.second, false);
    }
    sort_and_prune_pairs();
}

void IceComponent::pair_with_locals(const Candidate& remote, const UdpPort::Endpoint& remote_ep)
{
    for (const auto& local : local_candidates_) {
        if (is_port_active(local.port_id)) {
            add_or_merge_pair(local, remote, remote_ep, false);
        }
    }
    sort_and_prune_pairs();
}

void IceComponent::add_or_merge_pair(const LocalCandidate& local, const Candidate& remote,
                                     const UdpPort::Endpoint& remote_ep, bool force_waiting)
{
    // RFC 8445 §6.1.2.2：同一端口与基址（srflx 归并到其 host 基址）到同一远端只保留高优先级候选对。
    const auto prio = compute_pair_priority(host_.role(), local.candidate.priority(), remote.priority());
    if (auto* existing = find_pair_by_endpoints(local.port_id, local.base, remote_ep)) {
        if (local.candidate.priority() > existing->local.candidate.priority()) {
            existing->local = local;
            existing->foundation = local.candidate.foundation() + ":" + remote.foundation();
            existing->priority = prio;
        }
        if (force_waiting && (existing->state == IceCandidatePairState::Frozen ||
                              existing->state == IceCandidatePairState::Failed)) {
            existing->state = IceCandidatePairState::Waiting;
            host_.on_schedule_needed();
        }
        return;
    }

    IceCandidatePair pair;
    pair.id = next_pair_id_++;
    pair.component_id = component_id_;
    pair.local = local;
    pair.remote = remote;
    pair.remote_endpoint = remote_ep;
    pair.foundation = local.candidate.foundation() + ":" + remote.foundation();
    pair.priority = prio;

    // 决定初始状态：comp=1 每 foundation 首对或已解冻组置 Waiting；comp>=2 初始全 Frozen，待跨组件解冻。
    bool start_waiting = force_waiting || unfrozen_foundations_.count(pair.foundation) > 0;
    if (!start_waiting && component_id_ == 1) {
        bool foundation_exists = false;
        for (const auto& existing : pairs_) {
            if (existing.foundation == pair.foundation) {
                foundation_exists = true;
                if (existing.state == IceCandidatePairState::Succeeded) {
                    start_waiting = true;
                }
                break;
            }
        }
        if (!foundation_exists) {
            start_waiting = true;
        }
    }
    pair.state = start_waiting ? IceCandidatePairState::Waiting : IceCandidatePairState::Frozen;
    pairs_.push_back(std::move(pair));
    host_.on_schedule_needed();
}

void IceComponent::sort_and_prune_pairs()
{
    std::sort(pairs_.begin(), pairs_.end(), [](const IceCandidatePair& a, const IceCandidatePair& b) {
        if (a.priority != b.priority) {
            return a.priority > b.priority;
        }
        return a.id < b.id;
    });
    const auto limit = host_.config().max_candidate_pairs;
    if (pairs_.size() > limit) {
        std::vector<IceCandidatePair> kept;
        kept.reserve(limit);
        for (auto& pair : pairs_) {
            if (kept.size() < limit || pair.id == selected_pair_id_ || pair.valid ||
                pair.state == IceCandidatePairState::InProgress) {
                kept.push_back(std::move(pair));
            }
        }
        pairs_ = std::move(kept);
    }
}

void IceComponent::enqueue_triggered(uint64_t pair_id)
{
    if (std::find(triggered_queue_.begin(), triggered_queue_.end(), pair_id) == triggered_queue_.end()) {
        triggered_queue_.push_back(pair_id);
    }
    host_.on_schedule_needed();
}

void IceComponent::count_check_states(std::size_t& total, std::size_t& waiting, std::size_t& in_progress) const
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    for (const auto& pair : pairs_) {
        if (!is_port_active(pair.local.port_id)) {
            continue;
        }
        ++total;
        if (pair.state == IceCandidatePairState::Waiting) {
            ++waiting;
        } else if (pair.state == IceCandidatePairState::InProgress) {
            ++in_progress;
        }
    }
}

bool IceComponent::has_pending_check() const
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == IceConnectionState::Closed ||
        host_.remote_ufrag().empty() || host_.remote_pwd().empty()) {
        return false;
    }
    for (const auto& pair : pairs_) {
        if (!is_port_active(pair.local.port_id)) {
            continue;
        }
        if (pair.state == IceCandidatePairState::Waiting || pair.state == IceCandidatePairState::Frozen) {
            return true;
        }
    }
    return false;
}

bool IceComponent::perform_next_check(TimeDelta rto)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == IceConnectionState::Closed ||
        host_.remote_ufrag().empty() || host_.remote_pwd().empty()) {
        return false;
    }

    // 1. 优先从 Triggered Check Queue 取
    while (!triggered_queue_.empty()) {
        const auto id = triggered_queue_.front();
        triggered_queue_.pop_front();
        auto* pair = find_pair(id);
        if (pair && pair->state == IceCandidatePairState::Waiting && is_port_active(pair->local.port_id)) {
            return start_check(*pair, rto, false);
        }
    }

    // 2. 从 Check List 取最高优先级的 Waiting 对
    for (auto& pair : pairs_) {
        if (pair.state == IceCandidatePairState::Waiting && is_port_active(pair.local.port_id)) {
            return start_check(pair, rto, false);
        }
    }

    // 3. 兜底解冻最高优先级的 Frozen 对
    for (auto& pair : pairs_) {
        if (pair.state == IceCandidatePairState::Frozen && is_port_active(pair.local.port_id)) {
            pair.state = IceCandidatePairState::Waiting;
            return start_check(pair, rto, false);
        }
    }
    return false;
}

bool IceComponent::start_check(IceCandidatePair& pair, TimeDelta rto, bool nominating)
{
    auto* port = host_.find_port(pair.local.port_id);
    if (!port || !port->active() || !port->bound()) {
        pair.state = IceCandidatePairState::Failed;
        evaluate_connection_state();
        return false;
    }

    if (state_ == IceConnectionState::New) {
        set_state(IceConnectionState::Checking);
    }

    const uint64_t pair_id = pair.id;
    const uint64_t gen = host_.generation();
    pair.state = IceCandidatePairState::InProgress;
    if (nominating) {
        pair.nomination_in_flight = true;
    }

    // 中继候选检查前确保已对目标 IP 建立 TURN 权限
    if (pair.local.turn_server &&
        !port->turn().has_permission(*pair.local.turn_server, pair.remote_endpoint.address())) {
        if (pair.permission_pending) {
            return true;
        }
        pair.permission_pending = true;
        const bool started = port->turn().create_permission(
            *pair.local.turn_server, pair.remote_endpoint,
            SafeTask(safety_.flag(), [this, pair_id, rto, nominating, gen](Turn::OperationResult res) {
                if (gen != host_.generation()) {
                    return;
                }
                auto* p = find_pair(pair_id);
                if (!p) {
                    return;
                }
                p->permission_pending = false;
                if (res.state != StunTransactionState::Succeeded) {
                    p->nomination_in_flight = false;
                    p->state = IceCandidatePairState::Failed;
                    evaluate_connection_state();
                    return;
                }
                send_binding_for_pair(pair_id, rto, nominating, gen);
            }));
        if (!started) {
            pair.permission_pending = false;
            pair.nomination_in_flight = false;
            pair.state = IceCandidatePairState::Failed;
            evaluate_connection_state();
            return false;
        }
        return true;
    }

    send_binding_for_pair(pair_id, rto, nominating, gen);
    return true;
}

void IceComponent::send_binding_for_pair(uint64_t pair_id, TimeDelta rto, bool nominating, uint64_t generation)
{
    auto* pair = find_pair(pair_id);
    if (!pair) {
        return;
    }
    auto* port = host_.find_port(pair->local.port_id);
    if (!port || !port->active() || !port->bound()) {
        pair->nomination_in_flight = false;
        pair->state = IceCandidatePairState::Failed;
        evaluate_connection_state();
        return;
    }

    Stun::BindingRequestOptions opts;
    opts.username = host_.remote_ufrag() + ":" + host_.local_ufrag();
    opts.password = host_.remote_pwd();
    opts.priority = CandidateGatherer::ComputePriority(
        IceCandidateType::PeerReflexive,
        network_local_preference(pair->local.network_type),
        component_id_);
    opts.role = host_.role();
    opts.tie_breaker = host_.tie_breaker();
    opts.use_candidate = nominating;
    opts.use_fingerprint = true;
    auto policy = host_.config().stun_retry_policy;
    if (rto > policy.initial_rto) {
        policy.initial_rto = rto;
    }
    opts.retry_policy = policy;
    if (pair->local.turn_server) {
        opts.sender = port->turn().make_sender(*pair->local.turn_server);
    }

    pair->last_ping_sent = TaskQueue::now();
    auto tx_id = port->stun().request_binding(
        pair->remote_endpoint, opts,
        SafeTask(safety_.flag(), [this, pair_id, nominating, generation](Stun::Result result) {
            on_check_response(pair_id, nominating, generation, std::move(result));
        }));
    if (!tx_id) {
        pair->nomination_in_flight = false;
        pair->state = IceCandidatePairState::Failed;
        evaluate_connection_state();
        return;
    }
    pair->pending_tx = *tx_id;
}

void IceComponent::on_check_response(uint64_t pair_id, bool nominating, uint64_t generation, Stun::Result result)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (generation != host_.generation() || state_ == IceConnectionState::Closed) {
        return;
    }
    auto* pair = find_pair(pair_id);
    if (!pair) {
        return;
    }
    pair->pending_tx.reset();
    if (nominating) {
        pair->nomination_in_flight = false;
    }

    // 487 Role Conflict：切换全局角色、重算优先级并立即重试该对（RFC 8445 §7.2.5.1）
    if (result.state == StunTransactionState::ErrorResponse &&
        result.error_code == StunErrorCode::RoleConflict) {
        host_.on_role_conflict();
        if (auto* refreshed = find_pair(pair_id)) {
            refreshed->state = IceCandidatePairState::Waiting;
            enqueue_triggered(pair_id);
        }
        return;
    }

    if (result.state != StunTransactionState::Succeeded) {
        ++pair->failed_pings;
        if (!pair->valid) {
            pair->state = IceCandidatePairState::Failed;
        } else if (result.error_code == StunErrorCode::Forbidden) {
            invalidate_pair(pair_id);
        }
        evaluate_connection_state();
        return;
    }

    const auto now = TaskQueue::now();
    pair->state = IceCandidatePairState::Succeeded;
    pair->valid = true;
    pair->failed_pings = 0;
    pair->last_ping_response = now;
    update_smoothed_rtt(pair->smoothed_rtt, result.rtt);
    if (nominating) {
        pair->nominated = true;
    }

    // 发现本地 prflx 候选（RFC 8445 §7.2.5.3.1）
    handle_local_prflx(*pair, result.mapped_address);

    // 解冻本组件同 foundation 候选对，并通知 IceAgent 进行跨组件解冻（RFC 8445 §6.1.2.6）
    const std::string foundation = pair->foundation;
    unfreeze_foundation(foundation);
    host_.on_foundation_succeeded(component_id_, foundation);

    // 被控方若之前已收到该对的 USE-CANDIDATE，现在双向均已成功 -> 跟随确认选中
    if (host_.role() == IceRole::Controlled) {
        if (auto* p = find_pair(pair_id); p && p->remote_nominated &&
            p->remote_nomination_seq >= selected_nomination_seq_) {
            selected_nomination_seq_ = p->remote_nomination_seq;
            switch_selected_pair(pair_id, false);
        }
    } else {
        evaluate_selection();
    }
    evaluate_connection_state();
}

void IceComponent::handle_local_prflx(const IceCandidatePair& pair, const UdpPort::Endpoint& mapped)
{
    if (!mapped.address().is_v4() || mapped.port() == 0 || mapped.address().is_unspecified()) {
        return;
    }
    for (const auto& local : local_candidates_) {
        if (local.endpoint == mapped) {
            return;
        }
    }
    LocalCandidate prflx;
    prflx.port_id = pair.local.port_id;
    prflx.endpoint = mapped;
    prflx.base = pair.local.base;
    prflx.turn_server = pair.local.turn_server;
    prflx.network_type = pair.local.network_type;
    prflx.network_cost = pair.local.network_cost;
    prflx.candidate = Candidate(
        mapped.address().to_string(), mapped.port(), "UDP", IceCandidateType::PeerReflexive,
        CandidateGatherer::ComputeFoundation(IceCandidateType::PeerReflexive, prflx.base.address()),
        CandidateGatherer::ComputePriority(IceCandidateType::PeerReflexive, next_prflx_pref_--, component_id_),
        component_id_, prflx.base.address().to_string(), prflx.base.port());
    local_candidates_.push_back(std::move(prflx));
}

Stun::BindingResponseDecision IceComponent::on_incoming_binding(
    uint32_t port_id, std::optional<UdpPort::Endpoint> via_turn_server,
    const Stun::IncomingBindingRequest& request)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == IceConnectionState::Closed) {
        return {false, StunErrorCode::ServerError, "closed"};
    }

    // 1. 角色冲突仲裁（RFC 8445 §7.3.1.1）
    if (request.role && *request.role == host_.role()) {
        const bool local_wins = host_.role() == IceRole::Controlling
            ? (host_.tie_breaker() >= request.tie_breaker)
            : (host_.tie_breaker() < request.tie_breaker);
        if (local_wins) {
            return {false, StunErrorCode::RoleConflict, "role conflict"};
        }
        host_.on_role_conflict();
    }

    // 2. 查找或学习远端 prflx 候选（RFC 8445 §7.3.1.3）
    Candidate remote_cand;
    bool found_remote = false;
    for (const auto& entry : remote_candidates_) {
        if (entry.second == request.remote) {
            remote_cand = entry.first;
            found_remote = true;
            break;
        }
    }
    if (!found_remote && request.remote.address().is_v4() && request.remote.port() != 0) {
        const uint32_t prio = request.priority.value_or(
            CandidateGatherer::ComputePriority(IceCandidateType::PeerReflexive, 65535, component_id_));
        remote_cand = Candidate(
            request.remote.address().to_string(), request.remote.port(), "UDP",
            IceCandidateType::PeerReflexive,
            CandidateGatherer::ComputeFoundation(IceCandidateType::PeerReflexive, request.remote.address()),
            prio, component_id_);
        remote_candidates_.emplace_back(remote_cand, request.remote);
        found_remote = true;
    }

    // 3. 定位接收该请求对应的本地候选（按 port_id 和是否经由 TURN 匹配）
    const LocalCandidate* matched_local = nullptr;
    for (const auto& local : local_candidates_) {
        if (local.port_id != port_id || local.turn_server != via_turn_server) {
            continue;
        }
        if (!matched_local || local.candidate.priority() > matched_local->candidate.priority()) {
            matched_local = &local;
        }
    }
    // 兜底：若本地尚未完成收集但端口已绑定，按端口本地地址或 TURN 分配构造临时匹配本地候选
    LocalCandidate fallback_local;
    if (!matched_local) {
        if (auto* port = host_.find_port(port_id); port && port->active() && port->bound()) {
            fallback_local.port_id = port_id;
            fallback_local.network_type = port->interface().type;
            fallback_local.network_cost = port->interface().cost;
            if (via_turn_server) {
                if (auto alloc = port->turn().allocation(*via_turn_server)) {
                    fallback_local.endpoint = alloc->relayed_address;
                    fallback_local.base = alloc->relayed_address;
                    fallback_local.turn_server = via_turn_server;
                    fallback_local.candidate = Candidate(
                        alloc->relayed_address.address().to_string(), alloc->relayed_address.port(), "UDP",
                        IceCandidateType::Relay,
                        CandidateGatherer::ComputeFoundation(
                            IceCandidateType::Relay, alloc->relayed_address.address(), via_turn_server->address()),
                        CandidateGatherer::ComputePriority(
                            IceCandidateType::Relay, network_local_preference(fallback_local.network_type), component_id_),
                        component_id_);
                    matched_local = &fallback_local;
                }
            } else {
                const auto addr = port->local_address();
                fallback_local.endpoint = addr;
                fallback_local.base = addr;
                fallback_local.candidate = Candidate(
                    addr.address().to_string(), addr.port(), "UDP", IceCandidateType::Host,
                    CandidateGatherer::ComputeFoundation(IceCandidateType::Host, addr.address()),
                    CandidateGatherer::ComputePriority(
                        IceCandidateType::Host, network_local_preference(fallback_local.network_type), component_id_),
                    component_id_);
                matched_local = &fallback_local;
            }
        }
    }

    // 4. Triggered Check（RFC 8445 §7.3.1.4）及被控方持续提名跟随
    if (found_remote && matched_local) {
        auto* pair = find_pair_by_endpoints(matched_local->port_id, matched_local->base, request.remote);
        if (!pair) {
            add_or_merge_pair(*matched_local, remote_cand, request.remote, true);
            sort_and_prune_pairs();
            pair = find_pair_by_endpoints(matched_local->port_id, matched_local->base, request.remote);
        }
        if (pair) {
            pair->receiving = true;
            pair->last_data_received = request.received_at;
            if (pair->state == IceCandidatePairState::Frozen ||
                pair->state == IceCandidatePairState::Failed ||
                pair->state == IceCandidatePairState::Waiting) {
                pair->state = IceCandidatePairState::Waiting;
                enqueue_triggered(pair->id);
            }
            if (request.use_candidate && host_.role() == IceRole::Controlled) {
                pair->remote_nominated = true;
                pair->remote_nomination_seq = ++nomination_seq_;
                const auto now = TaskQueue::now();
                if (is_pair_writable(*pair, now) && pair->remote_nomination_seq >= selected_nomination_seq_) {
                    selected_nomination_seq_ = pair->remote_nomination_seq;
                    switch_selected_pair(pair->id, false);
                } else if (pair->state != IceCandidatePairState::InProgress) {
                    pair->state = IceCandidatePairState::Waiting;
                    enqueue_triggered(pair->id);
                }
            }
        }
    }

    return {true};
}

void IceComponent::on_application_data_received(uint32_t port_id, const UdpPort::Endpoint& remote, Timestamp at)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    for (auto& pair : pairs_) {
        if (pair.local.port_id == port_id && pair.remote_endpoint == remote) {
            pair.receiving = true;
            pair.last_data_received = at;
        }
    }
}

bool IceComponent::has_valid_fallback(Timestamp now) const
{
    return fallback_path_ && fallback_path_->expires_at > now && is_port_active(fallback_path_->port_id);
}

void IceComponent::schedule_fallback_expiry(Timestamp deadline, uint64_t generation)
{
    host_.network().post_task_at(
        SafeTask(safety_.flag(), [this, deadline, generation] {
            if (generation != host_.generation() || state_ == IceConnectionState::Closed || !fallback_path_) {
                return;
            }
            if (fallback_path_->expires_at <= deadline && !has_valid_fallback(TaskQueue::now())) {
                fallback_path_.reset();
                evaluate_connection_state();
            }
        }),
        deadline);
}

bool IceComponent::send_application_data(UdpPort::Buffer data, UdpPort::SendCallback on_send)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    const auto now = TaskQueue::now();
    if (const auto* selected = selected_pair(); selected && is_pair_writable(*selected, now)) {
        auto* port = host_.find_port(selected->local.port_id);
        if (!port || !port->active() || !port->bound()) {
            return false;
        }
        if (selected->local.turn_server) {
            return port->turn().send_to_peer(*selected->local.turn_server, selected->remote_endpoint,
                                             std::move(data), std::move(on_send));
        }
        return port->port().send_to(selected->remote_endpoint, std::move(data), std::move(on_send));
    }

    // 无缝 ICE Restart 过渡期：新路径尚未选定前，继续使用原路径发媒体避免断流。
    if (has_valid_fallback(now)) {
        auto* port = host_.find_port(fallback_path_->port_id);
        if (!port || !port->active() || !port->bound()) {
            fallback_path_.reset();
            evaluate_connection_state();
            return false;
        }
        if (fallback_path_->turn_server) {
            return port->turn().send_to_peer(*fallback_path_->turn_server, fallback_path_->remote_endpoint,
                                             std::move(data), std::move(on_send));
        }
        return port->port().send_to(fallback_path_->remote_endpoint, std::move(data), std::move(on_send));
    }
    return false;
}

bool IceComponent::is_port_active(uint32_t port_id) const
{
    auto* port = host_.find_port(port_id);
    return port && port->active() && port->bound();
}

bool IceComponent::is_pair_writable(const IceCandidatePair& pair, Timestamp now) const
{
    if (!pair.valid || pair.state == IceCandidatePairState::Failed || !is_port_active(pair.local.port_id)) {
        return false;
    }
    if (!pair.last_ping_response.IsFinite()) {
        return false;
    }
    return (now - pair.last_ping_response) < host_.config().consent_timeout;
}

bool IceComponent::is_pair_better(const IceCandidatePair& a, const IceCandidatePair& b, Timestamp now) const
{
    const bool writable_a = is_pair_writable(a, now);
    const bool writable_b = is_pair_writable(b, now);
    if (writable_a != writable_b) {
        return writable_a;
    }

    // 直连优先于中继（除非直连 RTT 比中继恶化超过 50ms）
    const bool direct_a = a.is_direct();
    const bool direct_b = b.is_direct();
    if (direct_a != direct_b) {
        if (a.smoothed_rtt && b.smoothed_rtt) {
            if (direct_a && *a.smoothed_rtt > *b.smoothed_rtt + TimeDelta::Millis(50)) {
                return false;
            }
            if (direct_b && *b.smoothed_rtt > *a.smoothed_rtt + TimeDelta::Millis(50)) {
                return true;
            }
        }
        return direct_a;
    }

    // 网络成本：Ethernet(10) < Wifi(50) < Vpn(80) < Unknown(100) < Cellular(500)
    if (a.local.network_cost != b.local.network_cost) {
        return a.local.network_cost < b.local.network_cost;
    }

    // 显著 RTT 优势
    if (a.smoothed_rtt && b.smoothed_rtt) {
        const auto diff = *a.smoothed_rtt - *b.smoothed_rtt;
        if (diff <= -host_.config().rtt_switch_threshold) {
            return true;
        }
        if (diff >= host_.config().rtt_switch_threshold) {
            return false;
        }
    }

    if (a.priority != b.priority) {
        return a.priority > b.priority;
    }
    return a.id < b.id;
}

void IceComponent::evaluate_selection()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == IceConnectionState::Closed) {
        return;
    }
    const auto now = TaskQueue::now();
    const IceCandidatePair* best = nullptr;
    for (const auto& pair : pairs_) {
        if (!is_pair_writable(pair, now)) {
            continue;
        }
        if (!best || is_pair_better(pair, *best, now)) {
            best = &pair;
        }
    }

    const auto* current = selected_pair();
    if (!best) {
        if (current && !is_pair_writable(*current, now)) {
            selected_pair_id_ = 0;
            host_.on_selected_pair_changed(component_id_, nullptr);
            set_state(IceConnectionState::Disconnected);
        }
        return;
    }

    // 被控方仅在当前路径失效时清理，正常切换由控制方 USE-CANDIDATE 驱动
    if (host_.role() == IceRole::Controlled) {
        if (current && !is_pair_writable(*current, now)) {
            selected_pair_id_ = 0;
            host_.on_selected_pair_changed(component_id_, nullptr);
            set_state(IceConnectionState::Disconnected);
        }
        return;
    }

    // 控制方：快速首连（无当前路径时立刻切到第一条可用路径，哪怕是中继）
    if (!current) {
        switch_selected_pair(best->id, true);
        return;
    }
    if (best->id == current->id) {
        return;
    }

    // 1. 当前路径不可写/端口下线 -> 立即紧急切换
    if (!is_pair_writable(*current, now)) {
        switch_selected_pair(best->id, true);
        return;
    }

    // 2. 中继升级到直连 -> 立即热切（只要直连 RTT 未显著恶化）
    if (!current->is_direct() && best->is_direct()) {
        if (!best->smoothed_rtt || !current->smoothed_rtt ||
            *best->smoothed_rtt <= *current->smoothed_rtt + TimeDelta::Millis(50)) {
            switch_selected_pair(best->id, true);
        }
        return;
    }

    // 3. 同级链路优化 -> 防抖冷却期 + 明确优势才热切，防乒乓震荡
    if (last_switch_at_.IsFinite() && (now - last_switch_at_) < host_.config().switch_cooldown) {
        return;
    }
    const bool lower_cost = best->local.network_cost < current->local.network_cost;
    bool much_better_rtt = false;
    if (best->local.network_cost == current->local.network_cost &&
        best->smoothed_rtt && current->smoothed_rtt) {
        const auto diff = *current->smoothed_rtt - *best->smoothed_rtt;
        much_better_rtt = diff >= host_.config().rtt_switch_threshold &&
                          best->smoothed_rtt->us() * 5 <= current->smoothed_rtt->us() * 4;
    }
    if (lower_cost || much_better_rtt) {
        switch_selected_pair(best->id, true);
    }
}

void IceComponent::switch_selected_pair(uint64_t pair_id, bool send_nomination_flag)
{
    auto* pair = find_pair(pair_id);
    if (!pair) {
        return;
    }
    // 新轮次已选定有效路径，释放无缝重启期间保留的旧路径兜底。
    fallback_path_.reset();
    const bool changed = selected_pair_id_ != pair_id;
    selected_pair_id_ = pair_id;
    last_switch_at_ = TaskQueue::now();

    // 选中 TURN 中继路径时，自动触发 ChannelBind 切到 4 字节 ChannelData
    if (pair->local.turn_server) {
        if (auto* port = host_.find_port(pair->local.port_id); port && port->active()) {
            if (!port->turn().channel_number(*pair->local.turn_server, pair->remote_endpoint)) {
                (void)port->turn().bind_channel(*pair->local.turn_server, pair->remote_endpoint);
            }
        }
    }

    if (send_nomination_flag) {
        send_nomination(pair_id);
    } else {
        pair->nominated = true;
    }

    schedule_consent();
    schedule_backup_ping();
    schedule_consent_watchdog(pair_id, pair->last_ping_response + host_.config().consent_timeout,
                              host_.generation());

    if (changed) {
        host_.on_selected_pair_changed(component_id_, pair);
    }
    evaluate_connection_state();
}

void IceComponent::send_nomination(uint64_t pair_id)
{
    auto* pair = find_pair(pair_id);
    if (!pair || pair->nomination_in_flight) {
        return;
    }
    pair->nomination_in_flight = true;
    send_binding_for_pair(pair_id, host_.config().stun_retry_policy.initial_rto, true, host_.generation());
}

void IceComponent::schedule_consent()
{
    if (consent_scheduled_ || !selected_pair_id_ || state_ == IceConnectionState::Closed) {
        return;
    }
    consent_scheduled_ = true;
    const auto delay = random_interval(host_.config().consent_min, host_.config().consent_max);
    const auto gen = host_.generation();
    host_.network().post_delayed_task(
        SafeTask(safety_.flag(), [this, gen] {
            consent_scheduled_ = false;
            run_consent_check(gen);
        }),
        delay);
}

void IceComponent::run_consent_check(uint64_t generation)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (generation != host_.generation() || state_ == IceConnectionState::Closed || !selected_pair_id_) {
        return;
    }
    auto* pair = find_pair(selected_pair_id_);
    if (!pair) {
        return;
    }
    const auto now = TaskQueue::now();
    if (!is_pair_writable(*pair, now)) {
        invalidate_pair(pair->id);
        return;
    }

    auto* port = host_.find_port(pair->local.port_id);
    if (!port || !port->active() || !port->bound()) {
        invalidate_pair(pair->id);
        return;
    }

    const uint64_t pair_id = pair->id;
    Stun::BindingRequestOptions opts;
    opts.username = host_.remote_ufrag() + ":" + host_.local_ufrag();
    opts.password = host_.remote_pwd();
    opts.use_fingerprint = true;
    // RFC 7675 §5.1：每笔许可检查只发 1 包、不重传
    opts.retry_policy = Stun::RetryPolicy{host_.config().consent_max, 1, 1};
    if (pair->local.turn_server) {
        opts.sender = port->turn().make_sender(*pair->local.turn_server);
    }

    (void)port->stun().request_binding(
        pair->remote_endpoint, opts,
        SafeTask(safety_.flag(), [this, pair_id, generation](Stun::Result result) {
            if (generation != host_.generation() || state_ == IceConnectionState::Closed) {
                return;
            }
            auto* p = find_pair(pair_id);
            if (!p) {
                return;
            }
            if (result.state == StunTransactionState::Succeeded) {
                const auto ts = TaskQueue::now();
                p->last_ping_response = ts;
                p->failed_pings = 0;
                update_smoothed_rtt(p->smoothed_rtt, result.rtt);
                schedule_consent_watchdog(pair_id, ts + host_.config().consent_timeout, generation);
                evaluate_selection();
            } else if (result.state == StunTransactionState::ErrorResponse &&
                       result.error_code == StunErrorCode::Forbidden) {
                // RFC 7675 §5.1：收到认证通过的 403 立即停止在该路径发数据
                invalidate_pair(pair_id);
            }
        }));

    schedule_consent();
}

void IceComponent::schedule_consent_watchdog(uint64_t pair_id, Timestamp deadline, uint64_t generation)
{
    host_.network().post_task_at(
        SafeTask(safety_.flag(), [this, pair_id, deadline, generation] {
            if (generation != host_.generation() || state_ == IceConnectionState::Closed) {
                return;
            }
            auto* pair = find_pair(pair_id);
            if (!pair || pair->id != selected_pair_id_) {
                return;
            }
            if (!pair->last_ping_response.IsFinite() ||
                pair->last_ping_response + host_.config().consent_timeout <= deadline) {
                if (!is_pair_writable(*pair, TaskQueue::now())) {
                    invalidate_pair(pair_id);
                }
            }
        }),
        deadline);
}

void IceComponent::invalidate_pair(uint64_t pair_id)
{
    auto* pair = find_pair(pair_id);
    if (!pair) {
        return;
    }
    pair->valid = false;
    pair->state = IceCandidatePairState::Failed;
    if (pair_id == selected_pair_id_) {
        evaluate_selection();
    }
    evaluate_connection_state();
}

void IceComponent::schedule_backup_ping()
{
    if (backup_ping_scheduled_ || !selected_pair_id_ || state_ == IceConnectionState::Closed ||
        host_.config().backup_ping_interval <= TimeDelta::Zero()) {
        return;
    }
    backup_ping_scheduled_ = true;
    const auto gen = host_.generation();
    host_.network().post_delayed_task(
        SafeTask(safety_.flag(), [this, gen] {
            backup_ping_scheduled_ = false;
            run_backup_ping(gen);
        }),
        host_.config().backup_ping_interval);
}

void IceComponent::run_backup_ping(uint64_t generation)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (generation != host_.generation() || state_ == IceConnectionState::Closed || !selected_pair_id_) {
        return;
    }
    const auto now = TaskQueue::now();
    std::vector<uint64_t> backups;
    for (const auto& pair : pairs_) {
        if (pair.id == selected_pair_id_ || !is_pair_writable(pair, now)) {
            continue;
        }
        backups.push_back(pair.id);
        if (backups.size() >= host_.config().max_backup_pairs) {
            break;
        }
    }

    for (const auto pair_id : backups) {
        auto* pair = find_pair(pair_id);
        if (!pair) {
            continue;
        }
        auto* port = host_.find_port(pair->local.port_id);
        if (!port || !port->active() || !port->bound()) {
            continue;
        }
        Stun::BindingRequestOptions opts;
        opts.username = host_.remote_ufrag() + ":" + host_.local_ufrag();
        opts.password = host_.remote_pwd();
        opts.use_fingerprint = true;
        opts.retry_policy = Stun::RetryPolicy{host_.config().backup_ping_interval, 1, 1};
        if (pair->local.turn_server) {
            opts.sender = port->turn().make_sender(*pair->local.turn_server);
        }
        (void)port->stun().request_binding(
            pair->remote_endpoint, opts,
            SafeTask(safety_.flag(), [this, pair_id, generation](Stun::Result result) {
                if (generation != host_.generation() || state_ == IceConnectionState::Closed) {
                    return;
                }
                auto* p = find_pair(pair_id);
                if (!p) {
                    return;
                }
                if (result.state == StunTransactionState::Succeeded) {
                    p->last_ping_response = TaskQueue::now();
                    p->failed_pings = 0;
                    update_smoothed_rtt(p->smoothed_rtt, result.rtt);
                    evaluate_selection();
                } else {
                    if (++p->failed_pings >= 3 || result.error_code == StunErrorCode::Forbidden) {
                        p->valid = false;
                        p->state = IceCandidatePairState::Failed;
                    }
                }
            }));
    }

    schedule_backup_ping();
}

void IceComponent::evaluate_connection_state()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == IceConnectionState::Closed) {
        return;
    }

    const auto now = TaskQueue::now();
    const auto* selected = selected_pair();
    if (selected && is_pair_writable(*selected, now)) {
        bool any_active_check = false;
        for (const auto& pair : pairs_) {
            if (is_port_active(pair.local.port_id) &&
                (pair.state == IceCandidatePairState::Waiting ||
                 pair.state == IceCandidatePairState::InProgress ||
                 pair.state == IceCandidatePairState::Frozen)) {
                any_active_check = true;
                break;
            }
        }
        const bool converged = local_gathering_complete_ && remote_gathering_complete_ &&
                               !any_active_check && selected->nominated;
        set_state(converged ? IceConnectionState::Completed : IceConnectionState::Connected);
        return;
    }

    bool any_remaining = false;
    bool any_writable = false;
    for (const auto& pair : pairs_) {
        if (!is_port_active(pair.local.port_id)) {
            continue;
        }
        if (is_pair_writable(pair, now)) {
            any_writable = true;
        }
        if (pair.state == IceCandidatePairState::Frozen ||
            pair.state == IceCandidatePairState::Waiting ||
            pair.state == IceCandidatePairState::InProgress) {
            any_remaining = true;
        }
    }

    if (any_remaining || any_writable) {
        // 尚无 selected_pair（例如被控方正等待控制方 USE-CANDIDATE 提名）时保持 Checking，
        // 仅在存在有效无缝重启兜底路径时维持 Connected。
        if (has_valid_fallback(now)) {
            set_state(IceConnectionState::Connected);
        } else if (state_ == IceConnectionState::New) {
            set_state(IceConnectionState::Checking);
        }
        return;
    }

    if (local_gathering_complete_ && (remote_gathering_complete_ || pac_expired_)) {
        fallback_path_.reset();
        set_state(IceConnectionState::Failed);
        return;
    }

    if (has_valid_fallback(now)) {
        set_state(IceConnectionState::Connected);
    } else if (fallback_path_) {
        fallback_path_.reset();
        set_state(IceConnectionState::Disconnected);
    }
}

void IceComponent::set_state(IceConnectionState next)
{
    if (state_ == next) {
        return;
    }
    state_ = next;
    host_.on_component_state_changed(component_id_, state_);
}

void IceComponent::reset(bool closed, bool preserve_selected)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    std::optional<FallbackPath> saved_fallback;
    if (!closed && preserve_selected) {
        const auto now = TaskQueue::now();
        if (const auto* sel = selected_pair(); sel && is_pair_writable(*sel, now)) {
            saved_fallback = FallbackPath{
                sel->local.port_id,
                sel->remote_endpoint,
                sel->local.turn_server,
                sel->last_ping_response + host_.config().consent_timeout
            };
        } else if (has_valid_fallback(now)) {
            saved_fallback = fallback_path_;
        }
    }

    for (auto& pair : pairs_) {
        if (pair.pending_tx) {
            if (auto* port = host_.find_port(pair.local.port_id)) {
                port->stun().cancel(*pair.pending_tx);
            }
        }
    }
    local_candidates_.clear();
    remote_candidates_.clear();
    pairs_.clear();
    triggered_queue_.clear();
    unfrozen_foundations_.clear();
    selected_pair_id_ = 0;
    selected_nomination_seq_ = 0;
    local_gathering_complete_ = false;
    remote_gathering_complete_ = false;
    pac_expired_ = false;
    consent_scheduled_ = false;
    backup_ping_scheduled_ = false;
    last_switch_at_ = Timestamp();
    fallback_path_ = std::move(saved_fallback);
    if (fallback_path_) {
        schedule_fallback_expiry(fallback_path_->expires_at, host_.generation());
    }
    set_state(closed ? IceConnectionState::Closed
                     : (fallback_path_ ? IceConnectionState::Connected : IceConnectionState::New));
}
