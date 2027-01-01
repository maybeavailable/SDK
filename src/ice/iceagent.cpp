#include "iceagent.h"
#include "log/log.h"
#include <algorithm>
#include <set>
#include <utility>
#include <vector>
#include <openssl/rand.h>

namespace {

// RFC 8445 §15.4: ice-char = ALPHA / DIGIT / "+" / "/" (共 64 个字符，每字符 6 bit 熵)
constexpr char kIceChars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr std::size_t kIceUfragLength = 8; // 48 bits >= 最低 24 bits (4 chars)
constexpr std::size_t kIcePwdLength = 24;  // 144 bits >= 最低 128 bits (22 chars)

std::string random_ice_string(std::size_t length)
{
    std::vector<uint8_t> bytes(length);
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
        RTCLOG_ERROR("Failed to generate ICE credentials");
        return {};
    }
    std::string result(length, '\0');
    for (std::size_t i = 0; i < length; ++i) {
        result[i] = kIceChars[bytes[i] & 0x3f];
    }
    return result;
}

uint64_t random_tie_breaker()
{
    uint64_t value = 0;
    if (RAND_bytes(reinterpret_cast<uint8_t*>(&value), sizeof(value)) != 1) {
        RTCLOG_ERROR("Failed to generate ICE tie breaker");
    }
    return value;
}

std::string generate_distinct(std::size_t length, const std::string& previous)
{
    for (int attempt = 0; attempt < 4; ++attempt) {
        auto value = random_ice_string(length);
        if (value.empty()) {
            return {};
        }
        if (value != previous) {
            return value;
        }
    }
    return {};
}

}  // 匿名命名空间

IceAgent::IceAgent(TaskQueue& network)
    : IceAgent(network, IceConfig{})
{
}

IceAgent::IceAgent(TaskQueue& network, IceConfig config)
    : network_(network), config_(config), network_checker_(network),
      local_ufrag_(random_ice_string(kIceUfragLength)),
      local_pwd_(random_ice_string(kIcePwdLength)),
      role_(config.role), tie_breaker_(random_tie_breaker()),
      network_monitor_(network)
{
    auto& host = static_cast<IceComponent::Host&>(*this);
    components_.emplace(1, std::make_unique<IceComponent>(1, host));
    if (!config_.rtcp_mux) {
        components_.emplace(2, std::make_unique<IceComponent>(2, host));
    }
    (void)ensure_legacy_port();
}

IceAgent::~IceAgent()
{
    (void)safety_.cancel_and_wait();
    ports_.clear();
    components_.clear();
}

IcePort& IceAgent::ensure_legacy_port()
{
    if (legacy_port_id_ != 0) {
        auto it = ports_.find(legacy_port_id_);
        if (it != ports_.end()) {
            return *it->second;
        }
    }
    const uint32_t id = next_port_id_++;
    NetworkInterface iface{"default", boost::asio::ip::address_v4::any(), NetworkType::Unknown,
                           default_network_cost(NetworkType::Unknown)};
    auto port = std::make_unique<IcePort>(
        id, 1, std::move(iface), network_, config_.stun_retry_policy, config_.turn_timings);
    attach_port_handlers(*port);
    auto& ref = *port;
    ports_.emplace(id, std::move(port));
    legacy_port_id_ = id;
    return ref;
}

void IceAgent::attach_port_handlers(IcePort& port)
{
    port.set_local_credentials(local_ufrag_, local_pwd_);
    const uint8_t comp_id = port.component_id();
    port.set_on_binding_request(
        [this, comp_id](uint32_t port_id, std::optional<UdpPort::Endpoint> via_turn,
                        const Stun::IncomingBindingRequest& req) -> Stun::BindingResponseDecision {
            if (!ice_session_active_) {
                return {true};
            }
            auto it = components_.find(comp_id);
            if (it == components_.end()) {
                return {false, StunErrorCode::ServerError, "unknown component"};
            }
            return it->second->on_incoming_binding(port_id, std::move(via_turn), req);
        });
}

UdpPort& IceAgent::port()
{
    return ensure_legacy_port().port();
}

Stun& IceAgent::stun()
{
    return ensure_legacy_port().stun();
}

Turn& IceAgent::turn()
{
    return ensure_legacy_port().turn();
}

bool IceAgent::bind(const UdpPort::Endpoint& local, UdpPort::BindCallback on_bind,
                    UdpPort::ReceiveCallback on_receive)
{
    if (!on_bind || closed_) {
        return false;
    }
    auto& legacy = ensure_legacy_port();
    const uint32_t port_id = legacy.id();
    auto app_cb = [this, port_id, user_cb = std::move(on_receive)](UdpPort::ErrorCode ec, UdpPort::Packet pkt) {
        if (!ec) {
            if (auto it = components_.find(1); it != components_.end()) {
                it->second->on_application_data_received(port_id, pkt.remote, pkt.received_at);
            }
        }
        if (user_cb) {
            user_cb(ec, std::move(pkt));
        } else if (!ec && on_application_data_) {
            auto cb = on_application_data_;
            cb(1, std::move(pkt));
        }
    };
    return legacy.bind(local, SafeTask(safety_.flag(), std::move(on_bind)),
                       SafeTask(safety_.flag(), std::move(app_cb)));
}

bool IceAgent::gather_candidates(GatherConfig config, CandidateGatherer::CandidateCallback on_candidate,
                                 CandidateGatherer::CompleteCallback on_complete,
                                 CandidateGatherer::ErrorCallback on_error)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_ || !on_complete) {
        return false;
    }
    if (config.local_ufrag.empty()) {
        config.local_ufrag = local_ufrag_;
    }
    if (config.local_pwd.empty()) {
        config.local_pwd = local_pwd_;
    }
    auto& legacy = ensure_legacy_port();
    const uint32_t port_id = legacy.id();
    const auto iface = legacy.interface();
    auto gathered_cb = [this, port_id, iface, user_cb = std::move(on_candidate)]
        (const CandidateGatherer::GatheredCandidate& gathered) {
        if (auto it = components_.find(1); it != components_.end()) {
            LocalCandidate local{port_id, gathered.candidate, gathered.endpoint, gathered.base,
                                 gathered.turn_server, iface.type, iface.cost};
            it->second->add_local_candidate(std::move(local));
        }
        if (user_cb) {
            user_cb(gathered.candidate);
        }
    };
    auto complete_cb = [this, user_complete = std::move(on_complete)] {
        if (auto it = components_.find(1); it != components_.end()) {
            it->second->set_local_gathering_complete();
        }
        user_complete();
    };
    return legacy.gather_candidates(std::move(config), std::move(gathered_cb),
                                    SafeTask(safety_.flag(), std::move(complete_cb)),
                                    std::move(on_error));
}

bool IceAgent::regenerate_credentials()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto ufrag = generate_distinct(kIceUfragLength, local_ufrag_);
    auto pwd = generate_distinct(kIcePwdLength, local_pwd_);
    if (ufrag.empty() || pwd.empty()) {
        return false;
    }
    local_ufrag_ = std::move(ufrag);
    local_pwd_ = std::move(pwd);
    for (auto& entry : ports_) {
        entry.second->set_local_credentials(local_ufrag_, local_pwd_);
    }
    return true;
}

void IceAgent::set_role(IceRole role)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    ice_session_active_ = true;
    if (role_ == role) {
        return;
    }
    role_ = role;
    for (auto& entry : components_) {
        entry.second->recompute_pair_priorities();
    }
}

void IceAgent::set_interfaces(std::vector<NetworkInterface> interfaces)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    network_monitor_.set_interfaces(std::move(interfaces));
}

void IceAgent::start_network_monitor(TimeDelta poll_interval)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    network_monitor_.start(
        SafeTask(safety_.flag(), [this](const std::vector<NetworkInterface>& ifaces) {
            on_interfaces_changed(ifaces);
        }),
        poll_interval);
}

bool IceAgent::start_gathering(GatherConfig config)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return false;
    }
    ice_session_active_ = true;
    if (config.local_ufrag.empty()) {
        config.local_ufrag = local_ufrag_;
    }
    if (config.local_pwd.empty()) {
        config.local_pwd = local_pwd_;
    }
    gather_config_ = std::move(config);
    ++gather_round_;
    const uint64_t round_id = gather_round_;
    pending_gather_tasks_ = 0;
    multi_interface_gathering_ = true;

    // 启动网卡监听并基于当前网卡快照创建端口；若尚未配置网卡，则从系统枚举。
    if (network_monitor_.interfaces().empty()) {
        network_monitor_.start(
            SafeTask(safety_.flag(), [this](const std::vector<NetworkInterface>& ifaces) {
                on_interfaces_changed(ifaces);
            }));
    } else {
        network_monitor_.start(
            SafeTask(safety_.flag(), [this](const std::vector<NetworkInterface>& ifaces) {
                on_interfaces_changed(ifaces);
            }));
    }

    // 针对已活跃且已绑定的多网卡端口（如 ICE Restart 复用原端口），重新启动本轮收集
    std::map<NetworkType, std::size_t> type_indices;
    for (auto& entry : ports_) {
        auto& port = *entry.second;
        if (entry.first == legacy_port_id_ || !port.active() || !port.bound()) {
            continue;
        }
        const auto idx = type_indices[port.interface().type]++;
        start_port_gathering(port, idx, round_id);
    }

    if (pending_gather_tasks_ == 0) {
        for (auto& comp : components_) {
            comp.second->set_local_gathering_complete();
        }
        if (on_gathering_complete_) {
            auto cb = on_gathering_complete_;
            cb();
        }
    }
    return true;
}

void IceAgent::on_interfaces_changed(const std::vector<NetworkInterface>& interfaces)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return;
    }

    std::set<boost::asio::ip::address_v4> active_ips;
    for (const auto& iface : interfaces) {
        active_ips.insert(iface.address);
    }

    // 1. 停用已下线网卡对应的全部端口，立即触发受影响组件的断网切路
    for (auto& entry : ports_) {
        if (entry.first == legacy_port_id_) {
            continue;
        }
        auto& port = *entry.second;
        if (port.active() && !active_ips.count(port.interface().address)) {
            port.deactivate();
            if (auto comp = components_.find(port.component_id()); comp != components_.end()) {
                comp->second->deactivate_port(port.id());
            }
        }
    }

    if (!multi_interface_gathering_ || !gather_config_) {
        return;
    }

    // 2. 为新上线网卡创建每个组件的独立 IcePort 并绑定收集
    std::map<NetworkType, std::size_t> type_indices;
    for (const auto& iface : interfaces) {
        const auto type_idx = type_indices[iface.type]++;
        for (const auto& comp_entry : components_) {
            const uint8_t comp_id = comp_entry.first;
            bool exists = false;
            for (const auto& port_entry : ports_) {
                if (port_entry.first == legacy_port_id_) {
                    continue;
                }
                const auto& port = *port_entry.second;
                if (port.active() && port.component_id() == comp_id &&
                    port.interface().address == iface.address) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                create_and_gather_port(comp_id, iface, type_idx);
            }
        }
    }
}

void IceAgent::create_and_gather_port(uint8_t component_id, const NetworkInterface& iface,
                                      std::size_t type_index)
{
    const uint32_t port_id = next_port_id_++;
    const uint64_t round_id = gather_round_;
    auto port = std::make_unique<IcePort>(
        port_id, component_id, iface, network_, config_.stun_retry_policy, config_.turn_timings);
    attach_port_handlers(*port);
    auto* raw_port = port.get();
    ports_.emplace(port_id, std::move(port));

    ++pending_gather_tasks_;
    auto app_cb = [this, component_id, port_id](UdpPort::ErrorCode ec, UdpPort::Packet pkt) {
        if (ec || closed_) {
            return;
        }
        if (auto comp = components_.find(component_id); comp != components_.end()) {
            comp->second->on_application_data_received(port_id, pkt.remote, pkt.received_at);
        }
        if (on_application_data_) {
            auto cb = on_application_data_;
            cb(component_id, std::move(pkt));
        }
    };
    auto bind_cb = [this, port_id, type_index, round_id](UdpPort::ErrorCode ec, UdpPort::Endpoint) {
        if (closed_) {
            return;
        }
        auto* p = find_port(port_id);
        if (ec || !p || !p->active()) {
            if (on_gathering_error_) {
                auto cb = on_gathering_error_;
                cb({IceGatheringErrorCode::BindFailed, {}, std::nullopt});
            }
            finish_gathering_task(round_id);
            return;
        }
        // 用本端口正式收集任务替换绑定占位计数
        start_port_gathering(*p, type_index, round_id);
        finish_gathering_task(round_id);
    };

    const UdpPort::Endpoint local_ep(iface.address, 0);
    if (!raw_port->bind(local_ep, SafeTask(safety_.flag(), std::move(bind_cb)),
                        SafeTask(safety_.flag(), std::move(app_cb)))) {
        finish_gathering_task(round_id);
    }
}

void IceAgent::start_port_gathering(IcePort& port, std::size_t type_index, uint64_t round_id)
{
    if (!gather_config_ || !port.active() || !port.bound()) {
        return;
    }
    GatherConfig cfg = *gather_config_;
    cfg.local_ufrag = local_ufrag_;
    cfg.local_pwd = local_pwd_;
    cfg.component_id = port.component_id();
    cfg.local_preference_start = network_local_preference(port.interface().type, type_index);

    const uint32_t port_id = port.id();
    const uint8_t comp_id = port.component_id();
    const auto iface = port.interface();
    const uint64_t gen = generation_;

    ++pending_gather_tasks_;
    const bool started = port.gather_candidates(
        std::move(cfg),
        [this, port_id, comp_id, iface, gen](const CandidateGatherer::GatheredCandidate& gathered) {
            if (closed_ || gen != generation_) {
                return;
            }
            if (auto comp = components_.find(comp_id); comp != components_.end()) {
                LocalCandidate local{port_id, gathered.candidate, gathered.endpoint, gathered.base,
                                     gathered.turn_server, iface.type, iface.cost};
                comp->second->add_local_candidate(std::move(local));
            }
            if (on_candidate_) {
                auto cb = on_candidate_;
                cb(gathered.candidate);
            }
        },
        SafeTask(safety_.flag(), [this, round_id] {
            finish_gathering_task(round_id);
        }),
        [this](const CandidateGatherer::Error& err) {
            if (on_gathering_error_) {
                auto cb = on_gathering_error_;
                cb(err);
            }
        });
    if (!started) {
        finish_gathering_task(round_id);
    }
}

void IceAgent::finish_gathering_task(uint64_t round_id)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (round_id != gather_round_ || pending_gather_tasks_ == 0) {
        return;
    }
    --pending_gather_tasks_;
    if (pending_gather_tasks_ == 0 && !closed_) {
        for (auto& comp : components_) {
            comp.second->set_local_gathering_complete();
        }
        if (on_gathering_complete_) {
            auto cb = on_gathering_complete_;
            cb();
        }
    }
}

void IceAgent::set_remote_credentials(std::string ufrag, std::string pwd)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    ice_session_active_ = true;
    remote_ufrag_ = std::move(ufrag);
    remote_pwd_ = std::move(pwd);
    start_pac_timer();
    on_schedule_needed();
}

bool IceAgent::add_remote_candidate(const Candidate& candidate)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    ice_session_active_ = true;
    auto it = components_.find(candidate.component());
    if (it == components_.end()) {
        return false;
    }
    const bool ok = it->second->add_remote_candidate(candidate);
    if (ok) {
        start_pac_timer();
        on_schedule_needed();
    }
    return ok;
}

void IceAgent::set_remote_gathering_complete()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    ice_session_active_ = true;
    for (auto& comp : components_) {
        comp.second->set_remote_gathering_complete();
    }
}

bool IceAgent::send_application_data(uint8_t component_id, UdpPort::Buffer data,
                                     UdpPort::SendCallback on_send)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto it = components_.find(component_id);
    if (it == components_.end()) {
        return false;
    }
    return it->second->send_application_data(std::move(data), std::move(on_send));
}

bool IceAgent::send_application_data(UdpPort::Buffer data, UdpPort::SendCallback on_send)
{
    return send_application_data(1, std::move(data), std::move(on_send));
}

bool IceAgent::restart_ice(bool seamless)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return false;
    }
    ++generation_;
    if (!regenerate_credentials()) {
        return false;
    }
    remote_ufrag_.clear();
    remote_pwd_.clear();
    check_timer_scheduled_ = false;
    pac_timer_started_ = false;
    for (auto& comp : components_) {
        comp.second->reset(false, seamless);
    }
    update_aggregate_state();
    return true;
}

void IceAgent::close()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return;
    }
    closed_ = true;
    ++generation_;
    network_monitor_.stop();
    for (auto& comp : components_) {
        comp.second->reset(true);
    }
    for (auto& port : ports_) {
        port.second->deactivate();
    }
    update_aggregate_state();
}

const IceCandidatePair* IceAgent::selected_pair(uint8_t component_id) const
{
    auto it = components_.find(component_id);
    return it != components_.end() ? it->second->selected_pair() : nullptr;
}

const IceComponent* IceAgent::component(uint8_t component_id) const
{
    auto it = components_.find(component_id);
    return it != components_.end() ? it->second.get() : nullptr;
}

std::vector<uint8_t> IceAgent::component_ids() const
{
    std::vector<uint8_t> ids;
    ids.reserve(components_.size());
    for (const auto& entry : components_) {
        ids.push_back(entry.first);
    }
    return ids;
}

void IceAgent::set_on_candidate(CandidateGatherer::CandidateCallback cb)
{
    on_candidate_ = std::move(cb);
}

void IceAgent::set_on_gathering_complete(CandidateGatherer::CompleteCallback cb)
{
    on_gathering_complete_ = std::move(cb);
}

void IceAgent::set_on_gathering_error(CandidateGatherer::ErrorCallback cb)
{
    on_gathering_error_ = std::move(cb);
}

void IceAgent::set_on_connection_state_changed(ConnectionStateCallback cb)
{
    on_connection_state_changed_ = std::move(cb);
}

void IceAgent::set_on_selected_pair_changed(SelectedPairCallback cb)
{
    on_selected_pair_changed_ = std::move(cb);
}

void IceAgent::set_on_application_data(ApplicationDataCallback cb)
{
    on_application_data_ = std::move(cb);
}

IcePort* IceAgent::find_port(uint32_t port_id)
{
    auto it = ports_.find(port_id);
    return it != ports_.end() ? it->second.get() : nullptr;
}

void IceAgent::on_role_conflict()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    role_ = role_ == IceRole::Controlling ? IceRole::Controlled : IceRole::Controlling;
    for (auto& comp : components_) {
        comp.second->recompute_pair_priorities();
    }
}

void IceAgent::on_foundation_succeeded(uint8_t component_id, const std::string& foundation)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    // RFC 8445 §6.1.2.6：component=1 某 foundation 成功后，跨组件解冻其他组件中相同 foundation 的对。
    if (component_id == 1) {
        for (auto& entry : components_) {
            if (entry.first != component_id) {
                entry.second->unfreeze_foundation(foundation);
            }
        }
    }
}

void IceAgent::on_component_state_changed(uint8_t, IceConnectionState)
{
    update_aggregate_state();
}

void IceAgent::on_selected_pair_changed(uint8_t component_id, const IceCandidatePair* pair)
{
    if (on_selected_pair_changed_) {
        auto cb = on_selected_pair_changed_;
        cb(component_id, pair);
    }
}

void IceAgent::on_schedule_needed()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_ || remote_ufrag_.empty() || remote_pwd_.empty()) {
        return;
    }
    schedule_check_tick();
}

void IceAgent::schedule_check_tick()
{
    if (check_timer_scheduled_ || closed_) {
        return;
    }
    bool any_pending = false;
    for (const auto& entry : components_) {
        if (entry.second->has_pending_check()) {
            any_pending = true;
            break;
        }
    }
    if (!any_pending) {
        return;
    }
    check_timer_scheduled_ = true;
    const uint64_t gen = generation_;
    // 首拍即时投递，后续按 Ta 节拍推进
    network_.post_task(SafeTask(safety_.flag(), [this, gen] {
        run_check_tick(gen);
    }));
}

void IceAgent::run_check_tick(uint64_t gen)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    check_timer_scheduled_ = false;
    if (closed_ || gen != generation_ || remote_ufrag_.empty() || remote_pwd_.empty()) {
        return;
    }

    std::size_t total = 0;
    std::size_t waiting = 0;
    std::size_t in_progress = 0;
    std::vector<IceComponent*> comps;
    comps.reserve(components_.size());
    for (auto& entry : components_) {
        entry.second->count_check_states(total, waiting, in_progress);
        comps.push_back(entry.second.get());
    }
    if (comps.empty()) {
        return;
    }

    // RFC 8445 §14.3：RTO = max(500ms, Ta * N * (W + P))
    const auto product = config_.ta * static_cast<int64_t>(std::max<std::size_t>(1, total * (waiting + in_progress)));
    const auto rto = std::max(config_.stun_retry_policy.initial_rto, product);

    bool executed = false;
    for (std::size_t i = 0; i < comps.size(); ++i) {
        auto* comp = comps[(next_component_index_ + i) % comps.size()];
        if (comp->has_pending_check()) {
            next_component_index_ = (next_component_index_ + i + 1) % comps.size();
            executed = comp->perform_next_check(rto);
            break;
        }
    }

    bool more = false;
    for (const auto* comp : comps) {
        if (comp->has_pending_check()) {
            more = true;
            break;
        }
    }
    if (more && executed) {
        check_timer_scheduled_ = true;
        network_.post_delayed_task(
            SafeTask(safety_.flag(), [this, gen] { run_check_tick(gen); }),
            config_.ta);
    } else if (more) {
        check_timer_scheduled_ = true;
        network_.post_delayed_task(
            SafeTask(safety_.flag(), [this, gen] { run_check_tick(gen); }),
            config_.ta);
    }
}

void IceAgent::start_pac_timer()
{
    if (pac_timer_started_ || closed_ || config_.pac_timeout <= TimeDelta::Zero()) {
        return;
    }
    pac_timer_started_ = true;
    const uint64_t gen = generation_;
    network_.post_delayed_task(
        SafeTask(safety_.flag(), [this, gen] {
            if (closed_ || gen != generation_) {
                return;
            }
            for (auto& comp : components_) {
                comp.second->on_pac_timeout();
            }
        }),
        config_.pac_timeout);
}

void IceAgent::update_aggregate_state()
{
    IceConnectionState next = IceConnectionState::New;
    if (closed_) {
        next = IceConnectionState::Closed;
    } else {
        bool any_failed = false;
        bool any_disconnected = false;
        bool any_checking = false;
        bool all_completed = !components_.empty();
        bool all_connected_or_completed = !components_.empty();

        for (const auto& entry : components_) {
            const auto st = entry.second->state();
            if (st == IceConnectionState::Failed) {
                any_failed = true;
            }
            if (st == IceConnectionState::Disconnected) {
                any_disconnected = true;
            }
            if (st == IceConnectionState::Checking) {
                any_checking = true;
            }
            if (st != IceConnectionState::Completed) {
                all_completed = false;
            }
            if (st != IceConnectionState::Connected && st != IceConnectionState::Completed) {
                all_connected_or_completed = false;
            }
        }

        if (any_failed) {
            next = IceConnectionState::Failed;
        } else if (any_disconnected) {
            next = IceConnectionState::Disconnected;
        } else if (all_completed) {
            next = IceConnectionState::Completed;
        } else if (all_connected_or_completed) {
            next = IceConnectionState::Connected;
        } else if (any_checking) {
            next = IceConnectionState::Checking;
        }
    }

    if (connection_state_ != next) {
        connection_state_ = next;
        if (on_connection_state_changed_) {
            auto cb = on_connection_state_changed_;
            cb(connection_state_);
        }
    }
}
