#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include "candidate/candidate.h"
#include "ice/ice_component.h"
#include "ice/ice_port.h"
#include "ice/network_monitor.h"

// 会话级 ICE 协调器：管理全局凭据/角色、多网卡端口、多组件（RTP/独立 RTCP）检查、连续提名与保活。
// 同时保留单端口 bind()/gather_candidates()/port()/stun()/turn() 兼容入口。
class IceAgent : private IceComponent::Host {
public:
    using ConnectionStateCallback = std::function<void(IceConnectionState)>;
    using SelectedPairCallback = std::function<void(uint8_t component_id, const IceCandidatePair* pair)>;
    using ApplicationDataCallback = std::function<void(uint8_t component_id, UdpPort::Packet packet)>;

    explicit IceAgent(TaskQueue& network);
    IceAgent(TaskQueue& network, IceConfig config);
    ~IceAgent() override;

    IceAgent(const IceAgent&) = delete;
    IceAgent& operator=(const IceAgent&) = delete;

    // ---- 传统单端口兼容入口（操作 component=1 主端口）----
    bool bind(const UdpPort::Endpoint& local, UdpPort::BindCallback on_bind,
              UdpPort::ReceiveCallback on_receive = {});
    bool gather_candidates(GatherConfig config, CandidateGatherer::CandidateCallback on_candidate,
                           CandidateGatherer::CompleteCallback on_complete,
                           CandidateGatherer::ErrorCallback on_error = {});
    UdpPort& port();
    Stun& stun();
    Turn& turn();

    // ---- 凭据与角色 ----
    const std::string& local_ufrag() const override { return local_ufrag_; }
    const std::string& local_pwd() const override { return local_pwd_; }
    const std::string& remote_ufrag() const override { return remote_ufrag_; }
    const std::string& remote_pwd() const override { return remote_pwd_; }
    bool regenerate_credentials();

    void set_role(IceRole role);
    IceRole role() const override { return role_; }
    uint64_t tie_breaker() const override { return tie_breaker_; }

    // ---- 多网卡与多组件收集/检查/选路 ----
    void set_interfaces(std::vector<NetworkInterface> interfaces);
    void start_network_monitor(TimeDelta poll_interval = TimeDelta::Seconds(2));

    // 启动多网卡 × 多组件收集（rtcp_mux=false 时同时收集 component=1 与 component=2）。
    bool start_gathering(GatherConfig config);

    void set_remote_credentials(std::string ufrag, std::string pwd);
    bool add_remote_candidate(const Candidate& candidate);
    void set_remote_gathering_complete();

    // 通过指定组件的当前选中链路发送应用数据（直连或 TURN 中继）。
    bool send_application_data(uint8_t component_id, UdpPort::Buffer data,
                               UdpPort::SendCallback on_send = {});
    bool send_application_data(UdpPort::Buffer data, UdpPort::SendCallback on_send = {});

    // ICE Restart：刷新凭据、清空旧检查、保留有效 TURN 分配并准备新一轮收集/检查。
    // seamless=true 时在新轮次选出路径前保留旧路径继续发媒体，实现不断流重启。
    bool restart_ice(bool seamless = true);
    void close();

    IceConnectionState connection_state() const { return connection_state_; }
    const IceCandidatePair* selected_pair(uint8_t component_id = 1) const;
    const IceComponent* component(uint8_t component_id) const;
    std::vector<uint8_t> component_ids() const;

    // 回调配置（应在启动收集/检查前或在网络队列上设置）
    void set_on_candidate(CandidateGatherer::CandidateCallback cb);
    void set_on_gathering_complete(CandidateGatherer::CompleteCallback cb);
    void set_on_gathering_error(CandidateGatherer::ErrorCallback cb);
    void set_on_connection_state_changed(ConnectionStateCallback cb);
    void set_on_selected_pair_changed(SelectedPairCallback cb);
    void set_on_application_data(ApplicationDataCallback cb);

private:
    // IceComponent::Host 实现
    TaskQueue& network() override { return network_; }
    const IceConfig& config() const override { return config_; }
    uint64_t generation() const override { return generation_; }
    IcePort* find_port(uint32_t port_id) override;
    void on_role_conflict() override;
    void on_foundation_succeeded(uint8_t component_id, const std::string& foundation) override;
    void on_component_state_changed(uint8_t component_id, IceConnectionState state) override;
    void on_selected_pair_changed(uint8_t component_id, const IceCandidatePair* pair) override;
    void on_schedule_needed() override;

    IcePort& ensure_legacy_port();
    void attach_port_handlers(IcePort& port);
    void on_interfaces_changed(const std::vector<NetworkInterface>& interfaces);
    void create_and_gather_port(uint8_t component_id, const NetworkInterface& iface, std::size_t type_index);
    void start_port_gathering(IcePort& port, std::size_t type_index, uint64_t round_id);
    void finish_gathering_task(uint64_t round_id);

    void schedule_check_tick();
    void run_check_tick(uint64_t gen);
    void start_pac_timer();
    void update_aggregate_state();

    TaskQueue& network_;
    const IceConfig config_;
    SequenceChecker network_checker_;

    std::string local_ufrag_;
    std::string local_pwd_;
    std::string remote_ufrag_;
    std::string remote_pwd_;
    IceRole role_ = IceRole::Controlling;
    uint64_t tie_breaker_ = 0;
    uint64_t generation_ = 1;
    bool ice_session_active_ = false;
    bool closed_ = false;

    NetworkMonitor network_monitor_;
    std::map<uint8_t, std::unique_ptr<IceComponent>> components_;
    std::map<uint32_t, std::unique_ptr<IcePort>> ports_;
    uint32_t next_port_id_ = 1;
    uint32_t legacy_port_id_ = 0;

    std::optional<GatherConfig> gather_config_;
    uint64_t gather_round_ = 0;
    std::size_t pending_gather_tasks_ = 0;
    bool multi_interface_gathering_ = false;
    bool check_timer_scheduled_ = false;
    bool pac_timer_started_ = false;
    std::size_t next_component_index_ = 0;
    IceConnectionState connection_state_ = IceConnectionState::New;

    CandidateGatherer::CandidateCallback on_candidate_;
    CandidateGatherer::CompleteCallback on_gathering_complete_;
    CandidateGatherer::ErrorCallback on_gathering_error_;
    ConnectionStateCallback on_connection_state_changed_;
    SelectedPairCallback on_selected_pair_changed_;
    ApplicationDataCallback on_application_data_;
    ScopedTaskSafety safety_;
};
