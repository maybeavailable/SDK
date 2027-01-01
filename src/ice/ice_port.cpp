#include "ice_port.h"
#include <utility>

IcePort::IcePort(uint32_t port_id, uint8_t component_id, NetworkInterface iface, TaskQueue& network,
                 Stun::RetryPolicy stun_policy, Turn::Timings turn_timings)
    : port_id_(port_id), component_id_(component_id), interface_(std::move(iface)),
      network_checker_(network), port_(network), transactions_(port_),
      stun_(transactions_, stun_policy), turn_(transactions_, stun_policy, turn_timings)
{
    turn_.set_on_relayed_data([this](Turn::RelayedPacket relayed) {
        on_relayed_data(std::move(relayed));
    });
}

IcePort::~IcePort()
{
    (void)safety_.cancel_and_wait();
}

void IcePort::set_local_credentials(std::string ufrag, std::string pwd)
{
    stun_.set_local_credentials(std::move(ufrag), std::move(pwd));
}

void IcePort::set_on_binding_request(IncomingBindingCallback handler)
{
    if (!handler) {
        stun_.set_on_binding_request({});
        return;
    }
    stun_.set_on_binding_request([this, cb = std::move(handler)](const Stun::IncomingBindingRequest& req) {
        return cb(port_id_, incoming_turn_server_, req);
    });
}

void IcePort::set_on_binding_indication(Stun::BindingIndicationHandler handler)
{
    stun_.set_on_binding_indication(std::move(handler));
}

bool IcePort::bind(const UdpPort::Endpoint& local, UdpPort::BindCallback on_bind,
                   UdpPort::ReceiveCallback on_app_receive)
{
    if (!on_bind) {
        return false;
    }
    auto receive = [this, callback = std::move(on_app_receive)](UdpPort::ErrorCode ec, UdpPort::Packet packet) {
        if (!ec) {
            if (transactions_.handle_packet(packet)) {
                return;
            }
            auto flag = safety_.flag();
            current_receive_ = &callback;
            const bool handled_by_turn = turn_.handle_packet(packet);
            if (flag->alive()) {
                current_receive_ = nullptr;
            }
            if (handled_by_turn || !flag->alive()) {
                return;
            }
            incoming_turn_server_.reset();
            if (stun_.handle_packet(packet)) {
                return;
            }
        }
        if (callback) {
            callback(ec, std::move(packet));
        }
    };
    return port_.bind(local, SafeTask(safety_.flag(), std::move(on_bind)),
                      SafeTask(safety_.flag(), std::move(receive)));
}

bool IcePort::gather_candidates(GatherConfig config, CandidateGatherer::GatheredCallback on_gathered,
                                CandidateGatherer::CompleteCallback on_complete,
                                CandidateGatherer::ErrorCallback on_error)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (!active_ || gatherer_ || !on_complete) {
        return false;
    }
    config.component_id = component_id_;
    auto complete = [this, callback = std::move(on_complete)] {
        gatherer_.reset();
        callback();
    };
    gatherer_ = std::make_unique<CandidateGatherer>(port_, stun_, turn_);
    if (!gatherer_->GatherCandidatesWithMeta(std::move(config), std::move(on_gathered),
                                             SafeTask(safety_.flag(), std::move(complete)), std::move(on_error))) {
        gatherer_.reset();
        return false;
    }
    return true;
}

void IcePort::deactivate()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    active_ = false;
    gatherer_.reset();
    port_.close();
}

void IcePort::on_relayed_data(Turn::RelayedPacket relayed)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    UdpPort::Packet inner{relayed.peer, relayed.received_at, std::move(relayed.data)};
    if (transactions_.handle_packet(inner)) {
        return;
    }
    auto flag = safety_.flag();
    incoming_turn_server_ = relayed.server;
    const bool handled_by_stun = stun_.handle_packet(inner, turn_.make_sender(relayed.server));
    if (flag->alive()) {
        incoming_turn_server_.reset();
    }
    if (handled_by_stun || !flag->alive()) {
        return;
    }
    if (current_receive_ && *current_receive_) {
        auto callback = *current_receive_;
        callback({}, std::move(inner));
    }
}
