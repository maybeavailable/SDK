#include "iceagent.h"
#include <utility>

IceAgent::IceAgent(TaskQueue& network)
    : network_checker_(network), port_(network), transactions_(port_),
      stun_(transactions_), turn_(transactions_)
{
}

bool IceAgent::bind(const UdpPort::Endpoint& local, UdpPort::BindCallback on_bind,
                    UdpPort::ReceiveCallback on_receive)
{
    if (!on_bind) {
        return false;
    }
    auto receive = [this, callback = std::move(on_receive)](UdpPort::ErrorCode ec, UdpPort::Packet packet) {
        if (!ec && transactions_.handle_packet(packet)) {
            return;
        }
        if (callback) {
            callback(ec, std::move(packet));
        }
    };
    return port_.bind(local, SafeTask(safety_.flag(), std::move(on_bind)),
                      SafeTask(safety_.flag(), std::move(receive)));
}

bool IceAgent::gather_candidates(GatherConfig config, CandidateGatherer::CandidateCallback on_candidate,
                                 CandidateGatherer::CompleteCallback on_complete,
                                 CandidateGatherer::ErrorCallback on_error)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (gatherer_ || !on_complete) {
        return false;
    }
    auto complete = [this, callback = std::move(on_complete)] {
        // 允许完成回调直接启动下一轮，不影响已建立的 TURN 分配。
        gatherer_.reset();
        callback();
    };
    gatherer_ = std::make_unique<CandidateGatherer>(port_, stun_, turn_);
    if (!gatherer_->GatherCandidates(std::move(config), std::move(on_candidate),
                                     SafeTask(safety_.flag(), std::move(complete)), std::move(on_error))) {
        gatherer_.reset();
        return false;
    }
    return true;
}
