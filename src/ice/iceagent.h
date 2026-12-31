#pragma once
#include <memory>
#include "candidate/candidate.h"
#include "stun/stun.h"
#include "turn/turn.h"

// 一个端口共用一个收包入口。客户端和事务表贯穿整个会话，收集器仅在收集期间存在。
class IceAgent {
public:
    explicit IceAgent(TaskQueue& network);

    // 未匹配事务的报文及接收错误交给上层。
    bool bind(const UdpPort::Endpoint& local, UdpPort::BindCallback on_bind,
              UdpPort::ReceiveCallback on_receive = {});

    // 绑定后在网络队列上调用。同一时间只允许一轮收集。
    bool gather_candidates(GatherConfig config, CandidateGatherer::CandidateCallback on_candidate,
                           CandidateGatherer::CompleteCallback on_complete,
                           CandidateGatherer::ErrorCallback on_error = {});

    UdpPort& port() { return port_; }
    Stun& stun() { return stun_; }
    Turn& turn() { return turn_; }

private:
    SequenceChecker network_checker_;
    UdpPort port_;
    StunTransactionManager transactions_;
    Stun stun_;
    Turn turn_;
    std::unique_ptr<CandidateGatherer> gatherer_;
    ScopedTaskSafety safety_;
};
