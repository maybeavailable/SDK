#pragma once
#include "taskqueue/taskqueue.h"

// 同一上下文中的业务模块共享队列，通过构造函数按需传入队列引用。
class RtcContext {
public:
    ~RtcContext();

    TaskQueue& work() { return work_; }
    TaskQueue& single() { return single_; }
    TaskQueue& network() { return network_; }

private:
    boost::asio::io_context work_context_;
    boost::asio::io_context single_context_;
    boost::asio::io_context network_context_;
    TaskQueue work_{work_context_, "work"};
    TaskQueue single_{single_context_, "single"};
    TaskQueue network_{network_context_, "network"};
};
