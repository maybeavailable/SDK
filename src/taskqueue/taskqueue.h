#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <boost/asio/io_context.hpp>
#include "common/timestamp.h"
#include "pending_task_safety_flag.h"

class TaskQueue {
public:
    using Task = std::function<void()>;

    // 每个队列独占一个事件循环，由调用方保证它比队列存活得更久。
    explicit TaskQueue(boost::asio::io_context& io_context, const char* name = "taskqueue");
    ~TaskQueue();

    // 可从任意线程投递，空任务或队列已停止时返回 false。即时任务先进先出。
    bool post_task(Task task);

    // 延时从投递时算起。延时任务到期后与即时队首比较投递序号。
    bool post_delayed_task(Task task, TimeDelta delay);

    // 按单调时钟的到期时间排序，同一时刻的任务按投递顺序执行。
    static Timestamp now();
    bool post_task_at(Task task, Timestamp deadline);

    static TaskQueue* current();
    bool is_current() const { return current() == this; }
    const std::string& name() const { return name_; }
    boost::asio::io_context& io_context() { return io_context_; }

    // 允许在任务内请求停止。未执行的任务会被丢弃，由队列外的持有者析构并回收线程。
    void stop();

private:
    friend class RtcContext;
    struct TaskItem {
        uint64_t order;
        Task task;
    };

    void run();
    void wake();
    void join();

    boost::asio::io_context& io_context_;
    const std::string name_;
    std::mutex mtx_;
    bool waiting_ = false;
    uint64_t next_order_ = 0;
    std::queue<TaskItem> tasks_;
    std::multimap<Timestamp, TaskItem> delayed_tasks_;
    std::thread thread_;
};
