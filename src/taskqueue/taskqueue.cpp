#include "taskqueue.h"
#include <chrono>
#include <utility>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/post.hpp>
#ifdef __linux__
#include <pthread.h>
#endif

namespace {

using Clock = std::chrono::steady_clock;
using Micros = std::chrono::microseconds;
constexpr auto kMaxDeadline = Timestamp::Micros(
    std::chrono::duration_cast<Micros>(Clock::duration::max()).count());
thread_local TaskQueue* current_queue = nullptr;

}  // 匿名命名空间

TaskQueue::TaskQueue(boost::asio::io_context& io_context, const char* name)
    : io_context_(io_context), name_(name), thread_(&TaskQueue::run, this)
{
#ifdef __linux__
    pthread_setname_np(thread_.native_handle(), name_.c_str());
#endif
}

TaskQueue::~TaskQueue()
{
    stop();
    join();
}

TaskQueue* TaskQueue::current()
{
    return current_queue;
}

Timestamp TaskQueue::now()
{
    return Timestamp::Micros(std::chrono::duration_cast<Micros>(Clock::now().time_since_epoch()).count());
}

bool TaskQueue::post_task(Task task)
{
    std::lock_guard<std::mutex> lock(mtx_);
    if (io_context_.stopped() || !task) {
        return false;
    }
    tasks_.push({next_order_++, std::move(task)});
    wake();
    return true;
}

bool TaskQueue::post_delayed_task(Task task, TimeDelta delay)
{
    return post_task_at(std::move(task), now() + delay);
}

bool TaskQueue::post_task_at(Task task, Timestamp deadline)
{
    std::lock_guard<std::mutex> lock(mtx_);
    if (io_context_.stopped() || !task) {
        return false;
    }

    auto it = delayed_tasks_.emplace(deadline, TaskItem{next_order_++, std::move(task)});
    if (it == delayed_tasks_.begin()) {
        wake();
    }
    return true;
}

void TaskQueue::stop()
{
    std::lock_guard<std::mutex> lock(mtx_);
    io_context_.stop();
}

void TaskQueue::join()
{
    if (thread_.joinable()) {
        thread_.join();
    }
}

// 持锁调用，只在事件循环等待时唤醒一次。
void TaskQueue::wake()
{
    if (waiting_) {
        waiting_ = false;
        boost::asio::post(io_context_, [] {});
    }
}

void TaskQueue::run()
{
    current_queue = this;
    auto guard = boost::asio::make_work_guard(io_context_);
    for (;;) {
        Task task;
        Timestamp deadline = Timestamp::PlusInfinity();
        {
            std::lock_guard<std::mutex> lock(mtx_);
            if (io_context_.stopped()) {
                break;
            }

            auto first = delayed_tasks_.begin();
            // 两个队首都就绪时，优先执行投递较早的任务。
            if (first != delayed_tasks_.end() && first->first <= now() &&
                (tasks_.empty() || first->second.order < tasks_.front().order)) {
                task = std::move(first->second.task);
                delayed_tasks_.erase(first);
            } else if (!tasks_.empty()) {
                task = std::move(tasks_.front().task);
                tasks_.pop();
            } else if (first != delayed_tasks_.end()) {
                deadline = first->first;
            }
            waiting_ = !task;
        }

        if (task) {
            task();
            // 持续有任务时也给网络收发回调执行的机会。
            io_context_.poll_one();
        } else if (deadline >= kMaxDeadline) {
            io_context_.run_one();
        } else {
            io_context_.run_one_until(Clock::time_point(Micros(deadline.us())));
        }
    }

    // 停止后投递会被拒绝，在锁外释放任务捕获的对象。
    tasks_ = {};
    delayed_tasks_.clear();
    current_queue = nullptr;
}
