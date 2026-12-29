#include "sequence_checker.h"
#ifndef NDEBUG
#include "taskqueue.h"
#include <cstdlib>
#include <iostream>
#include <sstream>

SequenceChecker::SequenceChecker()
{
    is_current();
}

SequenceChecker::SequenceChecker(const TaskQueue& queue)
    : queue_(&queue), queue_name_(queue.name())
{
}

void SequenceChecker::detach()
{
    std::lock_guard<std::mutex> lock(mtx_);
    queue_ = nullptr;
    queue_name_.clear();
    thread_id_ = {};
}

bool SequenceChecker::matches_locked() const
{
    const auto* current = TaskQueue::current();
    if (!queue_ && thread_id_ == std::thread::id{}) {
        queue_ = current;
        if (current) {
            queue_name_ = current->name();
        } else {
            thread_id_ = std::this_thread::get_id();
        }
    }
    return queue_ ? queue_ == current : !current && thread_id_ == std::this_thread::get_id();
}

bool SequenceChecker::is_current() const
{
    std::lock_guard<std::mutex> lock(mtx_);
    return matches_locked();
}

void SequenceChecker::check(const char* file, int line, const char* function) const
{
    std::lock_guard<std::mutex> lock(mtx_);
    if (matches_locked()) {
        return;
    }

    // 直接输出到标准错误，避免进程终止时异步日志还未写出。
    std::ostringstream message;
    message << file << ':' << line << " " << function << " 线程归属检查失败，预期";
    if (queue_) {
        message << "队列 " << queue_name_ << " (" << queue_ << ')';
    } else {
        message << "线程 " << thread_id_;
    }
    message << "，实际";
    if (const auto* current = TaskQueue::current()) {
        message << "队列 " << current->name() << " (" << current << ") ";
    }
    message << "线程 " << std::this_thread::get_id();
    std::cerr << message.str() << std::endl;
    std::abort();
}
#endif
