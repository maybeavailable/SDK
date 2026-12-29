#pragma once
#ifndef NDEBUG
#include <mutex>
#include <string>
#include <thread>
#endif

class TaskQueue;

// 默认绑定当前队列，在队列外创建时绑定当前线程。
// 仅供调试，定义 NDEBUG 后 is_current() 始终返回 true。
class SequenceChecker {
public:
    SequenceChecker(const SequenceChecker&) = delete;
    SequenceChecker& operator=(const SequenceChecker&) = delete;

#ifndef NDEBUG
    SequenceChecker();
    explicit SequenceChecker(const TaskQueue& queue);

    // 解除绑定，下一次检查时绑定到新的队列或线程。
    void detach();
    bool is_current() const;
    void check(const char* file, int line, const char* function) const;

private:
    bool matches_locked() const;

    mutable std::mutex mtx_;
    mutable const TaskQueue* queue_ = nullptr;
    mutable std::string queue_name_;
    mutable std::thread::id thread_id_;
#else
    SequenceChecker() = default;
    explicit SequenceChecker(const TaskQueue&) {}
    void detach() {}
    bool is_current() const { return true; }
#endif
};

#ifndef NDEBUG
#define RTC_DCHECK_RUN_ON(checker) ((checker)->check(__FILE__, __LINE__, __func__))
#else
#define RTC_DCHECK_RUN_ON(checker) ((void)0)
#endif
