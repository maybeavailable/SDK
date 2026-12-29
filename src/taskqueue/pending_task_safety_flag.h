#pragma once
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

// 多个队列可以共用同一标记。取消后永久失效，已投递的任务不会恢复执行。
class PendingTaskSafetyFlag {
public:
    bool alive() const;
    bool cancel();

private:
    friend class ScopedTaskSafety;
    template <typename F>
    friend auto SafeTask(std::shared_ptr<PendingTaskSafetyFlag> flag, F task);

    struct Guard {
        explicit Guard(const std::shared_ptr<PendingTaskSafetyFlag>& flag);
        ~Guard();
        std::shared_ptr<PendingTaskSafetyFlag> active;
    };

    bool cancel_and_wait(bool destroying);

    mutable std::mutex mtx_;
    std::condition_variable idle_;
    bool alive_ = true;
    std::vector<std::thread::id> running_;
};

// 由业务对象持有，放在受保护成员之后，让它在这些成员之前析构。
class ScopedTaskSafety {
public:
    ScopedTaskSafety() = default;
    ScopedTaskSafety(const ScopedTaskSafety&) = delete;
    ScopedTaskSafety& operator=(const ScopedTaskSafety&) = delete;
    ~ScopedTaskSafety() { flag_->cancel_and_wait(true); }

    std::shared_ptr<PendingTaskSafetyFlag> flag() const { return flag_; }

    // 任务内可随时取消，只有首次取消返回 true。
    bool cancel() { return flag_->cancel(); }

    // 持有者释放资源前可主动等待，不能持有回调需要的锁。
    // 在受保护的回调内只取消并返回 false，避免多个回调互相等待。
    [[nodiscard]] bool cancel_and_wait() { return flag_->cancel_and_wait(false); }

private:
    const std::shared_ptr<PendingTaskSafetyFlag> flag_ = std::make_shared<PendingTaskSafetyFlag>();
};

// 按值保存标记，可包装普通任务、延时任务和带参数的异步回调。
template <typename F>
auto SafeTask(std::shared_ptr<PendingTaskSafetyFlag> flag, F task)
{
    return [flag = std::move(flag), task = std::move(task)](auto&&... args) mutable {
        PendingTaskSafetyFlag::Guard guard(flag);
        if (guard.active) {
            std::invoke(task, std::forward<decltype(args)>(args)...);
        }
    };
}
