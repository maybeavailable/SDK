#include "pending_task_safety_flag.h"
#include <algorithm>

bool PendingTaskSafetyFlag::alive() const
{
    std::lock_guard<std::mutex> lock(mtx_);
    return alive_;
}

bool PendingTaskSafetyFlag::cancel()
{
    std::lock_guard<std::mutex> lock(mtx_);
    return std::exchange(alive_, false);
}

bool PendingTaskSafetyFlag::cancel_and_wait(bool destroying)
{
    std::unique_lock<std::mutex> lock(mtx_);
    alive_ = false;
    // 取消后不会再登记新任务，当前调用栈内的任务数在等待期间保持不变。
    const std::size_t local = std::count(running_.begin(), running_.end(), std::this_thread::get_id());
    if (local != 0 && !destroying) {
        return false;
    }
    idle_.wait(lock, [&] { return running_.size() == local; });
    return true;
}

PendingTaskSafetyFlag::Guard::Guard(const std::shared_ptr<PendingTaskSafetyFlag>& flag)
{
    if (!flag) {
        return;
    }
    // 检查和登记必须在同一个临界区完成，业务回调在锁外执行。
    std::lock_guard<std::mutex> lock(flag->mtx_);
    if (flag->alive_) {
        flag->running_.push_back(std::this_thread::get_id());
        active = flag;
    }
}

PendingTaskSafetyFlag::Guard::~Guard()
{
    if (!active) {
        return;
    }
    std::lock_guard<std::mutex> lock(active->mtx_);
    auto& running = active->running_;
    running.erase(std::find(running.begin(), running.end(), std::this_thread::get_id()));
    if (!active->alive_) {
        active->idle_.notify_all();
    }
}
