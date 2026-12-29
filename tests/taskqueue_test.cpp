#include "rtc_enginge.h"
#include "rtc_context.h"
#include "taskqueue/sequence_checker.h"
#include <array>
#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <thread>
#include <vector>
#include <boost/asio/post.hpp>
#include <boost/core/lightweight_test.hpp>

namespace {

void test_sequence_checker()
{
    SequenceChecker caller;
    RTC_DCHECK_RUN_ON(&caller);
    BOOST_TEST(caller.is_current());
#ifndef NDEBUG
    // 两个外部线程都没有当前队列，仍要按线程区分。
    BOOST_TEST(!std::async(std::launch::async, [&] { return caller.is_current(); }).get());

    RtcContext context;
    SequenceChecker network(context.network());
    BOOST_TEST(!network.is_current());
    auto check_on = [](TaskQueue& queue, const SequenceChecker& checker) {
        std::promise<bool> result;
        queue.post_task([&] { result.set_value(checker.is_current()); });
        return result.get_future().get();
    };
    BOOST_TEST(check_on(context.network(), network));
    BOOST_TEST(!check_on(context.work(), network));
    BOOST_TEST(!check_on(context.single(), network));

    // 不同引擎的同名队列也必须区分。
    RtcContext other;
    BOOST_TEST(!check_on(other.network(), network));

    caller.detach();
    BOOST_TEST(check_on(context.work(), caller));
    BOOST_TEST(!caller.is_current());

    // 两个队列同时尝试首次绑定时，只能有一个成功。
    std::promise<bool> from_work;
    std::promise<bool> from_network;
    caller.detach();
    context.work().post_task([&] { from_work.set_value(caller.is_current()); });
    context.network().post_task([&] { from_network.set_value(caller.is_current()); });
    BOOST_TEST(from_work.get_future().get() != from_network.get_future().get());

    caller.detach();
    BOOST_TEST(caller.is_current());
#else
    int evaluations = 0;
    RTC_DCHECK_RUN_ON((++evaluations, &caller));
    BOOST_TEST_EQ(evaluations, 0);
#endif
}

void test_order()
{
    std::vector<int> order;
    std::promise<void> done;
    boost::asio::io_context context;
    TaskQueue queue(context);

    // 在同一个回调内投递，保证选取下一项时所有任务都已就绪。
    queue.post_task([&] {
        const auto time = TaskQueue::now() - TimeDelta::Seconds(60);
        const auto earlier = time - TimeDelta::Millis(1);
        queue.post_task([&] { order.push_back(1); });
        queue.post_task_at([&] { order.push_back(5); }, time);
        queue.post_task_at([&] { order.push_back(2); }, earlier);
        queue.post_task([&] { order.push_back(3); });
        queue.post_task_at([&] { order.push_back(4); }, earlier);
        queue.post_delayed_task([&] { order.push_back(7); }, TimeDelta::Zero());
        queue.post_delayed_task([&] { order.push_back(6); }, TimeDelta::Seconds(-30));
        queue.post_task([&] { done.set_value(); });
    });

    done.get_future().get();
    BOOST_TEST(order == std::vector<int>({1, 2, 3, 4, 5, 6, 7}));
}

void test_delay()
{
    std::promise<void> ready;
    std::promise<Timestamp> fired;
    boost::asio::io_context context;
    TaskQueue queue(context);

    // 先等待较远的截止时间，再插入更早的任务。
    queue.post_delayed_task([&] { fired.set_value(Timestamp::Zero()); }, TimeDelta::Seconds(60));
    queue.post_task([&] { ready.set_value(); });
    ready.get_future().get();

    const auto delay = TimeDelta::Millis(15);
    const auto earliest = TaskQueue::now() + delay;
    queue.post_delayed_task([&] { fired.set_value(TaskQueue::now()); }, delay);
    BOOST_TEST(fired.get_future().get() >= earliest);
}

void test_concurrent_posts()
{
    std::array<int, 4> next{};
    bool ordered = true;
    std::promise<void> done;
    boost::asio::io_context context;
    TaskQueue queue(context);

    std::vector<std::thread> producers;
    for (size_t i = 0; i < next.size(); ++i) {
        producers.emplace_back([&, i] {
            for (int j = 0; j < 500; ++j) {
                queue.post_task([&, i, j] {
                    if (next[i]++ != j) {
                        ordered = false;
                    }
                });
            }
        });
    }
    for (auto& producer : producers) {
        producer.join();
    }
    queue.post_task([&] { done.set_value(); });
    done.get_future().get();
    BOOST_TEST(ordered);
    for (int count : next) {
        BOOST_TEST_EQ(count, 500);
    }
}

void test_stop()
{
    bool ran = false;
    std::weak_ptr<int> pending;
    std::promise<void> stopped;
    boost::asio::io_context context;
    {
        TaskQueue queue(context);
        queue.post_task([&] {
            auto value = std::make_shared<int>(1);
            pending = value;
            queue.post_task([&, value] { ran = true; });
            queue.post_delayed_task([&, value] { ran = true; }, TimeDelta::PlusInfinity());
            queue.stop();
            stopped.set_value();
        });
        stopped.get_future().get();
        BOOST_TEST(!queue.post_task([] {}));
        BOOST_TEST(!queue.post_delayed_task([] {}, TimeDelta::Millis(1)));
    }
    BOOST_TEST(!ran);
    BOOST_TEST(pending.expired());
}

void test_cancel_pending_tasks()
{
    std::promise<void> release;
    auto ready = release.get_future();
    std::promise<void> done;
    int calls = 0;
    RtcContext context;
    auto& work = context.work();

    // 让工作队列等到网络队列上的持有者销毁后再执行。
    work.post_task([&] { ready.wait(); });
    context.network().post_task([&] {
        {
            ScopedTaskSafety safety;
            auto task = SafeTask(safety.flag(), [&] { ++calls; });
            work.post_task(task);
            work.post_delayed_task(task, TimeDelta::Millis(1));
            work.post_task_at(task, TaskQueue::now());
        }
        release.set_value();
        work.post_delayed_task([&] { done.set_value(); }, TimeDelta::Millis(2));
    });
    done.get_future().get();
    BOOST_TEST_EQ(calls, 0);
}

void test_wait_for_running_tasks()
{
    std::promise<void> work_started;
    std::promise<void> network_started;
    std::promise<void> release;
    auto ready = release.get_future().share();
    std::atomic<int> completed{0};
    std::promise<int> destroyed;
    auto result = destroyed.get_future();
    auto safety = std::make_unique<ScopedTaskSafety>();
    auto flag = safety->flag();
    RtcContext context;

    auto run = [&](std::promise<void>& started) {
        started.set_value();
        ready.wait();
        ++completed;
    };
    context.work().post_task(SafeTask(flag, [&] { run(work_started); }));
    context.network().post_task(SafeTask(flag, [&] { run(network_started); }));
    work_started.get_future().get();
    network_started.get_future().get();

    context.single().post_task([&] {
        safety.reset();
        destroyed.set_value(completed.load());
    });
    // 等到取消生效，两个运行中的任务仍未获准返回。
    while (flag->alive()) {
        std::this_thread::yield();
    }
    BOOST_TEST(result.wait_for(std::chrono::seconds(0)) == std::future_status::timeout);
    release.set_value();
    BOOST_TEST_EQ(result.get(), 2);
}

void test_cancel_from_callback()
{
    auto safety = std::make_unique<ScopedTaskSafety>();
    auto flag = safety->flag();
    int calls = 0;
    SafeTask(flag, [&] {
        BOOST_TEST(safety->cancel());
        BOOST_TEST(!safety->cancel());
        BOOST_TEST(!safety->cancel_and_wait());
        safety.reset();
        ++calls;
    })();
    SafeTask(flag, [&] { ++calls; })();
    BOOST_TEST_EQ(calls, 1);
}

void check_queue_dispatch(TaskQueue& work, TaskQueue& single, TaskQueue& network)
{
    BOOST_TEST(TaskQueue::current() == nullptr);
    BOOST_TEST(&work.io_context() != &single.io_context());
    BOOST_TEST(&work.io_context() != &network.io_context());
    BOOST_TEST(&single.io_context() != &network.io_context());
    std::promise<std::thread::id> work_thread;
    std::promise<std::thread::id> single_thread;
    std::promise<std::thread::id> network_thread;

    work.post_task([&] {
        work_thread.set_value(std::this_thread::get_id());
        single.post_task([&] {
            single_thread.set_value(std::this_thread::get_id());
            boost::asio::post(network.io_context(), [&] {
                network_thread.set_value(network.is_current()
                    ? std::this_thread::get_id() : std::thread::id{});
            });
        });
    });
    const auto work_id = work_thread.get_future().get();
    const auto single_id = single_thread.get_future().get();
    const auto network_id = network_thread.get_future().get();
    BOOST_TEST(network_id != std::thread::id{});
    BOOST_TEST(work_id != single_id && work_id != network_id && single_id != network_id);
}

void test_engine_lifetime()
{
    RtcEngine engine;
    auto& context = engine.context();
    std::weak_ptr<int> pending;
    {
        RtcEngine other;
        auto& other_context = other.context();
        BOOST_TEST(&other_context.work() != &context.work());
        BOOST_TEST(&other_context.single() != &context.single());
        BOOST_TEST(&other_context.network() != &context.network());

        auto value = std::make_shared<int>(1);
        pending = value;
        BOOST_TEST(other_context.network().post_delayed_task([value] {}, TimeDelta::PlusInfinity()));
    }
    BOOST_TEST(pending.expired());
    check_queue_dispatch(context.work(), context.single(), context.network());

    // 新建引擎应获得可用的队列。
    RtcEngine next;
    auto& next_context = next.context();
    check_queue_dispatch(next_context.work(), next_context.single(), next_context.network());
}

void test_injected_context()
{
    RtcContext context;
    {
        RtcEngine engine(context);
        BOOST_TEST(&engine.context() == &context);
    }
    // 借用上下文的引擎析构后，外部持有的三个队列仍可使用。
    check_queue_dispatch(context.work(), context.single(), context.network());
}

}  // 匿名命名空间

int main()
{
    test_sequence_checker();
    test_order();
    test_delay();
    test_concurrent_posts();
    test_stop();
    test_cancel_pending_tasks();
    test_wait_for_running_tasks();
    test_cancel_from_callback();
    test_engine_lifetime();
    test_injected_context();
    return boost::report_errors();
}
