#include "udpsocket/udpsocket.h"
#include "rtc_context.h"
#include <array>
#include <future>
#include <stdexcept>
#include <utility>
#include <boost/core/lightweight_test.hpp>

namespace {

using Endpoint = UdpSocket::Endpoint;
using ErrorCode = UdpSocket::ErrorCode;
using Packet = UdpSocket::Packet;

struct BindResult {
    ErrorCode error;
    Endpoint local;
    TaskQueue* queue;
};

BindResult bind_socket(UdpSocket& socket, const Endpoint& local,
                       UdpSocket::ReceiveCallback on_receive = {})
{
    std::promise<BindResult> bound;
    BOOST_TEST(socket.bind(local, [&](ErrorCode ec, Endpoint address) {
        bound.set_value({ec, address, TaskQueue::current()});
    }, std::move(on_receive)));
    return bound.get_future().get();
}

void test_loopback(const Endpoint& local)
{
    const std::array<UdpSocket::Buffer, 3> messages = {
        UdpSocket::Buffer{0, 1, 0, 255}, UdpSocket::Buffer{}, UdpSocket::Buffer(8192, 42)
    };
    std::vector<Packet> packets;
    std::promise<void> received;
    RtcContext context;
    auto& network = context.network();
    UdpSocket sender(network);
    UdpSocket receiver(network);

    const auto source = bind_socket(sender, local);
    if (local.address().is_v6() && (source.error == boost::asio::error::address_family_not_supported ||
                                    source.error == boost::system::errc::address_not_available)) {
        return;
    }
    BOOST_TEST(!source.error);
    BOOST_TEST(source.local.port() != 0);
    BOOST_TEST(source.queue == &network);

    // 网络队列持续收包，把每个包的所有权交给工作队列。
    const auto target = bind_socket(receiver, local, [&](ErrorCode ec, Packet packet) {
        if (ec || !network.is_current()) {
            received.set_exception(std::make_exception_ptr(std::runtime_error("接收失败或回调线程错误")));
            return;
        }
        context.work().post_task([&, packet = std::move(packet)]() mutable {
            packets.push_back(std::move(packet));
            if (packets.size() == messages.size()) {
                received.set_value();
            }
        });
    });
    BOOST_TEST(!target.error);
    BOOST_TEST(target.local.port() != 0);
    BOOST_TEST(target.local != source.local);

    // 队列等待远期任务时也必须及时处理套接字事件。
    network.post_delayed_task([] {}, TimeDelta::Seconds(60));
    const auto start = TaskQueue::now();
    for (const auto& data : messages) {
        std::promise<bool> sent;
        context.single().post_task([&] {
            sender.send_to(target.local, data, [&](ErrorCode ec, std::size_t size) {
                sent.set_value(!ec && network.is_current() && size == data.size());
            });
        });
        BOOST_TEST(sent.get_future().get());
    }

    received.get_future().get();
    for (std::size_t i = 0; i < messages.size(); ++i) {
        BOOST_TEST(packets[i].data == messages[i]);
        BOOST_TEST(packets[i].remote == source.local);
        BOOST_TEST(packets[i].received_at >= start);
    }
}

void test_bind_and_close()
{
    const Endpoint local(boost::asio::ip::address_v4::loopback(), 0);
    std::promise<bool> received;
    RtcContext context;
    UdpSocket first(context.network());
    UdpSocket second(context.network());
    const auto bound = bind_socket(first, local, [&](ErrorCode ec, Packet packet) {
        received.set_value(!ec && packet.data == UdpSocket::Buffer{1});
    });
    BOOST_TEST(!bound.error);
    const auto conflict = bind_socket(second, bound.local);
    BOOST_TEST(conflict.error == boost::asio::error::address_in_use);

    // 超出单个数据报大小时，发送回调应返回错误，套接字仍然可用。
    std::promise<ErrorCode> failed;
    BOOST_TEST(first.send_to(bound.local, UdpSocket::Buffer(65536),
        [&](ErrorCode ec, std::size_t) { failed.set_value(ec); }));
    BOOST_TEST(failed.get_future().get() == boost::asio::error::message_size);
    BOOST_TEST(first.send_to(bound.local, {1}));
    BOOST_TEST(received.get_future().get());

    // 第一个套接字仍在等待收包，关闭后第二个套接字应能重新绑定该端口。
    first.close();
    first.close();
    BOOST_TEST(!first.send_to(bound.local, {1}));
    BOOST_TEST(!first.bind(local, [](ErrorCode, Endpoint) {}));
    const auto rebound = bind_socket(second, bound.local);
    BOOST_TEST(!rebound.error);
    BOOST_TEST(rebound.local == bound.local);
}

void test_destroy_in_callback()
{
    const Endpoint local(boost::asio::ip::address_v4::loopback(), 0);
    std::promise<void> destroyed;
    RtcContext context;
    UdpSocket sender(context.network());
    auto receiver = std::make_unique<UdpSocket>(context.network());
    BOOST_TEST(!bind_socket(sender, local).error);
    const auto bound = bind_socket(*receiver, local, [&](ErrorCode, Packet) {
        receiver.reset();
        destroyed.set_value();
    });
    BOOST_TEST(!bound.error);
    BOOST_TEST(sender.send_to(bound.local, {1}));
    destroyed.get_future().get();
    UdpSocket replacement(context.network());
    BOOST_TEST(!bind_socket(replacement, bound.local).error);
}

void test_cancel_queued_callbacks()
{
    bool called = false;
    std::promise<void> done;
    RtcContext context;
    auto& network = context.network();
    network.post_task([&] {
        // 在队列取出绑定和发送任务前销毁套接字。
        {
            const Endpoint local(boost::asio::ip::address_v4::loopback(), 0);
            UdpSocket socket(network);
            socket.bind(local, [&](ErrorCode, Endpoint) { called = true; });
            socket.send_to(local, {1}, [&](ErrorCode, std::size_t) { called = true; });
        }
        network.post_task([&] { done.set_value(); });
    });
    done.get_future().get();
    BOOST_TEST(!called);
}

void test_close_after_queue_stop()
{
    RtcContext context;
    UdpSocket socket(context.network());
    const auto bound = bind_socket(socket, {boost::asio::ip::address_v4::loopback(), 0},
                                   [](ErrorCode, Packet) {});
    BOOST_TEST(!bound.error);

    // 等绑定任务返回，确保已经发起异步接收。
    std::promise<void> started;
    context.network().post_task([&] { started.set_value(); });
    started.get_future().get();
    context.network().stop();
    socket.close();

    RtcContext other;
    UdpSocket replacement(other.network());
    BOOST_TEST(!bind_socket(replacement, bound.local).error);
}

}  // 匿名命名空间

int main()
{
    test_loopback({boost::asio::ip::address_v4::loopback(), 0});
    test_loopback({boost::asio::ip::address_v6::loopback(), 0});
    test_bind_and_close();
    test_destroy_in_callback();
    test_cancel_queued_callbacks();
    test_close_after_queue_stop();
    return boost::report_errors();
}
