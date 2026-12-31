#include "stun/stun.h"
#include "rtc_context.h"
#include <algorithm>
#include <future>
#include <memory>
#include <utility>
#include <boost/core/lightweight_test.hpp>
#include <boost/crc.hpp>
#include <boost/endian/conversion.hpp>

namespace {

using Endpoint = UdpPort::Endpoint;
using ErrorCode = UdpPort::ErrorCode;
using Packet = UdpPort::Packet;
using Status = StunTransactionState;

Endpoint bind_loopback(UdpPort& port, UdpPort::ReceiveCallback receive = {})
{
    std::promise<Endpoint> bound;
    BOOST_TEST(port.bind({boost::asio::ip::address_v4::loopback(), 0},
        [&](ErrorCode ec, Endpoint local) {
            BOOST_TEST(!ec);
            bound.set_value(local);
        }, std::move(receive)));
    return bound.get_future().get();
}

Packet response(const Endpoint& server, const Stun::TransactionId& id,
                StunMessageType type, std::vector<Attributes> attributes)
{
    StunPacket packet;
    packet.type = type;
    std::copy(id.begin(), id.end(), packet.transaction_id);
    packet.attributes = std::move(attributes);
    return {server, TaskQueue::now(), packet.serialize()};
}

void test_retransmission()
{
    std::promise<Stun::Result> done;
    UdpPort::Buffer first_request;
    RtcContext context;
    UdpPort client(context.network());
    UdpPort server(context.network());
    StunTransactionManager transactions(client);
    Stun stun(transactions, {TimeDelta::Millis(30), 3, 2});
    const auto local = bind_loopback(client, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(transactions.handle_packet(packet));
        BOOST_TEST(!transactions.handle_packet(packet));
    });
    const auto remote = bind_loopback(server, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(packet.remote == local);
        BOOST_TEST_EQ(packet.data.size(), 20u);
        if (first_request.empty()) {
            // 丢弃首包，验证重传仍使用原端口、原事务 ID 和原始字节。
            first_request = std::move(packet.data);
            return;
        }
        BOOST_TEST(packet.data == first_request);
        Stun::TransactionId id;
        std::copy_n(packet.data.begin() + 8, id.size(), id.begin());
        auto reply = response(server.local_address(), id, StunMessageType::BindingSuccessResponse, {
            {AttributeType::XorMappedAddress, 0, {0, 1, 0xe2, 0x42, 0xea, 0x12, 0xd5, 0x4b}}
        });
        BOOST_TEST(server.send_to(packet.remote, std::move(reply.data)));
    });
    context.network().post_task([&] {
        BOOST_TEST(stun.request_binding(remote, [&](Stun::Result result) {
            BOOST_TEST(context.network().is_current());
            done.set_value(std::move(result));
        }).has_value());
    });
    const auto result = done.get_future().get();
    BOOST_TEST(result.state == Status::Succeeded);
    BOOST_TEST(result.server == remote);
    BOOST_TEST(result.mapped_address == Endpoint(boost::asio::ip::make_address("203.0.113.9"), 50000));
    BOOST_TEST_EQ(result.send_count, 2);
    BOOST_TEST(!result.rtt && !result.error_code && !result.transport_error);
    // 等收包回调完成，确认重复响应没有触发第二次完成通知。
    std::promise<void> drained;
    context.network().post_task([&] { drained.set_value(); });
    drained.get_future().get();
}

void test_concurrent_queries()
{
    std::promise<void> done;
    RtcContext context;
    UdpPort port(context.network());
    const auto server = bind_loopback(port);
    context.network().post_task([&] {
        StunTransactionManager transactions(port);
        Stun stun(transactions);
        std::vector<Stun::Result> results;
        auto collect = [&](Stun::Result result) { results.push_back(std::move(result)); };
        const auto a = stun.request_binding(server, collect).value();
        const auto b = stun.request_binding(server, collect).value();
        BOOST_TEST(a != b);
        auto error = response(server, a, StunMessageType::BindingErrorResponse, {
            {AttributeType::ErrorCode, 0, {0, 0, 4, 1}},
            {AttributeType::Realm, 0, {'s', 'd', 'k'}},
            {AttributeType::Nonce, 0, {'1', '2', '3'}}
        });
        auto wrong = error;
        wrong.remote.port(0);
        BOOST_TEST(!transactions.handle_packet(wrong));
        wrong = error;
        wrong.data[8] ^= 1;
        BOOST_TEST(!transactions.handle_packet(wrong));
        wrong = error;
        wrong.data[0] = 0;
        BOOST_TEST(!transactions.handle_packet(wrong));
        BOOST_TEST(results.empty());

        // 第二笔查询先返回，IPv6 地址为 2001:db8::1。
        std::vector<uint8_t> value{0, 2, 0xe2, 0x42, 0x01, 0x13, 0xa9, 0xfa};
        value.insert(value.end(), b.begin(), b.end());
        value.back() ^= 1;
        auto reply = response(server, b, StunMessageType::BindingSuccessResponse,
                              {{AttributeType::XorMappedAddress, 0, value}});
        // 错误指纹不应终止事务，之后仍能接收同一事务的合法响应。
        reply.data[3] += 8;
        boost::crc_32_type crc;
        crc.process_bytes(reply.data.data(), reply.data.size());
        reply.data.insert(reply.data.end(), {0x80, 0x28, 0, 4, 0, 0, 0, 0});
        boost::endian::store_big_u32(reply.data.data() + reply.data.size() - 4, crc.checksum() ^ 0x5354554e);
        reply.data.back() ^= 1;
        BOOST_TEST(!transactions.handle_packet(reply));
        reply.data.back() ^= 1;
        BOOST_TEST(transactions.handle_packet(reply));
        BOOST_TEST(transactions.handle_packet(error));
        BOOST_TEST_EQ(results.size(), 2u);
        BOOST_TEST(results.at(0).state == Status::Succeeded);
        BOOST_TEST(results.at(0).mapped_address == Endpoint(boost::asio::ip::make_address("2001:db8::1"), 50000));
        BOOST_TEST(results.at(0).rtt.has_value());
        BOOST_TEST(results.at(1).state == Status::ErrorResponse);
        BOOST_TEST(results.at(1).error_code == StunErrorCode::Unauthenticated);
        BOOST_TEST(!stun.cancel(a));

        const auto c = stun.request_binding(server, collect).value();
        BOOST_TEST(transactions.handle_packet(response(server, c, StunMessageType::BindingSuccessResponse,
                                               {{AttributeType::XorMappedAddress, 0, {0, 1}}})));
        BOOST_TEST(results.back().state == Status::InvalidResponse);
        const auto d = stun.request_binding(server, collect).value();
        BOOST_TEST(stun.cancel(d));
        BOOST_TEST(!stun.cancel(d));
        BOOST_TEST(results.back().state == Status::Cancelled);
        BOOST_TEST_EQ(results.size(), 4u);
        done.set_value();
    });
    done.get_future().get();
}

void test_shared_transactions()
{
    std::promise<void> done;
    RtcContext context;
    UdpPort port(context.network());
    const auto server = bind_loopback(port);
    context.network().post_task([&] {
        StunTransactionManager transactions(port);
        Stun stun(transactions);
        std::vector<StunTransaction::Result> results;
        auto collect = [&](StunTransaction::Result result) { results.push_back(std::move(result)); };
        std::optional<Stun::Result> binding;
        const auto a = stun.request_binding(server, [&](Stun::Result result) { binding = result; }).value();
        StunPacket allocate(StunMessageType::AllocateRequest, {
            {AttributeType::RequestedTransport, 0, {17, 0, 0, 0}}
        });
        const auto b = transactions.request(server, allocate, collect).value();
        BOOST_TEST(!transactions.request(server, allocate, collect));
        BOOST_TEST(!transactions.request(server, StunPacket(StunMessageType::BindingIndication, {}), collect));
        BOOST_TEST(!transactions.request(server, StunPacket(StunMessageType::AllocateErrorResponse, {}), collect));

        // 即使来源和事务 ID 都正确，也不能用其他方法的响应完成请求。
        BOOST_TEST(!transactions.handle_packet(response(server, a, StunMessageType::AllocateSuccessResponse, {})));
        BOOST_TEST(!transactions.handle_packet(response(server, b, StunMessageType::BindingErrorResponse, {})));
        BOOST_TEST(!binding && results.empty());

        // 通用事务层保留原始响应和方法特有的属性，映射地址由 Binding 层检查。
        const auto reply = response(server, b, StunMessageType::AllocateSuccessResponse, {
            {AttributeType::Lifetime, 0, {0, 0, 2, 88}}
        });
        BOOST_TEST(transactions.handle_packet(reply));
        BOOST_TEST(!transactions.handle_packet(reply));
        BOOST_TEST_EQ(results.size(), 1u);
        BOOST_TEST(results.at(0).state == Status::Succeeded);
        BOOST_TEST(results.at(0).response.raw_data == reply.data);
        BOOST_TEST(results.at(0).response.attributes.at(0).type == AttributeType::Lifetime);
        BOOST_TEST(!binding);
        BOOST_TEST(transactions.handle_packet(response(server, a, StunMessageType::BindingSuccessResponse, {})));
        BOOST_TEST(binding && binding->state == Status::InvalidResponse && !binding->rtt);

        allocate.GenerateTransactionId();
        const auto c = transactions.request(server, allocate, collect).value();
        BOOST_TEST(transactions.handle_packet(response(server, c, StunMessageType::AllocateErrorResponse, {
            {AttributeType::ErrorCode, 0, {0, 0, 4, 38}},
            {AttributeType::Nonce, 0, {'n'}}
        })));
        BOOST_TEST_EQ(results.size(), 2u);
        BOOST_TEST(results.at(1).state == Status::ErrorResponse);
        BOOST_TEST(results.at(1).error_code == StunErrorCode::StaleNonce);
        BOOST_TEST(results.at(1).response.attributes.at(1).type == AttributeType::Nonce);
        done.set_value();
    });
    done.get_future().get();
}

void test_independent_timers()
{
    std::promise<StunTransaction::Result> done;
    RtcContext context;
    UdpPort port(context.network());
    const auto server = bind_loopback(port);
    StunTransactionManager transactions(port);
    context.network().post_task([&] {
        const StunPacket first(StunMessageType::BindingRequest, {});
        const StunPacket second(StunMessageType::AllocateRequest, {});
        bool cancelled = false;
        const auto id = transactions.request(server, first, [&](StunTransaction::Result result) {
            cancelled = result.state == Status::Cancelled;
        }, {TimeDelta::Millis(5), 2, 1}).value();
        BOOST_TEST(transactions.request(server, second, [&](StunTransaction::Result result) {
            done.set_value(std::move(result));
        }, {TimeDelta::Millis(15), 1, 1}).has_value());
        BOOST_TEST(transactions.cancel(id));
        BOOST_TEST(cancelled);
    });
    const auto result = done.get_future().get();
    BOOST_TEST(result.state == Status::TimedOut);
    BOOST_TEST_EQ(result.send_count, 1);
}

void test_timeout_and_destroy()
{
    std::promise<void> done;
    RtcContext context;
    UdpPort port(context.network());
    const auto server = bind_loopback(port);
    const Stun::RetryPolicy policy{TimeDelta::Millis(5), 3, 6};
    StunTransactionManager transactions(port);
    auto stun = std::make_unique<Stun>(transactions, policy);
    context.network().post_task([&] {
        const auto start = TaskQueue::now();
        BOOST_TEST(stun->request_binding(server, [&, start](Stun::Result result) {
            // 发送三次，依次等待 5、10、30 毫秒，最后一次按初始间隔的六倍等待。
            BOOST_TEST(TaskQueue::now() - start >= TimeDelta::Millis(45));
            BOOST_TEST(result.state == Status::TimedOut);
            BOOST_TEST_EQ(result.send_count, 3);
            BOOST_TEST(!result.error_code && !result.rtt);
            BOOST_TEST(stun->request_binding(server, [](Stun::Result) { BOOST_ERROR("销毁后仍回调"); }).has_value());
            stun.reset();
            context.network().post_delayed_task([&] { done.set_value(); }, TimeDelta::Millis(50));
        }).has_value());
    });
    done.get_future().get();
}

void test_send_error()
{
    std::promise<Stun::Result> done;
    RtcContext context;
    UdpPort port(context.network());
    const auto local = bind_loopback(port);
    StunTransactionManager transactions(port);
    Stun stun(transactions);
    context.network().post_task([&] {
        // 已绑定 IPv4 的套接字不能直接向 IPv6 端点发送数据。
        Endpoint remote(boost::asio::ip::address_v6::loopback(), local.port());
        BOOST_TEST(stun.request_binding(remote, [&](Stun::Result result) {
            done.set_value(std::move(result));
        }).has_value());
    });
    const auto result = done.get_future().get();
    BOOST_TEST(result.state == Status::TransportError);
    BOOST_TEST(result.transport_error && !result.error_code && !result.rtt);
    BOOST_TEST_EQ(result.send_count, 1);
}

void test_port_close()
{
    std::promise<Stun::Result> done;
    RtcContext context;
    UdpPort port(context.network());
    const auto server = bind_loopback(port);
    StunTransactionManager transactions(port);
    Stun stun(transactions, {TimeDelta::Millis(5), 2, 1});
    context.network().post_task([&] {
        auto complete = [&](Stun::Result result) { done.set_value(std::move(result)); };
        BOOST_TEST(stun.request_binding(server, complete).has_value());
        port.close();
        BOOST_TEST(!stun.request_binding(server, complete));
    });
    const auto result = done.get_future().get();
    BOOST_TEST(result.state == Status::Cancelled);
    BOOST_TEST_EQ(result.send_count, 1);
}

}  // 匿名命名空间

int main()
{
    test_retransmission();
    test_concurrent_queries();
    test_shared_transactions();
    test_independent_timers();
    test_timeout_and_destroy();
    test_send_error();
    test_port_close();
    return boost::report_errors();
}
