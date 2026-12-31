#include "candidate/candidate.h"
#include "rtc_context.h"
#include "stun/stun.h"
#include "turn/turn.h"
#include <algorithm>
#include <future>
#include <memory>
#include <utility>
#include <vector>
#include <boost/core/lightweight_test.hpp>

namespace {

using Endpoint = UdpPort::Endpoint;
using ErrorCode = UdpPort::ErrorCode;

Endpoint bind_port(UdpPort& port, const Endpoint& local, UdpPort::ReceiveCallback on_receive = {})
{
    std::promise<Endpoint> bound;
    BOOST_TEST(port.bind(local, [&](ErrorCode ec, Endpoint address) {
        BOOST_TEST(!ec);
        BOOST_TEST(port.network().is_current());
        BOOST_TEST(port.local_address() == address);
        bound.set_value(address);
    }, std::move(on_receive)));
    const auto address = bound.get_future().get();
    BOOST_TEST(address.port() != 0);
    return address;
}

void test_gather_host_candidates()
{
    RtcContext context;
    auto& network = context.network();
    UdpPort port(network);
    const auto local = bind_port(port, {boost::asio::ip::address_v4::any(), 0});
    StunTransactionManager transactions(port);
    Stun stun(transactions);
    Turn turn(transactions);
    CandidateGatherer gatherer(port, stun, turn);

    GatherConfig config;
    config.local_ufrag = "a123";
    config.local_pwd = "secret";

    struct Result {
        bool on_network = true;
        bool valid = true;
        int completes = 0;
        std::vector<Candidate> candidates;
    };
    Result result;
    std::promise<void> done;
    BOOST_TEST(gatherer.GatherCandidates(config,
        [&](const Candidate& candidate) {
            result.on_network = result.on_network && network.is_current();
            result.valid = result.valid &&
                           candidate.type() == IceCandidateType::Host &&
                           candidate.protocol() == "UDP" &&
                           candidate.component() == 1 &&
                           candidate.port() == local.port() &&
                           candidate.ip() != "0.0.0.0" &&
                           !candidate.foundation().empty() &&
                           candidate.priority() >= 1;
            result.candidates.push_back(candidate);
        },
        [&] {
            result.on_network = result.on_network && network.is_current();
            ++result.completes;
            done.set_value();
        }));
    // 每个 gatherer 只收集一轮
    BOOST_TEST(!gatherer.GatherCandidates(config, {}, [] {}));

    done.get_future().get();
    BOOST_TEST(result.on_network);
    BOOST_TEST(result.valid);
    BOOST_TEST(result.completes == 1);

    // 同一数据流内候选优先级应互不相同
    std::vector<uint32_t> priorities;
    for (const auto& candidate : result.candidates) {
        priorities.push_back(candidate.priority());
    }
    std::sort(priorities.begin(), priorities.end());
    BOOST_TEST(std::adjacent_find(priorities.begin(), priorities.end()) == priorities.end());

    // 收集结束后，空报文不能命中任何事务。
    std::promise<bool> handled;
    network.post_task([&] {
        handled.set_value(transactions.handle_packet({local, TaskQueue::now(), {}}));
    });
    BOOST_TEST(!handled.get_future().get());
}

void test_stun_wildcard(bool ipv6)
{
    using namespace boost::asio::ip;
    const address any = ipv6 ? address(address_v6::any()) : address(address_v4::any());
    const address loopback = ipv6 ? address(address_v6::loopback()) : address(address_v4::loopback());
    std::promise<void> done;
    std::vector<Candidate> candidates;
    RtcContext context;
    UdpPort port(context.network());
    UdpPort server(context.network());
    StunTransactionManager transactions(port);
    Stun stun(transactions);
    Turn turn(transactions);
    CandidateGatherer gatherer(port, stun, turn);
    const auto local = bind_port(port, {any, 0}, [&](ErrorCode ec, UdpPort::Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(transactions.handle_packet(packet));
    });
    const auto remote = bind_port(server, {loopback, 0}, [&](ErrorCode ec, UdpPort::Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(packet.remote == Endpoint(loopback, local.port()));
        StunPacket response;
        BOOST_TEST(response.parse(packet.data.data(), packet.data.size()));
        BOOST_TEST(response.type == StunMessageType::BindingRequest);
        response.type = StunMessageType::BindingSuccessResponse;
        UdpPort::Buffer value{0, 1, 0xe2, 0x42, 0xea, 0x12, 0xd5, 0x4b};
        if (ipv6) {
            // 使用事务 ID 编码 IPv6 映射地址 2001:db8::1。
            value = {0, 2, 0xe2, 0x42, 0x01, 0x13, 0xa9, 0xfa};
            value.insert(value.end(), response.transaction_id, response.transaction_id + 12);
            value.back() ^= 1;
        }
        response.attributes = {{AttributeType::XorMappedAddress, 0, std::move(value)}};
        BOOST_TEST(server.send_to(packet.remote, response.serialize()));
    });
    GatherConfig config;
    config.stun_servers.push_back({loopback.to_string(), remote.port()});
    BOOST_TEST(gatherer.GatherCandidates(std::move(config),
        [&](const Candidate& candidate) { candidates.push_back(candidate); },
        [&] { done.set_value(); }));
    done.get_future().get();
    int mappings = 0;
    for (const auto& candidate : candidates) {
        const auto ip = make_address(candidate.ip());
        BOOST_TEST(!ip.is_unspecified() && ip.is_v6() == ipv6);
        if (candidate.type() == IceCandidateType::Host) {
            BOOST_TEST_EQ(candidate.port(), local.port());
        } else {
            ++mappings;
            BOOST_TEST(candidate.type() == IceCandidateType::ServerReflexive);
            BOOST_TEST_EQ(candidate.ip(), ipv6 ? "2001:db8::1" : "203.0.113.9");
            BOOST_TEST_EQ(candidate.port(), 50000);
            BOOST_TEST_EQ(candidate.related_ip(), loopback.to_string());
            BOOST_TEST_EQ(candidate.related_port(), local.port());
        }
    }
    BOOST_TEST_EQ(mappings, 1);
}

void test_foundations_and_partial_failure()
{
    const auto loopback = boost::asio::ip::address_v4::loopback();
    std::promise<void> done;
    std::vector<Candidate> candidates;
    std::vector<CandidateGatherer::Error> errors;
    RtcContext context;
    UdpPort port(context.network());
    UdpPort first(context.network()), second(context.network()), failed(context.network());
    StunTransactionManager transactions(port);
    Stun stun(transactions);
    Turn turn(transactions);
    CandidateGatherer gatherer(port, stun, turn);
    const auto local = bind_port(port, {loopback, 0}, [&](ErrorCode ec, UdpPort::Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(transactions.handle_packet(packet));
    });
    auto bind_server = [&](UdpPort& server, uint8_t port_byte) {
        return bind_port(server, {loopback, 0}, [&, port_byte](ErrorCode ec, UdpPort::Packet packet) {
            BOOST_TEST(!ec);
            BOOST_TEST(packet.remote == local);
            StunPacket response;
            BOOST_TEST(response.parse(packet.data.data(), packet.data.size()));
            if (port_byte) {
                response.type = StunMessageType::BindingSuccessResponse;
                response.attributes = {{AttributeType::XorMappedAddress, 0,
                                        {0, 1, 0xe2, port_byte, 0xea, 0x12, 0xd5, 0x4b}}};
            } else {
                response.type = StunMessageType::BindingErrorResponse;
                response.attributes = {{AttributeType::ErrorCode, 0, {0, 0, 4, 0}}};
            }
            BOOST_TEST(server.send_to(packet.remote, response.serialize()));
        });
    };
    const auto a = bind_server(first, 0x42);
    const auto b = bind_server(second, 0x43);
    const auto c = bind_server(failed, 0);
    GatherConfig config;
    config.stun_servers = {{"localhost", a.port()}, {"127.0.0.1", b.port()}, {"localhost", c.port()}};
    BOOST_TEST(gatherer.GatherCandidates(std::move(config),
        [&](const Candidate& candidate) { candidates.push_back(candidate); },
        [&] { done.set_value(); },
        [&](const CandidateGatherer::Error& error) { errors.push_back(error); }));
    done.get_future().get();
    BOOST_TEST_EQ(errors.size(), 1u);
    BOOST_TEST(errors.at(0).code == IceGatheringErrorCode::ErrorResponse);
    BOOST_TEST(errors.at(0).stun_error == StunErrorCode::BadRequest);
    BOOST_TEST_EQ(errors.at(0).url, "stun:localhost:" + std::to_string(c.port()));
    BOOST_TEST_EQ(candidates.size(), 3u);
    // 同一服务器 IP 的不同端口可以产生两条同组候选，不能按分组去重。
    const auto& x = candidates.at(1);
    const auto& y = candidates.at(2);
    BOOST_TEST(x.type() == IceCandidateType::ServerReflexive && x.type() == y.type());
    BOOST_TEST(x.port() != y.port() && x.priority() != y.priority());
    BOOST_TEST_EQ(x.foundation(), y.foundation());
    BOOST_TEST(x.foundation() != candidates.at(0).foundation());
}

void test_reuse_candidate_port()
{
    std::promise<bool> received;
    std::promise<bool> sent;
    RtcContext context;
    UdpPort port(context.network());
    BOOST_TEST(port.local_address().port() == 0);
    const auto local = bind_port(port, {boost::asio::ip::address_v4::loopback(), 0},
        [&](ErrorCode ec, UdpPort::Packet packet) {
            received.set_value(!ec && context.network().is_current() &&
                               packet.remote == port.local_address() &&
                               packet.data == UdpPort::Buffer{42});
        });

    std::vector<Candidate> candidates;
    {
        std::promise<void> done;
        StunTransactionManager transactions(port);
        Stun stun(transactions);
        Turn turn(transactions);
        CandidateGatherer gatherer(port, stun, turn);
        BOOST_TEST(gatherer.GatherCandidates({},
            [&](const Candidate& candidate) { candidates.push_back(candidate); },
            [&] { done.set_value(); }));
        done.get_future().get();
    }
    BOOST_TEST_EQ(candidates.size(), 1u);
    if (candidates.empty()) {
        return;
    }
    const auto& host = candidates.front();
    BOOST_TEST(host.ip() == local.address().to_string());
    BOOST_TEST(host.port() == local.port());

    // 收集器销毁后，原端口仍能向自己发布的候选地址收发数据。
    const Endpoint target(boost::asio::ip::make_address(host.ip()), host.port());
    BOOST_TEST(port.send_to(target, {42}, [&](ErrorCode ec, std::size_t size) {
        sent.set_value(!ec && context.network().is_current() && size == 1);
    }));
    BOOST_TEST(sent.get_future().get());
    BOOST_TEST(received.get_future().get());
    port.close();
    BOOST_TEST(port.local_address().port() == 0);
    BOOST_TEST(!port.send_to(target, {42}));
}

void test_failed_bind()
{
    RtcContext context;
    UdpPort first(context.network());
    UdpPort second(context.network());
    const auto local = bind_port(first, {boost::asio::ip::address_v4::loopback(), 0});

    // 绑定失败不能记录其他端口的地址，释放后可以重试。
    std::promise<ErrorCode> failed;
    BOOST_TEST(second.bind(local, [&](ErrorCode ec, Endpoint) { failed.set_value(ec); }));
    BOOST_TEST(failed.get_future().get() == boost::asio::error::address_in_use);
    BOOST_TEST(second.local_address().port() == 0);
    first.close();
    BOOST_TEST(bind_port(second, local) == local);
}

void test_gather_without_bound_port()
{
    std::promise<void> done;
    std::vector<IceGatheringErrorCode> errors;
    RtcContext context;
    UdpPort port(context.network());
    StunTransactionManager transactions(port);
    Stun stun(transactions);
    Turn turn(transactions);
    CandidateGatherer gatherer(port, stun, turn);
    BOOST_TEST(gatherer.GatherCandidates({},
        [](const Candidate&) { BOOST_ERROR("未绑定的端口不应产生候选"); },
        [&] { done.set_value(); },
        [&](const CandidateGatherer::Error& error) {
            BOOST_TEST(context.network().is_current());
            BOOST_TEST(error.url.empty() && !error.stun_error);
            errors.push_back(error.code);
        }));
    done.get_future().get();
    BOOST_TEST_EQ(errors.size(), 2u);
    BOOST_TEST(errors.at(0) == IceGatheringErrorCode::BindFailed);
    BOOST_TEST(errors.at(1) == IceGatheringErrorCode::NoCandidates);
}

void test_destroy_cancels_callbacks()
{
    bool called = false;
    std::promise<void> done;
    RtcContext context;
    auto& network = context.network();
    UdpPort port(network);
    bind_port(port, {boost::asio::ip::address_v4::loopback(), 0});
    network.post_task([&] {
        // 在队列取出收集任务前销毁 gatherer。
        {
            StunTransactionManager transactions(port);
            Stun stun(transactions);
            Turn turn(transactions);
            CandidateGatherer gatherer(port, stun, turn);
            BOOST_TEST(gatherer.GatherCandidates({}, [&](const Candidate&) { called = true; },
                                                 [&] { called = true; }));
        }
        network.post_task([&] { done.set_value(); });
    });
    done.get_future().get();
    BOOST_TEST(!called);
}

void test_destroy_in_candidate_callback()
{
    bool completed = false;
    std::promise<void> done;
    RtcContext context;
    auto& network = context.network();
    UdpPort port(network);
    bind_port(port, {boost::asio::ip::address_v4::loopback(), 0});
    StunTransactionManager transactions(port);
    Stun stun(transactions);
    Turn turn(transactions);
    auto gatherer = std::make_unique<CandidateGatherer>(port, stun, turn);
    network.post_task([&] {
        // 在候选回调中销毁收集器，当前任务不应再触发完成回调。
        BOOST_TEST(gatherer->GatherCandidates({},
            [&](const Candidate&) { gatherer.reset(); },
            [&] { completed = true; }));
        network.post_task([&] { done.set_value(); });
    });
    done.get_future().get();
    BOOST_TEST(!gatherer);
    BOOST_TEST(!completed);
}

}  // 匿名命名空间

int main()
{
    test_gather_host_candidates();
    test_stun_wildcard(false);
    test_stun_wildcard(true);
    test_foundations_and_partial_failure();
    test_reuse_candidate_port();
    test_failed_bind();
    test_gather_without_bound_port();
    test_destroy_cancels_callbacks();
    test_destroy_in_candidate_callback();
    return boost::report_errors();
}
