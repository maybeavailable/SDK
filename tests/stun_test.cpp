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

        // 第二笔查询先返回，映射地址为 IPv4 203.0.113.9:50000，携带指纹。
        const auto mapped = StunPacket::encode_xor_address(
            AttributeType::XorMappedAddress, Endpoint(boost::asio::ip::make_address("203.0.113.9"), 50000)).value();
        StunPacket reply_packet;
        reply_packet.type = StunMessageType::BindingSuccessResponse;
        std::copy(b.begin(), b.end(), reply_packet.transaction_id);
        reply_packet.attributes = {mapped};
        BOOST_TEST(reply_packet.add_fingerprint());
        Packet reply{server, TaskQueue::now(), reply_packet.serialize()};
        // 错误指纹不应终止事务，之后仍能接收同一事务的合法响应。
        reply.data.back() ^= 1;
        BOOST_TEST(!transactions.handle_packet(reply));
        reply.data.back() ^= 1;
        BOOST_TEST(transactions.handle_packet(reply));
        BOOST_TEST(transactions.handle_packet(error));
        BOOST_TEST_EQ(results.size(), 2u);
        BOOST_TEST(results.at(0).state == Status::Succeeded);
        BOOST_TEST(results.at(0).mapped_address == Endpoint(boost::asio::ip::make_address("203.0.113.9"), 50000));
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

void test_short_term_ice_binding_and_errors()
{
    RtcContext context;
    UdpPort client_port(context.network());
    UdpPort peer_port(context.network());
    StunTransactionManager client_tx(client_port);
    StunTransactionManager peer_tx(peer_port);
    Stun client(client_tx, {TimeDelta::Millis(20), 2, 1});
    Stun peer(peer_tx, {TimeDelta::Millis(20), 2, 1});
    peer.set_local_credentials("peerUfrag", "peerSecretPassword1234");

    bool reject_role = false;
    Stun::IncomingBindingRequest received_req;
    int req_count = 0;
    peer.set_on_binding_request([&](const Stun::IncomingBindingRequest& req) {
        ++req_count;
        received_req = req;
        if (reject_role) {
            return Stun::BindingResponseDecision{false, StunErrorCode::RoleConflict, "role conflict"};
        }
        return Stun::BindingResponseDecision{true};
    });

    int indication_count = 0;
    std::promise<Endpoint> indication_from;
    peer.set_on_binding_indication([&](const Endpoint& remote, Timestamp) {
        ++indication_count;
        indication_from.set_value(remote);
    });

    const auto client_addr = bind_loopback(client_port, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(client_tx.handle_packet(packet));
    });
    const auto peer_addr = bind_loopback(peer_port, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(peer.handle_packet(packet));
    });

    // 1. 合法短期凭据 ICE Binding 请求与提名成功
    {
        std::promise<Stun::Result> done;
        context.network().post_task([&] {
            Stun::BindingRequestOptions opts;
            opts.username = "peerUfrag:localUfrag";
            opts.password = "peerSecretPassword1234";
            opts.priority = 1862270975u;
            opts.role = Stun::IceRole::Controlling;
            opts.tie_breaker = 0x1122334455667788ULL;
            opts.use_candidate = true;
            opts.use_fingerprint = true;
            BOOST_TEST(client.request_binding(peer_addr, opts, [&](Stun::Result res) {
                done.set_value(std::move(res));
            }).has_value());
        });
        const auto res = done.get_future().get();
        BOOST_TEST(res.state == Status::Succeeded);
        BOOST_TEST(res.mapped_address == client_addr);
        BOOST_TEST_EQ(req_count, 1);
        BOOST_TEST(received_req.authenticated);
        BOOST_TEST(received_req.remote == client_addr);
        BOOST_TEST_EQ(received_req.remote_ufrag, "localUfrag");
        BOOST_TEST(received_req.priority && *received_req.priority == 1862270975u);
        BOOST_TEST(received_req.role && *received_req.role == Stun::IceRole::Controlling);
        BOOST_TEST_EQ(received_req.tie_breaker, 0x1122334455667788ULL);
        BOOST_TEST(received_req.use_candidate);
    }

    // 2. 上层返回 487 Role Conflict（带完整性保护）
    {
        reject_role = true;
        std::promise<Stun::Result> done;
        context.network().post_task([&] {
            Stun::BindingRequestOptions opts;
            opts.username = "peerUfrag:localUfrag";
            opts.password = "peerSecretPassword1234";
            opts.use_fingerprint = true;
            BOOST_TEST(client.request_binding(peer_addr, opts, [&](Stun::Result res) {
                done.set_value(std::move(res));
            }).has_value());
        });
        const auto res = done.get_future().get();
        BOOST_TEST(res.state == Status::ErrorResponse);
        BOOST_TEST(res.error_code == StunErrorCode::RoleConflict);
        BOOST_TEST_EQ(res.error_reason, "role conflict");
        reject_role = false;
    }

    // 3. 错误密码触发 401 Unauthenticated
    {
        std::promise<Stun::Result> done;
        context.network().post_task([&] {
            Stun::BindingRequestOptions opts;
            opts.username = "peerUfrag:localUfrag";
            opts.password = "wrong-password";
            opts.use_fingerprint = true;
            BOOST_TEST(client.request_binding(peer_addr, opts, [&](Stun::Result res) {
                done.set_value(std::move(res));
            }).has_value());
        });
        const auto res = done.get_future().get();
        BOOST_TEST(res.state == Status::ErrorResponse);
        BOOST_TEST(res.error_code == StunErrorCode::Unauthenticated);
    }

    // 4. 匿名请求发往启用短期凭据的对端触发 400 Bad Request
    {
        std::promise<Stun::Result> done;
        context.network().post_task([&] {
            BOOST_TEST(client.request_binding(peer_addr, [&](Stun::Result res) {
                done.set_value(std::move(res));
            }).has_value());
        });
        const auto res = done.get_future().get();
        BOOST_TEST(res.state == Status::ErrorResponse);
        BOOST_TEST(res.error_code == StunErrorCode::BadRequest);
    }

    // 5. 未知必选属性触发带 UNKNOWN-ATTRIBUTES 的 420 Unknown Attribute
    {
        std::promise<StunTransaction::Result> done;
        context.network().post_task([&] {
            const std::vector<uint8_t> key = {'p','e','e','r','S','e','c','r','e','t','P','a','s','s','w','o','r','d','1','2','3','4'};
            StunPacket bad_req(StunMessageType::BindingRequest, {
                StunPacket::encode_string(AttributeType::Username, "peerUfrag:localUfrag"),
                {static_cast<AttributeType>(0x0033), 0, {1, 2, 3, 4}}
            });
            BOOST_TEST(bad_req.add_integrity(key));
            BOOST_TEST(bad_req.add_fingerprint());
            BOOST_TEST(client_tx.request(peer_addr, bad_req, [&](StunTransaction::Result res) {
                done.set_value(std::move(res));
            }).has_value());
        });
        const auto res = done.get_future().get();
        BOOST_TEST(res.state == Status::ErrorResponse);
        BOOST_TEST(res.error_code == StunErrorCode::UnknownAttribute);
        const auto* unknown_attr = res.response.find_attribute(AttributeType::UnknownAttributes);
        BOOST_TEST(unknown_attr != nullptr);
        if (unknown_attr) {
            const auto list = StunPacket::decode_unknown_attributes(*unknown_attr);
            BOOST_TEST(list && list->size() == 1u && list->at(0) == static_cast<AttributeType>(0x0033));
        }
    }

    // 6. Binding Indication 单向保活
    context.network().post_task([&] {
        BOOST_TEST(client.send_binding_indication(peer_addr, true));
    });
    BOOST_TEST(indication_from.get_future().get() == client_addr);
    BOOST_TEST_EQ(indication_count, 1);
}

void test_custom_sender_relayed_binding()
{
    // 模拟经 TURN 中继收发内层 STUN Binding 检查，不直接经 UdpPort 发送到对端。
    RtcContext context;
    UdpPort port(context.network());
    bind_loopback(port);
    StunTransactionManager client_tx(port);
    StunTransactionManager peer_tx(port);
    Stun client(client_tx, {TimeDelta::Millis(20), 2, 1});
    Stun peer(peer_tx, {TimeDelta::Millis(20), 2, 1});
    peer.set_local_credentials("remoteU", "remotePassword1234567890");

    const Endpoint fake_relayed_a(boost::asio::ip::make_address("198.51.100.20"), 61000);
    const Endpoint fake_peer_b(boost::asio::ip::make_address("198.51.100.8"), 60000);
    int relayed_sends = 0;

    std::promise<Stun::Result> done;
    context.network().post_task([&] {
        Stun::BindingRequestOptions opts;
        opts.username = "remoteU:localU";
        opts.password = "remotePassword1234567890";
        opts.use_fingerprint = true;
        opts.sender = [&](const Endpoint& target, UdpPort::Buffer data, UdpPort::SendCallback on_send) {
            BOOST_TEST(target == fake_peer_b);
            ++relayed_sends;
            context.network().post_task([&, data = std::move(data), on_send = std::move(on_send)]() mutable {
                if (on_send) {
                    on_send({}, data.size());
                }
                // 对端收到中继转发来的包，其看到的来源是 A 的中继地址。
                auto reply_sender = [&](const Endpoint& to, UdpPort::Buffer reply_data, UdpPort::SendCallback) {
                    BOOST_TEST(to == fake_relayed_a);
                    // 模拟 TURN Data Indication 解封装后将对端地址与内层回包交回事务表。
                    BOOST_TEST(client_tx.handle_packet({fake_peer_b, TaskQueue::now(), std::move(reply_data)}));
                    return true;
                };
                BOOST_TEST(peer.handle_packet({fake_relayed_a, TaskQueue::now(), std::move(data)}, reply_sender));
            });
            return true;
        };
        BOOST_TEST(client.request_binding(fake_peer_b, opts, [&](Stun::Result res) {
            done.set_value(std::move(res));
        }).has_value());
    });

    const auto res = done.get_future().get();
    BOOST_TEST(res.state == Status::Succeeded);
    BOOST_TEST(res.server == fake_peer_b);
    BOOST_TEST(res.mapped_address == fake_relayed_a);
    BOOST_TEST_EQ(relayed_sends, 1);
}

void test_tampered_short_term_response_rejected()
{
    RtcContext context;
    UdpPort client_port(context.network());
    UdpPort fake_peer(context.network());
    StunTransactionManager client_tx(client_port);
    Stun client(client_tx, {TimeDelta::Millis(15), 2, 1});
    int ignored_count = 0;

    bind_loopback(client_port, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        if (!client_tx.handle_packet(packet)) {
            ++ignored_count;
        }
    });
    const auto peer_addr = bind_loopback(fake_peer, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        StunPacket req;
        BOOST_TEST(req.parse(packet.data.data(), packet.data.size()));
        StunPacket reply;
        reply.type = StunMessageType::BindingSuccessResponse;
        std::copy_n(req.GetTransactionId(), 12, reply.transaction_id);
        reply.attributes.push_back(
            StunPacket::encode_xor_address(AttributeType::XorMappedAddress, packet.remote).value());
        // 使用错误密钥签名的成功响应应被丢弃，最终报 InvalidResponse。
        const std::vector<uint8_t> wrong_key{'w', 'r', 'o', 'n', 'g'};
        BOOST_TEST(reply.add_integrity(wrong_key));
        BOOST_TEST(reply.add_fingerprint());
        BOOST_TEST(fake_peer.send_to(packet.remote, reply.serialize()));
    });

    std::promise<Stun::Result> done;
    context.network().post_task([&] {
        Stun::BindingRequestOptions opts;
        opts.username = "remoteU:localU";
        opts.password = "realPassword123456789012";
        opts.use_fingerprint = true;
        BOOST_TEST(client.request_binding(peer_addr, opts, [&](Stun::Result res) {
            done.set_value(std::move(res));
        }).has_value());
    });
    const auto res = done.get_future().get();
    BOOST_TEST(res.state == Status::InvalidResponse);
    BOOST_TEST(ignored_count >= 1);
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
    test_short_term_ice_binding_and_errors();
    test_custom_sender_relayed_binding();
    test_tampered_short_term_response_rejected();
    return boost::report_errors();
}
