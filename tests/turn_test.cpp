#include "ice/iceagent.h"
#include "rtc_context.h"
#include "stun/stun.h"
#include "turn/channeldata.h"
#include "turn/turn.h"
#include <algorithm>
#include <future>
#include <utility>
#include <boost/core/lightweight_test.hpp>

namespace {

using Endpoint = UdpPort::Endpoint;
using Buffer = UdpPort::Buffer;
using Packet = UdpPort::Packet;
using ErrorCode = UdpPort::ErrorCode;

Endpoint bind_loopback(UdpPort& port, UdpPort::ReceiveCallback receive)
{
    std::promise<Endpoint> bound;
    BOOST_TEST(port.bind({boost::asio::ip::address_v4::loopback(), 0},
        [&](ErrorCode ec, Endpoint local) {
            BOOST_TEST(!ec);
            bound.set_value(local);
        }, std::move(receive)));
    return bound.get_future().get();
}

// 两种密钥均使用相同的测试凭据和认证域，独立于客户端实现预先计算。
const Buffer md5_key{0xcb, 0x6a, 0x78, 0x4c, 0x7d, 0x3d, 0x4c, 0x3f,
                     0x0e, 0x96, 0x6d, 0x62, 0x36, 0x84, 0x90, 0xfb};
const Buffer sha256_key{0x56, 0x38, 0x44, 0x1a, 0xdb, 0x95, 0xc8, 0x53, 0xba, 0x3e, 0x85, 0xfc, 0x7d, 0x69, 0xeb, 0xa9,
                        0x2c, 0x5d, 0xff, 0x4b, 0xa8, 0xa2, 0x0c, 0x67, 0x11, 0xff, 0x03, 0x13, 0x92, 0xe2, 0x9d, 0xb8};

const std::vector<Attributes> allocation{
    {AttributeType::XorRelayedAddress, 0, {0, 1, 0xcf, 0x5a, 0xe7, 0x21, 0xc0, 0x56}},
    {AttributeType::Lifetime, 0, {0, 0, 2, 88}},
    {AttributeType::XorMappedAddress, 0, {0, 1, 0xe2, 0x42, 0xea, 0x12, 0xd5, 0x4b}}
};

StunPacket reply(const Packet& packet, bool sha256, int round)
{
    StunPacket request;
    BOOST_TEST(request.parse(packet.data.data(), packet.data.size()));
    BOOST_TEST(request.type == StunMessageType::AllocateRequest);
    BOOST_TEST(request.attributes.at(0).type == AttributeType::RequestedTransport);
    BOOST_TEST(request.attributes.at(0).value == Buffer({17, 0, 0, 0}));
    const auto& key = sha256 ? sha256_key : md5_key;
    const auto integrity = sha256 ? AttributeType::MessageIntegritySha256 : AttributeType::MessageIntegrity;
    if (round == 1) {
        BOOST_TEST_EQ(request.attributes.size(), 1u);
    } else {
        BOOST_TEST(request.verify_integrity(key, integrity));
        const auto* username = request.find_attribute(AttributeType::Username);
        const auto* nonce = request.find_attribute(AttributeType::Nonce);
        BOOST_TEST(username && username->value == Buffer({'c', 'l', 'i', 'e', 'n', 't'}));
        BOOST_TEST(nonce && nonce->value == Buffer({static_cast<uint8_t>(round - 1)}));
        if (sha256) {
            const auto* algorithm = request.find_attribute(AttributeType::PasswordAlgorithm);
            BOOST_TEST(algorithm && algorithm->value == Buffer({0, 2, 0, 0}));
        }
    }

    StunPacket response;
    std::copy_n(request.transaction_id, 12, response.transaction_id);
    if (round <= 2) {
        // 首次返回 401，第二次返回 438，要求客户端换用新的随机值。
        response.type = StunMessageType::AllocateErrorResponse;
        response.attributes = {
            {AttributeType::ErrorCode, 0, {0, 0, 4, static_cast<uint8_t>(round == 1 ? 1 : 38)}},
            {AttributeType::Realm, 0, {'l','o','c','a','l','.','t','e','s','t'}},
            {AttributeType::Nonce, 0, {static_cast<uint8_t>(round)}}
        };
        if (sha256) {
            response.attributes.push_back({AttributeType::PasswordAlgorithms, 0, {0, 2, 0, 0, 0, 1, 0, 0}});
        }
    } else {
        response.type = StunMessageType::AllocateSuccessResponse;
        response.attributes = allocation;
        BOOST_TEST(response.add_integrity(key, integrity));
    }
    return response;
}

void test_gather_turn(bool sha256)
{
    std::promise<void> done;
    std::vector<Candidate> candidates;
    int round = 0;
    int bindings = 0;
    int ignored = 0;
    Buffer previous_id;
    RtcContext context;
    UdpPort port(context.network());
    UdpPort server(context.network());
    StunTransactionManager transactions(port);
    Stun stun(transactions);
    Turn turn(transactions);
    CandidateGatherer gatherer(port, stun, turn);
    auto local = bind_loopback(port, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        if (!transactions.handle_packet(packet)) {
            ++ignored;
        }
    });
    auto remote = bind_loopback(server, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(packet.remote == local);
        StunPacket request;
        BOOST_TEST(request.parse(packet.data.data(), packet.data.size()));
        if (request.type == StunMessageType::BindingRequest) {
            ++bindings;
            request.type = StunMessageType::BindingSuccessResponse;
            request.attributes = {allocation.back()};
            BOOST_TEST(server.send_to(packet.remote, request.serialize()));
            return;
        }
        auto response = reply(packet, sha256, ++round);
        const Buffer id(response.transaction_id, response.transaction_id + 12);
        BOOST_TEST(id != previous_id);
        previous_id = id;
        if (round == 3) {
            // 先发一份篡改过中继端口的响应，再用同一事务 ID 返回正确报文。
            auto corrupt = response.serialize();
            corrupt.at(26) ^= 1;
            BOOST_TEST(server.send_to(packet.remote, std::move(corrupt)));
        }
        BOOST_TEST(server.send_to(packet.remote, response.serialize()));
    });

    GatherConfig config;
    // 同时执行 Binding 和 Allocate，二者返回相同映射时只发布一条反射候选。
    if (sha256) {
        config.stun_servers.push_back({"localhost", remote.port()});
    }
    config.turn_servers.push_back({"localhost", remote.port(), "client", "turn-test-123"});
    BOOST_TEST(gatherer.GatherCandidates(std::move(config),
        [&](const Candidate& candidate) { candidates.push_back(candidate); },
        [&] { done.set_value(); }));
    done.get_future().get();
    BOOST_TEST_EQ(bindings, sha256 ? 1 : 0);
    BOOST_TEST_EQ(round, 3);
    BOOST_TEST_EQ(ignored, 1);
    BOOST_TEST_EQ(candidates.size(), 3u);
    const auto& mapped = candidates.at(1);
    BOOST_TEST(mapped.type() == IceCandidateType::ServerReflexive);
    BOOST_TEST(mapped.ip() == "203.0.113.9" && mapped.port() == 50000);
    BOOST_TEST(mapped.related_port() == local.port());
    const auto& relay = candidates.at(2);
    BOOST_TEST(relay.type() == IceCandidateType::Relay);
    BOOST_TEST(relay.ip() == "198.51.100.20" && relay.port() == 61000);
    BOOST_TEST(relay.related_ip() == mapped.ip() && relay.related_port() == mapped.port());
    BOOST_TEST(relay.foundation() != mapped.foundation());
}

void test_allocate_result(StunTransactionState expected)
{
    std::promise<Turn::Result> done;
    RtcContext context;
    UdpPort port(context.network());
    UdpPort server(context.network());
    StunTransactionManager transactions(port);
    Turn turn(transactions);
    bind_loopback(port, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(transactions.handle_packet(packet));
    });
    const auto remote = bind_loopback(server, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        StunPacket response;
        BOOST_TEST(response.parse(packet.data.data(), packet.data.size()));
        if (expected == StunTransactionState::ErrorResponse) {
            // 错误凭据反复收到 401 时应结束分配，不再创建新事务。
            response = reply(packet, false, response.find_attribute(AttributeType::Username) ? 2 : 1);
            response.attributes.front().value.back() = 1;
        } else {
            response.type = StunMessageType::AllocateSuccessResponse;
            response.attributes = allocation;
            if (expected == StunTransactionState::InvalidResponse) {
                response.attributes.back().value.resize(3);
            }
        }
        BOOST_TEST(server.send_to(packet.remote, response.serialize()));
    });
    context.network().post_task([&] {
        const bool auth = expected == StunTransactionState::ErrorResponse;
        BOOST_TEST(turn.allocate(remote, auth ? "client" : "", auth ? "turn-test-123" : "", [&](Turn::Result result) {
            done.set_value(std::move(result));
        }));
    });
    const auto result = done.get_future().get();
    BOOST_TEST(result.server == remote);
    BOOST_TEST(result.state == expected);
    if (expected == StunTransactionState::Succeeded) {
        BOOST_TEST_EQ(result.lifetime_seconds, 600u);
        BOOST_TEST_EQ(result.relayed_address.port(), 61000);
        BOOST_TEST_EQ(result.mapped_address.port(), 50000);
    } else {
        BOOST_TEST(!result.relayed_address.port() && !result.mapped_address.port());
        BOOST_TEST_EQ(result.lifetime_seconds, 0u);
        if (expected == StunTransactionState::ErrorResponse) {
            BOOST_TEST(result.error_code == StunErrorCode::Unauthenticated);
        }
    }
}

void test_refresh_after_gathering()
{
    std::promise<void> done;
    int replies = 0;
    int completed = 0;
    int regathered = 0;
    int relays = 0;
    int forwarded = 0;
    Buffer previous_id;
    const auto loopback = boost::asio::ip::address_v4::loopback();
    RtcContext context;
    IceAgent agent(context.network());
    UdpPort server(context.network());
    const auto remote = bind_loopback(server, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(packet.remote == agent.port().local_address());
        StunPacket request;
        BOOST_TEST(request.parse(packet.data.data(), packet.data.size()));
        const Buffer id(request.transaction_id, request.transaction_id + 12);
        BOOST_TEST(id != previous_id);
        previous_id = id;
        ++replies;

        StunPacket response;
        std::copy(id.begin(), id.end(), response.transaction_id);
        if (replies == 1) {
            response = reply(packet, false, 1);
        } else {
            BOOST_TEST(request.verify_integrity(md5_key));
            const auto* nonce = request.find_attribute(AttributeType::Nonce);
            BOOST_TEST(nonce && nonce->value == Buffer({static_cast<uint8_t>(replies <= 3 ? 1 : 2)}));
            if (replies == 2) {
                BOOST_TEST(request.type == StunMessageType::AllocateRequest);
                response.type = StunMessageType::AllocateSuccessResponse;
                response.attributes = allocation;
                response.attributes.at(1).value = {0, 0, 0, 1};
            } else {
                // 此时收集器已经销毁，仍由同一入口接收续期和释放响应。
                BOOST_TEST_EQ(completed, 1);
                BOOST_TEST(request.type == StunMessageType::RefreshRequest);
                BOOST_TEST(!request.find_attribute(AttributeType::RequestedTransport));
                const auto* lifetime = request.find_attribute(AttributeType::Lifetime);
                if (replies == 3) {
                    BOOST_TEST(!lifetime);
                    response.type = StunMessageType::RefreshErrorResponse;
                    response.attributes = {
                        {AttributeType::ErrorCode, 0, {0, 0, 4, 38}},
                        {AttributeType::Realm, 0, {'l','o','c','a','l','.','t','e','s','t'}},
                        {AttributeType::Nonce, 0, {2}}
                    };
                } else {
                    response.type = StunMessageType::RefreshSuccessResponse;
                    if (replies == 4) {
                        BOOST_TEST(!lifetime);
                        response.attributes = {{AttributeType::Lifetime, 0, {0, 0, 0, 4}}};
                    } else {
                        BOOST_TEST_EQ(replies, 5);
                        BOOST_TEST(lifetime && lifetime->value == Buffer(4, 0));
                        response.attributes = {{AttributeType::Lifetime, 0, {0, 0, 0, 0}}};
                    }
                }
            }
            BOOST_TEST(response.add_integrity(md5_key));
        }
        BOOST_TEST(server.send_to(packet.remote, response.serialize()));
    });

    BOOST_TEST(agent.bind({loopback, 0}, [&](ErrorCode ec, Endpoint local) {
        BOOST_TEST(!ec);
        BOOST_TEST(server.send_to(local, {42}));
        GatherConfig config;
        config.turn_servers.push_back({"localhost", remote.port(), "client", "turn-test-123"});
        BOOST_TEST(agent.gather_candidates(std::move(config), [&](const Candidate& candidate) {
            if (candidate.type() == IceCandidateType::Relay) {
                ++relays;
            }
        }, [&] {
            ++completed;
            auto initial = agent.turn().allocation(remote);
            BOOST_TEST(initial && initial->lifetime_seconds == 1);
            BOOST_TEST(!agent.turn().allocation(remote, "another-client"));
            // 同一会话再次收集时复用已分配的地址，不重复发送 Allocate。
            GatherConfig again;
            again.turn_servers.push_back({"localhost", remote.port(), "client", "turn-test-123"});
            BOOST_TEST(agent.gather_candidates(std::move(again), [&, initial](const Candidate& candidate) {
                if (candidate.type() == IceCandidateType::Relay) {
                    BOOST_TEST(initial && candidate.port() == initial->relayed_address.port());
                    ++relays;
                }
            }, [&] { ++regathered; }));
            // 等原到期任务执行，确认它不会清除已经续期的分配。
            context.network().post_delayed_task([&, initial] {
                const auto active = agent.turn().allocation(remote);
                BOOST_TEST(active && active->lifetime_seconds == 4);
                BOOST_TEST(active && initial && active->expires_at > initial->expires_at);
                BOOST_TEST(active && initial && active->relayed_address == initial->relayed_address);
                BOOST_TEST(agent.turn().release(remote, [&](Turn::Result result) {
                    BOOST_TEST(result.state == StunTransactionState::Succeeded);
                    BOOST_TEST(!result.lifetime_seconds && !agent.turn().allocation(remote));
                    BOOST_TEST(!agent.turn().refresh(remote));
                    done.set_value();
                }));
                BOOST_TEST(!agent.turn().allocation(remote));
            }, TimeDelta::Millis(1200));
        }));
    }, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec && packet.data == Buffer({42}));
        ++forwarded;
    }));
    done.get_future().get();
    BOOST_TEST_EQ(relays, 2);
    BOOST_TEST_EQ(completed, 1);
    BOOST_TEST_EQ(regathered, 1);
    BOOST_TEST_EQ(replies, 5);
    BOOST_TEST_EQ(forwarded, 1);
}

void test_independent_allocations()
{
    std::promise<void> done;
    RtcContext context;
    UdpPort port(context.network()), first(context.network()), second(context.network());
    StunTransactionManager transactions(port);
    Turn turn(transactions);
    bind_loopback(port, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(transactions.handle_packet(packet));
    });
    auto serve = [&](UdpPort& server) {
        return bind_loopback(server, [&](ErrorCode ec, Packet packet) {
            BOOST_TEST(!ec);
            StunPacket response;
            BOOST_TEST(response.parse(packet.data.data(), packet.data.size()));
            if (response.type == StunMessageType::AllocateRequest) {
                response.type = StunMessageType::AllocateSuccessResponse;
                response.attributes = allocation;
            } else {
                // 续期的 437 表示分配丢失，释放时的 437 表示分配已经删除。
                BOOST_TEST(response.type == StunMessageType::RefreshRequest);
                response.type = StunMessageType::RefreshErrorResponse;
                response.attributes = {{AttributeType::ErrorCode, 0, {0, 0, 4, 37}}};
            }
            BOOST_TEST(server.send_to(packet.remote, response.serialize()));
        });
    };
    const auto a = serve(first);
    const auto b = serve(second);
    int count = 0;
    auto complete = [&](Turn::Result result) {
        BOOST_TEST(result.state == StunTransactionState::Succeeded);
        if (++count == 2) {
            BOOST_TEST(turn.refresh(a));
            BOOST_TEST(!turn.refresh(a));
        }
    };
    context.network().post_task([&] {
        turn.set_on_allocation_lost([&](Turn::Result lost) {
            BOOST_TEST(lost.server == a && lost.error_code == StunErrorCode::AllocationMismatch);
            BOOST_TEST(!turn.allocation(a) && turn.allocation(b));
            BOOST_TEST(turn.release(b, [&](Turn::Result result) {
                BOOST_TEST(result.state == StunTransactionState::Succeeded);
                BOOST_TEST(!turn.allocation(b) && !result.error_code);
                done.set_value();
            }));
        });
        BOOST_TEST(turn.allocate(a, {}, {}, complete));
        BOOST_TEST(!turn.allocate(a, {}, {}, complete));
        BOOST_TEST(turn.allocate(b, {}, {}, complete));
    });
    done.get_future().get();
}

void test_refresh_interrupted(bool close_port)
{
    std::promise<void> done;
    RtcContext context;
    UdpPort port(context.network()), server(context.network());
    StunTransactionManager transactions(port);
    Turn turn(transactions, {TimeDelta::Seconds(2), 2, 1});
    bind_loopback(port, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec && transactions.handle_packet(packet));
    });

    Buffer late_response;
    const auto remote = bind_loopback(server, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        StunPacket response;
        BOOST_TEST(response.parse(packet.data.data(), packet.data.size()));
        if (response.type == StunMessageType::AllocateRequest) {
            response.type = StunMessageType::AllocateSuccessResponse;
            response.attributes = allocation;
            response.attributes.at(1).value = {0, 0, 0, 1};
            BOOST_TEST(server.send_to(packet.remote, response.serialize()));
        } else {
            // 暂扣续期响应，让原分配先到期。
            BOOST_TEST(response.type == StunMessageType::RefreshRequest);
            response.type = StunMessageType::RefreshSuccessResponse;
            response.attributes = {{AttributeType::Lifetime, 0, {0, 0, 2, 88}}};
            late_response = response.serialize();
        }
    });
    context.network().post_task([&] {
        turn.set_on_allocation_lost([&](Turn::Result result) {
            BOOST_TEST(!turn.allocation(remote));
            if (close_port) {
                BOOST_TEST(result.state == StunTransactionState::Cancelled);
                BOOST_TEST(late_response.empty());
            } else {
                BOOST_TEST(result.state == StunTransactionState::TimedOut);
                BOOST_TEST(!late_response.empty());
                BOOST_TEST(!transactions.handle_packet({remote, TaskQueue::now(), late_response}));
            }
            done.set_value();
        });
        BOOST_TEST(turn.allocate(remote, {}, {}, [&](Turn::Result result) {
            BOOST_TEST(result.state == StunTransactionState::Succeeded);
            if (close_port) {
                port.close();
            }
        }));
    });
    done.get_future().get();
}

void test_channel_data()
{
    TurnChannelData frame;
    frame.channel_number = 0x4005;
    frame.payload = {1, 2, 3, 4, 5};
    const auto wire = frame.serialize();
    BOOST_TEST_EQ(wire.size(), 9u);
    BOOST_TEST(TurnChannelData::is_channel_data(wire.data(), wire.size()));
    BOOST_TEST(!StunPacket::is_stun(wire.data(), wire.size()));

    TurnChannelData parsed;
    BOOST_TEST(parsed.parse(wire.data(), wire.size()));
    BOOST_TEST_EQ(parsed.channel_number, 0x4005u);
    BOOST_TEST(parsed.payload == frame.payload);

    // UDP 允许可选尾部填充字节，解析时按声明长度截取载荷。
    auto padded = wire;
    padded.insert(padded.end(), {0, 0, 0});
    TurnChannelData from_padded;
    BOOST_TEST(from_padded.parse(padded.data(), padded.size()));
    BOOST_TEST(from_padded.payload == frame.payload);

    // 非法通道号或声明长度超出数据报时解析失败，且不破坏已有内容。
    BOOST_TEST(!TurnChannelData::is_channel_data(nullptr, 4));
    BOOST_TEST(!TurnChannelData::is_channel_data(wire.data(), 3));
    auto bad_channel = wire;
    bad_channel[0] = 0x50;
    BOOST_TEST(!parsed.parse(bad_channel.data(), bad_channel.size()));
    auto truncated = wire;
    truncated.pop_back();
    BOOST_TEST(!parsed.parse(truncated.data(), truncated.size()));
    BOOST_TEST_EQ(parsed.channel_number, 0x4005u);
    BOOST_TEST(parsed.payload == frame.payload);

    frame.channel_number = 0x3fff;
    BOOST_TEST(frame.serialize().empty());
    frame.channel_number = 0x5000;
    BOOST_TEST(frame.serialize().empty());
}

void test_permission_channel_and_relay_data()
{
    const auto peer_a = Endpoint(boost::asio::ip::make_address("198.51.100.8"), 60000);
    const auto peer_b = Endpoint(boost::asio::ip::make_address("198.51.100.9"), 60001);
    const auto peer_a_alt_port = Endpoint(boost::asio::ip::make_address("198.51.100.8"), 60002);

    RtcContext context;
    UdpPort port(context.network());
    UdpPort server(context.network());
    StunTransactionManager transactions(port);
    Turn turn(transactions);

    int perm_rounds = 0;
    int bind_rounds = 0;
    int send_indications = 0;
    int channel_frames = 0;
    uint16_t bound_channel = 0;
    std::vector<Turn::RelayedPacket> relayed;
    std::promise<void> got_data_indication;
    std::promise<void> got_channel_data;

    turn.set_on_relayed_data([&](Turn::RelayedPacket pkt) {
        relayed.push_back(pkt);
        if (pkt.channel_number == 0) {
            got_data_indication.set_value();
        } else {
            got_channel_data.set_value();
        }
    });

    bind_loopback(port, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        if (!transactions.handle_packet(packet)) {
            BOOST_TEST(turn.handle_packet(packet));
        }
    });

    const auto remote = bind_loopback(server, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        if (TurnChannelData::is_channel_data(packet.data.data(), packet.data.size())) {
            TurnChannelData frame;
            BOOST_TEST(frame.parse(packet.data.data(), packet.data.size()));
            BOOST_TEST_EQ(frame.channel_number, bound_channel);
            BOOST_TEST(frame.payload == Buffer({'c', 'h', '-', 't', 'x'}));
            ++channel_frames;
            // 原路以 ChannelData 回发给客户端
            TurnChannelData reply_frame{bound_channel, {'c', 'h', '-', 'r', 'x'}};
            BOOST_TEST(server.send_to(packet.remote, reply_frame.serialize()));
            return;
        }
        StunPacket req;
        BOOST_TEST(req.parse(packet.data.data(), packet.data.size()));
        if (req.GetType() == StunMessageType::AllocateRequest) {
            StunPacket resp;
            std::copy_n(req.GetTransactionId(), 12, resp.transaction_id);
            if (!req.find_attribute(AttributeType::Username)) {
                resp = reply(packet, false, 1);
            } else {
                BOOST_TEST(req.verify_integrity(md5_key));
                resp.type = StunMessageType::AllocateSuccessResponse;
                resp.attributes = allocation;
                BOOST_TEST(resp.add_integrity(md5_key));
            }
            BOOST_TEST(server.send_to(packet.remote, resp.serialize()));
            return;
        }
        if (req.GetType() == StunMessageType::CreatePermissionRequest) {
            BOOST_TEST(req.verify_integrity(md5_key));
            const auto peers = req.find_attributes(AttributeType::XorPeerAddress);
            BOOST_TEST_EQ(peers.size(), 2u); // peer_a 与 peer_a_alt_port 同 IP 应去重
            ++perm_rounds;
            StunPacket resp;
            std::copy_n(req.GetTransactionId(), 12, resp.transaction_id);
            if (perm_rounds == 1) {
                resp.type = StunMessageType::CreatePermissionErrorResponse;
                resp.attributes = {
                    StunPacket::encode_error_code(StunErrorCode::StaleNonce),
                    {AttributeType::Realm, 0, {'l','o','c','a','l','.','t','e','s','t'}},
                    {AttributeType::Nonce, 0, {2}}
                };
            } else {
                resp.type = StunMessageType::CreatePermissionSuccessResponse;
                BOOST_TEST(resp.add_integrity(md5_key));
            }
            BOOST_TEST(server.send_to(packet.remote, resp.serialize()));
            return;
        }
        if (req.GetType() == StunMessageType::ChannelBindRequest) {
            BOOST_TEST(req.verify_integrity(md5_key));
            const auto* ch_attr = req.find_attribute(AttributeType::ChannelNumber);
            const auto* peer_attr = req.find_attribute(AttributeType::XorPeerAddress);
            BOOST_TEST(ch_attr && peer_attr);
            const auto ch = StunPacket::decode_channel_number(*ch_attr);
            Endpoint bound_peer;
            BOOST_TEST(ch && req.decode_xor_address(*peer_attr, bound_peer) && bound_peer == peer_a);
            bound_channel = *ch;
            ++bind_rounds;
            StunPacket resp;
            std::copy_n(req.GetTransactionId(), 12, resp.transaction_id);
            if (bind_rounds == 1) {
                resp.type = StunMessageType::ChannelBindErrorResponse;
                resp.attributes = {
                    StunPacket::encode_error_code(StunErrorCode::StaleNonce),
                    {AttributeType::Realm, 0, {'l','o','c','a','l','.','t','e','s','t'}},
                    {AttributeType::Nonce, 0, {3}}
                };
            } else {
                resp.type = StunMessageType::ChannelBindSuccessResponse;
                BOOST_TEST(resp.add_integrity(md5_key));
            }
            BOOST_TEST(server.send_to(packet.remote, resp.serialize()));
            return;
        }
        if (req.GetType() == StunMessageType::SendIndication) {
            BOOST_TEST(!req.find_attribute(AttributeType::MessageIntegrity));
            const auto* peer_attr = req.find_attribute(AttributeType::XorPeerAddress);
            const auto* data_attr = req.find_attribute(AttributeType::Data);
            Endpoint target;
            BOOST_TEST(peer_attr && data_attr && req.decode_xor_address(*peer_attr, target));
            BOOST_TEST(target == peer_a);
            BOOST_TEST(data_attr->value == Buffer({'i', 'n', 'd', '-', 't', 'x'}));
            ++send_indications;
            // 回发 DataIndication
            StunPacket data_ind(StunMessageType::DataIndication, {
                StunPacket::encode_xor_address(AttributeType::XorPeerAddress, peer_a).value(),
                {AttributeType::Data, 0, {'i', 'n', 'd', '-', 'r', 'x'}}
            });
            BOOST_TEST(server.send_to(packet.remote, data_ind.serialize()));
        }
    });

    // 1. Allocate
    {
        std::promise<Turn::Result> done;
        context.network().post_task([&] {
            BOOST_TEST(turn.allocate(remote, "client", "turn-test-123", [&](Turn::Result res) {
                done.set_value(std::move(res));
            }));
        });
        BOOST_TEST(done.get_future().get().state == StunTransactionState::Succeeded);
    }

    // 2. CreatePermission（多对端去重 + 438 重试）
    {
        std::promise<Turn::OperationResult> done;
        context.network().post_task([&] {
            BOOST_TEST(!turn.has_permission(remote, peer_a.address()));
            BOOST_TEST(turn.create_permission(remote, {peer_a, peer_a_alt_port, peer_b},
                [&](Turn::OperationResult res) { done.set_value(std::move(res)); }));
        });
        const auto res = done.get_future().get();
        BOOST_TEST(res.state == StunTransactionState::Succeeded);
        BOOST_TEST_EQ(perm_rounds, 2);
    }

    // 3. 绑定通道前 send_to_peer 走 SendIndication，收包走 DataIndication
    context.network().post_task([&] {
        BOOST_TEST(turn.has_permission(remote, peer_a.address()));
        BOOST_TEST(turn.has_permission(remote, peer_b.address()));
        BOOST_TEST(!turn.channel_number(remote, peer_a).has_value());
        BOOST_TEST(turn.send_to_peer(remote, peer_a, {'i', 'n', 'd', '-', 't', 'x'}));
    });
    got_data_indication.get_future().get();
    BOOST_TEST_EQ(send_indications, 1);

    // 4. ChannelBind（含 438 重试）后，send_to_peer 自动切为 ChannelData
    {
        std::promise<Turn::ChannelResult> done;
        context.network().post_task([&] {
            BOOST_TEST(turn.bind_channel(remote, peer_a, [&](Turn::ChannelResult res) {
                done.set_value(std::move(res));
            }));
        });
        const auto res = done.get_future().get();
        BOOST_TEST(res.state == StunTransactionState::Succeeded);
        BOOST_TEST_EQ(res.channel_number, StunPacket::kMinChannelNumber);
        BOOST_TEST_EQ(bind_rounds, 2);
    }

    context.network().post_task([&] {
        const auto ch = turn.channel_number(remote, peer_a);
        BOOST_TEST(ch && *ch == StunPacket::kMinChannelNumber);
        BOOST_TEST(turn.send_to_peer(remote, peer_a, {'c', 'h', '-', 't', 'x'}));
    });
    got_channel_data.get_future().get();
    BOOST_TEST_EQ(channel_frames, 1);
    BOOST_TEST_EQ(relayed.size(), 2u);
    BOOST_TEST(relayed.at(0).peer == peer_a && relayed.at(0).channel_number == 0 &&
               relayed.at(0).data == Buffer({'i', 'n', 'd', '-', 'r', 'x'}));
    BOOST_TEST(relayed.at(1).peer == peer_a && relayed.at(1).channel_number == bound_channel &&
               relayed.at(1).data == Buffer({'c', 'h', '-', 'r', 'x'}));
}

void test_channel_auto_refresh_and_cooldown()
{
    const auto peer_a = Endpoint(boost::asio::ip::make_address("198.51.100.8"), 60000);
    const auto peer_b = Endpoint(boost::asio::ip::make_address("198.51.100.9"), 60001);

    RtcContext context;
    UdpPort port(context.network());
    UdpPort server(context.network());
    StunTransactionManager transactions(port);
    Turn::Timings timings;
    timings.permission_lifetime = TimeDelta::Millis(120);
    timings.channel_lifetime = TimeDelta::Millis(160);
    timings.refresh_margin = TimeDelta::Millis(60);
    timings.channel_cooldown = TimeDelta::Seconds(5);
    Turn turn(transactions, {TimeDelta::Millis(30), 2, 1}, timings);

    int perm_count = 0;
    int bind_a_count = 0;
    bool block_a_refresh = false;

    bind_loopback(port, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        BOOST_TEST(transactions.handle_packet(packet));
    });
    const auto remote = bind_loopback(server, [&](ErrorCode ec, Packet packet) {
        BOOST_TEST(!ec);
        StunPacket req;
        BOOST_TEST(req.parse(packet.data.data(), packet.data.size()));
        StunPacket resp;
        std::copy_n(req.GetTransactionId(), 12, resp.transaction_id);
        if (req.GetType() == StunMessageType::AllocateRequest) {
            resp.type = StunMessageType::AllocateSuccessResponse;
            resp.attributes = allocation;
        } else if (req.GetType() == StunMessageType::CreatePermissionRequest) {
            ++perm_count;
            resp.type = StunMessageType::CreatePermissionSuccessResponse;
        } else if (req.GetType() == StunMessageType::ChannelBindRequest) {
            Endpoint target;
            BOOST_TEST(req.decode_xor_address(*req.find_attribute(AttributeType::XorPeerAddress), target));
            if (target == peer_a) {
                ++bind_a_count;
                if (block_a_refresh) {
                    return; // 丢弃后续续期，让原通道到期进入冷却期
                }
            }
            resp.type = StunMessageType::ChannelBindSuccessResponse;
        } else {
            return;
        }
        BOOST_TEST(server.send_to(packet.remote, resp.serialize()));
    });

    std::promise<void> done;
    context.network().post_task([&] {
        BOOST_TEST(turn.allocate(remote, {}, {}, [&](Turn::Result alloc_res) {
            BOOST_TEST(alloc_res.state == StunTransactionState::Succeeded);
            // ChannelBind 成功同时建立权限并开启自动续期
            BOOST_TEST(turn.bind_channel(remote, peer_a, [&](Turn::ChannelResult ch_res) {
                BOOST_TEST(ch_res.state == StunTransactionState::Succeeded);
                BOOST_TEST_EQ(ch_res.channel_number, StunPacket::kMinChannelNumber);
                BOOST_TEST(turn.has_permission(remote, peer_a.address()));
                // 等一次权限自动续期与一次通道自动续期完成后，拦截后续续期
                context.network().post_delayed_task([&] {
                    BOOST_TEST(perm_count >= 1);
                    BOOST_TEST(bind_a_count >= 2);
                    BOOST_TEST(turn.channel_number(remote, peer_a).has_value());
                    block_a_refresh = true;
                    // 等通道彻底过期，验证过期后进入冷却期，新绑定跳过 0x4000 改用 0x4001
                    context.network().post_delayed_task([&] {
                        BOOST_TEST(!turn.channel_number(remote, peer_a).has_value());
                        BOOST_TEST(turn.bind_channel(remote, peer_b, [&](Turn::ChannelResult b_res) {
                            BOOST_TEST(b_res.state == StunTransactionState::Succeeded);
                            BOOST_TEST_EQ(b_res.channel_number, static_cast<uint16_t>(StunPacket::kMinChannelNumber + 1));
                            done.set_value();
                        }));
                    }, TimeDelta::Millis(220));
                }, TimeDelta::Millis(150));
            }));
        }));
    });
    done.get_future().get();
}

}  // 匿名命名空间

int main()
{
    test_gather_turn(false);
    test_gather_turn(true);
    test_allocate_result(StunTransactionState::Succeeded);
    test_allocate_result(StunTransactionState::InvalidResponse);
    test_allocate_result(StunTransactionState::ErrorResponse);
    test_refresh_after_gathering();
    test_independent_allocations();
    test_refresh_interrupted(false);
    test_refresh_interrupted(true);
    test_channel_data();
    test_permission_channel_and_relay_data();
    test_channel_auto_refresh_and_cooldown();
    return boost::report_errors();
}
