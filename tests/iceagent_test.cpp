#include "ice/iceagent.h"
#include "rtc_context.h"
#include "turn/channeldata.h"
#include <algorithm>
#include <future>
#include <map>
#include <set>
#include <string>
#include <boost/core/lightweight_test.hpp>

namespace {

bool is_ice_char(char ch)
{
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
           (ch >= '0' && ch <= '9') || ch == '+' || ch == '/';
}

bool valid_ufrag(const std::string& value)
{
    return value.size() >= 4 && value.size() <= 256 &&
           std::all_of(value.begin(), value.end(), is_ice_char);
}

bool valid_pwd(const std::string& value)
{
    return value.size() >= 22 && value.size() <= 256 &&
           std::all_of(value.begin(), value.end(), is_ice_char);
}

void test_local_credentials()
{
    RtcContext context;
    IceAgent first(context.network());
    IceAgent second(context.network());

    BOOST_TEST(valid_ufrag(first.local_ufrag()));
    BOOST_TEST(valid_pwd(first.local_pwd()));
    BOOST_TEST(valid_ufrag(second.local_ufrag()));
    BOOST_TEST(valid_pwd(second.local_pwd()));
    BOOST_TEST(first.local_ufrag() != second.local_ufrag());
    BOOST_TEST(first.local_pwd() != second.local_pwd());

    const auto old_ufrag = first.local_ufrag();
    const auto old_pwd = first.local_pwd();
    std::promise<void> done;
    context.network().post_task([&] {
        BOOST_TEST(first.regenerate_credentials());
        BOOST_TEST(valid_ufrag(first.local_ufrag()));
        BOOST_TEST(valid_pwd(first.local_pwd()));
        BOOST_TEST(first.local_ufrag() != old_ufrag);
        BOOST_TEST(first.local_pwd() != old_pwd);
        done.set_value();
    });
    done.get_future().get();
}

void test_peer_binding_and_restart_credentials()
{
    const auto loopback = boost::asio::ip::address_v4::loopback();
    RtcContext context;
    IceAgent a(context.network());
    IceAgent b(context.network());

    auto bind_agent = [&](IceAgent& agent) {
        std::promise<UdpPort::Endpoint> bound;
        BOOST_TEST(agent.bind({loopback, 0}, [&](UdpPort::ErrorCode ec, UdpPort::Endpoint local) {
            BOOST_TEST(!ec);
            bound.set_value(local);
        }));
        return bound.get_future().get();
    };
    const auto addr_a = bind_agent(a);
    const auto addr_b = bind_agent(b);

    auto check = [&](const std::string& remote_ufrag, const std::string& remote_pwd) {
        std::promise<Stun::Result> done;
        context.network().post_task([&] {
            Stun::BindingRequestOptions opts;
            opts.username = remote_ufrag + ":" + a.local_ufrag();
            opts.password = remote_pwd;
            opts.use_fingerprint = true;
            BOOST_TEST(a.stun().request_binding(addr_b, opts, [&](Stun::Result res) {
                done.set_value(std::move(res));
            }).has_value());
        });
        return done.get_future().get();
    };

    const auto old_b_ufrag = b.local_ufrag();
    const auto old_b_pwd = b.local_pwd();
    const auto first = check(old_b_ufrag, old_b_pwd);
    BOOST_TEST(first.state == StunTransactionState::Succeeded);
    BOOST_TEST(first.mapped_address == addr_a);

    // ICE 重启刷新凭据后，旧凭据触发 401，新凭据重新成功。
    std::promise<void> restarted;
    context.network().post_task([&] {
        BOOST_TEST(b.regenerate_credentials());
        restarted.set_value();
    });
    restarted.get_future().get();

    const auto rejected = check(old_b_ufrag, old_b_pwd);
    BOOST_TEST(rejected.state == StunTransactionState::ErrorResponse);
    BOOST_TEST(rejected.error_code == StunErrorCode::Unauthenticated);

    const auto second = check(b.local_ufrag(), b.local_pwd());
    BOOST_TEST(second.state == StunTransactionState::Succeeded);
    BOOST_TEST(second.mapped_address == addr_a);
}

void test_end_to_end_ice_over_turn_relay()
{
    using Endpoint = UdpPort::Endpoint;
    using Buffer = UdpPort::Buffer;
    const auto loopback = boost::asio::ip::address_v4::loopback();

    RtcContext context;
    IceAgent a(context.network());
    IceAgent b(context.network());
    UdpPort turn_client_port(context.network()); // 面向客户端 A 的 TURN 端口
    UdpPort turn_relay_port(context.network());  // 分配给 A 的中继端口（面向对端 B）

    Endpoint client_a_ep;
    std::set<boost::asio::ip::address_v4> allowed_ips;
    std::map<uint16_t, Endpoint> channel_to_peer;
    std::map<Endpoint, uint16_t> peer_to_channel;
    int channel_data_relayed = 0;

    auto bind_port = [&](UdpPort& port, UdpPort::ReceiveCallback on_recv) {
        std::promise<Endpoint> bound;
        BOOST_TEST(port.bind({loopback, 0}, [&](UdpPort::ErrorCode ec, Endpoint local) {
            BOOST_TEST(!ec);
            bound.set_value(local);
        }, std::move(on_recv)));
        return bound.get_future().get();
    };

    Endpoint relayed_addr;
    // TURN 中继端口收到对端 B 的包 -> 按权限检查后用 ChannelData 或 DataIndication 转给 A
    relayed_addr = bind_port(turn_relay_port, [&](UdpPort::ErrorCode ec, UdpPort::Packet pkt) {
        BOOST_TEST(!ec);
        if (!pkt.remote.address().is_v4() || !allowed_ips.count(pkt.remote.address().to_v4())) {
            return;
        }
        auto ch = peer_to_channel.find(pkt.remote);
        if (ch != peer_to_channel.end()) {
            ++channel_data_relayed;
            TurnChannelData frame{ch->second, std::move(pkt.data)};
            BOOST_TEST(turn_client_port.send_to(client_a_ep, frame.serialize()));
        } else {
            StunPacket data_ind(StunMessageType::DataIndication, {
                StunPacket::encode_xor_address(AttributeType::XorPeerAddress, pkt.remote).value(),
                {AttributeType::Data, 0, std::move(pkt.data)}
            });
            BOOST_TEST(turn_client_port.send_to(client_a_ep, data_ind.serialize()));
        }
    });

    // TURN 客户端口处理 Allocate / CreatePermission / ChannelBind / SendIndication / ChannelData
    const auto turn_server = bind_port(turn_client_port, [&](UdpPort::ErrorCode ec, UdpPort::Packet pkt) {
        BOOST_TEST(!ec);
        if (TurnChannelData::is_channel_data(pkt.data.data(), pkt.data.size())) {
            TurnChannelData frame;
            BOOST_TEST(frame.parse(pkt.data.data(), pkt.data.size()));
            auto it = channel_to_peer.find(frame.channel_number);
            if (it != channel_to_peer.end()) {
                ++channel_data_relayed;
                BOOST_TEST(turn_relay_port.send_to(it->second, std::move(frame.payload)));
            }
            return;
        }
        StunPacket req;
        BOOST_TEST(req.parse(pkt.data.data(), pkt.data.size()));
        StunPacket resp;
        std::copy_n(req.GetTransactionId(), 12, resp.transaction_id);
        if (req.GetType() == StunMessageType::AllocateRequest) {
            client_a_ep = pkt.remote;
            resp.type = StunMessageType::AllocateSuccessResponse;
            resp.attributes = {
                StunPacket::encode_xor_address(AttributeType::XorRelayedAddress, relayed_addr).value(),
                StunPacket::encode_xor_address(AttributeType::XorMappedAddress, pkt.remote).value(),
                StunPacket::encode_uint32(AttributeType::Lifetime, 600)
            };
            BOOST_TEST(turn_client_port.send_to(pkt.remote, resp.serialize()));
        } else if (req.GetType() == StunMessageType::CreatePermissionRequest) {
            for (const auto* attr : req.find_attributes(AttributeType::XorPeerAddress)) {
                Endpoint peer;
                BOOST_TEST(req.decode_xor_address(*attr, peer));
                allowed_ips.insert(peer.address().to_v4());
            }
            resp.type = StunMessageType::CreatePermissionSuccessResponse;
            BOOST_TEST(turn_client_port.send_to(pkt.remote, resp.serialize()));
        } else if (req.GetType() == StunMessageType::ChannelBindRequest) {
            const auto ch = StunPacket::decode_channel_number(*req.find_attribute(AttributeType::ChannelNumber)).value();
            Endpoint peer;
            BOOST_TEST(req.decode_xor_address(*req.find_attribute(AttributeType::XorPeerAddress), peer));
            allowed_ips.insert(peer.address().to_v4());
            channel_to_peer[ch] = peer;
            peer_to_channel[peer] = ch;
            resp.type = StunMessageType::ChannelBindSuccessResponse;
            BOOST_TEST(turn_client_port.send_to(pkt.remote, resp.serialize()));
        } else if (req.GetType() == StunMessageType::SendIndication) {
            Endpoint peer;
            BOOST_TEST(req.decode_xor_address(*req.find_attribute(AttributeType::XorPeerAddress), peer));
            if (allowed_ips.count(peer.address().to_v4())) {
                BOOST_TEST(turn_relay_port.send_to(peer, req.find_attribute(AttributeType::Data)->value));
            }
        }
    });

    std::promise<UdpPort::Packet> a_app_received;
    std::promise<UdpPort::Packet> b_app_received;
    auto bind_agent = [&](IceAgent& agent, UdpPort::ReceiveCallback on_app) {
        std::promise<Endpoint> bound;
        BOOST_TEST(agent.bind({loopback, 0}, [&](UdpPort::ErrorCode ec, Endpoint local) {
            BOOST_TEST(!ec);
            bound.set_value(local);
        }, std::move(on_app)));
        return bound.get_future().get();
    };
    bind_agent(a, [&](UdpPort::ErrorCode ec, UdpPort::Packet pkt) {
        BOOST_TEST(!ec);
        a_app_received.set_value(std::move(pkt));
    });
    const auto addr_b = bind_agent(b, [&](UdpPort::ErrorCode ec, UdpPort::Packet pkt) {
        BOOST_TEST(!ec);
        b_app_received.set_value(std::move(pkt));
    });

    // 1. A 申请 TURN 分配并为 B 建立权限
    {
        std::promise<void> ready;
        context.network().post_task([&] {
            BOOST_TEST(a.turn().allocate(turn_server, {}, {}, [&](Turn::Result alloc) {
                BOOST_TEST(alloc.state == StunTransactionState::Succeeded);
                BOOST_TEST(alloc.relayed_address == relayed_addr);
                BOOST_TEST(a.turn().create_permission(turn_server, addr_b, [&](Turn::OperationResult perm) {
                    BOOST_TEST(perm.state == StunTransactionState::Succeeded);
                    ready.set_value();
                }));
            }));
        });
        ready.get_future().get();
    }

    // 2. 正向中继 ICE 连通性检查：A -> TURN(Send/Data) -> B -> TURN -> A
    {
        std::promise<Stun::Result> done;
        context.network().post_task([&] {
            Stun::BindingRequestOptions opts;
            opts.username = b.local_ufrag() + ":" + a.local_ufrag();
            opts.password = b.local_pwd();
            opts.priority = 16777215u;
            opts.role = Stun::IceRole::Controlling;
            opts.use_candidate = true;
            opts.use_fingerprint = true;
            opts.sender = a.turn().make_sender(turn_server);
            BOOST_TEST(a.stun().request_binding(addr_b, opts, [&](Stun::Result res) {
                done.set_value(std::move(res));
            }).has_value());
        });
        const auto res = done.get_future().get();
        BOOST_TEST(res.state == StunTransactionState::Succeeded);
        BOOST_TEST(res.mapped_address == relayed_addr);
    }

    // 3. 反向中继 ICE 连通性检查：B -> relayed_addr -> TURN(Data) -> A -> TURN(Send) -> B
    {
        std::promise<Stun::Result> done;
        context.network().post_task([&] {
            Stun::BindingRequestOptions opts;
            opts.username = a.local_ufrag() + ":" + b.local_ufrag();
            opts.password = a.local_pwd();
            opts.role = Stun::IceRole::Controlled;
            opts.use_fingerprint = true;
            BOOST_TEST(b.stun().request_binding(relayed_addr, opts, [&](Stun::Result res) {
                done.set_value(std::move(res));
            }).has_value());
        });
        const auto res = done.get_future().get();
        BOOST_TEST(res.state == StunTransactionState::Succeeded);
        BOOST_TEST(res.mapped_address == addr_b);
    }

    // 4. 绑定通道后经 ChannelData 双向转发模拟 DTLS / RTP 应用载荷
    {
        std::promise<Turn::ChannelResult> bound;
        context.network().post_task([&] {
            BOOST_TEST(a.turn().bind_channel(turn_server, addr_b, [&](Turn::ChannelResult res) {
                bound.set_value(std::move(res));
            }));
        });
        BOOST_TEST(bound.get_future().get().state == StunTransactionState::Succeeded);
    }

    const Buffer dtls_payload{0x16, 0xfe, 0xff, 0x00, 0x01};
    const Buffer rtp_payload{0x80, 0x60, 0x00, 0x01, 0xde, 0xad};
    context.network().post_task([&] {
        BOOST_TEST(a.turn().send_to_peer(turn_server, addr_b, dtls_payload));
        BOOST_TEST(b.port().send_to(relayed_addr, rtp_payload));
    });

    const auto recv_b = b_app_received.get_future().get();
    const auto recv_a = a_app_received.get_future().get();
    BOOST_TEST(recv_b.remote == relayed_addr && recv_b.data == dtls_payload);
    BOOST_TEST(recv_a.remote == addr_b && recv_a.data == rtp_payload);
    BOOST_TEST_EQ(channel_data_relayed, 2);
}

}  // 匿名命名空间

int main()
{
    test_local_credentials();
    test_peer_binding_and_restart_credentials();
    test_end_to_end_ice_over_turn_relay();
    return boost::report_errors();
}
