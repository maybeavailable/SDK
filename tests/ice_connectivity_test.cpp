#include "ice/iceagent.h"
#include "rtc_context.h"
#include "turn/channeldata.h"
#include <algorithm>
#include <atomic>
#include <future>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>
#include <boost/core/lightweight_test.hpp>

namespace {

using Endpoint = UdpPort::Endpoint;
using Buffer = UdpPort::Buffer;
using ErrorCode = UdpPort::ErrorCode;

IceConfig fast_ice_config(IceRole role, bool rtcp_mux = true)
{
    IceConfig cfg;
    cfg.rtcp_mux = rtcp_mux;
    cfg.role = role;
    cfg.ta = TimeDelta::Millis(10);
    cfg.backup_ping_interval = TimeDelta::Millis(80);
    cfg.switch_cooldown = TimeDelta::Millis(50);
    cfg.rtt_switch_threshold = TimeDelta::Millis(20);
    cfg.consent_min = TimeDelta::Millis(200);
    cfg.consent_max = TimeDelta::Millis(250);
    cfg.consent_timeout = TimeDelta::Seconds(2);
    cfg.pac_timeout = TimeDelta::Millis(500);
    cfg.stun_retry_policy = {TimeDelta::Millis(40), 3, 2};
    return cfg;
}

void test_pair_priority_dedup_and_cross_component_unfreeze()
{
    // 1. 验证 RFC 8445 64 位优先级公式
    const uint32_t g = 2130706431u;
    const uint32_t d = 1694498815u;
    const uint64_t expected = (static_cast<uint64_t>(d) << 32) + 2ULL * g + 1ULL;
    BOOST_TEST_EQ(IceComponent::compute_pair_priority(IceRole::Controlling, g, d), expected);
    BOOST_TEST_EQ(IceComponent::compute_pair_priority(IceRole::Controlled, d, g), expected);

    // 2. 双组件（rtcp_mux = false）收集、基址去重、跨组件冻结态检查
    RtcContext context;
    IceAgent agent(context.network(), fast_ice_config(IceRole::Controlling, false));
    BOOST_TEST_EQ(agent.component_ids().size(), 2u);

    std::vector<Candidate> gathered;
    std::promise<void> gathered_done;
    context.network().post_task([&] {
        agent.set_interfaces({{"eth0", boost::asio::ip::address_v4::loopback(), NetworkType::Ethernet, 10}});
        agent.set_on_candidate([&](const Candidate& c) { gathered.push_back(c); });
        agent.set_on_gathering_complete([&] { gathered_done.set_value(); });
        BOOST_TEST(agent.start_gathering({}));
    });
    gathered_done.get_future().get();

    // 应同时产生 component=1 和 component=2 的 host 候选，且共享相同 foundation
    BOOST_TEST_EQ(gathered.size(), 2u);
    if (gathered.size() == 2u) {
        BOOST_TEST(gathered[0].component() != gathered[1].component());
        BOOST_TEST_EQ(gathered[0].foundation(), gathered[1].foundation());
    }

    // 添加远端 comp=1 和 comp=2 候选，验证 comp=1 初始 Waiting 而 comp=2 初始 Frozen
    std::promise<void> checked;
    context.network().post_task([&] {
        // 注意：未设远端凭据，调度器不会发包，便于观察初始冻结状态与去重
        const Candidate remote_rtp("198.51.100.8", 50000, "UDP", IceCandidateType::Host, "rf1", 2130706431u, 1);
        const Candidate remote_rtcp("198.51.100.8", 50001, "UDP", IceCandidateType::Host, "rf1", 2130706430u, 2);
        BOOST_TEST(agent.add_remote_candidate(remote_rtp));
        BOOST_TEST(agent.add_remote_candidate(remote_rtcp));

        const auto* c1 = agent.component(1);
        const auto* c2 = agent.component(2);
        BOOST_TEST(c1 && c1->pairs().size() == 1u);
        BOOST_TEST(c2 && c2->pairs().size() == 1u);
        if (c1 && c2 && !c1->pairs().empty() && !c2->pairs().empty()) {
            BOOST_TEST(c1->pairs().front().state == IceCandidatePairState::Waiting);
            BOOST_TEST(c2->pairs().front().state == IceCandidatePairState::Frozen);
        }

        // 注入一条同端口、同基址的 srflx 候选，验证按 (port_id, base, remote) 去重不新增重复对
        if (c1 && !c1->local_candidates().empty()) {
            auto srflx = c1->local_candidates().front();
            srflx.endpoint = Endpoint(boost::asio::ip::make_address("203.0.113.9"), 55555);
            srflx.candidate = Candidate("203.0.113.9", 55555, "UDP", IceCandidateType::ServerReflexive,
                                        "sf1", 1694498815u, 1, srflx.base.address().to_string(), srflx.base.port());
            const_cast<IceComponent*>(c1)->add_local_candidate(srflx);
            BOOST_TEST_EQ(c1->pairs().size(), 1u);
            BOOST_TEST(c1->pairs().front().local.candidate.type() == IceCandidateType::Host);
        }
        checked.set_value();
    });
    checked.get_future().get();
}

void test_dual_component_rtcp_and_role_conflict()
{
    RtcContext context;
    // 故意将双方都设为 Controlling，验证 487 Role Conflict 自动裁决
    IceAgent a(context.network(), fast_ice_config(IceRole::Controlling, false));
    IceAgent b(context.network(), fast_ice_config(IceRole::Controlling, false));

    std::promise<void> a_connected;
    std::promise<void> b_connected;
    std::atomic<bool> a_conn_fired{false};
    std::atomic<bool> b_conn_fired{false};
    std::promise<UdpPort::Packet> b_got_rtp;
    std::promise<UdpPort::Packet> b_got_rtcp;
    std::promise<UdpPort::Packet> a_got_rtp;
    std::promise<UdpPort::Packet> a_got_rtcp;

    context.network().post_task([&] {
        const NetworkInterface lo{"eth0", boost::asio::ip::address_v4::loopback(), NetworkType::Ethernet, 10};
        a.set_interfaces({lo});
        b.set_interfaces({lo});

        a.set_on_connection_state_changed([&](IceConnectionState st) {
            if ((st == IceConnectionState::Connected || st == IceConnectionState::Completed) &&
                !a_conn_fired.exchange(true)) {
                a_connected.set_value();
            }
        });
        b.set_on_connection_state_changed([&](IceConnectionState st) {
            if ((st == IceConnectionState::Connected || st == IceConnectionState::Completed) &&
                !b_conn_fired.exchange(true)) {
                b_connected.set_value();
            }
        });
        a.set_on_application_data([&](uint8_t comp, UdpPort::Packet pkt) {
            if (comp == 1) a_got_rtp.set_value(std::move(pkt));
            if (comp == 2) a_got_rtcp.set_value(std::move(pkt));
        });
        b.set_on_application_data([&](uint8_t comp, UdpPort::Packet pkt) {
            if (comp == 1) b_got_rtp.set_value(std::move(pkt));
            if (comp == 2) b_got_rtcp.set_value(std::move(pkt));
        });

        // Trickle ICE：边收集边互换候选
        a.set_on_candidate([&](const Candidate& c) { b.add_remote_candidate(c); });
        b.set_on_candidate([&](const Candidate& c) { a.add_remote_candidate(c); });
        a.set_on_gathering_complete([&] { b.set_remote_gathering_complete(); });
        b.set_on_gathering_complete([&] { a.set_remote_gathering_complete(); });

        a.set_remote_credentials(b.local_ufrag(), b.local_pwd());
        b.set_remote_credentials(a.local_ufrag(), a.local_pwd());
        BOOST_TEST(a.start_gathering({}));
        BOOST_TEST(b.start_gathering({}));
    });

    a_connected.get_future().get();
    b_connected.get_future().get();

    // 验证双方角色已一正一反，且 RTP(1) 与 RTCP(2) 均已选中有效路径
    std::promise<void> verified;
    context.network().post_task([&] {
        BOOST_TEST(a.role() != b.role());
        BOOST_TEST(a.selected_pair(1) != nullptr && a.selected_pair(2) != nullptr);
        BOOST_TEST(b.selected_pair(1) != nullptr && b.selected_pair(2) != nullptr);
        BOOST_TEST(a.selected_pair(1)->remote_endpoint != a.selected_pair(2)->remote_endpoint);
        BOOST_TEST(a.send_application_data(1, {0x80, 0x60, 0x01}));
        BOOST_TEST(a.send_application_data(2, {0x80, 0xc8, 0x02}));
        BOOST_TEST(b.send_application_data(1, {0x80, 0x60, 0x03}));
        BOOST_TEST(b.send_application_data(2, {0x80, 0xc8, 0x04}));
        verified.set_value();
    });
    verified.get_future().get();

    BOOST_TEST(b_got_rtp.get_future().get().data == Buffer({0x80, 0x60, 0x01}));
    BOOST_TEST(b_got_rtcp.get_future().get().data == Buffer({0x80, 0xc8, 0x02}));
    BOOST_TEST(a_got_rtp.get_future().get().data == Buffer({0x80, 0x60, 0x03}));
    BOOST_TEST(a_got_rtcp.get_future().get().data == Buffer({0x80, 0xc8, 0x04}));
}

void test_triggered_check_and_prflx_discovery()
{
    RtcContext context;
    IceAgent a(context.network(), fast_ice_config(IceRole::Controlling, true));
    IceAgent b(context.network(), fast_ice_config(IceRole::Controlled, true));

    std::promise<void> a_connected;
    std::promise<void> b_connected;
    std::atomic<bool> a_fired{false};
    std::atomic<bool> b_fired{false};

    context.network().post_task([&] {
        const NetworkInterface lo{"eth0", boost::asio::ip::address_v4::loopback(), NetworkType::Ethernet, 10};
        a.set_interfaces({lo});
        b.set_interfaces({lo});

        a.set_on_connection_state_changed([&](IceConnectionState st) {
            if ((st == IceConnectionState::Connected || st == IceConnectionState::Completed) &&
                !a_fired.exchange(true)) {
                a_connected.set_value();
            }
        });
        b.set_on_connection_state_changed([&](IceConnectionState st) {
            if ((st == IceConnectionState::Connected || st == IceConnectionState::Completed) &&
                !b_fired.exchange(true)) {
                b_connected.set_value();
            }
        });

        // 仅把 B 的候选给 A，故意不给 B 任何 A 的候选 -> B 必须靠入站请求学 prflx + Triggered Check 打通
        b.set_on_candidate([&](const Candidate& c) { a.add_remote_candidate(c); });
        a.set_remote_credentials(b.local_ufrag(), b.local_pwd());
        b.set_remote_credentials(a.local_ufrag(), a.local_pwd());
        BOOST_TEST(a.start_gathering({}));
        BOOST_TEST(b.start_gathering({}));
    });

    a_connected.get_future().get();
    b_connected.get_future().get();

    std::promise<void> verified;
    context.network().post_task([&] {
        const auto* b_sel = b.selected_pair(1);
        BOOST_TEST(b_sel != nullptr);
        if (b_sel) {
            BOOST_TEST(b_sel->remote.type() == IceCandidateType::PeerReflexive);
        }
        verified.set_value();
    });
    verified.get_future().get();
}

void test_continuous_nomination_relay_then_hot_switch_to_direct()
{
    const auto loopback = boost::asio::ip::address_v4::loopback();
    const auto second_lo = boost::asio::ip::make_address_v4("127.0.0.2");
    RtcContext context;

    // 搭一个本地双口模拟 TURN 服务器（服务于 A 的 127.0.0.2 蜂窝网卡）
    UdpPort turn_client_port(context.network());
    UdpPort turn_relay_port(context.network());
    Endpoint client_a_ep;
    std::set<boost::asio::ip::address_v4> allowed_ips;
    std::map<uint16_t, Endpoint> channel_to_peer;
    std::map<Endpoint, uint16_t> peer_to_channel;
    std::atomic<int> channel_binds{0};

    auto bind_port = [&](UdpPort& port, UdpPort::ReceiveCallback on_recv) {
        std::promise<Endpoint> bound;
        BOOST_TEST(port.bind({loopback, 0}, [&](ErrorCode ec, Endpoint local) {
            BOOST_TEST(!ec);
            bound.set_value(local);
        }, std::move(on_recv)));
        return bound.get_future().get();
    };

    Endpoint relayed_addr;
    relayed_addr = bind_port(turn_relay_port, [&](ErrorCode ec, UdpPort::Packet pkt) {
        BOOST_TEST(!ec);
        if (!allowed_ips.count(pkt.remote.address().to_v4())) {
            return;
        }
        auto ch = peer_to_channel.find(pkt.remote);
        if (ch != peer_to_channel.end()) {
            TurnChannelData frame{ch->second, std::move(pkt.data)};
            BOOST_TEST(turn_client_port.send_to(client_a_ep, frame.serialize()));
        } else {
            StunPacket ind(StunMessageType::DataIndication, {
                StunPacket::encode_xor_address(AttributeType::XorPeerAddress, pkt.remote).value(),
                {AttributeType::Data, 0, std::move(pkt.data)}
            });
            BOOST_TEST(turn_client_port.send_to(client_a_ep, ind.serialize()));
        }
    });

    const auto turn_server = bind_port(turn_client_port, [&](ErrorCode ec, UdpPort::Packet pkt) {
        BOOST_TEST(!ec);
        if (TurnChannelData::is_channel_data(pkt.data.data(), pkt.data.size())) {
            TurnChannelData frame;
            if (frame.parse(pkt.data.data(), pkt.data.size())) {
                auto it = channel_to_peer.find(frame.channel_number);
                if (it != channel_to_peer.end()) {
                    BOOST_TEST(turn_relay_port.send_to(it->second, std::move(frame.payload)));
                }
            }
            return;
        }
        StunPacket req;
        if (!req.parse(pkt.data.data(), pkt.data.size())) {
            return;
        }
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
                if (req.decode_xor_address(*attr, peer)) {
                    allowed_ips.insert(peer.address().to_v4());
                }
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
            ++channel_binds;
            resp.type = StunMessageType::ChannelBindSuccessResponse;
            BOOST_TEST(turn_client_port.send_to(pkt.remote, resp.serialize()));
        } else if (req.GetType() == StunMessageType::SendIndication) {
            Endpoint peer;
            if (req.decode_xor_address(*req.find_attribute(AttributeType::XorPeerAddress), peer) &&
                allowed_ips.count(peer.address().to_v4())) {
                BOOST_TEST(turn_relay_port.send_to(peer, req.find_attribute(AttributeType::Data)->value));
            }
        }
    });

    IceAgent a(context.network(), fast_ice_config(IceRole::Controlling, true));
    IceAgent b(context.network(), fast_ice_config(IceRole::Controlled, true));

    std::promise<void> selected_relay;
    std::promise<void> switched_to_direct;
    std::atomic<bool> saw_relay{false};
    std::atomic<bool> saw_direct{false};
    std::promise<UdpPort::Packet> b_got_after_switch;
    std::atomic<bool> wait_direct_data{false};

    context.network().post_task([&] {
        // B 使用传统单口或网卡监听在 127.0.0.1；初始先只暴露给 A 的是 B 的中继可达性（模拟初始只有中继通）
        // 做法：A 初始通过单口只把 relay 候选配对到 B，快速首连选中中继并自动 ChannelBind
        b.set_interfaces({{"eth0", loopback, NetworkType::Ethernet, 10}});
        a.set_on_selected_pair_changed([&](uint8_t comp, const IceCandidatePair* pair) {
            if (comp != 1 || !pair) return;
            if (!pair->is_direct() && !saw_relay.exchange(true)) {
                selected_relay.set_value();
            } else if (pair->is_direct() && saw_relay.load() && !saw_direct.exchange(true)) {
                switched_to_direct.set_value();
            }
        });
        b.set_on_application_data([&](uint8_t, UdpPort::Packet pkt) {
            if (wait_direct_data.exchange(false)) {
                b_got_after_switch.set_value(std::move(pkt));
            }
        });

        // 仅转发 B 的候选给 A
        b.set_on_candidate([&](const Candidate& c) { a.add_remote_candidate(c); });
        a.set_remote_credentials(b.local_ufrag(), b.local_pwd());
        b.set_remote_credentials(a.local_ufrag(), a.local_pwd());

        // A 初始只有一条手动模拟的不可直连网卡（用不可达的 host 配合 TURN 中继）：
        // 直接把 A 绑定在 127.0.0.2 仅把它的 relay 候选喂进组件（不给 host 候选）实现“中继先通”
        a.bind({second_lo, 0}, [&](ErrorCode ec, Endpoint) {
            BOOST_TEST(!ec);
            BOOST_TEST(a.turn().allocate(turn_server, {}, {}, [&](Turn::Result alloc) {
                BOOST_TEST(alloc.state == StunTransactionState::Succeeded);
                auto* comp = const_cast<IceComponent*>(a.component(1));
                LocalCandidate relay_cand;
                relay_cand.port_id = 1;
                relay_cand.endpoint = alloc.relayed_address;
                relay_cand.base = alloc.relayed_address;
                relay_cand.turn_server = turn_server;
                relay_cand.network_type = NetworkType::Cellular;
                relay_cand.network_cost = 500;
                relay_cand.candidate = Candidate(
                    alloc.relayed_address.address().to_string(), alloc.relayed_address.port(), "UDP",
                    IceCandidateType::Relay, "rf-turn", 16777215u, 1);
                comp->add_local_candidate(std::move(relay_cand));
            }));
        });
        BOOST_TEST(b.start_gathering({}));
    });

    // 阶段 1：中继快速首连成功，并自动发起 ChannelBind
    selected_relay.get_future().get();

    // 阶段 2：随后 Wi-Fi 直连网卡上线，A 自动探测直连并 Continuous Nomination 热切过去！
    context.network().post_task([&] {
        BOOST_TEST(a.selected_pair(1) && !a.selected_pair(1)->is_direct());
        a.set_interfaces({{"wlan0", loopback, NetworkType::Wifi, 50}});
        BOOST_TEST(a.start_gathering({}));
    });

    switched_to_direct.get_future().get();

    // 阶段 3：验证切换后选中路径已是直连，且 B 能无缝收到应用数据
    context.network().post_task([&] {
        const auto* sel = a.selected_pair(1);
        BOOST_TEST(sel && sel->is_direct());
        BOOST_TEST(channel_binds.load() >= 1);
        wait_direct_data = true;
        BOOST_TEST(a.send_application_data(1, {'d', 'i', 'r', 'e', 'c', 't'}));
    });
    const auto pkt = b_got_after_switch.get_future().get();
    BOOST_TEST(pkt.data == Buffer({'d', 'i', 'r', 'e', 'c', 't'}));
    BOOST_TEST(pkt.remote != relayed_addr);
}

void test_multi_interface_failover_hot_switch()
{
    const auto eth_ip = boost::asio::ip::address_v4::loopback();           // 127.0.0.1 (Ethernet, cost=10)
    const auto cell_ip = boost::asio::ip::make_address_v4("127.0.0.2");    // 127.0.0.2 (Cellular, cost=500)
    RtcContext context;
    IceAgent a(context.network(), fast_ice_config(IceRole::Controlling, true));
    IceAgent b(context.network(), fast_ice_config(IceRole::Controlled, true));

    std::promise<void> eth_selected;
    std::promise<void> switched_to_cell;
    std::atomic<bool> saw_eth{false};
    std::atomic<bool> saw_cell{false};
    std::promise<UdpPort::Packet> b_got_cell_data;

    context.network().post_task([&] {
        a.set_interfaces({
            {"eth0", eth_ip, NetworkType::Ethernet, 10},
            {"wwan0", cell_ip, NetworkType::Cellular, 500}
        });
        b.set_interfaces({{"eth0", eth_ip, NetworkType::Ethernet, 10}});

        a.set_on_selected_pair_changed([&](uint8_t comp, const IceCandidatePair* pair) {
            if (comp != 1 || !pair) return;
            if (pair->local.endpoint.address() == eth_ip && !saw_eth.exchange(true)) {
                eth_selected.set_value();
            } else if (pair->local.endpoint.address() == cell_ip && saw_eth.load() && !saw_cell.exchange(true)) {
                switched_to_cell.set_value();
            }
        });
        b.set_on_application_data([&](uint8_t, UdpPort::Packet pkt) {
            if (pkt.remote.address() == cell_ip) {
                b_got_cell_data.set_value(std::move(pkt));
            }
        });

        a.set_on_candidate([&](const Candidate& c) { b.add_remote_candidate(c); });
        b.set_on_candidate([&](const Candidate& c) { a.add_remote_candidate(c); });
        a.set_remote_credentials(b.local_ufrag(), b.local_pwd());
        b.set_remote_credentials(a.local_ufrag(), a.local_pwd());
        BOOST_TEST(a.start_gathering({}));
        BOOST_TEST(b.start_gathering({}));
    });

    // 1. 初始优先选中低成本 Ethernet (127.0.0.1)
    eth_selected.get_future().get();

    // 等双网卡都完成检查进入 Valid List 后，突然拔掉 Ethernet，只留 Cellular (127.0.0.2)
    context.network().post_delayed_task([&] {
        BOOST_TEST(a.selected_pair(1) && a.selected_pair(1)->local.endpoint.address() == eth_ip);
        a.set_interfaces({{"wwan0", cell_ip, NetworkType::Cellular, 500}});
    }, TimeDelta::Millis(120));

    // 2. 验证自动毫秒级切到热备 Cellular (127.0.0.2)
    switched_to_cell.get_future().get();

    context.network().post_task([&] {
        BOOST_TEST(a.selected_pair(1) && a.selected_pair(1)->local.endpoint.address() == cell_ip);
        BOOST_TEST(a.send_application_data(1, {'4', 'g', '-', 'o', 'k'}));
    });
    const auto pkt = b_got_cell_data.get_future().get();
    BOOST_TEST(pkt.remote.address() == cell_ip);
    BOOST_TEST(pkt.data == Buffer({'4', 'g', '-', 'o', 'k'}));
}

void test_consent_timeout_and_ice_restart()
{
    const auto lo_ip = boost::asio::ip::address_v4::loopback();
    RtcContext context;

    auto cfg_a = fast_ice_config(IceRole::Controlling, true);
    cfg_a.consent_min = TimeDelta::Millis(40);
    cfg_a.consent_max = TimeDelta::Millis(60);
    cfg_a.consent_timeout = TimeDelta::Millis(180);
    IceAgent a(context.network(), cfg_a);
    IceAgent b(context.network(), fast_ice_config(IceRole::Controlled, true));

    std::promise<void> connected;
    std::promise<void> disconnected;
    std::atomic<bool> conn_fired{false};
    std::atomic<bool> disc_fired{false};

    context.network().post_task([&] {
        const NetworkInterface lo{"eth0", lo_ip, NetworkType::Ethernet, 10};
        a.set_interfaces({lo});
        b.set_interfaces({lo});
        a.set_on_connection_state_changed([&](IceConnectionState st) {
            if ((st == IceConnectionState::Connected || st == IceConnectionState::Completed) &&
                !conn_fired.exchange(true)) {
                connected.set_value();
            } else if (st == IceConnectionState::Disconnected && conn_fired.load() && !disc_fired.exchange(true)) {
                disconnected.set_value();
            }
        });
        a.set_on_candidate([&](const Candidate& c) { b.add_remote_candidate(c); });
        b.set_on_candidate([&](const Candidate& c) { a.add_remote_candidate(c); });
        a.set_remote_credentials(b.local_ufrag(), b.local_pwd());
        b.set_remote_credentials(a.local_ufrag(), a.local_pwd());
        BOOST_TEST(a.start_gathering({}));
        BOOST_TEST(b.start_gathering({}));
    });
    connected.get_future().get();

    // 1. 断开 B（不再应答 Consent 检查），A 应在 ~180ms 后进入 Disconnected 并停止发应用数据
    context.network().post_task([&] { b.close(); });
    disconnected.get_future().get();

    std::promise<void> send_blocked;
    context.network().post_task([&] {
        BOOST_TEST(a.connection_state() == IceConnectionState::Disconnected);
        BOOST_TEST(!a.send_application_data(1, {1, 2, 3}));
        send_blocked.set_value();
    });
    send_blocked.get_future().get();

    // 2. ICE Restart：A 重启并更换凭据后与新对端 C 重新建连互通
    IceAgent c(context.network(), fast_ice_config(IceRole::Controlled, true));
    std::promise<void> reconnected;
    std::atomic<bool> reconn_fired{false};
    std::promise<UdpPort::Packet> c_got_data;

    context.network().post_task([&] {
        const auto old_ufrag = a.local_ufrag();
        BOOST_TEST(a.restart_ice());
        BOOST_TEST(a.local_ufrag() != old_ufrag);

        c.set_interfaces({{"eth0", lo_ip, NetworkType::Ethernet, 10}});
        a.set_on_connection_state_changed([&](IceConnectionState st) {
            if ((st == IceConnectionState::Connected || st == IceConnectionState::Completed) &&
                !reconn_fired.exchange(true)) {
                reconnected.set_value();
            }
        });
        c.set_on_application_data([&](uint8_t, UdpPort::Packet pkt) {
            c_got_data.set_value(std::move(pkt));
        });
        a.set_on_candidate([&](const Candidate& cand) { c.add_remote_candidate(cand); });
        c.set_on_candidate([&](const Candidate& cand) { a.add_remote_candidate(cand); });
        a.set_remote_credentials(c.local_ufrag(), c.local_pwd());
        c.set_remote_credentials(a.local_ufrag(), a.local_pwd());
        BOOST_TEST(a.start_gathering({}));
        BOOST_TEST(c.start_gathering({}));
    });

    reconnected.get_future().get();
    context.network().post_task([&] {
        BOOST_TEST(a.send_application_data(1, {'r', 'e', 's', 't', 'a', 'r', 't'}));
    });
    BOOST_TEST(c_got_data.get_future().get().data == Buffer({'r', 'e', 's', 't', 'a', 'r', 't'}));
}

void test_network_monitor_os_events()
{
    RtcContext context;
    NetworkMonitor monitor(context.network());
    std::promise<void> started;
    bool using_os = false;
    context.network().post_task([&] {
        monitor.start([&](const std::vector<NetworkInterface>&) {
            using_os = monitor.using_os_events();
            started.set_value();
        }, TimeDelta::Millis(100));
    });
    started.get_future().get();
    // 启动后无论系统是否支持 AF_NETLINK（支持时 using_os == true，受限环境自动降级轮询）都能安全启停与切手动模式
    std::promise<void> stopped;
    context.network().post_task([&] {
        (void)using_os;
        int manual_updates = 0;
        monitor.start([&](const std::vector<NetworkInterface>&) { ++manual_updates; }, TimeDelta::Millis(100));
        monitor.set_interfaces({{"eth0", boost::asio::ip::address_v4::loopback(), NetworkType::Ethernet, 10}});
        BOOST_TEST(!monitor.using_os_events());
        BOOST_TEST(manual_updates >= 1);
        monitor.stop();
        stopped.set_value();
    });
    stopped.get_future().get();
}

void test_seamless_ice_restart_no_media_interruption()
{
    const auto lo_ip = boost::asio::ip::address_v4::loopback();
    RtcContext context;
    IceAgent a(context.network(), fast_ice_config(IceRole::Controlling, true));
    IceAgent b(context.network(), fast_ice_config(IceRole::Controlled, true));

    std::promise<void> a_initial_connected;
    std::promise<void> b_initial_connected;
    std::atomic<bool> a_initial_fired{false};
    std::atomic<bool> b_initial_fired{false};
    std::promise<UdpPort::Packet> b_got_during_restart;
    std::promise<UdpPort::Packet> a_got_during_restart;
    std::promise<UdpPort::Packet> b_got_after_restart;
    std::promise<void> a_new_selected;
    std::atomic<bool> wait_new_selected{false};
    std::atomic<bool> new_selected_fired{false};

    context.network().post_task([&] {
        const NetworkInterface lo{"eth0", lo_ip, NetworkType::Ethernet, 10};
        a.set_interfaces({lo});
        b.set_interfaces({lo});
        a.set_on_connection_state_changed([&](IceConnectionState st) {
            if ((st == IceConnectionState::Connected || st == IceConnectionState::Completed) &&
                !a_initial_fired.exchange(true)) {
                a_initial_connected.set_value();
            }
        });
        b.set_on_connection_state_changed([&](IceConnectionState st) {
            if ((st == IceConnectionState::Connected || st == IceConnectionState::Completed) &&
                !b_initial_fired.exchange(true)) {
                b_initial_connected.set_value();
            }
        });
        a.set_on_selected_pair_changed([&](uint8_t comp, const IceCandidatePair* pair) {
            if (comp == 1 && pair && wait_new_selected.load() && !new_selected_fired.exchange(true)) {
                a_new_selected.set_value();
            }
        });
        b.set_on_application_data([&](uint8_t, UdpPort::Packet pkt) {
            if (pkt.data == Buffer({'m', 'i', 'd', '-', 'a'})) {
                b_got_during_restart.set_value(std::move(pkt));
            } else if (pkt.data == Buffer({'n', 'e', 'w', '-', 'a'})) {
                b_got_after_restart.set_value(std::move(pkt));
            }
        });
        a.set_on_application_data([&](uint8_t, UdpPort::Packet pkt) {
            if (pkt.data == Buffer({'m', 'i', 'd', '-', 'b'})) {
                a_got_during_restart.set_value(std::move(pkt));
            }
        });

        a.set_on_candidate([&](const Candidate& c) { b.add_remote_candidate(c); });
        b.set_on_candidate([&](const Candidate& c) { a.add_remote_candidate(c); });
        a.set_remote_credentials(b.local_ufrag(), b.local_pwd());
        b.set_remote_credentials(a.local_ufrag(), a.local_pwd());
        BOOST_TEST(a.start_gathering({}));
        BOOST_TEST(b.start_gathering({}));
    });
    a_initial_connected.get_future().get();
    b_initial_connected.get_future().get();

    // 1. 触发无缝 ICE Restart：在尚未互换新凭据和候选的过渡期内，双向媒体持续不断流！
    std::promise<void> mid_sent;
    context.network().post_task([&] {
        const auto old_a_ufrag = a.local_ufrag();
        const auto old_b_ufrag = b.local_ufrag();
        BOOST_TEST(a.restart_ice(true));
        BOOST_TEST(b.restart_ice(true));
        BOOST_TEST(a.local_ufrag() != old_a_ufrag && b.local_ufrag() != old_b_ufrag);

        // 新轮次尚无 selected_pair，但保留了 fallback_path 且保持 Connected，不断流！
        BOOST_TEST(a.selected_pair(1) == nullptr);
        BOOST_TEST(a.component(1)->has_fallback_path());
        BOOST_TEST(b.component(1)->has_fallback_path());
        BOOST_TEST(a.connection_state() == IceConnectionState::Connected);
        BOOST_TEST(b.connection_state() == IceConnectionState::Connected);

        BOOST_TEST(a.send_application_data(1, {'m', 'i', 'd', '-', 'a'}));
        BOOST_TEST(b.send_application_data(1, {'m', 'i', 'd', '-', 'b'}));
        mid_sent.set_value();
    });
    mid_sent.get_future().get();
    BOOST_TEST(b_got_during_restart.get_future().get().data == Buffer({'m', 'i', 'd', '-', 'a'}));
    BOOST_TEST(a_got_during_restart.get_future().get().data == Buffer({'m', 'i', 'd', '-', 'b'}));

    // 2. 交换新凭据并完成新轮次收集/检查，确认自动释放旧兜底并切换到新路径
    context.network().post_task([&] {
        wait_new_selected = true;
        a.set_remote_credentials(b.local_ufrag(), b.local_pwd());
        b.set_remote_credentials(a.local_ufrag(), a.local_pwd());
        BOOST_TEST(a.start_gathering({}));
        BOOST_TEST(b.start_gathering({}));
    });
    a_new_selected.get_future().get();

    context.network().post_task([&] {
        BOOST_TEST(a.selected_pair(1) != nullptr);
        BOOST_TEST(!a.component(1)->has_fallback_path());
        BOOST_TEST(a.send_application_data(1, {'n', 'e', 'w', '-', 'a'}));
    });
    BOOST_TEST(b_got_after_restart.get_future().get().data == Buffer({'n', 'e', 'w', '-', 'a'}));
}

}  // 匿名命名空间

int main()
{
    test_pair_priority_dedup_and_cross_component_unfreeze();
    test_dual_component_rtcp_and_role_conflict();
    test_triggered_check_and_prflx_discovery();
    test_continuous_nomination_relay_then_hot_switch_to_direct();
    test_multi_interface_failover_hot_switch();
    test_consent_timeout_and_ice_restart();
    test_network_monitor_os_events();
    test_seamless_ice_restart_no_media_interruption();
    return boost::report_errors();
}
