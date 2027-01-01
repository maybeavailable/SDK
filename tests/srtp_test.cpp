#include "dtls/dtls_certificate.h"
#include "ice/iceagent.h"
#include "rtc_context.h"
#include "srtp/srtp_session.h"
#include "srtp/srtp_transport.h"
#include <atomic>
#include <future>
#include <memory>
#include <utility>
#include <vector>
#include <boost/core/lightweight_test.hpp>
#include <boost/endian/conversion.hpp>

namespace {

using Buffer = UdpPort::Buffer;

// 构造合法 RTP 报文：12 字节固定头 (V=2, PT=96) + 自定义载荷
Buffer make_rtp(uint16_t seq, uint32_t ts, uint32_t ssrc, const Buffer& payload)
{
    Buffer pkt(12 + payload.size(), 0);
    pkt[0] = 0x80; // V=2
    pkt[1] = 96;   // PT=96 (dynamic)
    boost::endian::store_big_u16(pkt.data() + 2, seq);
    boost::endian::store_big_u32(pkt.data() + 4, ts);
    boost::endian::store_big_u32(pkt.data() + 8, ssrc);
    std::copy(payload.begin(), payload.end(), pkt.begin() + 12);
    return pkt;
}

// 构造合法 RTCP Sender Report (PT=200, 28 字节)
Buffer make_rtcp_sr(uint32_t ssrc, uint32_t packet_count)
{
    Buffer pkt(28, 0);
    pkt[0] = 0x80; // V=2, RC=0
    pkt[1] = 200;  // PT=200 (SR)
    boost::endian::store_big_u16(pkt.data() + 2, 6); // length in 32-bit words minus 1
    boost::endian::store_big_u32(pkt.data() + 4, ssrc);
    boost::endian::store_big_u32(pkt.data() + 20, packet_count);
    return pkt;
}

void test_srtp_session_all_suites_and_security()
{
    struct Case {
        SrtpCryptoSuite suite;
        std::size_t key_len;
        std::size_t rtp_overhead;
        std::size_t rtcp_overhead; // 含 4 字节 SRTCP Index + Auth Tag
    };
    const std::vector<Case> cases = {
        {SrtpCryptoSuite::AeadAes128Gcm,   28, 16, 20},
        {SrtpCryptoSuite::AeadAes256Gcm,   44, 16, 20},
        {SrtpCryptoSuite::Aes128CmSha1_80, 30, 10, 14},
        {SrtpCryptoSuite::Aes128CmSha1_32, 30,  4, 14}, // RFC 5764 §4.1.2: RTCP 保持 80-bit Tag
    };

    for (const auto& c : cases) {
        std::vector<uint8_t> key(c.key_len);
        for (std::size_t i = 0; i < key.size(); ++i) {
            key[i] = static_cast<uint8_t>(i * 7 + 3);
        }

        SrtpSession out(SrtpSession::Direction::Outbound);
        SrtpSession in(SrtpSession::Direction::Inbound);
        BOOST_TEST(!out.active() && !in.active());
        BOOST_TEST(!out.set_key(c.suite, {1, 2, 3})); // 长度错误必须失败
        BOOST_TEST(out.set_key(c.suite, key));
        BOOST_TEST(in.set_key(c.suite, key));

        // 1. RTP 加解密
        const Buffer plain_rtp = make_rtp(1, 3000, 0x11223344u, {'a', 'u', 'd', 'i', 'o', '-', '1'});
        Buffer rtp_wire = plain_rtp;
        BOOST_TEST(out.protect_rtp(rtp_wire));
        BOOST_TEST_EQ(rtp_wire.size(), plain_rtp.size() + c.rtp_overhead);
        BOOST_TEST(rtp_wire != plain_rtp);

        // 重放检测用副本
        const Buffer replay_copy = rtp_wire;
        // 篡改检测用副本
        Buffer tampered = rtp_wire;
        tampered.back() ^= 0x01;
        BOOST_TEST(!in.unprotect_rtp(tampered));
        BOOST_TEST_EQ(in.stats().auth_failures, 1u);

        BOOST_TEST(in.unprotect_rtp(rtp_wire));
        BOOST_TEST(rtp_wire == plain_rtp);
        BOOST_TEST_EQ(in.stats().rtp_packets, 1u);

        // 重放同一个密文包必须被拦截
        Buffer replay_buf = replay_copy;
        BOOST_TEST(!in.unprotect_rtp(replay_buf));
        BOOST_TEST_EQ(in.stats().replay_failures, 1u);

        // 2. RTCP 加解密
        const Buffer plain_rtcp = make_rtcp_sr(0x11223344u, 42);
        Buffer rtcp_wire = plain_rtcp;
        BOOST_TEST(out.protect_rtcp(rtcp_wire));
        BOOST_TEST_EQ(rtcp_wire.size(), plain_rtcp.size() + c.rtcp_overhead);
        BOOST_TEST(rtcp_wire != plain_rtcp);

        BOOST_TEST(in.unprotect_rtcp(rtcp_wire));
        BOOST_TEST(rtcp_wire == plain_rtcp);
        BOOST_TEST_EQ(in.stats().rtcp_packets, 1u);

        // 3. 短包与方向防误用
        Buffer short_rtp(11, 0x80);
        Buffer short_rtcp(7, 0x80);
        BOOST_TEST(!out.protect_rtp(short_rtp));
        BOOST_TEST(!out.protect_rtcp(short_rtcp));
        BOOST_TEST(!in.protect_rtp(rtp_wire));
        BOOST_TEST(!out.unprotect_rtp(rtp_wire));
    }

    // 4. 验证 update_key 密钥轮换
    std::vector<uint8_t> key1(28, 0x11);
    std::vector<uint8_t> key2(28, 0x22);
    SrtpSession out(SrtpSession::Direction::Outbound);
    SrtpSession in(SrtpSession::Direction::Inbound);
    BOOST_TEST(out.set_key(SrtpCryptoSuite::AeadAes128Gcm, key1));
    BOOST_TEST(in.set_key(SrtpCryptoSuite::AeadAes128Gcm, key1));

    BOOST_TEST(out.update_key(SrtpCryptoSuite::AeadAes128Gcm, key2));
    BOOST_TEST(in.update_key(SrtpCryptoSuite::AeadAes128Gcm, key2));
    const Buffer plain = make_rtp(10, 9000, 0x55667788u, {'k', 'e', 'y', '2'});
    Buffer wire = plain;
    BOOST_TEST(out.protect_rtp(wire));
    BOOST_TEST(in.unprotect_rtp(wire));
    BOOST_TEST(wire == plain);
}

IceConfig fast_ice_cfg(IceRole role, bool rtcp_mux)
{
    IceConfig cfg;
    cfg.rtcp_mux = rtcp_mux;
    cfg.role = role;
    cfg.ta = TimeDelta::Millis(10);
    cfg.backup_ping_interval = TimeDelta::Millis(80);
    cfg.switch_cooldown = TimeDelta::Millis(40);
    cfg.stun_retry_policy = {TimeDelta::Millis(40), 3, 2};
    return cfg;
}

void test_srtp_transport_rtcp_mux_end_to_end()
{
    const auto lo_ip = boost::asio::ip::address_v4::loopback();
    RtcContext context;
    IceAgent ice_a(context.network(), fast_ice_cfg(IceRole::Controlling, true));
    IceAgent ice_b(context.network(), fast_ice_cfg(IceRole::Controlled, true));
    auto cert_a = DtlsCertificate::generate();
    auto cert_b = DtlsCertificate::generate();

    std::unique_ptr<SrtpTransport> srtp_a;
    std::unique_ptr<SrtpTransport> srtp_b;
    std::promise<void> a_writable;
    std::promise<void> b_writable;
    std::promise<Buffer> b_got_rtp;
    std::promise<Buffer> b_got_rtcp;
    std::promise<Buffer> b_got_dtls;
    std::promise<Buffer> a_got_rtp;
    std::promise<Buffer> a_got_rtcp;

    context.network().post_task([&] {
        srtp_a = std::make_unique<SrtpTransport>(ice_a, cert_a);
        srtp_b = std::make_unique<SrtpTransport>(ice_b, cert_b);
        BOOST_TEST(srtp_a->rtcp_mux() && srtp_b->rtcp_mux());
        BOOST_TEST(srtp_a->set_dtls_role(DtlsRole::Client));
        BOOST_TEST(srtp_b->set_dtls_role(DtlsRole::Server));
        BOOST_TEST(srtp_a->set_remote_fingerprint(cert_b->fingerprint()));
        BOOST_TEST(srtp_b->set_remote_fingerprint(cert_a->fingerprint()));

        srtp_a->set_on_writable_changed([&](bool w) { if (w) a_writable.set_value(); });
        srtp_b->set_on_writable_changed([&](bool w) { if (w) b_writable.set_value(); });
        srtp_b->set_on_rtp([&](Buffer p) { b_got_rtp.set_value(std::move(p)); });
        srtp_b->set_on_rtcp([&](Buffer p) { b_got_rtcp.set_value(std::move(p)); });
        srtp_b->set_on_dtls_data([&](Buffer p) { b_got_dtls.set_value(std::move(p)); });
        srtp_a->set_on_rtp([&](Buffer p) { a_got_rtp.set_value(std::move(p)); });
        srtp_a->set_on_rtcp([&](Buffer p) { a_got_rtcp.set_value(std::move(p)); });

        ice_a.set_on_connection_state_changed([&](IceConnectionState st) {
            if (srtp_a) srtp_a->on_ice_state_changed(st);
        });
        ice_b.set_on_connection_state_changed([&](IceConnectionState st) {
            if (srtp_b) srtp_b->on_ice_state_changed(st);
        });

        const NetworkInterface lo{"eth0", lo_ip, NetworkType::Ethernet, 10};
        ice_a.set_interfaces({lo});
        ice_b.set_interfaces({lo});
        ice_a.set_on_candidate([&](const Candidate& c) { ice_b.add_remote_candidate(c); });
        ice_b.set_on_candidate([&](const Candidate& c) { ice_a.add_remote_candidate(c); });
        ice_a.set_remote_credentials(ice_b.local_ufrag(), ice_b.local_pwd());
        ice_b.set_remote_credentials(ice_a.local_ufrag(), ice_a.local_pwd());
        BOOST_TEST(ice_a.start_gathering({}));
        BOOST_TEST(ice_b.start_gathering({}));
    });

    a_writable.get_future().get();
    b_writable.get_future().get();

    const Buffer rtp_a2b = make_rtp(100, 12000, 0x01020304u, {'v', 'i', 'd', 'e', 'o'});
    const Buffer rtcp_a2b = make_rtcp_sr(0x01020304u, 10);
    const Buffer dtls_a2b = {'s', 'c', 't', 'p', '-', 'd', 'a', 't', 'a'};
    const Buffer rtp_b2a = make_rtp(200, 24000, 0x05060708u, {'a', 'u', 'd', 'i', 'o'});
    const Buffer rtcp_b2a = make_rtcp_sr(0x05060708u, 20);

    context.network().post_task([&] {
        BOOST_TEST(srtp_a->is_writable() && srtp_b->is_writable());
        BOOST_TEST(srtp_a->send_rtp(rtp_a2b));
        BOOST_TEST(srtp_a->send_rtcp(rtcp_a2b));
        BOOST_TEST(srtp_a->send_dtls_data(dtls_a2b));
        BOOST_TEST(srtp_b->send_rtp(rtp_b2a));
        BOOST_TEST(srtp_b->send_rtcp(rtcp_b2a));
    });

    BOOST_TEST(b_got_rtp.get_future().get() == rtp_a2b);
    BOOST_TEST(b_got_rtcp.get_future().get() == rtcp_a2b);
    BOOST_TEST(b_got_dtls.get_future().get() == dtls_a2b);
    BOOST_TEST(a_got_rtp.get_future().get() == rtp_b2a);
    BOOST_TEST(a_got_rtcp.get_future().get() == rtcp_b2a);

    std::promise<void> done;
    context.network().post_task([&] {
        const auto b_stats = srtp_b->recv_stats(1);
        BOOST_TEST(b_stats && b_stats->rtp_packets == 1u && b_stats->rtcp_packets == 1u &&
                   b_stats->auth_failures == 0u && b_stats->replay_failures == 0u);
        srtp_a.reset();
        srtp_b.reset();
        ice_a.close();
        ice_b.close();
        done.set_value();
    });
    done.get_future().get();
}

void test_srtp_separate_rtcp_failover_and_seamless_restart()
{
    const auto eth_ip = boost::asio::ip::address_v4::loopback();
    const auto cell_ip = boost::asio::ip::make_address_v4("127.0.0.2");
    RtcContext context;

    // 独立 RTCP（rtcp_mux = false）+ 双网卡（Ethernet + Cellular）
    IceAgent ice_a(context.network(), fast_ice_cfg(IceRole::Controlling, false));
    IceAgent ice_b(context.network(), fast_ice_cfg(IceRole::Controlled, false));
    auto cert_a = DtlsCertificate::generate();
    auto cert_b = DtlsCertificate::generate();

    std::unique_ptr<SrtpTransport> srtp_a;
    std::unique_ptr<SrtpTransport> srtp_b;
    std::promise<void> a_writable;
    std::promise<void> b_writable;
    std::promise<void> failover_comp1;
    std::promise<void> failover_comp2;
    std::atomic<bool> watch_failover{false};
    std::atomic<bool> failover1_fired{false};
    std::atomic<bool> failover2_fired{false};

    std::vector<Buffer> b_rtps;
    std::vector<Buffer> b_rtcps;
    std::promise<void> got_1_rtp;
    std::promise<void> got_1_rtcp;
    std::promise<void> got_3_rtp;
    std::promise<void> got_3_rtcp;

    context.network().post_task([&] {
        srtp_a = std::make_unique<SrtpTransport>(ice_a, cert_a);
        srtp_b = std::make_unique<SrtpTransport>(ice_b, cert_b);
        BOOST_TEST(!srtp_a->rtcp_mux() && !srtp_b->rtcp_mux());
        BOOST_TEST(srtp_a->set_dtls_role(DtlsRole::Client));
        BOOST_TEST(srtp_b->set_dtls_role(DtlsRole::Server));
        BOOST_TEST(srtp_a->set_remote_fingerprint(cert_b->fingerprint()));
        BOOST_TEST(srtp_b->set_remote_fingerprint(cert_a->fingerprint()));

        srtp_a->set_on_writable_changed([&](bool w) { if (w) a_writable.set_value(); });
        srtp_b->set_on_writable_changed([&](bool w) { if (w) b_writable.set_value(); });
        srtp_b->set_on_rtp([&](Buffer p) {
            b_rtps.push_back(std::move(p));
            if (b_rtps.size() == 1u) got_1_rtp.set_value();
            if (b_rtps.size() == 3u) got_3_rtp.set_value();
        });
        srtp_b->set_on_rtcp([&](Buffer p) {
            b_rtcps.push_back(std::move(p));
            if (b_rtcps.size() == 1u) got_1_rtcp.set_value();
            if (b_rtcps.size() == 3u) got_3_rtcp.set_value();
        });

        ice_a.set_on_connection_state_changed([&](IceConnectionState st) {
            if (srtp_a) srtp_a->on_ice_state_changed(st);
        });
        ice_b.set_on_connection_state_changed([&](IceConnectionState st) {
            if (srtp_b) srtp_b->on_ice_state_changed(st);
        });
        ice_a.set_on_selected_pair_changed([&](uint8_t comp, const IceCandidatePair* pair) {
            if (!pair || !watch_failover.load() || pair->local.endpoint.address() != cell_ip) {
                return;
            }
            if (comp == 1 && !failover1_fired.exchange(true)) {
                failover_comp1.set_value();
            } else if (comp == 2 && !failover2_fired.exchange(true)) {
                failover_comp2.set_value();
            }
        });

        ice_a.set_interfaces({
            {"eth0", eth_ip, NetworkType::Ethernet, 10},
            {"wwan0", cell_ip, NetworkType::Cellular, 500}
        });
        ice_b.set_interfaces({{"eth0", eth_ip, NetworkType::Ethernet, 10}});
        ice_a.set_on_candidate([&](const Candidate& c) { ice_b.add_remote_candidate(c); });
        ice_b.set_on_candidate([&](const Candidate& c) { ice_a.add_remote_candidate(c); });
        ice_a.set_remote_credentials(ice_b.local_ufrag(), ice_b.local_pwd());
        ice_b.set_remote_credentials(ice_a.local_ufrag(), ice_a.local_pwd());
        BOOST_TEST(ice_a.start_gathering({}));
        BOOST_TEST(ice_b.start_gathering({}));
    });

    a_writable.get_future().get();
    b_writable.get_future().get();

    const Buffer rtp1 = make_rtp(1, 1000, 0xaabbccddu, {'p', 'k', 't', '1'});
    const Buffer rtcp1 = make_rtcp_sr(0xaabbccddu, 1);
    const Buffer rtp2 = make_rtp(2, 2000, 0xaabbccddu, {'p', 'k', 't', '2'});
    const Buffer rtcp2 = make_rtcp_sr(0xaabbccddu, 2);
    const Buffer rtp3 = make_rtp(3, 3000, 0xaabbccddu, {'p', 'k', 't', '3'});
    const Buffer rtcp3 = make_rtcp_sr(0xaabbccddu, 3);

    // 1. 初始在 Ethernet 上发第 1 组 RTP + 独立 RTCP，确认 B 收到后再拔掉 Ethernet 热切到 Cellular
    context.network().post_task([&] {
        BOOST_TEST(srtp_a->send_rtp(rtp1));
        BOOST_TEST(srtp_a->send_rtcp(rtcp1));
    });
    got_1_rtp.get_future().get();
    got_1_rtcp.get_future().get();

    context.network().post_delayed_task([&] {
        watch_failover = true;
        ice_a.set_interfaces({{"wwan0", cell_ip, NetworkType::Cellular, 500}});
    }, TimeDelta::Millis(120));

    failover_comp1.get_future().get();
    failover_comp2.get_future().get();

    // 2. 切到 Cellular 后立即发第 2 组；接着无缝 ICE Restart 过渡期发第 3 组（全程不重握 DTLS、不重置 SRTP！）
    context.network().post_task([&] {
        BOOST_TEST(srtp_a->send_rtp(rtp2));
        BOOST_TEST(srtp_a->send_rtcp(rtcp2));
        BOOST_TEST(ice_a.restart_ice(true));
        BOOST_TEST(ice_b.restart_ice(true));
        BOOST_TEST(srtp_a->send_rtp(rtp3));
        BOOST_TEST(srtp_a->send_rtcp(rtcp3));
    });

    got_3_rtp.get_future().get();
    got_3_rtcp.get_future().get();

    std::promise<void> done;
    context.network().post_task([&] {
        BOOST_TEST(b_rtps.size() == 3u && b_rtps[0] == rtp1 && b_rtps[1] == rtp2 && b_rtps[2] == rtp3);
        BOOST_TEST(b_rtcps.size() == 3u && b_rtcps[0] == rtcp1 && b_rtcps[1] == rtcp2 && b_rtcps[2] == rtcp3);
        const auto rtp_stats = srtp_b->recv_stats(1);
        const auto rtcp_stats = srtp_b->recv_stats(2);
        BOOST_TEST(rtp_stats && rtp_stats->rtp_packets == 3u && rtp_stats->auth_failures == 0u);
        BOOST_TEST(rtcp_stats && rtcp_stats->rtcp_packets == 3u && rtcp_stats->auth_failures == 0u);
        srtp_a.reset();
        srtp_b.reset();
        ice_a.close();
        ice_b.close();
        done.set_value();
    });
    done.get_future().get();
}

}  // 匿名命名空间

int main()
{
    test_srtp_session_all_suites_and_security();
    test_srtp_transport_rtcp_mux_end_to_end();
    test_srtp_separate_rtcp_failover_and_seamless_restart();
    return boost::report_errors();
}
