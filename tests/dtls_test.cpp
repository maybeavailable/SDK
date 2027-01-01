#include "dtls/dtls_certificate.h"
#include "dtls/dtls_transport.h"
#include "ice/iceagent.h"
#include "rtc_context.h"
#include <atomic>
#include <future>
#include <memory>
#include <string>
#include <utility>
#include <vector>
#include <boost/core/lightweight_test.hpp>

namespace {

using Buffer = UdpPort::Buffer;

void test_certificate_and_fingerprint()
{
    auto cert_a = DtlsCertificate::generate();
    auto cert_b = DtlsCertificate::generate();
    BOOST_TEST(cert_a && cert_b);
    BOOST_TEST_EQ(cert_a->fingerprint().algorithm, "sha-256");
    BOOST_TEST_EQ(cert_a->fingerprint().digest.size(), 32u);
    BOOST_TEST(cert_a->fingerprint() != cert_b->fingerprint());

    const auto hex = cert_a->fingerprint().to_hex_string();
    BOOST_TEST_EQ(hex.size(), 32u * 3 - 1);
    const auto parsed = DtlsFingerprint::parse("SHA-256", hex);
    BOOST_TEST(parsed.has_value() && *parsed == cert_a->fingerprint());

    // 拒绝弱算法与非法十六进制
    BOOST_TEST(!DtlsFingerprint::parse("md5", "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99").has_value());
    BOOST_TEST(!DtlsFingerprint::parse("sha-1", "AA:BB:CC").has_value());
    BOOST_TEST(!DtlsFingerprint::parse("sha-256", "ZZ:BB").has_value());

    // RFC 7983 & RFC 5761 分流判定
    const Buffer dtls_pkt(13, 22);
    const Buffer rtp_pkt{0x80, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const Buffer rtcp_pkt{0x80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const Buffer stun_pkt(20, 0x00);
    BOOST_TEST(DtlsTransport::is_dtls_packet(dtls_pkt.data(), dtls_pkt.size()));
    BOOST_TEST(!DtlsTransport::is_dtls_packet(rtp_pkt.data(), rtp_pkt.size()));
    BOOST_TEST(!DtlsTransport::is_dtls_packet(stun_pkt.data(), stun_pkt.size()));
    BOOST_TEST(DtlsTransport::is_rtp_or_rtcp_packet(rtp_pkt.data(), rtp_pkt.size()));
    BOOST_TEST(!DtlsTransport::is_rtcp_packet(rtp_pkt.data(), rtp_pkt.size()));
    BOOST_TEST(DtlsTransport::is_rtcp_packet(rtcp_pkt.data(), rtcp_pkt.size()));
}

void test_handshake_srtp_keys_and_app_data()
{
    RtcContext context;
    auto cert_c = DtlsCertificate::generate();
    auto cert_s = DtlsCertificate::generate();

    std::unique_ptr<DtlsTransport> client;
    std::unique_ptr<DtlsTransport> server;

    std::promise<SrtpKeyingMaterial> client_keys;
    std::promise<SrtpKeyingMaterial> server_keys;
    std::promise<Buffer> server_got_data;
    std::promise<Buffer> client_got_data;
    std::promise<void> server_closed;
    int wire_packets = 0;

    context.network().post_task([&] {
        client = std::make_unique<DtlsTransport>(
            context.network(), cert_c,
            [&](Buffer pkt) {
                ++wire_packets;
                context.network().post_task([&, pkt = std::move(pkt)]() mutable {
                    if (server) server->handle_packet(std::move(pkt));
                });
                return true;
            });
        server = std::make_unique<DtlsTransport>(
            context.network(), cert_s,
            [&](Buffer pkt) {
                ++wire_packets;
                context.network().post_task([&, pkt = std::move(pkt)]() mutable {
                    if (client) client->handle_packet(std::move(pkt));
                });
                return true;
            });

        client->set_on_srtp_keys([&](const SrtpKeyingMaterial& k) { client_keys.set_value(k); });
        server->set_on_srtp_keys([&](const SrtpKeyingMaterial& k) { server_keys.set_value(k); });
        client->set_on_application_data([&](Buffer data) { client_got_data.set_value(std::move(data)); });
        server->set_on_application_data([&](Buffer data) { server_got_data.set_value(std::move(data)); });
        server->set_on_state_changed([&](DtlsTransportState st) {
            if (st == DtlsTransportState::Closed) {
                server_closed.set_value();
            }
        });

        BOOST_TEST(client->set_role(DtlsRole::Client));
        BOOST_TEST(server->set_role(DtlsRole::Server));
        BOOST_TEST(client->set_remote_fingerprint(cert_s->fingerprint()));
        BOOST_TEST(server->set_remote_fingerprint(cert_c->fingerprint()));
        BOOST_TEST(server->start());
        BOOST_TEST(client->start());
    });

    const auto ck = client_keys.get_future().get();
    const auto sk = server_keys.get_future().get();
    BOOST_TEST(ck.suite == SrtpCryptoSuite::AeadAes128Gcm);
    BOOST_TEST(sk.suite == SrtpCryptoSuite::AeadAes128Gcm);
    BOOST_TEST_EQ(ck.key_len, 16u);
    BOOST_TEST_EQ(ck.salt_len, 12u);
    BOOST_TEST_EQ(ck.send_key.size(), 28u);
    BOOST_TEST_EQ(ck.recv_key.size(), 28u);
    // 双向密钥必须交叉匹配且收发方向各不相同
    BOOST_TEST(ck.send_key == sk.recv_key);
    BOOST_TEST(ck.recv_key == sk.send_key);
    BOOST_TEST(ck.send_key != ck.recv_key);
    BOOST_TEST(wire_packets > 0);

    // 双向发送加密应用数据（未来 SCTP DataChannel 路径）
    const Buffer msg_c2s{'h', 'e', 'l', 'l', 'o', '-', 'd', 't', 'l', 's'};
    const Buffer msg_s2c{'r', 'e', 'p', 'l', 'y', '-', 'o', 'k'};
    context.network().post_task([&] {
        BOOST_TEST(client->state() == DtlsTransportState::Connected);
        BOOST_TEST(server->state() == DtlsTransportState::Connected);
        BOOST_TEST(client->send_application_data(msg_c2s));
        BOOST_TEST(server->send_application_data(msg_s2c));
    });
    BOOST_TEST(server_got_data.get_future().get() == msg_c2s);
    BOOST_TEST(client_got_data.get_future().get() == msg_s2c);

    // Client 发送 close_notify，Server 应收到并优雅切到 Closed
    context.network().post_task([&] { client->close(); });
    server_closed.get_future().get();
    std::promise<void> done;
    context.network().post_task([&] {
        BOOST_TEST(client->state() == DtlsTransportState::Closed);
        BOOST_TEST(server->state() == DtlsTransportState::Closed);
        client.reset();
        server.reset();
        done.set_value();
    });
    done.get_future().get();
}

void test_fingerprint_mismatch_rejected()
{
    RtcContext context;
    auto cert_c = DtlsCertificate::generate();
    auto cert_s = DtlsCertificate::generate();
    auto bad_fp = cert_s->fingerprint();
    bad_fp.digest[0] ^= 0xff; // 篡改 1 字节模拟中间人攻击

    std::unique_ptr<DtlsTransport> client;
    std::unique_ptr<DtlsTransport> server;
    std::promise<void> client_failed;
    bool exported_keys = false;

    context.network().post_task([&] {
        client = std::make_unique<DtlsTransport>(
            context.network(), cert_c,
            [&](Buffer pkt) {
                context.network().post_task([&, pkt = std::move(pkt)]() mutable {
                    if (server) server->handle_packet(std::move(pkt));
                });
                return true;
            });
        server = std::make_unique<DtlsTransport>(
            context.network(), cert_s,
            [&](Buffer pkt) {
                context.network().post_task([&, pkt = std::move(pkt)]() mutable {
                    if (client) client->handle_packet(std::move(pkt));
                });
                return true;
            });
        client->set_on_srtp_keys([&](const SrtpKeyingMaterial&) { exported_keys = true; });
        client->set_on_state_changed([&](DtlsTransportState st) {
            if (st == DtlsTransportState::Failed) {
                client_failed.set_value();
            }
        });
        BOOST_TEST(client->set_role(DtlsRole::Client));
        BOOST_TEST(server->set_role(DtlsRole::Server));
        BOOST_TEST(client->set_remote_fingerprint(bad_fp));
        BOOST_TEST(server->set_remote_fingerprint(cert_c->fingerprint()));
        BOOST_TEST(server->start());
        BOOST_TEST(client->start());
    });

    client_failed.get_future().get();
    std::promise<void> verified;
    context.network().post_task([&] {
        BOOST_TEST(!exported_keys);
        BOOST_TEST(!client->srtp_keys().has_value());
        BOOST_TEST(!client->send_application_data(Buffer{1, 2, 3}));
        client.reset();
        server.reset();
        verified.set_value();
    });
    verified.get_future().get();
}

void test_early_packet_and_delayed_fingerprint()
{
    RtcContext context;
    auto cert_c = DtlsCertificate::generate();
    auto cert_s = DtlsCertificate::generate();

    std::unique_ptr<DtlsTransport> client;
    std::unique_ptr<DtlsTransport> server;
    std::promise<void> server_connected;
    std::promise<void> client_connected;

    context.network().post_task([&] {
        client = std::make_unique<DtlsTransport>(
            context.network(), cert_c,
            [&](Buffer pkt) {
                context.network().post_task([&, pkt = std::move(pkt)]() mutable {
                    if (server) server->handle_packet(std::move(pkt));
                });
                return true;
            });
        server = std::make_unique<DtlsTransport>(
            context.network(), cert_s,
            [&](Buffer pkt) {
                context.network().post_task([&, pkt = std::move(pkt)]() mutable {
                    if (client) client->handle_packet(std::move(pkt));
                });
                return true;
            });

        server->set_on_state_changed([&](DtlsTransportState st) {
            if (st == DtlsTransportState::Connected) server_connected.set_value();
        });
        client->set_on_state_changed([&](DtlsTransportState st) {
            if (st == DtlsTransportState::Connected) client_connected.set_value();
        });

        // 1. Client 先启动并发出 ClientHello（此时 Server 尚未设置角色和启动，且 Client 尚未设远端指纹）
        BOOST_TEST(client->set_role(DtlsRole::Client));
        BOOST_TEST(client->start());

        // 2. 延迟 20ms 后再启动 Server -> 必须回放缓存的 Early ClientHello 迅速握手
        context.network().post_delayed_task([&] {
            BOOST_TEST(server->set_remote_fingerprint(cert_c->fingerprint()));
            BOOST_TEST(server->set_role(DtlsRole::Server));
            BOOST_TEST(server->start());
        }, TimeDelta::Millis(20));
    });

    server_connected.get_future().get();

    // 3. 此时 Client 握手虽完成但尚未收到远端指纹，必须仍停留在 Connecting；补全指纹后立刻 Connected
    context.network().post_task([&] {
        BOOST_TEST(client->state() == DtlsTransportState::Connecting);
        BOOST_TEST(!client->srtp_keys().has_value());
        BOOST_TEST(client->set_remote_fingerprint(cert_s->fingerprint()));
    });
    client_connected.get_future().get();

    std::promise<void> done;
    context.network().post_task([&] {
        BOOST_TEST(client->srtp_keys().has_value());
        client.reset();
        server.reset();
        done.set_value();
    });
    done.get_future().get();
}

void test_packet_loss_retransmission()
{
    RtcContext context;
    auto cert_c = DtlsCertificate::generate();
    auto cert_s = DtlsCertificate::generate();

    std::unique_ptr<DtlsTransport> client;
    std::unique_ptr<DtlsTransport> server;
    std::promise<void> connected;
    bool dropped_first = false;

    context.network().post_task([&] {
        client = std::make_unique<DtlsTransport>(
            context.network(), cert_c,
            [&](Buffer pkt) {
                if (!dropped_first) {
                    dropped_first = true;
                    return true; // 故意丢弃首包 ClientHello，考验 DTLSv1_handle_timeout 重传
                }
                context.network().post_task([&, pkt = std::move(pkt)]() mutable {
                    if (server) server->handle_packet(std::move(pkt));
                });
                return true;
            });
        server = std::make_unique<DtlsTransport>(
            context.network(), cert_s,
            [&](Buffer pkt) {
                context.network().post_task([&, pkt = std::move(pkt)]() mutable {
                    if (client) client->handle_packet(std::move(pkt));
                });
                return true;
            });
        client->set_on_state_changed([&](DtlsTransportState st) {
            if (st == DtlsTransportState::Connected) connected.set_value();
        });
        BOOST_TEST(client->set_role(DtlsRole::Client));
        BOOST_TEST(server->set_role(DtlsRole::Server));
        BOOST_TEST(client->set_remote_fingerprint(cert_s->fingerprint()));
        BOOST_TEST(server->set_remote_fingerprint(cert_c->fingerprint()));
        BOOST_TEST(server->start());
        BOOST_TEST(client->start());
    });

    connected.get_future().get();
    BOOST_TEST(dropped_first);
    std::promise<void> done;
    context.network().post_task([&] {
        client.reset();
        server.reset();
        done.set_value();
    });
    done.get_future().get();
}

void test_dtls_over_ice_dual_component_and_seamless_restart()
{
    const auto lo_ip = boost::asio::ip::address_v4::loopback();
    RtcContext context;

    auto make_cfg = [](IceRole role) {
        IceConfig cfg;
        cfg.rtcp_mux = false; // 同时启用 RTP(comp=1) 与独立 RTCP(comp=2)
        cfg.role = role;
        cfg.ta = TimeDelta::Millis(10);
        cfg.stun_retry_policy = {TimeDelta::Millis(40), 3, 2};
        return cfg;
    };

    IceAgent a(context.network(), make_cfg(IceRole::Controlling));
    IceAgent b(context.network(), make_cfg(IceRole::Controlled));
    auto cert_a = DtlsCertificate::generate();
    auto cert_b = DtlsCertificate::generate();

    std::unique_ptr<DtlsTransport> dtls_a1, dtls_a2, dtls_b1, dtls_b2;
    std::promise<void> all_dtls_ready;
    std::atomic<int> ready_count{0};
    std::promise<Buffer> b_got_comp1_mid;
    std::promise<Buffer> b_got_comp2_after;
    std::promise<void> a_restarted_selected;
    std::atomic<bool> watch_new_selected{false};
    std::atomic<bool> new_selected_fired{false};

    context.network().post_task([&] {
        auto on_ready = [&](DtlsTransportState st) {
            if (st == DtlsTransportState::Connected && ++ready_count == 4) {
                all_dtls_ready.set_value();
            }
        };

        dtls_a1 = std::make_unique<DtlsTransport>(context.network(), cert_a,
            [&](Buffer pkt) { return a.send_application_data(1, std::move(pkt)); });
        dtls_a2 = std::make_unique<DtlsTransport>(context.network(), cert_a,
            [&](Buffer pkt) { return a.send_application_data(2, std::move(pkt)); });
        dtls_b1 = std::make_unique<DtlsTransport>(context.network(), cert_b,
            [&](Buffer pkt) { return b.send_application_data(1, std::move(pkt)); });
        dtls_b2 = std::make_unique<DtlsTransport>(context.network(), cert_b,
            [&](Buffer pkt) { return b.send_application_data(2, std::move(pkt)); });

        for (auto* d : {dtls_a1.get(), dtls_a2.get()}) {
            d->set_on_state_changed(on_ready);
            BOOST_TEST(d->set_role(DtlsRole::Client));
            BOOST_TEST(d->set_remote_fingerprint(cert_b->fingerprint()));
        }
        for (auto* d : {dtls_b1.get(), dtls_b2.get()}) {
            d->set_on_state_changed(on_ready);
            BOOST_TEST(d->set_role(DtlsRole::Server));
            BOOST_TEST(d->set_remote_fingerprint(cert_a->fingerprint()));
        }
        dtls_b1->set_on_application_data([&](Buffer plain) {
            if (plain == Buffer({'m', 'i', 'd', '-', 'r', 't', 'p'})) {
                b_got_comp1_mid.set_value(std::move(plain));
            }
        });
        dtls_b2->set_on_application_data([&](Buffer plain) {
            if (plain == Buffer({'a', 'f', 't', 'e', 'r', '-', 'r', 't', 'c', 'p'})) {
                b_got_comp2_after.set_value(std::move(plain));
            }
        });

        // RFC 7983 首字节分流：20..63 进对应组件的 DtlsTransport
        a.set_on_application_data([&](uint8_t comp, UdpPort::Packet pkt) {
            if (DtlsTransport::is_dtls_packet(pkt.data.data(), pkt.data.size())) {
                if (comp == 1) dtls_a1->handle_packet(std::move(pkt.data));
                else if (comp == 2) dtls_a2->handle_packet(std::move(pkt.data));
            }
        });
        b.set_on_application_data([&](uint8_t comp, UdpPort::Packet pkt) {
            if (DtlsTransport::is_dtls_packet(pkt.data.data(), pkt.data.size())) {
                if (comp == 1) dtls_b1->handle_packet(std::move(pkt.data));
                else if (comp == 2) dtls_b2->handle_packet(std::move(pkt.data));
            }
        });

        a.set_on_connection_state_changed([&](IceConnectionState st) {
            if (st == IceConnectionState::Connected || st == IceConnectionState::Completed) {
                dtls_a1->start();
                dtls_a2->start();
            }
        });
        b.set_on_connection_state_changed([&](IceConnectionState st) {
            if (st == IceConnectionState::Connected || st == IceConnectionState::Completed) {
                dtls_b1->start();
                dtls_b2->start();
            }
        });
        a.set_on_selected_pair_changed([&](uint8_t comp, const IceCandidatePair* pair) {
            if (comp == 2 && pair && watch_new_selected.load() && !new_selected_fired.exchange(true)) {
                a_restarted_selected.set_value();
            }
        });

        const NetworkInterface lo{"eth0", lo_ip, NetworkType::Ethernet, 10};
        a.set_interfaces({lo});
        b.set_interfaces({lo});
        a.set_on_candidate([&](const Candidate& c) { b.add_remote_candidate(c); });
        b.set_on_candidate([&](const Candidate& c) { a.add_remote_candidate(c); });
        a.set_remote_credentials(b.local_ufrag(), b.local_pwd());
        b.set_remote_credentials(a.local_ufrag(), a.local_pwd());
        BOOST_TEST(a.start_gathering({}));
        BOOST_TEST(b.start_gathering({}));
    });

    // 1. 双组件 ICE + DTLS 全部握手完成
    all_dtls_ready.get_future().get();

    // 2. 验证两个组件各自导出独立且交叉匹配的 SRTP 密钥，并触发无缝 ICE Restart（无需重握 DTLS）
    context.network().post_task([&] {
        BOOST_TEST(dtls_a1->srtp_keys()->send_key == dtls_b1->srtp_keys()->recv_key);
        BOOST_TEST(dtls_a2->srtp_keys()->send_key == dtls_b2->srtp_keys()->recv_key);
        BOOST_TEST(dtls_a1->srtp_keys()->send_key != dtls_a2->srtp_keys()->send_key);

        BOOST_TEST(a.restart_ice(true));
        BOOST_TEST(b.restart_ice(true));
        // 重启过渡期内 DTLS 保持 Connected，加密数据不断流！
        BOOST_TEST(dtls_a1->send_application_data(Buffer{'m', 'i', 'd', '-', 'r', 't', 'p'}));
    });
    BOOST_TEST(b_got_comp1_mid.get_future().get() == Buffer({'m', 'i', 'd', '-', 'r', 't', 'p'}));

    // 3. 完成新一轮 ICE 收集和切路后，DTLS 依然直接可用
    context.network().post_task([&] {
        watch_new_selected = true;
        a.set_remote_credentials(b.local_ufrag(), b.local_pwd());
        b.set_remote_credentials(a.local_ufrag(), a.local_pwd());
        BOOST_TEST(a.start_gathering({}));
        BOOST_TEST(b.start_gathering({}));
    });
    a_restarted_selected.get_future().get();

    context.network().post_task([&] {
        BOOST_TEST(dtls_a2->send_application_data(Buffer{'a', 'f', 't', 'e', 'r', '-', 'r', 't', 'c', 'p'}));
    });
    BOOST_TEST(b_got_comp2_after.get_future().get() == Buffer({'a', 'f', 't', 'e', 'r', '-', 'r', 't', 'c', 'p'}));

    std::promise<void> cleanup;
    context.network().post_task([&] {
        dtls_a1.reset();
        dtls_a2.reset();
        dtls_b1.reset();
        dtls_b2.reset();
        a.close();
        b.close();
        cleanup.set_value();
    });
    cleanup.get_future().get();
}

}  // 匿名命名空间

int main()
{
    test_certificate_and_fingerprint();
    test_handshake_srtp_keys_and_app_data();
    test_fingerprint_mismatch_rejected();
    test_early_packet_and_delayed_fingerprint();
    test_packet_loss_retransmission();
    test_dtls_over_ice_dual_component_and_seamless_restart();
    return boost::report_errors();
}
