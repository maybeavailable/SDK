#pragma once
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <openssl/ssl.h>
#include "common/timedelta.h"
#include "dtls/dtls_certificate.h"
#include "taskqueue/pending_task_safety_flag.h"
#include "taskqueue/sequence_checker.h"
#include "taskqueue/taskqueue.h"
#include "udpport/udpport.h"

enum class DtlsRole {
    Client, // 对应 SDP a=setup:active，主动发 ClientHello
    Server  // 对应 SDP a=setup:passive，等待对端 ClientHello
};

enum class DtlsTransportState {
    New,
    Connecting,
    Connected,
    Failed,
    Closed
};

enum class SrtpCryptoSuite {
    AeadAes128Gcm,
    AeadAes256Gcm,
    Aes128CmSha1_80,
    Aes128CmSha1_32
};

// RFC 5764 导出的双向 SRTP 主密钥与盐（每方向已按 libsrtp2 要求拼为 key || salt）。
struct SrtpKeyingMaterial {
    SrtpCryptoSuite suite = SrtpCryptoSuite::AeadAes128Gcm;
    std::vector<uint8_t> send_key;
    std::vector<uint8_t> recv_key;
    std::size_t key_len = 0;
    std::size_t salt_len = 0;
};

// 基于 OpenSSL 3.0 自定义回调 BIO 的 DTLS 1.2 传输层，运行在网络队列上。
// 负责 DTLS 握手、丢包重传、对端证书指纹校验、DTLS-SRTP 密钥导出及 DTLS 应用数据收发。
class DtlsTransport {
public:
    struct Config {
        uint16_t mtu = 1200; // 留足余量，避免经 TURN 封装后触发 IP 分片
        TimeDelta handshake_timeout = TimeDelta::Seconds(15);
        std::size_t max_early_packets = 8;
        std::string srtp_profiles =
            "SRTP_AEAD_AES_128_GCM:SRTP_AEAD_AES_256_GCM:SRTP_AES128_CM_SHA1_80:SRTP_AES128_CM_SHA1_32";
    };

    using SendPacketCallback = std::function<bool(UdpPort::Buffer)>;
    using StateCallback = std::function<void(DtlsTransportState)>;
    using SrtpKeysCallback = std::function<void(const SrtpKeyingMaterial&)>;
    using ApplicationDataCallback = std::function<void(UdpPort::Buffer)>;

    // RFC 7983 & RFC 5761：同端口首字节协议分流辅助函数
    static bool is_dtls_packet(const uint8_t* data, std::size_t size);
    static bool is_rtp_or_rtcp_packet(const uint8_t* data, std::size_t size);
    static bool is_rtcp_packet(const uint8_t* data, std::size_t size);

    DtlsTransport(TaskQueue& network, std::shared_ptr<DtlsCertificate> local_certificate,
                  SendPacketCallback send_packet);
    DtlsTransport(TaskQueue& network, std::shared_ptr<DtlsCertificate> local_certificate,
                  SendPacketCallback send_packet, Config config);
    ~DtlsTransport();

    DtlsTransport(const DtlsTransport&) = delete;
    DtlsTransport& operator=(const DtlsTransport&) = delete;

    // 配置角色与对端证书指纹（可在 start() 前或后设置，顺序无关）
    bool set_role(DtlsRole role);
    bool set_remote_fingerprint(DtlsFingerprint fingerprint);
    bool set_remote_fingerprint(std::string_view algorithm, std::string_view hex);

    // 启动 DTLS 握手（通常在 ICE 首次 Connected 时调用；未设角色前可先调用并等待角色就绪）
    bool start();

    // 喂入从 IceAgent 收到的 DTLS 报文（首字节 20..63）。未就绪前自动缓存 Early Packets。
    bool handle_packet(const uint8_t* data, std::size_t size);
    bool handle_packet(UdpPort::Buffer data);

    // 在 Connected 状态下发送 DTLS 加密应用数据（供后续 SCTP DataChannel 使用）
    bool send_application_data(const uint8_t* data, std::size_t size);
    bool send_application_data(const UdpPort::Buffer& data);

    // 主动优雅关闭（尽力发送 close_notify Alert）
    void close();

    DtlsTransportState state() const { return state_; }
    std::optional<DtlsRole> role() const { return role_; }
    const std::shared_ptr<DtlsCertificate>& local_certificate() const { return local_cert_; }
    const std::optional<SrtpKeyingMaterial>& srtp_keys() const { return srtp_keys_; }

    void set_on_state_changed(StateCallback cb);
    void set_on_srtp_keys(SrtpKeysCallback cb);
    void set_on_application_data(ApplicationDataCallback cb);

private:
    static BIO_METHOD* bio_method();
    static int bio_write_trampoline(BIO* bio, const char* data, int len);
    static int bio_read_trampoline(BIO* bio, char* data, int len);
    static long bio_ctrl_trampoline(BIO* bio, int cmd, long num, void* ptr);

    int on_bio_write(const char* data, int len);
    int on_bio_read(char* data, int len);
    long on_bio_ctrl(int cmd, long num, void* ptr);

    bool maybe_start_ssl();
    bool init_ssl();
    void drive_handshake();
    void finish_handshake_if_ready();
    bool verify_peer_fingerprint() const;
    std::optional<SrtpKeyingMaterial> export_srtp_keys() const;
    void drain_application_data();

    void schedule_dtls_timeout();
    void on_dtls_timeout(uint64_t token);
    void schedule_handshake_deadline();

    void fail(const char* reason);
    void set_state(DtlsTransportState next);
    void cleanup_ssl();

    TaskQueue& network_;
    SequenceChecker network_checker_;
    const Config config_;
    std::shared_ptr<DtlsCertificate> local_cert_;
    SendPacketCallback send_packet_;

    DtlsTransportState state_ = DtlsTransportState::New;
    std::optional<DtlsRole> role_;
    std::optional<DtlsFingerprint> remote_fingerprint_;
    bool started_ = false;
    bool handshake_done_ = false;

    SSL_CTX* ssl_ctx_ = nullptr;
    SSL* ssl_ = nullptr;
    BIO* bio_ = nullptr; // 由 ssl_ 持有所有权，cleanup_ssl 时先解绑 data 再 SSL_free

    std::deque<UdpPort::Buffer> early_packets_;
    std::deque<UdpPort::Buffer> incoming_packets_;
    std::optional<SrtpKeyingMaterial> srtp_keys_;

    uint64_t timeout_token_ = 0;
    uint64_t handshake_deadline_token_ = 0;

    StateCallback on_state_changed_;
    SrtpKeysCallback on_srtp_keys_;
    ApplicationDataCallback on_application_data_;
    ScopedTaskSafety safety_;
};
