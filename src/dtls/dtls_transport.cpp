#include "dtls_transport.h"
#include "log/log.h"
#include <algorithm>
#include <cstring>
#include <utility>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/srtp.h>

namespace {

constexpr char kSrtpExtractorLabel[] = "EXTRACTOR-dtls_srtp";
constexpr std::size_t kMaxDtlsReadBuffer = 16384;

int always_accept_peer_cert(int /*preverify_ok*/, X509_STORE_CTX* /*ctx*/)
{
    // WebRTC 使用自签名证书，跳过 CA 链校验，改为在握手后强制核对信令指纹。
    return 1;
}

struct SrtpProfileSpec {
    SrtpCryptoSuite suite;
    std::size_t key_len;
    std::size_t salt_len;
};

std::optional<SrtpProfileSpec> resolve_srtp_profile(unsigned long id)
{
    switch (id) {
        case SRTP_AEAD_AES_128_GCM:
            return SrtpProfileSpec{SrtpCryptoSuite::AeadAes128Gcm, 16, 12};
        case SRTP_AEAD_AES_256_GCM:
            return SrtpProfileSpec{SrtpCryptoSuite::AeadAes256Gcm, 32, 12};
        case SRTP_AES128_CM_SHA1_80:
            return SrtpProfileSpec{SrtpCryptoSuite::Aes128CmSha1_80, 16, 14};
        case SRTP_AES128_CM_SHA1_32:
            return SrtpProfileSpec{SrtpCryptoSuite::Aes128CmSha1_32, 16, 14};
        default:
            return std::nullopt;
    }
}

}  // 匿名命名空间

bool DtlsTransport::is_dtls_packet(const uint8_t* data, std::size_t size)
{
    return data && size >= 13 && data[0] >= 20 && data[0] <= 63;
}

bool DtlsTransport::is_rtp_or_rtcp_packet(const uint8_t* data, std::size_t size)
{
    return data && size >= 12 && data[0] >= 128 && data[0] <= 191;
}

bool DtlsTransport::is_rtcp_packet(const uint8_t* data, std::size_t size)
{
    return is_rtp_or_rtcp_packet(data, size) && data[1] >= 192 && data[1] <= 223;
}

BIO_METHOD* DtlsTransport::bio_method()
{
    static BIO_METHOD* method = [] {
        BIO_METHOD* m = BIO_meth_new(BIO_TYPE_DGRAM | BIO_TYPE_SOURCE_SINK, "sdk_dtls_bio");
        BIO_meth_set_write(m, &DtlsTransport::bio_write_trampoline);
        BIO_meth_set_read(m, &DtlsTransport::bio_read_trampoline);
        BIO_meth_set_ctrl(m, &DtlsTransport::bio_ctrl_trampoline);
        BIO_meth_set_create(m, [](BIO* bio) -> int {
            BIO_set_init(bio, 1);
            BIO_set_shutdown(bio, 0);
            return 1;
        });
        BIO_meth_set_destroy(m, [](BIO* bio) -> int {
            BIO_set_data(bio, nullptr);
            BIO_set_init(bio, 0);
            return 1;
        });
        return m;
    }();
    return method;
}

int DtlsTransport::bio_write_trampoline(BIO* bio, const char* data, int len)
{
    auto* self = static_cast<DtlsTransport*>(BIO_get_data(bio));
    return self ? self->on_bio_write(data, len) : -1;
}

int DtlsTransport::bio_read_trampoline(BIO* bio, char* data, int len)
{
    auto* self = static_cast<DtlsTransport*>(BIO_get_data(bio));
    return self ? self->on_bio_read(data, len) : -1;
}

long DtlsTransport::bio_ctrl_trampoline(BIO* bio, int cmd, long num, void* ptr)
{
    auto* self = static_cast<DtlsTransport*>(BIO_get_data(bio));
    return self ? self->on_bio_ctrl(cmd, num, ptr) : 0;
}

DtlsTransport::DtlsTransport(TaskQueue& network, std::shared_ptr<DtlsCertificate> local_certificate,
                             SendPacketCallback send_packet)
    : DtlsTransport(network, std::move(local_certificate), std::move(send_packet), Config{})
{
}

DtlsTransport::DtlsTransport(TaskQueue& network, std::shared_ptr<DtlsCertificate> local_certificate,
                             SendPacketCallback send_packet, Config config)
    : network_(network), network_checker_(network), config_(std::move(config)),
      local_cert_(std::move(local_certificate)), send_packet_(std::move(send_packet))
{
}

DtlsTransport::~DtlsTransport()
{
    (void)safety_.cancel_and_wait();
    cleanup_ssl();
}

void DtlsTransport::set_on_state_changed(StateCallback cb)
{
    on_state_changed_ = std::move(cb);
}

void DtlsTransport::set_on_srtp_keys(SrtpKeysCallback cb)
{
    on_srtp_keys_ = std::move(cb);
}

void DtlsTransport::set_on_application_data(ApplicationDataCallback cb)
{
    on_application_data_ = std::move(cb);
}

bool DtlsTransport::set_role(DtlsRole role)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == DtlsTransportState::Closed || state_ == DtlsTransportState::Failed) {
        return false;
    }
    if (ssl_) {
        return role_ == role;
    }
    role_ = role;
    if (started_) {
        return maybe_start_ssl();
    }
    return true;
}

bool DtlsTransport::set_remote_fingerprint(DtlsFingerprint fingerprint)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == DtlsTransportState::Closed || state_ == DtlsTransportState::Failed) {
        return false;
    }
    const auto* md = DtlsFingerprint::resolve_evp_md(fingerprint.algorithm);
    if (!md || fingerprint.digest.size() != static_cast<std::size_t>(EVP_MD_size(md))) {
        return false;
    }
    if (remote_fingerprint_ && *remote_fingerprint_ != fingerprint) {
        // 已设置过不同指纹时拒绝静默覆盖
        return false;
    }
    remote_fingerprint_ = std::move(fingerprint);
    if (handshake_done_ && state_ == DtlsTransportState::Connecting) {
        finish_handshake_if_ready();
    }
    return true;
}

bool DtlsTransport::set_remote_fingerprint(std::string_view algorithm, std::string_view hex)
{
    auto parsed = DtlsFingerprint::parse(algorithm, hex);
    if (!parsed) {
        return false;
    }
    return set_remote_fingerprint(std::move(*parsed));
}

bool DtlsTransport::start()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == DtlsTransportState::Closed || state_ == DtlsTransportState::Failed ||
        !local_cert_ || !send_packet_) {
        return false;
    }
    if (ssl_) {
        return true;
    }
    started_ = true;
    if (!role_) {
        return true; // 角色确定后自动启动握手
    }
    return maybe_start_ssl();
}

bool DtlsTransport::handle_packet(const uint8_t* data, std::size_t size)
{
    if (!is_dtls_packet(data, size)) {
        return false;
    }
    return handle_packet(UdpPort::Buffer(data, data + size));
}

bool DtlsTransport::handle_packet(UdpPort::Buffer data)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (!is_dtls_packet(data.data(), data.size()) ||
        state_ == DtlsTransportState::Closed || state_ == DtlsTransportState::Failed) {
        return false;
    }

    // 尚未就绪前缓存先到的 ClientHello 等早期 DTLS 包，避免对端空等 1s 重传。
    if (!ssl_) {
        if (early_packets_.size() >= config_.max_early_packets) {
            early_packets_.pop_front();
        }
        early_packets_.push_back(std::move(data));
        return true;
    }

    incoming_packets_.push_back(std::move(data));
    if (!handshake_done_) {
        drive_handshake();
    } else if (state_ == DtlsTransportState::Connected) {
        drain_application_data();
    }
    return true;
}

bool DtlsTransport::send_application_data(const uint8_t* data, std::size_t size)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ != DtlsTransportState::Connected || !ssl_ || !data || size == 0) {
        return false;
    }
    ERR_clear_error();
    const int written = SSL_write(ssl_, data, static_cast<int>(size));
    if (written <= 0) {
        const int err = SSL_get_error(ssl_, written);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            RTCLOG_ERROR("DTLS SSL_write failed with SSL error %d", err);
            fail("DTLS write failed");
        }
        return false;
    }
    return static_cast<std::size_t>(written) == size;
}

bool DtlsTransport::send_application_data(const UdpPort::Buffer& data)
{
    return send_application_data(data.data(), data.size());
}

void DtlsTransport::close()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (state_ == DtlsTransportState::Closed) {
        return;
    }
    ++timeout_token_;
    ++handshake_deadline_token_;
    if (ssl_ && (state_ == DtlsTransportState::Connecting || state_ == DtlsTransportState::Connected)) {
        (void)SSL_shutdown(ssl_);
    }
    cleanup_ssl();
    early_packets_.clear();
    incoming_packets_.clear();
    set_state(DtlsTransportState::Closed);
}

int DtlsTransport::on_bio_write(const char* data, int len)
{
    if (!data || len <= 0 || state_ == DtlsTransportState::Closed) {
        return -1;
    }
    if (!send_packet_) {
        return len;
    }
    UdpPort::Buffer packet(reinterpret_cast<const uint8_t*>(data),
                           reinterpret_cast<const uint8_t*>(data) + len);
    auto cb = send_packet_;
    (void)cb(std::move(packet));
    // 对 UDP DTLS 而言，单次下层发送失败等价于网络丢包，由 DTLS 重传定时器恢复。
    return len;
}

int DtlsTransport::on_bio_read(char* data, int len)
{
    if (!bio_ || !data || len <= 0) {
        return -1;
    }
    BIO_clear_retry_flags(bio_);
    if (incoming_packets_.empty()) {
        BIO_set_retry_read(bio_);
        return -1;
    }
    auto packet = std::move(incoming_packets_.front());
    incoming_packets_.pop_front();
    const auto copy_len = std::min<std::size_t>(packet.size(), static_cast<std::size_t>(len));
    std::memcpy(data, packet.data(), copy_len);
    return static_cast<int>(copy_len);
}

long DtlsTransport::on_bio_ctrl(int cmd, long num, void* /*ptr*/)
{
    switch (cmd) {
        case BIO_CTRL_FLUSH:
        case BIO_CTRL_PUSH:
        case BIO_CTRL_POP:
        case BIO_CTRL_DUP:
            return 1;
        case BIO_CTRL_DGRAM_QUERY_MTU:
        case BIO_CTRL_DGRAM_GET_MTU:
        case BIO_CTRL_DGRAM_GET_FALLBACK_MTU:
            return static_cast<long>(config_.mtu);
        case BIO_CTRL_DGRAM_SET_MTU:
            return num;
        case BIO_CTRL_EOF:
        case BIO_CTRL_DGRAM_SET_NEXT_TIMEOUT:
        case BIO_CTRL_DGRAM_MTU_EXCEEDED:
        default:
            return 0;
    }
}

bool DtlsTransport::maybe_start_ssl()
{
    if (ssl_) {
        return true;
    }
    if (!init_ssl()) {
        fail("Failed to initialize OpenSSL DTLS");
        return false;
    }
    set_state(DtlsTransportState::Connecting);
    schedule_handshake_deadline();

    // 回放所有提前到达的 Early Packets
    while (!early_packets_.empty()) {
        incoming_packets_.push_back(std::move(early_packets_.front()));
        early_packets_.pop_front();
    }
    drive_handshake();
    return state_ != DtlsTransportState::Failed;
}

bool DtlsTransport::init_ssl()
{
    if (!local_cert_ || !role_) {
        return false;
    }
    ssl_ctx_ = SSL_CTX_new(DTLS_method());
    if (!ssl_ctx_) {
        return false;
    }
    if (SSL_CTX_set_min_proto_version(ssl_ctx_, DTLS1_2_VERSION) != 1 ||
        SSL_CTX_use_certificate(ssl_ctx_, local_cert_->x509()) != 1 ||
        SSL_CTX_use_PrivateKey(ssl_ctx_, local_cert_->pkey()) != 1 ||
        SSL_CTX_check_private_key(ssl_ctx_) != 1) {
        cleanup_ssl();
        return false;
    }

    SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       always_accept_peer_cert);
    SSL_CTX_set_verify_depth(ssl_ctx_, 4);
    SSL_CTX_set_options(ssl_ctx_, SSL_OP_NO_COMPRESSION | SSL_OP_NO_QUERY_MTU);

    constexpr char kCipherList[] =
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:DEFAULT:!aNULL:!eNULL:!MD5:!3DES:!RC4:!PSK";
    if (SSL_CTX_set_cipher_list(ssl_ctx_, kCipherList) != 1) {
        cleanup_ssl();
        return false;
    }
    if (!config_.srtp_profiles.empty() &&
        SSL_CTX_set_tlsext_use_srtp(ssl_ctx_, config_.srtp_profiles.c_str()) != 0) {
        cleanup_ssl();
        return false;
    }

    ssl_ = SSL_new(ssl_ctx_);
    if (!ssl_) {
        cleanup_ssl();
        return false;
    }
    bio_ = BIO_new(bio_method());
    if (!bio_) {
        cleanup_ssl();
        return false;
    }
    BIO_set_data(bio_, this);
    SSL_set_bio(ssl_, bio_, bio_); // ssl_ 接管 bio_ 所有权
    SSL_set_options(ssl_, SSL_OP_NO_QUERY_MTU);
    DTLS_set_link_mtu(ssl_, config_.mtu);
    SSL_set_mtu(ssl_, config_.mtu);

    if (*role_ == DtlsRole::Client) {
        SSL_set_connect_state(ssl_);
    } else {
        SSL_set_accept_state(ssl_);
    }
    return true;
}

void DtlsTransport::drive_handshake()
{
    if (!ssl_ || state_ != DtlsTransportState::Connecting || handshake_done_) {
        return;
    }
    auto flag = safety_.flag();
    for (;;) {
        ERR_clear_error();
        const int ret = SSL_do_handshake(ssl_);
        if (!flag->alive() || state_ != DtlsTransportState::Connecting) {
            return;
        }
        if (ret == 1) {
            handshake_done_ = true;
            ++timeout_token_;
            finish_handshake_if_ready();
            return;
        }
        const int err = SSL_get_error(ssl_, ret);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            if (!incoming_packets_.empty()) {
                continue;
            }
            schedule_dtls_timeout();
            return;
        }
        fail("DTLS handshake error");
        return;
    }
}

void DtlsTransport::finish_handshake_if_ready()
{
    if (!handshake_done_ || !remote_fingerprint_ || state_ != DtlsTransportState::Connecting) {
        return;
    }
    if (!verify_peer_fingerprint()) {
        if (ssl_) {
            (void)SSL_shutdown(ssl_);
        }
        fail("Peer DTLS certificate fingerprint mismatch");
        return;
    }
    auto keys = export_srtp_keys();
    if (!keys) {
        if (ssl_) {
            (void)SSL_shutdown(ssl_);
        }
        fail("Failed to export DTLS-SRTP keying material");
        return;
    }

    ++timeout_token_;
    ++handshake_deadline_token_;
    srtp_keys_ = std::move(*keys);
    auto flag = safety_.flag();
    set_state(DtlsTransportState::Connected);
    if (!flag->alive() || state_ != DtlsTransportState::Connected) {
        return;
    }
    if (on_srtp_keys_) {
        auto cb = on_srtp_keys_;
        cb(*srtp_keys_);
    }
    if (flag->alive() && state_ == DtlsTransportState::Connected) {
        drain_application_data();
    }
}

bool DtlsTransport::verify_peer_fingerprint() const
{
    if (!ssl_ || !remote_fingerprint_) {
        return false;
    }
    X509* peer_cert = SSL_get1_peer_certificate(ssl_);
    if (!peer_cert) {
        return false;
    }
    auto actual = DtlsFingerprint::compute(peer_cert, remote_fingerprint_->algorithm);
    X509_free(peer_cert);
    if (!actual || actual->digest.size() != remote_fingerprint_->digest.size()) {
        return false;
    }
    return CRYPTO_memcmp(actual->digest.data(), remote_fingerprint_->digest.data(),
                         actual->digest.size()) == 0;
}

std::optional<SrtpKeyingMaterial> DtlsTransport::export_srtp_keys() const
{
    if (!ssl_ || !role_) {
        return std::nullopt;
    }
    SRTP_PROTECTION_PROFILE* profile = SSL_get_selected_srtp_profile(ssl_);
    if (!profile) {
        return std::nullopt;
    }
    const auto spec = resolve_srtp_profile(profile->id);
    if (!spec) {
        return std::nullopt;
    }

    const std::size_t key_len = spec->key_len;
    const std::size_t salt_len = spec->salt_len;
    const std::size_t total_len = 2 * (key_len + salt_len);
    std::vector<uint8_t> material(total_len);
    if (SSL_export_keying_material(ssl_, material.data(), material.size(),
                                   kSrtpExtractorLabel, sizeof(kSrtpExtractorLabel) - 1,
                                   nullptr, 0, 0) != 1) {
        OPENSSL_cleanse(material.data(), material.size());
        return std::nullopt;
    }

    // RFC 5764 §4.2 布局：[client_key | server_key | client_salt | server_salt]
    const uint8_t* client_key = material.data();
    const uint8_t* server_key = client_key + key_len;
    const uint8_t* client_salt = server_key + key_len;
    const uint8_t* server_salt = client_salt + salt_len;

    std::vector<uint8_t> client_write;
    client_write.reserve(key_len + salt_len);
    client_write.insert(client_write.end(), client_key, client_key + key_len);
    client_write.insert(client_write.end(), client_salt, client_salt + salt_len);

    std::vector<uint8_t> server_write;
    server_write.reserve(key_len + salt_len);
    server_write.insert(server_write.end(), server_key, server_key + key_len);
    server_write.insert(server_write.end(), server_salt, server_salt + salt_len);

    OPENSSL_cleanse(material.data(), material.size());

    SrtpKeyingMaterial result;
    result.suite = spec->suite;
    result.key_len = key_len;
    result.salt_len = salt_len;
    if (*role_ == DtlsRole::Client) {
        result.send_key = std::move(client_write);
        result.recv_key = std::move(server_write);
    } else {
        result.send_key = std::move(server_write);
        result.recv_key = std::move(client_write);
    }
    return result;
}

void DtlsTransport::drain_application_data()
{
    if (!ssl_ || state_ != DtlsTransportState::Connected) {
        return;
    }
    auto flag = safety_.flag();
    std::vector<uint8_t> buffer(kMaxDtlsReadBuffer);
    for (;;) {
        ERR_clear_error();
        const int n = SSL_read(ssl_, buffer.data(), static_cast<int>(buffer.size()));
        if (!flag->alive() || state_ != DtlsTransportState::Connected) {
            return;
        }
        if (n > 0) {
            if (on_application_data_) {
                auto cb = on_application_data_;
                cb(UdpPort::Buffer(buffer.begin(), buffer.begin() + n));
            }
            if (!flag->alive() || state_ != DtlsTransportState::Connected) {
                return;
            }
            continue;
        }
        const int err = SSL_get_error(ssl_, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            return;
        }
        if (err == SSL_ERROR_ZERO_RETURN || (SSL_get_shutdown(ssl_) & SSL_RECEIVED_SHUTDOWN)) {
            cleanup_ssl();
            set_state(DtlsTransportState::Closed);
            return;
        }
        fail("DTLS read error");
        return;
    }
}

void DtlsTransport::schedule_dtls_timeout()
{
    if (!ssl_ || state_ != DtlsTransportState::Connecting || handshake_done_) {
        return;
    }
    timeval tv{};
    if (DTLSv1_get_timeout(ssl_, &tv) != 1) {
        return;
    }
    auto delay = TimeDelta::Seconds(tv.tv_sec) + TimeDelta::Micros(tv.tv_usec);
    if (delay < TimeDelta::Zero()) {
        delay = TimeDelta::Zero();
    }
    const uint64_t token = ++timeout_token_;
    network_.post_delayed_task(
        SafeTask(safety_.flag(), [this, token] { on_dtls_timeout(token); }),
        delay);
}

void DtlsTransport::on_dtls_timeout(uint64_t token)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (token != timeout_token_ || !ssl_ || state_ != DtlsTransportState::Connecting || handshake_done_) {
        return;
    }
    ERR_clear_error();
    const int ret = DTLSv1_handle_timeout(ssl_);
    if (ret < 0) {
        fail("DTLS retransmission timeout");
        return;
    }
    drive_handshake();
}

void DtlsTransport::schedule_handshake_deadline()
{
    if (config_.handshake_timeout <= TimeDelta::Zero()) {
        return;
    }
    const uint64_t token = ++handshake_deadline_token_;
    network_.post_delayed_task(
        SafeTask(safety_.flag(), [this, token] {
            if (token != handshake_deadline_token_ || state_ != DtlsTransportState::Connecting) {
                return;
            }
            fail("DTLS handshake overall timeout");
        }),
        config_.handshake_timeout);
}

void DtlsTransport::fail(const char* reason)
{
    RTCLOG_ERROR(reason);
    ++timeout_token_;
    ++handshake_deadline_token_;
    cleanup_ssl();
    early_packets_.clear();
    incoming_packets_.clear();
    set_state(DtlsTransportState::Failed);
}

void DtlsTransport::set_state(DtlsTransportState next)
{
    if (state_ == next) {
        return;
    }
    state_ = next;
    if (on_state_changed_) {
        auto cb = on_state_changed_;
        cb(state_);
    }
}

void DtlsTransport::cleanup_ssl()
{
    if (bio_) {
        BIO_set_data(bio_, nullptr);
        bio_ = nullptr;
    }
    if (ssl_) {
        SSL_free(ssl_);
        ssl_ = nullptr;
    }
    if (ssl_ctx_) {
        SSL_CTX_free(ssl_ctx_);
        ssl_ctx_ = nullptr;
    }
}
