#include "srtp_session.h"
#include "log/log.h"
#include <cstring>
#include <optional>
#include <openssl/crypto.h>

namespace {

constexpr std::size_t kMinRtpHeaderSize = 12;
constexpr std::size_t kMinRtcpHeaderSize = 8;
constexpr std::size_t kSrtcpIndexSize = 4;
constexpr unsigned long kReplayWindowSize = 1024;

bool ensure_srtp_initialized()
{
    static const bool ok = [] {
        const auto err = srtp_init();
        if (err != srtp_err_status_ok) {
            RTCLOG_ERROR("srtp_init failed with status %d", static_cast<int>(err));
            return false;
        }
        return true;
    }();
    return ok;
}

std::optional<srtp_profile_t> to_srtp_profile(SrtpCryptoSuite suite)
{
    switch (suite) {
        case SrtpCryptoSuite::AeadAes128Gcm:   return srtp_profile_aead_aes_128_gcm;
        case SrtpCryptoSuite::AeadAes256Gcm:   return srtp_profile_aead_aes_256_gcm;
        case SrtpCryptoSuite::Aes128CmSha1_80: return srtp_profile_aes128_cm_sha1_80;
        case SrtpCryptoSuite::Aes128CmSha1_32: return srtp_profile_aes128_cm_sha1_32;
    }
    return std::nullopt;
}

}  // 匿名命名空间

SrtpSession::SrtpSession(Direction direction)
    : direction_(direction)
{
}

SrtpSession::~SrtpSession()
{
    reset();
}

void SrtpSession::reset()
{
    if (session_) {
        srtp_dealloc(session_);
        session_ = nullptr;
    }
}

bool SrtpSession::set_key(SrtpCryptoSuite suite, const std::vector<uint8_t>& key,
                          const std::vector<int>& encrypted_header_ext_ids)
{
    return configure(suite, key, encrypted_header_ext_ids, false);
}

bool SrtpSession::update_key(SrtpCryptoSuite suite, const std::vector<uint8_t>& key,
                             const std::vector<int>& encrypted_header_ext_ids)
{
    if (!session_) {
        return configure(suite, key, encrypted_header_ext_ids, false);
    }
    return configure(suite, key, encrypted_header_ext_ids, true);
}

bool SrtpSession::configure(SrtpCryptoSuite suite, const std::vector<uint8_t>& key,
                            const std::vector<int>& encrypted_header_ext_ids, bool is_update)
{
    if (!ensure_srtp_initialized()) {
        return false;
    }
    const auto profile = to_srtp_profile(suite);
    if (!profile) {
        return false;
    }
    const std::size_t expected_len =
        static_cast<std::size_t>(srtp_profile_get_master_key_length(*profile)) +
        static_cast<std::size_t>(srtp_profile_get_master_salt_length(*profile));
    if (key.size() != expected_len) {
        RTCLOG_ERROR("SRTP key length mismatch: got %zu, expected %zu", key.size(), expected_len);
        return false;
    }

    std::vector<uint8_t> key_copy = key;
    std::vector<int> ext_ids = encrypted_header_ext_ids;

    srtp_policy_t policy;
    std::memset(&policy, 0, sizeof(policy));
    // 分别设置 RTP 与 RTCP 策略：确保 AES128_CM_SHA1_32 下 RTP=4B Tag 而 RTCP=10B Tag（RFC 5764 §4.1.2）
    if (srtp_crypto_policy_set_from_profile_for_rtp(&policy.rtp, *profile) != srtp_err_status_ok ||
        srtp_crypto_policy_set_from_profile_for_rtcp(&policy.rtcp, *profile) != srtp_err_status_ok) {
        OPENSSL_cleanse(key_copy.data(), key_copy.size());
        return false;
    }
    policy.ssrc.type = direction_ == Direction::Outbound ? ssrc_any_outbound : ssrc_any_inbound;
    policy.ssrc.value = 0;
    policy.key = key_copy.data();
    policy.window_size = kReplayWindowSize;
    policy.allow_repeat_tx = 1;
    policy.enc_xtn_hdr = ext_ids.empty() ? nullptr : ext_ids.data();
    policy.enc_xtn_hdr_count = static_cast<int>(ext_ids.size());
    policy.next = nullptr;

    srtp_err_status_t err = srtp_err_status_fail;
    if (is_update && session_) {
        err = srtp_update(session_, &policy);
    } else {
        reset();
        err = srtp_create(&session_, &policy);
    }
    OPENSSL_cleanse(key_copy.data(), key_copy.size());

    if (err != srtp_err_status_ok) {
        RTCLOG_ERROR("libsrtp %s failed with status %d", is_update ? "srtp_update" : "srtp_create",
                     static_cast<int>(err));
        if (!is_update) {
            session_ = nullptr;
        }
        return false;
    }
    return true;
}

bool SrtpSession::protect_rtp(UdpPort::Buffer& packet)
{
    if (!session_ || direction_ != Direction::Outbound || packet.size() < kMinRtpHeaderSize) {
        return false;
    }
    const std::size_t plain_len = packet.size();
    int len = static_cast<int>(plain_len);
    packet.resize(plain_len + SRTP_MAX_TRAILER_LEN);
    const auto err = srtp_protect(session_, packet.data(), &len);
    if (err != srtp_err_status_ok || len < 0) {
        packet.resize(plain_len);
        record_error(err);
        return false;
    }
    packet.resize(static_cast<std::size_t>(len));
    ++stats_.rtp_packets;
    return true;
}

bool SrtpSession::unprotect_rtp(UdpPort::Buffer& packet)
{
    if (!session_ || direction_ != Direction::Inbound || packet.size() < kMinRtpHeaderSize) {
        return false;
    }
    int len = static_cast<int>(packet.size());
    const auto err = srtp_unprotect(session_, packet.data(), &len);
    if (err != srtp_err_status_ok || len < 0) {
        record_error(err);
        return false;
    }
    packet.resize(static_cast<std::size_t>(len));
    ++stats_.rtp_packets;
    return true;
}

bool SrtpSession::protect_rtcp(UdpPort::Buffer& packet)
{
    if (!session_ || direction_ != Direction::Outbound || packet.size() < kMinRtcpHeaderSize) {
        return false;
    }
    const std::size_t plain_len = packet.size();
    int len = static_cast<int>(plain_len);
    packet.resize(plain_len + SRTP_MAX_TRAILER_LEN + kSrtcpIndexSize);
    const auto err = srtp_protect_rtcp(session_, packet.data(), &len);
    if (err != srtp_err_status_ok || len < 0) {
        packet.resize(plain_len);
        record_error(err);
        return false;
    }
    packet.resize(static_cast<std::size_t>(len));
    ++stats_.rtcp_packets;
    return true;
}

bool SrtpSession::unprotect_rtcp(UdpPort::Buffer& packet)
{
    if (!session_ || direction_ != Direction::Inbound || packet.size() < kMinRtcpHeaderSize) {
        return false;
    }
    int len = static_cast<int>(packet.size());
    const auto err = srtp_unprotect_rtcp(session_, packet.data(), &len);
    if (err != srtp_err_status_ok || len < 0) {
        record_error(err);
        return false;
    }
    packet.resize(static_cast<std::size_t>(len));
    ++stats_.rtcp_packets;
    return true;
}

void SrtpSession::record_error(srtp_err_status_t status)
{
    if (status == srtp_err_status_auth_fail) {
        ++stats_.auth_failures;
    } else if (status == srtp_err_status_replay_fail || status == srtp_err_status_replay_old) {
        ++stats_.replay_failures;
    } else {
        ++stats_.other_errors;
    }
}
