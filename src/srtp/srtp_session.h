#pragma once
#include <cstdint>
#include <vector>
#include <srtp2/srtp.h>
#include "dtls/dtls_transport.h"
#include "udpport/udpport.h"

// 基于 libsrtp 2.4.2 的单向 SRTP / SRTCP 密码学会话（仅出站或仅入站）。
class SrtpSession {
public:
    enum class Direction {
        Outbound, // ssrc_any_outbound：仅 protect_rtp / protect_rtcp
        Inbound   // ssrc_any_inbound：仅 unprotect_rtp / unprotect_rtcp
    };

    struct Stats {
        uint64_t rtp_packets = 0;
        uint64_t rtcp_packets = 0;
        uint64_t auth_failures = 0;   // 认证失败（篡改或密钥不匹配）
        uint64_t replay_failures = 0; // 重放攻击或过旧序号拦截
        uint64_t other_errors = 0;
    };

    explicit SrtpSession(Direction direction);
    ~SrtpSession();

    SrtpSession(const SrtpSession&) = delete;
    SrtpSession& operator=(const SrtpSession&) = delete;

    // 首次设置密钥（创建 srtp_t）或无缝更新密钥（srtp_update 保留 ROC 与反重放窗口）。
    // key 必须为对应套件的 master_key || master_salt 拼接结果。
    bool set_key(SrtpCryptoSuite suite, const std::vector<uint8_t>& key,
                 const std::vector<int>& encrypted_header_ext_ids = {});
    bool update_key(SrtpCryptoSuite suite, const std::vector<uint8_t>& key,
                    const std::vector<int>& encrypted_header_ext_ids = {});

    // 原地加解密 RTP / RTCP 数据报。失败时不破坏输入长度（encrypt 失败会恢复原长）。
    bool protect_rtp(UdpPort::Buffer& packet);
    bool unprotect_rtp(UdpPort::Buffer& packet);
    bool protect_rtcp(UdpPort::Buffer& packet);
    bool unprotect_rtcp(UdpPort::Buffer& packet);

    bool active() const { return session_ != nullptr; }
    Direction direction() const { return direction_; }
    const Stats& stats() const { return stats_; }
    void reset();

private:
    bool configure(SrtpCryptoSuite suite, const std::vector<uint8_t>& key,
                   const std::vector<int>& encrypted_header_ext_ids, bool is_update);
    void record_error(srtp_err_status_t status);

    const Direction direction_;
    srtp_t session_ = nullptr;
    Stats stats_;
};
