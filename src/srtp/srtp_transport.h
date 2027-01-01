#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>
#include "dtls/dtls_certificate.h"
#include "dtls/dtls_transport.h"
#include "ice/iceagent.h"
#include "srtp/srtp_session.h"
#include "taskqueue/pending_task_safety_flag.h"
#include "taskqueue/sequence_checker.h"

// 编排 IceAgent + DtlsTransport + 双向 SrtpSession，提供 RFC 7983/5761 同端口分流。
// 自动兼容 rtcp_mux=true（单组件 comp=1）与 rtcp_mux=false（comp=1 RTP + comp=2 独立 RTCP）。
// IceAgent 必须比本对象存活得更久；所有操作均在 IceAgent 的网络队列上执行。
class SrtpTransport {
public:
    using PacketCallback = std::function<void(UdpPort::Buffer)>;
    using WritableCallback = std::function<void(bool writable)>;
    using DtlsStateCallback = std::function<void(uint8_t component_id, DtlsTransportState)>;

    SrtpTransport(IceAgent& ice, std::shared_ptr<DtlsCertificate> local_certificate);
    SrtpTransport(IceAgent& ice, std::shared_ptr<DtlsCertificate> local_certificate,
                  DtlsTransport::Config dtls_config);
    ~SrtpTransport();

    SrtpTransport(const SrtpTransport&) = delete;
    SrtpTransport& operator=(const SrtpTransport&) = delete;

    // 配置所有组件的 DTLS 角色与对端证书指纹（可在 start_dtls() 前后任意顺序调用）
    bool set_dtls_role(DtlsRole role);
    bool set_remote_fingerprint(const DtlsFingerprint& fingerprint);
    bool set_remote_fingerprint(std::string_view algorithm, std::string_view hex);

    // 可选配置 RFC 6904 加密 RTP 头部扩展 ID（需在 DTLS 导出密钥前设置）
    void set_encrypted_header_extension_ids(std::vector<int> ids);

    // 启动所有组件的 DTLS 握手；上层也可在 IceAgent 状态回调中直接转发给 on_ice_state_changed()
    bool start_dtls();
    void on_ice_state_changed(IceConnectionState state);

    // 加密并通过 IceAgent 发送 RTP / RTCP 数据报
    bool send_rtp(UdpPort::Buffer rtp_packet, UdpPort::SendCallback on_send = {});
    bool send_rtcp(UdpPort::Buffer rtcp_packet, UdpPort::SendCallback on_send = {});

    // 通过 comp=1 的 DTLS 通道发送应用数据（供后续 SCTP DataChannel 使用）
    bool send_dtls_data(const UdpPort::Buffer& data);

    bool rtcp_mux() const { return rtcp_mux_; }
    bool is_rtp_writable() const;
    bool is_rtcp_writable() const;
    bool is_writable() const { return writable_; }

    const DtlsTransport* dtls(uint8_t component_id = 1) const;
    std::optional<SrtpSession::Stats> send_stats(uint8_t component_id = 1) const;
    std::optional<SrtpSession::Stats> recv_stats(uint8_t component_id = 1) const;

    void set_on_rtp(PacketCallback cb);
    void set_on_rtcp(PacketCallback cb);
    void set_on_dtls_data(PacketCallback cb);
    void set_on_writable_changed(WritableCallback cb);
    void set_on_dtls_state_changed(DtlsStateCallback cb);

    void close();

private:
    struct Channel {
        std::unique_ptr<DtlsTransport> dtls;
        SrtpSession send_session{SrtpSession::Direction::Outbound};
        SrtpSession recv_session{SrtpSession::Direction::Inbound};
    };

    void on_ice_packet(uint8_t component_id, UdpPort::Packet packet);
    void on_srtp_keys(uint8_t component_id, const SrtpKeyingMaterial& keys);
    void update_writable_state();

    IceAgent& ice_;
    SequenceChecker network_checker_;
    bool rtcp_mux_ = true;
    bool closed_ = false;
    bool writable_ = false;
    std::vector<int> encrypted_ext_ids_;
    std::map<uint8_t, std::unique_ptr<Channel>> channels_;

    PacketCallback on_rtp_;
    PacketCallback on_rtcp_;
    PacketCallback on_dtls_data_;
    WritableCallback on_writable_changed_;
    DtlsStateCallback on_dtls_state_changed_;
    ScopedTaskSafety safety_;
};
