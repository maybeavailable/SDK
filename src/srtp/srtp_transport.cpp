#include "srtp_transport.h"
#include <algorithm>
#include <utility>

SrtpTransport::SrtpTransport(IceAgent& ice, std::shared_ptr<DtlsCertificate> local_certificate)
    : SrtpTransport(ice, std::move(local_certificate), DtlsTransport::Config{})
{
}

SrtpTransport::SrtpTransport(IceAgent& ice, std::shared_ptr<DtlsCertificate> local_certificate,
                             DtlsTransport::Config dtls_config)
    : ice_(ice), network_checker_(ice.port().network())
{
    const auto comp_ids = ice_.component_ids();
    rtcp_mux_ = std::find(comp_ids.begin(), comp_ids.end(), 2) == comp_ids.end();

    for (const uint8_t comp_id : comp_ids) {
        auto ch = std::make_unique<Channel>();
        ch->dtls = std::make_unique<DtlsTransport>(
            ice_.port().network(), local_certificate,
            [this, comp_id](UdpPort::Buffer packet) {
                return !closed_ && ice_.send_application_data(comp_id, std::move(packet));
            },
            dtls_config);

        ch->dtls->set_on_srtp_keys([this, comp_id](const SrtpKeyingMaterial& keys) {
            on_srtp_keys(comp_id, keys);
        });
        ch->dtls->set_on_state_changed([this, comp_id](DtlsTransportState st) {
            if (on_dtls_state_changed_) {
                auto cb = on_dtls_state_changed_;
                cb(comp_id, st);
            }
            if (st == DtlsTransportState::Closed || st == DtlsTransportState::Failed) {
                update_writable_state();
            }
        });
        if (comp_id == 1) {
            ch->dtls->set_on_application_data([this](UdpPort::Buffer plain) {
                if (on_dtls_data_) {
                    auto cb = on_dtls_data_;
                    cb(std::move(plain));
                }
            });
        }
        channels_.emplace(comp_id, std::move(ch));
    }

    ice_.set_on_application_data(
        SafeTask(safety_.flag(), [this](uint8_t comp_id, UdpPort::Packet packet) {
            on_ice_packet(comp_id, std::move(packet));
        }));
}

SrtpTransport::~SrtpTransport()
{
    ice_.set_on_application_data({});
    (void)safety_.cancel_and_wait();
    channels_.clear();
}

bool SrtpTransport::set_dtls_role(DtlsRole role)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return false;
    }
    bool ok = !channels_.empty();
    for (auto& entry : channels_) {
        ok = entry.second->dtls->set_role(role) && ok;
    }
    return ok;
}

bool SrtpTransport::set_remote_fingerprint(const DtlsFingerprint& fingerprint)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return false;
    }
    bool ok = !channels_.empty();
    for (auto& entry : channels_) {
        ok = entry.second->dtls->set_remote_fingerprint(fingerprint) && ok;
    }
    return ok;
}

bool SrtpTransport::set_remote_fingerprint(std::string_view algorithm, std::string_view hex)
{
    auto parsed = DtlsFingerprint::parse(algorithm, hex);
    if (!parsed) {
        return false;
    }
    return set_remote_fingerprint(*parsed);
}

void SrtpTransport::set_encrypted_header_extension_ids(std::vector<int> ids)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    encrypted_ext_ids_ = std::move(ids);
}

bool SrtpTransport::start_dtls()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return false;
    }
    bool ok = !channels_.empty();
    for (auto& entry : channels_) {
        ok = entry.second->dtls->start() && ok;
    }
    return ok;
}

void SrtpTransport::on_ice_state_changed(IceConnectionState state)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return;
    }
    if (state == IceConnectionState::Connected || state == IceConnectionState::Completed) {
        (void)start_dtls();
    }
}

bool SrtpTransport::send_rtp(UdpPort::Buffer rtp_packet, UdpPort::SendCallback on_send)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return false;
    }
    auto it = channels_.find(1);
    if (it == channels_.end() || !it->second->send_session.active()) {
        return false;
    }
    if (!it->second->send_session.protect_rtp(rtp_packet)) {
        return false;
    }
    return ice_.send_application_data(1, std::move(rtp_packet), std::move(on_send));
}

bool SrtpTransport::send_rtcp(UdpPort::Buffer rtcp_packet, UdpPort::SendCallback on_send)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return false;
    }
    const uint8_t comp_id = rtcp_mux_ ? 1 : 2;
    auto it = channels_.find(comp_id);
    if (it == channels_.end() || !it->second->send_session.active()) {
        return false;
    }
    if (!it->second->send_session.protect_rtcp(rtcp_packet)) {
        return false;
    }
    return ice_.send_application_data(comp_id, std::move(rtcp_packet), std::move(on_send));
}

bool SrtpTransport::send_dtls_data(const UdpPort::Buffer& data)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return false;
    }
    auto it = channels_.find(1);
    if (it == channels_.end()) {
        return false;
    }
    return it->second->dtls->send_application_data(data);
}

bool SrtpTransport::is_rtp_writable() const
{
    auto it = channels_.find(1);
    return !closed_ && it != channels_.end() &&
           it->second->send_session.active() && it->second->recv_session.active();
}

bool SrtpTransport::is_rtcp_writable() const
{
    const uint8_t comp_id = rtcp_mux_ ? 1 : 2;
    auto it = channels_.find(comp_id);
    return !closed_ && it != channels_.end() &&
           it->second->send_session.active() && it->second->recv_session.active();
}

const DtlsTransport* SrtpTransport::dtls(uint8_t component_id) const
{
    auto it = channels_.find(component_id);
    return it != channels_.end() ? it->second->dtls.get() : nullptr;
}

std::optional<SrtpSession::Stats> SrtpTransport::send_stats(uint8_t component_id) const
{
    auto it = channels_.find(component_id);
    if (it == channels_.end()) {
        return std::nullopt;
    }
    return it->second->send_session.stats();
}

std::optional<SrtpSession::Stats> SrtpTransport::recv_stats(uint8_t component_id) const
{
    auto it = channels_.find(component_id);
    if (it == channels_.end()) {
        return std::nullopt;
    }
    return it->second->recv_session.stats();
}

void SrtpTransport::set_on_rtp(PacketCallback cb)
{
    on_rtp_ = std::move(cb);
}

void SrtpTransport::set_on_rtcp(PacketCallback cb)
{
    on_rtcp_ = std::move(cb);
}

void SrtpTransport::set_on_dtls_data(PacketCallback cb)
{
    on_dtls_data_ = std::move(cb);
}

void SrtpTransport::set_on_writable_changed(WritableCallback cb)
{
    on_writable_changed_ = std::move(cb);
}

void SrtpTransport::set_on_dtls_state_changed(DtlsStateCallback cb)
{
    on_dtls_state_changed_ = std::move(cb);
}

void SrtpTransport::close()
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return;
    }
    closed_ = true;
    ice_.set_on_application_data({});
    for (auto& entry : channels_) {
        entry.second->dtls->close();
        entry.second->send_session.reset();
        entry.second->recv_session.reset();
    }
    update_writable_state();
}

void SrtpTransport::on_ice_packet(uint8_t component_id, UdpPort::Packet packet)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return;
    }
    auto it = channels_.find(component_id);
    if (it == channels_.end()) {
        return;
    }
    auto& ch = *it->second;
    const auto* raw = packet.data.data();
    const auto size = packet.data.size();

    if (DtlsTransport::is_dtls_packet(raw, size)) {
        (void)ch.dtls->handle_packet(std::move(packet.data));
        return;
    }
    if (!DtlsTransport::is_rtp_or_rtcp_packet(raw, size) || !ch.recv_session.active()) {
        return;
    }

    const bool is_rtcp = rtcp_mux_ ? DtlsTransport::is_rtcp_packet(raw, size) : (component_id == 2);
    if (is_rtcp) {
        if (ch.recv_session.unprotect_rtcp(packet.data) && on_rtcp_) {
            auto cb = on_rtcp_;
            cb(std::move(packet.data));
        }
    } else {
        if (ch.recv_session.unprotect_rtp(packet.data) && on_rtp_) {
            auto cb = on_rtp_;
            cb(std::move(packet.data));
        }
    }
}

void SrtpTransport::on_srtp_keys(uint8_t component_id, const SrtpKeyingMaterial& keys)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (closed_) {
        return;
    }
    auto it = channels_.find(component_id);
    if (it == channels_.end()) {
        return;
    }
    auto& ch = *it->second;
    const bool send_ok = ch.send_session.active()
        ? ch.send_session.update_key(keys.suite, keys.send_key, encrypted_ext_ids_)
        : ch.send_session.set_key(keys.suite, keys.send_key, encrypted_ext_ids_);
    const bool recv_ok = ch.recv_session.active()
        ? ch.recv_session.update_key(keys.suite, keys.recv_key, encrypted_ext_ids_)
        : ch.recv_session.set_key(keys.suite, keys.recv_key, encrypted_ext_ids_);
    if (!send_ok || !recv_ok) {
        ch.send_session.reset();
        ch.recv_session.reset();
    }
    update_writable_state();
}

void SrtpTransport::update_writable_state()
{
    const bool next = is_rtp_writable() && is_rtcp_writable();
    if (writable_ != next) {
        writable_ = next;
        if (on_writable_changed_) {
            auto cb = on_writable_changed_;
            cb(writable_);
        }
    }
}
