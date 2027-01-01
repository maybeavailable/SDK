#include "turn.h"
#include "channeldata.h"
#include "turnallocation.h"
#include <algorithm>
#include <set>
#include <utility>

namespace {

using Operation = TurnAllocation::Operation;
using State = StunTransactionState;
using Endpoint = UdpPort::Endpoint;

TimeDelta refresh_margin_for(TimeDelta lifetime, TimeDelta configured_margin)
{
    return std::min(configured_margin, lifetime / 2);
}

}  // 匿名命名空间

Turn::Turn(StunTransactionManager& transactions, StunTransaction::RetryPolicy policy)
    : Turn(transactions, policy, Timings{})
{
}

Turn::Turn(StunTransactionManager& transactions, StunTransaction::RetryPolicy policy, Timings timings)
    : transactions_(transactions), policy_(policy), timings_(timings),
      network_checker_(transactions.port().network())
{
}

Turn::~Turn()
{
    (void)safety_.cancel_and_wait();
    for (const auto& entry : allocations_) {
        discard_allocation_transactions(*entry.second);
    }
}

void Turn::discard_allocation_transactions(TurnAllocation& allocation)
{
    if (allocation.pending) {
        transactions_.discard(*allocation.pending);
        allocation.pending.reset();
    }
    for (const auto& id : allocation.sub_transactions) {
        transactions_.discard(id);
    }
    allocation.sub_transactions.clear();
}

TurnAllocation* Turn::active_allocation(const Endpoint& server) const
{
    auto it = allocations_.find(server);
    if (it == allocations_.end() || it->second->operation == Operation::Release ||
        it->second->current.state != State::Succeeded ||
        it->second->current.expires_at <= TaskQueue::now() ||
        !transactions_.port().local_address().port()) {
        return nullptr;
    }
    return it->second.get();
}

bool Turn::allocate(const Endpoint& server, std::string username, std::string password, Callback on_complete)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (!on_complete || username.empty() != password.empty() || allocations_.count(server)) {
        return false;
    }
    auto allocation = std::make_unique<TurnAllocation>(server, std::move(username), std::move(password));
    allocation->on_complete = std::move(on_complete);
    if (!send(*allocation)) {
        return false;
    }
    allocations_.emplace(server, std::move(allocation));
    return true;
}

std::optional<Turn::Result> Turn::allocation(const Endpoint& server,
                                             std::optional<std::string_view> username) const
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto* alloc = active_allocation(server);
    if (!alloc || (username && alloc->username() != *username)) {
        return std::nullopt;
    }
    return alloc->current;
}

void Turn::set_on_allocation_lost(Callback on_lost)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    on_lost_ = std::move(on_lost);
}

void Turn::set_on_relayed_data(RelayedDataCallback on_data)
{
    on_relayed_data_ = std::move(on_data);
}

bool Turn::refresh(const Endpoint& server, Callback on_complete)
{
    return start_refresh(server, false, std::move(on_complete));
}

bool Turn::release(const Endpoint& server, Callback on_complete)
{
    return start_refresh(server, true, std::move(on_complete));
}

bool Turn::start_refresh(const Endpoint& server, bool release, Callback on_complete)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto it = allocations_.find(server);
    if (it == allocations_.end() || it->second->pending || it->second->current.expires_at <= TaskQueue::now()) {
        return false;
    }
    auto& allocation = *it->second;
    const auto previous = allocation.operation;
    allocation.operation = release ? Operation::Release : Operation::Refresh;
    allocation.retried_nonce = false;
    if (!send(allocation)) {
        allocation.operation = previous;
        return false;
    }
    allocation.on_complete = std::move(on_complete);
    return true;
}

bool Turn::send(TurnAllocation& allocation)
{
    const auto type = allocation.operation == Operation::Allocate
        ? StunMessageType::AllocateRequest : StunMessageType::RefreshRequest;
    StunPacket request(type, {});
    StunTransaction::ResponseValidator validate;
    if (!allocation.prepare(request, validate)) {
        return false;
    }
    auto callback = SafeTask(safety_.flag(), [this](StunTransaction::Result tx) { received(std::move(tx)); });
    allocation.pending = transactions_.request(allocation.current.server, request, std::move(callback),
                                                policy_, std::move(validate));
    return allocation.pending.has_value();
}

void Turn::received(StunTransaction::Result tx)
{
    auto it = allocations_.find(tx.server);
    if (it == allocations_.end()) {
        return;
    }
    auto& allocation = *it->second;
    allocation.pending.reset();
    Result result;
    result.server = tx.server;
    result.state = tx.state;
    result.error_code = tx.error_code;
    result.transport_error = tx.transport_error;

    const bool challenge = tx.error_code == StunErrorCode::Unauthenticated && allocation.can_authenticate();
    const bool stale = tx.error_code == StunErrorCode::StaleNonce && allocation.authenticated() &&
                       !allocation.retried_nonce;
    if (challenge || stale) {
        // 每次操作只处理一次过期 NONCE，重新认证时生成新的事务 ID。
        allocation.retried_nonce = stale;
        if (!allocation.update_credentials(tx.response)) {
            result.state = State::InvalidResponse;
        } else if (send(allocation)) {
            return;
        } else {
            result.state = State::TransportError;
            result.error_code.reset();
            result.transport_error = boost::asio::error::operation_aborted;
        }
    } else if (tx.state == State::Succeeded) {
        if (!allocation.read_success(tx.response, result)) {
            result.state = State::InvalidResponse;
        }
    } else if (allocation.operation == Operation::Release && tx.error_code == StunErrorCode::AllocationMismatch) {
        // 释放响应可能丢失，重传得到 437 表示分配已不存在。
        result.state = State::Succeeded;
        result.error_code.reset();
    }
    finish(allocation, std::move(result));
}

void Turn::schedule_refresh(const Result& result)
{
    auto& network = transactions_.port().network();
    const auto server = result.server;
    const auto expires = result.expires_at;
    // 通常提前一分钟续期，短分配在有效期过半时续期。
    const auto margin = refresh_margin_for(TimeDelta::Seconds(result.lifetime_seconds), timings_.refresh_margin);
    network.post_task_at(SafeTask(safety_.flag(), [this, server, expires] {
        auto it = allocations_.find(server);
        if (it == allocations_.end() || it->second->current.expires_at != expires || it->second->pending) {
            return;
        }
        if (TaskQueue::now() < expires && !refresh(server)) {
            Result failed;
            failed.server = server;
            failed.state = transactions_.port().local_address().port() ? State::TransportError : State::Cancelled;
            finish(*it->second, std::move(failed));
        }
    }), expires - margin);

    // 即使服务器不再应答，也不能让重传跨过原分配的到期时间。
    network.post_task_at(SafeTask(safety_.flag(), [this, server, expires] {
        auto it = allocations_.find(server);
        if (it == allocations_.end() || it->second->current.expires_at != expires) {
            return;
        }
        auto& allocation = *it->second;
        discard_allocation_transactions(allocation);
        Result expired;
        expired.server = server;
        expired.state = State::TimedOut;
        finish(allocation, std::move(expired));
    }), expires);
}

void Turn::finish(TurnAllocation& allocation, Result result)
{
    auto callback = std::exchange(allocation.on_complete, nullptr);
    if (result.state == State::Succeeded && allocation.operation != Operation::Release) {
        allocation.current = result;
        schedule_refresh(result);
    } else {
        if (result.state != State::Succeeded && allocation.current.state == State::Succeeded && !callback) {
            callback = on_lost_;
        }
        discard_allocation_transactions(allocation);
        allocations_.erase(result.server);
    }
    if (callback) {
        callback(std::move(result));
    }
}

bool Turn::create_permission(const Endpoint& server, const Endpoint& peer, OperationCallback on_complete)
{
    return create_permission(server, std::vector<Endpoint>{peer}, std::move(on_complete));
}

bool Turn::create_permission(const Endpoint& server, const std::vector<Endpoint>& peers,
                             OperationCallback on_complete)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto* alloc = active_allocation(server);
    if (!alloc || peers.empty()) {
        return false;
    }
    std::vector<boost::asio::ip::address_v4> unique_ips;
    std::set<boost::asio::ip::address_v4> seen;
    for (const auto& peer : peers) {
        if (!peer.address().is_v4() || peer.address().is_unspecified()) {
            return false;
        }
        const auto ip = peer.address().to_v4();
        if (seen.insert(ip).second) {
            unique_ips.push_back(ip);
        }
    }
    return send_permission_request(*alloc, std::move(unique_ips), false, std::move(on_complete));
}

bool Turn::has_permission(const Endpoint& server, const boost::asio::ip::address& peer_ip) const
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto* alloc = active_allocation(server);
    if (!alloc || !peer_ip.is_v4()) {
        return false;
    }
    auto it = alloc->permissions.find(peer_ip.to_v4());
    return it != alloc->permissions.end() && it->second > TaskQueue::now();
}

bool Turn::send_permission_request(TurnAllocation& allocation,
                                   std::vector<boost::asio::ip::address_v4> peer_ips,
                                   bool retried_nonce,
                                   OperationCallback on_complete)
{
    StunPacket request(StunMessageType::CreatePermissionRequest, {});
    StunTransaction::ResponseValidator validate;
    if (!allocation.prepare_permission(peer_ips, request, validate)) {
        return false;
    }
    auto callback = SafeTask(safety_.flag(),
        [this, ips = std::move(peer_ips), retried_nonce, cb = std::move(on_complete)]
        (StunTransaction::Result tx) mutable {
            on_permission_response(std::move(tx), std::move(ips), retried_nonce, std::move(cb));
        });
    auto id = transactions_.request(allocation.current.server, request, std::move(callback),
                                    policy_, std::move(validate));
    if (!id) {
        return false;
    }
    allocation.sub_transactions.insert(*id);
    return true;
}

void Turn::on_permission_response(StunTransaction::Result tx,
                                  std::vector<boost::asio::ip::address_v4> peer_ips,
                                  bool retried_nonce,
                                  OperationCallback on_complete)
{
    auto it = allocations_.find(tx.server);
    if (it == allocations_.end()) {
        return;
    }
    auto& allocation = *it->second;
    allocation.sub_transactions.erase(tx.id);

    OperationResult result;
    result.server = tx.server;
    result.state = tx.state;
    result.error_code = tx.error_code;
    result.transport_error = tx.transport_error;

    if (tx.error_code == StunErrorCode::StaleNonce && allocation.authenticated() && !retried_nonce) {
        if (!allocation.update_credentials(tx.response)) {
            result.state = State::InvalidResponse;
        } else if (send_permission_request(allocation, std::move(peer_ips), true, std::move(on_complete))) {
            return;
        } else {
            result.state = State::TransportError;
            result.error_code.reset();
            result.transport_error = boost::asio::error::operation_aborted;
        }
    } else if (tx.state == State::Succeeded) {
        if (!allocation.read_empty_success(tx.response)) {
            result.state = State::InvalidResponse;
        } else {
            const auto now = TaskQueue::now();
            for (const auto& ip : peer_ips) {
                record_permission(tx.server, allocation, ip, now);
            }
        }
    }
    if (on_complete) {
        on_complete(std::move(result));
    }
}

void Turn::record_permission(const Endpoint& server, TurnAllocation& allocation,
                             const boost::asio::ip::address_v4& ip, Timestamp now)
{
    const auto expires = now + timings_.permission_lifetime;
    auto& current_expires = allocation.permissions[ip];
    if (current_expires.IsFinite() && current_expires >= expires) {
        return;
    }
    current_expires = expires;

    auto& network = transactions_.port().network();
    const auto margin = refresh_margin_for(timings_.permission_lifetime, timings_.refresh_margin);
    network.post_task_at(SafeTask(safety_.flag(), [this, server, ip, expires] {
        auto* alloc = active_allocation(server);
        if (!alloc) {
            return;
        }
        auto it = alloc->permissions.find(ip);
        if (it == alloc->permissions.end() || it->second != expires) {
            return;
        }
        (void)create_permission(server, Endpoint(ip, 0));
    }), expires - margin);

    network.post_task_at(SafeTask(safety_.flag(), [this, server, ip, expires] {
        auto it = allocations_.find(server);
        if (it == allocations_.end()) {
            return;
        }
        auto perm = it->second->permissions.find(ip);
        if (perm != it->second->permissions.end() && perm->second == expires) {
            it->second->permissions.erase(perm);
        }
    }), expires);
}

bool Turn::bind_channel(const Endpoint& server, const Endpoint& peer, ChannelCallback on_complete)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto* alloc = active_allocation(server);
    if (!alloc || !peer.address().is_v4() || peer.address().is_unspecified() || peer.port() == 0) {
        return false;
    }
    const auto now = TaskQueue::now();
    const auto channel = alloc->allocate_channel_number(peer, now);
    if (!channel) {
        return false;
    }
    const bool is_new = !alloc->channels.count(*channel);
    if (is_new) {
        // 预先登记通道号，允许服务端在 ChannelBind 响应到达前发来的 ChannelData 被解封装；
        // 出站仍等待 bound == true 后才切换为 ChannelData。
        alloc->peer_channels.emplace(peer, *channel);
        alloc->channels.emplace(*channel, TurnAllocation::ChannelEntry{peer, now + timings_.channel_lifetime, false});
    }
    if (!send_channel_bind(*alloc, peer, *channel, false, std::move(on_complete))) {
        if (is_new) {
            alloc->channels.erase(*channel);
            alloc->peer_channels.erase(peer);
        }
        return false;
    }
    return true;
}

std::optional<uint16_t> Turn::channel_number(const Endpoint& server, const Endpoint& peer) const
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto* alloc = active_allocation(server);
    if (!alloc) {
        return std::nullopt;
    }
    auto peer_it = alloc->peer_channels.find(peer);
    if (peer_it == alloc->peer_channels.end()) {
        return std::nullopt;
    }
    auto ch_it = alloc->channels.find(peer_it->second);
    if (ch_it == alloc->channels.end() || !ch_it->second.bound || ch_it->second.expires_at <= TaskQueue::now()) {
        return std::nullopt;
    }
    return peer_it->second;
}

bool Turn::send_channel_bind(TurnAllocation& allocation, const Endpoint& peer, uint16_t channel,
                             bool retried_nonce, ChannelCallback on_complete)
{
    StunPacket request(StunMessageType::ChannelBindRequest, {});
    StunTransaction::ResponseValidator validate;
    if (!allocation.prepare_channel_bind(peer, channel, request, validate)) {
        return false;
    }
    auto callback = SafeTask(safety_.flag(),
        [this, peer, channel, retried_nonce, cb = std::move(on_complete)]
        (StunTransaction::Result tx) mutable {
            on_channel_bind_response(std::move(tx), peer, channel, retried_nonce, std::move(cb));
        });
    auto id = transactions_.request(allocation.current.server, request, std::move(callback),
                                    policy_, std::move(validate));
    if (!id) {
        return false;
    }
    allocation.sub_transactions.insert(*id);
    return true;
}

void Turn::on_channel_bind_response(StunTransaction::Result tx, const Endpoint& peer, uint16_t channel,
                                    bool retried_nonce, ChannelCallback on_complete)
{
    auto it = allocations_.find(tx.server);
    if (it == allocations_.end()) {
        return;
    }
    auto& allocation = *it->second;
    allocation.sub_transactions.erase(tx.id);

    ChannelResult result;
    result.server = tx.server;
    result.peer = peer;
    result.channel_number = channel;
    result.state = tx.state;
    result.error_code = tx.error_code;
    result.transport_error = tx.transport_error;

    if (tx.error_code == StunErrorCode::StaleNonce && allocation.authenticated() && !retried_nonce) {
        if (!allocation.update_credentials(tx.response)) {
            result.state = State::InvalidResponse;
        } else if (send_channel_bind(allocation, peer, channel, true, std::move(on_complete))) {
            return;
        } else {
            result.state = State::TransportError;
            result.error_code.reset();
            result.transport_error = boost::asio::error::operation_aborted;
        }
    } else if (tx.state == State::Succeeded) {
        if (!allocation.read_empty_success(tx.response)) {
            result.state = State::InvalidResponse;
        } else {
            const auto now = TaskQueue::now();
            const auto expires = now + timings_.channel_lifetime;
            allocation.peer_channels[peer] = channel;
            allocation.channels[channel] = TurnAllocation::ChannelEntry{peer, expires, true};
            // RFC 8656 §12.2: ChannelBind 同时建立或刷新对应对端 IP 的 300s 权限。
            record_permission(tx.server, allocation, peer.address().to_v4(), now);
            schedule_channel_timers(tx.server, peer, channel, expires);
        }
    }
    if (result.state != State::Succeeded) {
        auto ch_it = allocation.channels.find(channel);
        if (ch_it != allocation.channels.end() && !ch_it->second.bound) {
            allocation.peer_channels.erase(ch_it->second.peer);
            allocation.channels.erase(ch_it);
            allocation.channel_cooldowns[channel] = TaskQueue::now() + timings_.channel_cooldown;
        }
    }
    if (on_complete) {
        on_complete(std::move(result));
    }
}

void Turn::schedule_channel_timers(const Endpoint& server, const Endpoint& peer,
                                   uint16_t channel, Timestamp expires)
{
    auto& network = transactions_.port().network();
    const auto margin = refresh_margin_for(timings_.channel_lifetime, timings_.refresh_margin);
    network.post_task_at(SafeTask(safety_.flag(), [this, server, peer, channel, expires] {
        auto* alloc = active_allocation(server);
        if (!alloc) {
            return;
        }
        auto ch_it = alloc->channels.find(channel);
        if (ch_it == alloc->channels.end() || ch_it->second.expires_at != expires) {
            return;
        }
        (void)bind_channel(server, peer);
    }), expires - margin);

    network.post_task_at(SafeTask(safety_.flag(), [this, server, channel, expires] {
        auto it = allocations_.find(server);
        if (it == allocations_.end()) {
            return;
        }
        auto ch_it = it->second->channels.find(channel);
        if (ch_it != it->second->channels.end() && ch_it->second.expires_at == expires) {
            it->second->peer_channels.erase(ch_it->second.peer);
            it->second->channels.erase(ch_it);
            // 通道失效后进入冷却期，避免立即复用给其他对端导致延迟报文错投。
            it->second->channel_cooldowns[channel] = TaskQueue::now() + timings_.channel_cooldown;
        }
    }), expires);
}

bool Turn::send_to_peer(const Endpoint& server, const Endpoint& peer, UdpPort::Buffer data,
                        UdpPort::SendCallback on_send)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto* alloc = active_allocation(server);
    if (!alloc || !peer.address().is_v4() || peer.address().is_unspecified() || peer.port() == 0) {
        return false;
    }

    UdpPort::Buffer wire;
    if (auto channel = channel_number(server, peer)) {
        TurnChannelData frame{*channel, std::move(data)};
        wire = frame.serialize();
    } else {
        auto peer_attr = StunPacket::encode_xor_address(AttributeType::XorPeerAddress, peer);
        if (!peer_attr) {
            return false;
        }
        StunPacket indication(StunMessageType::SendIndication, {
            std::move(*peer_attr),
            {AttributeType::Data, 0, std::move(data)}
        });
        wire = indication.serialize();
    }
    if (wire.empty()) {
        return false;
    }
    return transactions_.port().send_to(server, std::move(wire), std::move(on_send));
}

StunTransaction::PacketSender Turn::make_sender(const Endpoint& server)
{
    auto flag = safety_.flag();
    return [this, flag = std::move(flag), server](const Endpoint& peer, UdpPort::Buffer data,
                                                  UdpPort::SendCallback on_send) {
        if (!flag->alive()) {
            return false;
        }
        return send_to_peer(server, peer, std::move(data), std::move(on_send));
    };
}

bool Turn::handle_packet(const UdpPort::Packet& packet)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto* alloc = active_allocation(packet.remote);
    if (!alloc) {
        return false;
    }

    const auto* raw = packet.data.data();
    const auto size = packet.data.size();
    if (TurnChannelData::is_channel_data(raw, size)) {
        TurnChannelData frame;
        if (!frame.parse(raw, size)) {
            return true;
        }
        auto ch_it = alloc->channels.find(frame.channel_number);
        if (ch_it != alloc->channels.end() && ch_it->second.expires_at > TaskQueue::now() && on_relayed_data_) {
            auto callback = on_relayed_data_;
            callback(RelayedPacket{packet.remote, ch_it->second.peer, packet.received_at,
                                   std::move(frame.payload), frame.channel_number});
        }
        return true;
    }

    if (!StunPacket::is_stun(raw, size)) {
        return false;
    }
    StunPacket indication;
    if (!indication.parse(raw, size) || indication.GetType() != StunMessageType::DataIndication) {
        return false;
    }

    const auto fingerprints = indication.find_attributes(AttributeType::Fingerprint);
    if (!fingerprints.empty() && (fingerprints.size() > 1 || !indication.verify_fingerprint())) {
        return true;
    }
    const Attributes* peer_attr = nullptr;
    const Attributes* data_attr = nullptr;
    for (const auto& attr : indication.GetAttributes()) {
        if (attr.type == AttributeType::XorPeerAddress) {
            if (!peer_attr) {
                peer_attr = &attr;
            }
            continue;
        }
        if (attr.type == AttributeType::Data) {
            if (!data_attr) {
                data_attr = &attr;
            }
            continue;
        }
        if (static_cast<uint16_t>(attr.type) < 0x8000) {
            return true;
        }
    }
    Endpoint peer;
    if (!peer_attr || !data_attr || !indication.decode_xor_address(*peer_attr, peer)) {
        return true;
    }
    if (on_relayed_data_) {
        auto callback = on_relayed_data_;
        callback(RelayedPacket{packet.remote, peer, packet.received_at, data_attr->value, 0});
    }
    return true;
}
