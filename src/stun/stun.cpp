#include "stun.h"
#include <algorithm>
#include <utility>

namespace {

bool is_known_binding_request_comprehension_attr(AttributeType type)
{
    switch (type) {
        case AttributeType::Username:
        case AttributeType::MessageIntegrity:
        case AttributeType::MessageIntegritySha256:
        case AttributeType::Priority:
        case AttributeType::UseCandidate:
            return true;
        default:
            return false;
    }
}

Stun::Result binding_result(const StunTransaction::Result& tx, bool authenticated)
{
    Stun::Result result;
    result.state = tx.state;
    result.server = tx.server;
    result.error_code = tx.error_code;
    result.transport_error = tx.transport_error;
    result.send_count = tx.send_count;
    result.rtt = tx.rtt;
    if (tx.state != StunTransactionState::Succeeded && tx.state != StunTransactionState::ErrorResponse) {
        return result;
    }

    const bool success = tx.state == StunTransactionState::Succeeded;
    const Attributes* mapped = nullptr;
    for (const auto& attr : tx.response.GetAttributes()) {
        if (success && attr.type == AttributeType::XorMappedAddress) {
            if (!mapped) {
                mapped = &attr;
            }
            continue;
        }
        if (authenticated && (attr.type == AttributeType::MessageIntegrity ||
                              attr.type == AttributeType::MessageIntegritySha256)) {
            continue;
        }
        if (!success) {
            if (attr.type == AttributeType::ErrorCode) {
                if (result.error_reason.empty()) {
                    if (auto decoded = StunPacket::decode_error_code(attr)) {
                        result.error_reason = std::move(decoded->reason);
                    }
                }
                continue;
            }
            if (attr.type == AttributeType::UnknownAttributes) {
                if (auto unknown = StunPacket::decode_unknown_attributes(attr)) {
                    result.unknown_attributes = std::move(*unknown);
                }
                continue;
            }
            if (attr.type == AttributeType::Realm || attr.type == AttributeType::Nonce) {
                continue;
            }
        }
        if (attr.type != AttributeType::MappedAddress && static_cast<uint16_t>(attr.type) < 0x8000) {
            result.state = StunTransactionState::InvalidResponse;
            result.error_code.reset();
            result.error_reason.clear();
            result.unknown_attributes.clear();
            result.rtt.reset();
            return result;
        }
    }
    if (success && (!mapped || !tx.response.decode_xor_address(*mapped, result.mapped_address))) {
        result.state = StunTransactionState::InvalidResponse;
        result.rtt.reset();
    }
    return result;
}

bool match_local_username(const std::string& username, const std::string& local_ufrag,
                          std::string& remote_ufrag)
{
    if (username == local_ufrag) {
        remote_ufrag.clear();
        return true;
    }
    if (username.size() > local_ufrag.size() + 1 &&
        username.compare(0, local_ufrag.size(), local_ufrag) == 0 &&
        username[local_ufrag.size()] == ':') {
        remote_ufrag = username.substr(local_ufrag.size() + 1);
        return true;
    }
    return false;
}

}  // 匿名命名空间

Stun::Stun(StunTransactionManager& transactions, RetryPolicy policy)
    : transactions_(transactions), policy_(policy), network_checker_(transactions.port().network())
{
}

Stun::~Stun()
{
    (void)safety_.cancel_and_wait();
    for (const auto& id : pending_) {
        transactions_.discard(id);
    }
}

void Stun::set_local_credentials(std::string ufrag, std::string pwd)
{
    if (ufrag.empty() || pwd.empty()) {
        local_ufrag_.clear();
        local_pwd_.clear();
        return;
    }
    local_ufrag_ = std::move(ufrag);
    local_pwd_ = std::move(pwd);
}

void Stun::set_on_binding_request(IncomingBindingHandler handler)
{
    on_binding_request_ = std::move(handler);
}

void Stun::set_on_binding_indication(BindingIndicationHandler handler)
{
    on_binding_indication_ = std::move(handler);
}

std::optional<Stun::TransactionId> Stun::request_binding(const UdpPort::Endpoint& server,
                                                         Callback on_complete)
{
    return request_binding(server, BindingRequestOptions{}, std::move(on_complete));
}

std::optional<Stun::TransactionId> Stun::request_binding(const UdpPort::Endpoint& target,
                                                         const BindingRequestOptions& options,
                                                         Callback on_complete)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (!on_complete || options.username.empty() != options.password.empty()) {
        return std::nullopt;
    }

    StunPacket request(StunMessageType::BindingRequest, {});
    if (options.priority) {
        request.attributes.push_back(StunPacket::encode_uint32(AttributeType::Priority, *options.priority));
    }
    if (options.role) {
        const auto role_attr = *options.role == IceRole::Controlling
            ? AttributeType::IceControlling
            : AttributeType::IceControlled;
        request.attributes.push_back(StunPacket::encode_uint64(role_attr, options.tie_breaker));
    }
    if (options.use_candidate) {
        request.attributes.push_back({AttributeType::UseCandidate, 0, {}});
    }

    const bool authenticated = !options.username.empty();
    StunTransaction::ResponseValidator validate;
    if (authenticated) {
        request.attributes.push_back(StunPacket::encode_string(AttributeType::Username, options.username));
        std::vector<uint8_t> key(options.password.begin(), options.password.end());
        if (!request.add_integrity(key, AttributeType::MessageIntegrity)) {
            return std::nullopt;
        }
        validate = [key = std::move(key)](const StunPacket& packet, std::optional<StunErrorCode> code) {
            if ((code == StunErrorCode::BadRequest || code == StunErrorCode::Unauthenticated) &&
                !packet.find_attribute(AttributeType::MessageIntegrity) &&
                !packet.find_attribute(AttributeType::MessageIntegritySha256)) {
                return true;
            }
            return packet.verify_integrity(key, AttributeType::MessageIntegrity);
        };
    }
    if (options.use_fingerprint && !request.add_fingerprint()) {
        return std::nullopt;
    }

    auto complete = [this, authenticated, callback = std::move(on_complete)](StunTransaction::Result result) {
        pending_.erase(result.id);
        callback(binding_result(result, authenticated));
    };
    const auto policy = options.retry_policy.value_or(policy_);
    auto id = transactions_.request(target, request, SafeTask(safety_.flag(), std::move(complete)),
                                    policy, std::move(validate), options.sender);
    if (id) {
        pending_.insert(*id);
    }
    return id;
}

bool Stun::send_binding_indication(const UdpPort::Endpoint& target, bool use_fingerprint,
                                   PacketSender sender)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto& port = transactions_.port();
    if (port.local_address().port() == 0 || target.port() == 0 || target.address().is_unspecified()) {
        return false;
    }
    StunPacket indication(StunMessageType::BindingIndication, {});
    if (use_fingerprint && !indication.add_fingerprint()) {
        return false;
    }
    auto bytes = indication.serialize();
    if (bytes.empty()) {
        return false;
    }
    return sender ? sender(target, std::move(bytes), {}) : port.send_to(target, std::move(bytes));
}

bool Stun::handle_packet(const UdpPort::Packet& packet, PacketSender sender)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    StunPacket request;
    if (!StunPacket::is_stun(packet.data.data(), packet.data.size()) ||
        !request.parse(packet.data.data(), packet.data.size())) {
        return false;
    }

    // 携带了 FINGERPRINT 但校验失败时静默丢弃，不返回错误响应（RFC 8489 §6.3）。
    const auto fingerprints = request.find_attributes(AttributeType::Fingerprint);
    if (!fingerprints.empty() && (fingerprints.size() > 1 || !request.verify_fingerprint())) {
        return request.GetType() == StunMessageType::BindingRequest ||
               request.GetType() == StunMessageType::BindingIndication;
    }

    if (request.GetType() == StunMessageType::BindingIndication) {
        if (on_binding_indication_) {
            on_binding_indication_(packet.remote, packet.received_at);
        }
        return true;
    }
    if (request.GetType() != StunMessageType::BindingRequest) {
        return false;
    }

    const bool require_auth = !local_ufrag_.empty() && !local_pwd_.empty();
    if (!require_auth && !on_binding_request_) {
        return false;
    }

    const std::vector<uint8_t> local_key(local_pwd_.begin(), local_pwd_.end());
    auto send_reply = [&](StunPacket reply, bool sign) {
        std::copy_n(request.GetTransactionId(), sizeof(reply.transaction_id), reply.transaction_id);
        if (sign && !reply.add_integrity(local_key, AttributeType::MessageIntegrity)) {
            return;
        }
        if (!reply.add_fingerprint()) {
            return;
        }
        auto bytes = reply.serialize();
        if (bytes.empty()) {
            return;
        }
        if (sender) {
            sender(packet.remote, std::move(bytes), {});
        } else {
            transactions_.port().send_to(packet.remote, std::move(bytes));
        }
    };
    auto send_error = [&](StunErrorCode code, std::string_view reason, bool sign,
                          std::vector<Attributes> extra = {}) {
        StunPacket reply;
        reply.type = StunMessageType::BindingErrorResponse;
        reply.attributes.push_back(StunPacket::encode_error_code(code, reason));
        for (auto& attr : extra) {
            reply.attributes.push_back(std::move(attr));
        }
        send_reply(std::move(reply), sign);
    };

    IncomingBindingRequest info;
    info.remote = packet.remote;
    info.received_at = packet.received_at;
    std::copy_n(request.GetTransactionId(), info.transaction_id.size(), info.transaction_id.begin());

    // 1. 短期凭据校验（RFC 8489 §9.1.3）
    if (require_auth) {
        const auto* username_attr = request.find_attribute(AttributeType::Username);
        const auto* integrity_attr = request.find_attribute(AttributeType::MessageIntegrity);
        if (!username_attr || !integrity_attr) {
            send_error(StunErrorCode::BadRequest, "Missing credentials", false);
            return true;
        }
        info.username = StunPacket::decode_string(*username_attr);
        if (!match_local_username(info.username, local_ufrag_, info.remote_ufrag) ||
            !request.verify_integrity(local_key, AttributeType::MessageIntegrity)) {
            send_error(StunErrorCode::Unauthenticated, "Invalid credentials", false);
            return true;
        }
        info.authenticated = true;
    } else if (const auto* username_attr = request.find_attribute(AttributeType::Username)) {
        info.username = StunPacket::decode_string(*username_attr);
    }

    // 2. 检查未知必选属性（< 0x8000）
    std::vector<AttributeType> unknown;
    for (const auto& attr : request.GetAttributes()) {
        if (static_cast<uint16_t>(attr.type) < 0x8000 &&
            !is_known_binding_request_comprehension_attr(attr.type)) {
            unknown.push_back(attr.type);
        }
    }
    if (!unknown.empty()) {
        send_error(StunErrorCode::UnknownAttribute, "Unknown attribute", info.authenticated,
                   {StunPacket::encode_unknown_attributes(unknown)});
        return true;
    }

    // 3. 解析并校验 ICE 属性
    if (const auto* priority_attr = request.find_attribute(AttributeType::Priority)) {
        info.priority = StunPacket::decode_uint32(*priority_attr);
        if (!info.priority) {
            send_error(StunErrorCode::BadRequest, "Invalid PRIORITY", info.authenticated);
            return true;
        }
    }
    const auto* controlling = request.find_attribute(AttributeType::IceControlling);
    const auto* controlled = request.find_attribute(AttributeType::IceControlled);
    if (controlling && controlled) {
        send_error(StunErrorCode::BadRequest, "Conflicting ICE role attributes", info.authenticated);
        return true;
    }
    if (controlling || controlled) {
        const auto tie = StunPacket::decode_uint64(controlling ? *controlling : *controlled);
        if (!tie) {
            send_error(StunErrorCode::BadRequest, "Invalid ICE role attribute", info.authenticated);
            return true;
        }
        info.role = controlling ? IceRole::Controlling : IceRole::Controlled;
        info.tie_breaker = *tie;
    }
    if (const auto* use_cand = request.find_attribute(AttributeType::UseCandidate)) {
        if (!use_cand->value.empty()) {
            send_error(StunErrorCode::BadRequest, "Invalid USE-CANDIDATE", info.authenticated);
            return true;
        }
        info.use_candidate = true;
    }

    // 4. 交由上层处理角色冲突/提名等业务决策
    if (on_binding_request_) {
        const auto decision = on_binding_request_(info);
        if (!decision.accept) {
            send_error(decision.error_code, decision.error_reason, info.authenticated);
            return true;
        }
    }

    // 5. 返回带 XOR-MAPPED-ADDRESS 的成功响应
    auto mapped = StunPacket::encode_xor_address(AttributeType::XorMappedAddress, packet.remote);
    if (!mapped) {
        return true;
    }
    StunPacket reply;
    reply.type = StunMessageType::BindingSuccessResponse;
    reply.attributes.push_back(std::move(*mapped));
    send_reply(std::move(reply), info.authenticated);
    return true;
}

bool Stun::cancel(const TransactionId& id)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    return pending_.count(id) && transactions_.cancel(id);
}
