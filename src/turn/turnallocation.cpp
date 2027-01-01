#include "turnallocation.h"
#include <algorithm>
#include <utility>
#include <boost/endian/conversion.hpp>
#include <openssl/evp.h>

namespace {

using Buffer = UdpPort::Buffer;

Buffer digest(const EVP_MD* algorithm, const std::string& text)
{
    Buffer value(EVP_MD_size(algorithm));
    if (EVP_Digest(text.data(), text.size(), value.data(), nullptr, algorithm, nullptr) != 1) {
        return {};
    }
    return value;
}

// 按服务端顺序选择第一个支持的算法。每项包含算法编号、参数长度和对齐后的参数。
uint16_t select_algorithm(const Buffer& algorithms)
{
    std::size_t offset = 0;
    while (offset + 4 <= algorithms.size()) {
        const auto id = boost::endian::load_big_u16(algorithms.data() + offset);
        const auto length = boost::endian::load_big_u16(algorithms.data() + offset + 2);
        if ((id == 1 || id == 2) && length == 0) {
            return id;
        }
        offset += 4 + ((length + 3) & ~3);
    }
    return 0;
}

}  // 匿名命名空间

TurnAllocation::TurnAllocation(const UdpPort::Endpoint& server, std::string username, std::string password)
    : username_(std::move(username)), password_(std::move(password))
{
    current.server = server;
}

bool TurnAllocation::update_credentials(const StunPacket& challenge)
{
    const auto* realm = challenge.find_attribute(AttributeType::Realm);
    const auto* nonce = challenge.find_attribute(AttributeType::Nonce);
    const auto* algorithms = challenge.find_attribute(AttributeType::PasswordAlgorithms);
    if (!realm || realm->value.empty() || !nonce || nonce->value.empty()) {
        return false;
    }

    // RFC 8489 的 NONCE 前缀携带口令算法协商和用户名匿名化标志。
    uint8_t features[3] = {};
    const auto& token = nonce->value;
    if (token.size() >= 9 && std::equal(token.begin(), token.begin() + 9, "obMatJos2")) {
        if (token.size() < 13 || EVP_DecodeBlock(features, token.data() + 9, 4) != 3 ||
            ((features[0] & 0x80) && !algorithms)) {
            return false;
        }
    }
    // 438 只需替换已有认证域的 NONCE，保持已协商的算法和密钥。
    if (!key_.empty()) {
        for (auto& attr : credentials_) {
            if (attr.type == AttributeType::Realm && attr.value != realm->value) {
                return false;
            }
            if (attr.type == AttributeType::Nonce) {
                attr = *nonce;
            }
        }
        return true;
    }

    const std::string identity = username_ + ":" + std::string(realm->value.begin(), realm->value.end());
    if (features[0] & 0x40) {
        auto hash = digest(EVP_sha256(), identity);
        if (hash.empty()) {
            return false;
        }
        credentials_.push_back({AttributeType::Userhash, 0, std::move(hash)});
    } else {
        credentials_.push_back({AttributeType::Username, 0, {username_.begin(), username_.end()}});
    }
    credentials_.push_back(*realm);
    credentials_.push_back(*nonce);
    const auto algorithm = algorithms ? select_algorithm(algorithms->value) : 1;
    if (algorithms) {
        if (!algorithm) {
            return false;
        }
        credentials_.push_back(*algorithms);
        credentials_.push_back({AttributeType::PasswordAlgorithm, 0, {0, static_cast<uint8_t>(algorithm), 0, 0}});
    }

    // 旧版长期凭据使用 MD5 派生密钥和 HMAC-SHA1。协商口令算法后使用 HMAC-SHA256。
    key_ = digest(algorithm == 2 ? EVP_sha256() : EVP_md5(), identity + ":" + password_);
    integrity_ = algorithms ? AttributeType::MessageIntegritySha256 : AttributeType::MessageIntegrity;
    password_.clear();
    return !key_.empty();
}

bool TurnAllocation::sign_request(StunPacket& request, StunTransaction::ResponseValidator& validate) const
{
    if (key_.empty()) {
        return true;
    }
    request.attributes.insert(request.attributes.end(), credentials_.begin(), credentials_.end());
    if (!request.add_integrity(key_, integrity_)) {
        return false;
    }
    validate = [key = key_, type = integrity_](const StunPacket& packet, std::optional<StunErrorCode> code) {
        if ((code == StunErrorCode::Unauthenticated || code == StunErrorCode::StaleNonce) &&
            !packet.find_attribute(AttributeType::MessageIntegrity) &&
            !packet.find_attribute(AttributeType::MessageIntegritySha256)) {
            return true;
        }
        return packet.verify_integrity(key, type);
    };
    return true;
}

bool TurnAllocation::prepare(StunPacket& request, StunTransaction::ResponseValidator& validate) const
{
    if (operation == Operation::Allocate) {
        request.attributes.push_back({AttributeType::RequestedTransport, 0, {17, 0, 0, 0}});
    } else if (operation == Operation::Release) {
        request.attributes.push_back(StunPacket::encode_uint32(AttributeType::Lifetime, 0));
    }
    return sign_request(request, validate);
}

bool TurnAllocation::prepare_permission(const std::vector<boost::asio::ip::address_v4>& peer_ips,
                                        StunPacket& request,
                                        StunTransaction::ResponseValidator& validate) const
{
    if (peer_ips.empty()) {
        return false;
    }
    for (const auto& ip : peer_ips) {
        auto attr = StunPacket::encode_xor_address(AttributeType::XorPeerAddress, {ip, 0});
        if (!attr) {
            return false;
        }
        request.attributes.push_back(std::move(*attr));
    }
    return sign_request(request, validate);
}

bool TurnAllocation::prepare_channel_bind(const UdpPort::Endpoint& peer, uint16_t channel,
                                          StunPacket& request,
                                          StunTransaction::ResponseValidator& validate) const
{
    auto ch_attr = StunPacket::encode_channel_number(channel);
    auto peer_attr = StunPacket::encode_xor_address(AttributeType::XorPeerAddress, peer);
    if (!ch_attr || !peer_attr) {
        return false;
    }
    request.attributes.push_back(std::move(*ch_attr));
    request.attributes.push_back(std::move(*peer_attr));
    return sign_request(request, validate);
}

bool TurnAllocation::read_empty_success(const StunPacket& packet) const
{
    if (!username_.empty() && key_.empty()) {
        return false;
    }
    for (const auto& attr : packet.attributes) {
        if (static_cast<uint16_t>(attr.type) < 0x8000 &&
            attr.type != AttributeType::MessageIntegrity &&
            attr.type != AttributeType::MessageIntegritySha256) {
            return false;
        }
    }
    return true;
}

std::optional<uint16_t> TurnAllocation::allocate_channel_number(const UdpPort::Endpoint& peer, Timestamp now)
{
    auto existing = peer_channels.find(peer);
    if (existing != peer_channels.end()) {
        return existing->second;
    }
    for (auto it = channel_cooldowns.begin(); it != channel_cooldowns.end(); ) {
        if (it->second <= now) {
            it = channel_cooldowns.erase(it);
        } else {
            ++it;
        }
    }
    constexpr uint32_t kChannelCount =
        static_cast<uint32_t>(StunPacket::kMaxChannelNumber - StunPacket::kMinChannelNumber) + 1u;
    for (uint32_t i = 0; i < kChannelCount; ++i) {
        const auto candidate = static_cast<uint16_t>(
            StunPacket::kMinChannelNumber +
            ((next_channel_ - StunPacket::kMinChannelNumber + i) % kChannelCount));
        if (!channels.count(candidate) && !channel_cooldowns.count(candidate)) {
            next_channel_ = static_cast<uint16_t>(
                StunPacket::kMinChannelNumber +
                ((candidate - StunPacket::kMinChannelNumber + 1u) % kChannelCount));
            return candidate;
        }
    }
    return std::nullopt;
}

bool TurnAllocation::read_success(const StunPacket& packet, Turn::Result& result) const
{
    const auto* lifetime = packet.find_attribute(AttributeType::Lifetime);
    const auto seconds = lifetime ? StunPacket::decode_uint32(*lifetime) : std::nullopt;
    if (!seconds || (!username_.empty() && key_.empty())) {
        return false;
    }
    for (const auto& attr : packet.attributes) {
        if (operation == Operation::Allocate &&
            (attr.type == AttributeType::XorRelayedAddress || attr.type == AttributeType::XorMappedAddress)) {
            continue;
        }
        if (static_cast<uint16_t>(attr.type) < 0x8000 && attr.type != AttributeType::Lifetime &&
            attr.type != AttributeType::MessageIntegrity && attr.type != AttributeType::MessageIntegritySha256) {
            return false;
        }
    }

    if ((operation == Operation::Release) != (*seconds == 0)) {
        return false;
    }
    if (operation == Operation::Allocate) {
        const auto* relay = packet.find_attribute(AttributeType::XorRelayedAddress);
        const auto* mapped = packet.find_attribute(AttributeType::XorMappedAddress);
        UdpPort::Endpoint relayed_address, mapped_address;
        if (!relay || !mapped || !packet.decode_xor_address(*relay, relayed_address) ||
            !packet.decode_xor_address(*mapped, mapped_address) ||
            !relayed_address.port() || relayed_address.address().is_unspecified() ||
            !mapped_address.port() || mapped_address.address().is_unspecified()) {
            return false;
        }
        result.relayed_address = relayed_address;
        result.mapped_address = mapped_address;
    } else {
        result.relayed_address = current.relayed_address;
        result.mapped_address = current.mapped_address;
    }
    result.lifetime_seconds = *seconds;
    result.expires_at = TaskQueue::now() + TimeDelta::Seconds(*seconds);
    return true;
}
