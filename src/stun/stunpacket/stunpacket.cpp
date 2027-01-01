#include "stunpacket.h"
#include "log/log.h"
#include <algorithm>
#include <utility>
#include <boost/crc.hpp>
#include <boost/endian/conversion.hpp>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace {

constexpr std::size_t kHeaderSize = 20;
constexpr std::size_t kAttributeHeaderSize = 4;
constexpr std::size_t kFingerprintAttributeSize = 8;
constexpr uint32_t kFingerprintXor = 0x5354554eu;
constexpr uint16_t kClassMask = 0x0110;
constexpr uint16_t kMethodMask = 0x3eef;

constexpr std::size_t padded_size(std::size_t size)
{
    return (size + 3) & ~std::size_t{3};
}

Attributes make_attribute(AttributeType type, std::vector<uint8_t> value)
{
    const auto len = static_cast<uint16_t>(value.size());
    const auto pad = static_cast<int>(padded_size(len) - len);
    return {type, len, std::move(value), pad};
}

std::size_t body_size(const std::vector<Attributes>& attributes)
{
    std::size_t size = 0;
    for (const auto& attr : attributes) {
        size += kAttributeHeaderSize + padded_size(attr.value.size());
        if (size > UINT16_MAX) {
            break;
        }
    }
    return size;
}

// 消息长度字段覆盖完整性属性本身，计算输入只包含它之前的原始字节。
std::vector<uint8_t> integrity_value(std::vector<uint8_t> prefix, const std::vector<uint8_t>& key,
                                     AttributeType type)
{
    const auto* digest = type == AttributeType::MessageIntegrity ? EVP_sha1() : EVP_sha256();
    const auto size = static_cast<std::size_t>(EVP_MD_size(digest));
    if (prefix.size() < kHeaderSize || prefix.size() - kHeaderSize + kAttributeHeaderSize + size > UINT16_MAX ||
        (type != AttributeType::MessageIntegrity && type != AttributeType::MessageIntegritySha256)) {
        return {};
    }
    const auto length = prefix.size() - kHeaderSize + kAttributeHeaderSize + size;
    boost::endian::store_big_u16(prefix.data() + 2, static_cast<uint16_t>(length));
    std::vector<uint8_t> value(size);
    if (!HMAC(digest, key.data(), static_cast<int>(key.size()), prefix.data(), prefix.size(), value.data(), nullptr)) {
        return {};
    }
    return value;
}

uint32_t fingerprint_crc(const uint8_t* data, std::size_t size)
{
    boost::crc_32_type crc;
    crc.process_bytes(data, size);
    return crc.checksum() ^ kFingerprintXor;
}

}  // 匿名命名空间

StunPacket::StunPacket(StunMessageType type, const std::vector<Attributes>& attrs)
    : type(type), attributes(attrs)
{
    GenerateTransactionId();
    const auto size = body_size(attributes);
    if (size <= UINT16_MAX) {
        length = static_cast<uint16_t>(size);
        for (auto& attr : attributes) {
            attr.length = static_cast<uint16_t>(attr.value.size());
            attr.padding = static_cast<int>(padded_size(attr.length) - attr.length);
        }
    }
}

bool StunPacket::is_stun(const uint8_t* data, std::size_t size)
{
    if (!data || size < kHeaderSize) {
        return false;
    }
    const auto message_type = boost::endian::load_big_u16(data);
    const auto message_length = boost::endian::load_big_u16(data + 2);
    return (message_type & 0xc000) == 0 && message_length % 4 == 0 &&
           message_length == size - kHeaderSize &&
           boost::endian::load_big_u32(data + 4) == kMagicCookie;
}

void StunPacket::GenerateTransactionId()
{
    if (RAND_bytes(transaction_id, sizeof(transaction_id)) != 1) {
        type = StunMessageType::Invalid;
        RTCLOG_ERROR("Failed to generate STUN transaction id");
    }
}

bool StunPacket::is_request() const
{
    const auto value = static_cast<uint16_t>(type);
    return (value & 0xc000) == 0 && (value & kClassMask) == 0x0000;
}

bool StunPacket::is_indication() const
{
    const auto value = static_cast<uint16_t>(type);
    return (value & 0xc000) == 0 && (value & kClassMask) == 0x0010;
}

bool StunPacket::is_success_response() const
{
    const auto value = static_cast<uint16_t>(type);
    return (value & 0xc000) == 0 && (value & kClassMask) == 0x0100;
}

bool StunPacket::is_error_response() const
{
    const auto value = static_cast<uint16_t>(type);
    return (value & 0xc000) == 0 && (value & kClassMask) == 0x0110;
}

uint16_t StunPacket::method() const
{
    return static_cast<uint16_t>(type) & kMethodMask;
}

StunMessageType StunPacket::success_response_type(StunMessageType request)
{
    const auto value = static_cast<uint16_t>(request);
    if ((value & 0xc000) != 0 || (value & kClassMask) != 0) {
        return StunMessageType::Invalid;
    }
    return static_cast<StunMessageType>(value | 0x0100);
}

StunMessageType StunPacket::error_response_type(StunMessageType request)
{
    const auto value = static_cast<uint16_t>(request);
    if ((value & 0xc000) != 0 || (value & kClassMask) != 0) {
        return StunMessageType::Invalid;
    }
    return static_cast<StunMessageType>(value | 0x0110);
}

bool StunPacket::parse(const uint8_t* data, std::size_t size)
{
    if (!is_stun(data, size)) {
        return false;
    }

    const auto message_type = boost::endian::load_big_u16(data);
    const auto message_length = boost::endian::load_big_u16(data + 2);
    std::vector<Attributes> parsed;
    std::size_t offset = kHeaderSize;
    while (offset < size) {
        // 消息体和每个属性均四字节对齐，剩余数据至少能容纳一个属性头。
        const auto attr_type = boost::endian::load_big_u16(data + offset);
        const auto attr_length = boost::endian::load_big_u16(data + offset + 2);
        offset += kAttributeHeaderSize;
        const auto padded = padded_size(attr_length);
        if (padded > size - offset) {
            return false;
        }
        parsed.push_back({static_cast<AttributeType>(attr_type), attr_length,
                          {data + offset, data + offset + attr_length},
                          static_cast<int>(padded - attr_length)});
        offset += padded;
    }

    // 全部属性校验通过后再替换旧报文，保留原始字节供后续完整性校验。
    type = static_cast<StunMessageType>(message_type);
    length = message_length;
    magic_cookie = kMagicCookie;
    std::copy_n(data + 8, sizeof(transaction_id), transaction_id);
    raw_data = std::vector<uint8_t>(data, data + size);
    attributes = std::move(parsed);
    return true;
}

std::vector<uint8_t> StunPacket::serialize() const
{
    const auto message_type = static_cast<uint16_t>(type);
    const auto size = body_size(attributes);
    if ((message_type & 0xc000) != 0 || magic_cookie != kMagicCookie || size > UINT16_MAX) {
        return {};
    }

    // 一次分配并清零，属性值之后的填充字节保持为零。
    std::vector<uint8_t> data(kHeaderSize + size);
    boost::endian::store_big_u16(data.data(), message_type);
    boost::endian::store_big_u16(data.data() + 2, static_cast<uint16_t>(size));
    boost::endian::store_big_u32(data.data() + 4, magic_cookie);
    std::copy_n(transaction_id, sizeof(transaction_id), data.data() + 8);

    std::size_t offset = kHeaderSize;
    for (const auto& attr : attributes) {
        boost::endian::store_big_u16(data.data() + offset, static_cast<uint16_t>(attr.type));
        boost::endian::store_big_u16(data.data() + offset + 2, static_cast<uint16_t>(attr.value.size()));
        offset += kAttributeHeaderSize;
        std::copy(attr.value.begin(), attr.value.end(), data.data() + offset);
        offset += padded_size(attr.value.size());
    }
    return data;
}

const Attributes* StunPacket::find_attribute(AttributeType type) const
{
    for (const auto& attr : attributes) {
        if (attr.type == type) {
            return &attr;
        }
    }
    return nullptr;
}

std::vector<const Attributes*> StunPacket::find_attributes(AttributeType type) const
{
    std::vector<const Attributes*> result;
    for (const auto& attr : attributes) {
        if (attr.type == type) {
            result.push_back(&attr);
        }
    }
    return result;
}

bool StunPacket::decode_xor_address(const Attributes& attr, boost::asio::ip::udp::endpoint& address) const
{
    const auto& value = attr.value;
    if (value.size() != 8 || value[1] != 1) {
        return false;
    }
    const auto port = static_cast<uint16_t>(boost::endian::load_big_u16(value.data() + 2) ^ (magic_cookie >> 16));
    const auto ip = boost::endian::load_big_u32(value.data() + 4) ^ magic_cookie;
    address = {boost::asio::ip::address_v4(ip), port};
    return true;
}

std::optional<Attributes> StunPacket::encode_xor_address(AttributeType type,
                                                         const boost::asio::ip::udp::endpoint& address)
{
    if (!address.address().is_v4()) {
        return std::nullopt;
    }
    std::vector<uint8_t> value(8, 0);
    value[1] = 1;
    boost::endian::store_big_u16(value.data() + 2,
                                 static_cast<uint16_t>(address.port() ^ (kMagicCookie >> 16)));
    boost::endian::store_big_u32(value.data() + 4,
                                 address.address().to_v4().to_uint() ^ kMagicCookie);
    return make_attribute(type, std::move(value));
}

bool StunPacket::decode_address(const Attributes& attr, boost::asio::ip::udp::endpoint& address)
{
    const auto& value = attr.value;
    if (value.size() != 8 || value[1] != 1) {
        return false;
    }
    const auto port = boost::endian::load_big_u16(value.data() + 2);
    const auto ip = boost::endian::load_big_u32(value.data() + 4);
    address = {boost::asio::ip::address_v4(ip), port};
    return true;
}

std::optional<Attributes> StunPacket::encode_address(AttributeType type,
                                                     const boost::asio::ip::udp::endpoint& address)
{
    if (!address.address().is_v4()) {
        return std::nullopt;
    }
    std::vector<uint8_t> value(8, 0);
    value[1] = 1;
    boost::endian::store_big_u16(value.data() + 2, address.port());
    boost::endian::store_big_u32(value.data() + 4, address.address().to_v4().to_uint());
    return make_attribute(type, std::move(value));
}

std::optional<StunPacket::ErrorCodeValue> StunPacket::decode_error_code(const Attributes& attr)
{
    const auto& value = attr.value;
    if (value.size() < 4) {
        return std::nullopt;
    }
    const int category = value[2] & 7;
    if (category < 3 || category > 6 || value[3] >= 100) {
        return std::nullopt;
    }
    ErrorCodeValue result;
    result.code = static_cast<StunErrorCode>(category * 100 + value[3]);
    result.reason.assign(value.begin() + 4, value.end());
    return result;
}

Attributes StunPacket::encode_error_code(StunErrorCode code, std::string_view reason)
{
    const auto numeric = static_cast<uint16_t>(code);
    // RFC 8489 §14.8: 原因文本须少于 763 字节。
    const auto reason_len = std::min<std::size_t>(reason.size(), 762);
    std::vector<uint8_t> value(4 + reason_len, 0);
    value[2] = static_cast<uint8_t>((numeric / 100) & 7);
    value[3] = static_cast<uint8_t>(numeric % 100);
    std::copy_n(reason.data(), reason_len, reinterpret_cast<char*>(value.data() + 4));
    return make_attribute(AttributeType::ErrorCode, std::move(value));
}

std::optional<std::vector<AttributeType>> StunPacket::decode_unknown_attributes(const Attributes& attr)
{
    const auto& value = attr.value;
    if (value.size() % 2 != 0) {
        return std::nullopt;
    }
    std::vector<AttributeType> result;
    result.reserve(value.size() / 2);
    for (std::size_t offset = 0; offset < value.size(); offset += 2) {
        result.push_back(static_cast<AttributeType>(boost::endian::load_big_u16(value.data() + offset)));
    }
    return result;
}

Attributes StunPacket::encode_unknown_attributes(const std::vector<AttributeType>& types)
{
    std::vector<uint8_t> value(types.size() * 2);
    for (std::size_t i = 0; i < types.size(); ++i) {
        boost::endian::store_big_u16(value.data() + i * 2, static_cast<uint16_t>(types[i]));
    }
    return make_attribute(AttributeType::UnknownAttributes, std::move(value));
}

std::optional<uint32_t> StunPacket::decode_uint32(const Attributes& attr)
{
    if (attr.value.size() != 4) {
        return std::nullopt;
    }
    return boost::endian::load_big_u32(attr.value.data());
}

Attributes StunPacket::encode_uint32(AttributeType type, uint32_t value)
{
    std::vector<uint8_t> data(4);
    boost::endian::store_big_u32(data.data(), value);
    return make_attribute(type, std::move(data));
}

std::optional<uint64_t> StunPacket::decode_uint64(const Attributes& attr)
{
    if (attr.value.size() != 8) {
        return std::nullopt;
    }
    return boost::endian::load_big_u64(attr.value.data());
}

Attributes StunPacket::encode_uint64(AttributeType type, uint64_t value)
{
    std::vector<uint8_t> data(8);
    boost::endian::store_big_u64(data.data(), value);
    return make_attribute(type, std::move(data));
}

std::optional<uint16_t> StunPacket::decode_channel_number(const Attributes& attr)
{
    if (attr.value.size() != 4) {
        return std::nullopt;
    }
    const auto channel = boost::endian::load_big_u16(attr.value.data());
    if (channel < kMinChannelNumber || channel > kMaxChannelNumber) {
        return std::nullopt;
    }
    return channel;
}

std::optional<Attributes> StunPacket::encode_channel_number(uint16_t channel)
{
    if (channel < kMinChannelNumber || channel > kMaxChannelNumber) {
        return std::nullopt;
    }
    std::vector<uint8_t> value(4, 0);
    boost::endian::store_big_u16(value.data(), channel);
    return make_attribute(AttributeType::ChannelNumber, std::move(value));
}

std::string StunPacket::decode_string(const Attributes& attr)
{
    return std::string(attr.value.begin(), attr.value.end());
}

Attributes StunPacket::encode_string(AttributeType type, std::string_view value)
{
    return make_attribute(type, {value.begin(), value.end()});
}

bool StunPacket::add_integrity(const std::vector<uint8_t>& key, AttributeType type)
{
    auto value = integrity_value(serialize(), key, type);
    if (value.empty()) {
        return false;
    }
    attributes.push_back(make_attribute(type, std::move(value)));
    length = static_cast<uint16_t>(body_size(attributes));
    return true;
}

bool StunPacket::verify_integrity(const std::vector<uint8_t>& key, AttributeType type) const
{
    if (type != AttributeType::MessageIntegrity && type != AttributeType::MessageIntegritySha256) {
        return false;
    }
    std::size_t offset = kHeaderSize;
    for (auto it = attributes.begin(); it != attributes.end(); ++it) {
        if (it->type == type) {
            // 不允许读取未受保护的尾部业务属性。RFC 8489 允许 SHA-1 后紧跟 SHA-256 及末尾 FINGERPRINT。
            auto next = std::next(it);
            if (type == AttributeType::MessageIntegrity && next != attributes.end() &&
                next->type == AttributeType::MessageIntegritySha256) {
                ++next;
            }
            if (next != attributes.end() && next->type == AttributeType::Fingerprint) {
                ++next;
            }
            if (next != attributes.end() || offset > raw_data.size()) {
                return false;
            }
            const auto expected = integrity_value({raw_data.begin(), raw_data.begin() + offset}, key, type);
            return !expected.empty() && expected.size() == it->value.size() &&
                   CRYPTO_memcmp(expected.data(), it->value.data(), expected.size()) == 0;
        }
        offset += kAttributeHeaderSize + padded_size(it->value.size());
    }
    return false;
}

bool StunPacket::add_fingerprint()
{
    auto prefix = serialize();
    if (prefix.empty() || prefix.size() - kHeaderSize + kFingerprintAttributeSize > UINT16_MAX) {
        return false;
    }
    // FINGERPRINT 计算时头部消息长度须包含指纹属性本身 8 字节。
    const auto total_body = static_cast<uint16_t>(prefix.size() - kHeaderSize + kFingerprintAttributeSize);
    boost::endian::store_big_u16(prefix.data() + 2, total_body);
    std::vector<uint8_t> value(4);
    boost::endian::store_big_u32(value.data(), fingerprint_crc(prefix.data(), prefix.size()));
    attributes.push_back(make_attribute(AttributeType::Fingerprint, std::move(value)));
    length = total_body;
    return true;
}

bool StunPacket::verify_fingerprint() const
{
    if (attributes.empty() || attributes.back().type != AttributeType::Fingerprint ||
        attributes.back().value.size() != 4 || raw_data.size() < kHeaderSize + kFingerprintAttributeSize) {
        return false;
    }
    const auto expected = fingerprint_crc(raw_data.data(), raw_data.size() - kFingerprintAttributeSize);
    return expected == boost::endian::load_big_u32(attributes.back().value.data());
}
