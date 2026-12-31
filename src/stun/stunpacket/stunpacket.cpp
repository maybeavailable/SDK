#include "stunpacket.h"
#include "log/log.h"
#include <algorithm>
#include <utility>
#include <boost/endian/conversion.hpp>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace {

constexpr std::size_t kHeaderSize = 20;
constexpr std::size_t kAttributeHeaderSize = 4;

constexpr std::size_t padded_size(std::size_t size)
{
    return (size + 3) & ~std::size_t{3};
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

void StunPacket::GenerateTransactionId()
{
    if (RAND_bytes(transaction_id, sizeof(transaction_id)) != 1) {
        type = StunMessageType::Invalid;
        RTCLOG_ERROR("Failed to generate STUN transaction id");
    }
}

bool StunPacket::parse(const uint8_t* data, std::size_t size)
{
    if (!data || size < kHeaderSize) {
        return false;
    }

    const auto message_type = boost::endian::load_big_u16(data);
    const auto message_length = boost::endian::load_big_u16(data + 2);
    if ((message_type & 0xc000) != 0 || message_length % 4 != 0 ||
        message_length != size - kHeaderSize ||
        boost::endian::load_big_u32(data + 4) != kMagicCookie) {
        return false;
    }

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

bool StunPacket::decode_xor_address(const Attributes& attr, boost::asio::ip::udp::endpoint& address) const
{
    const auto& value = attr.value;
    if (value.size() != 8 && value.size() != 20) {
        return false;
    }
    const auto port = static_cast<uint16_t>(boost::endian::load_big_u16(value.data() + 2) ^ (magic_cookie >> 16));
    if (value[1] == 1 && value.size() == 8) {
        const auto ip = boost::endian::load_big_u32(value.data() + 4) ^ magic_cookie;
        address = {boost::asio::ip::address_v4(ip), port};
    } else if (value[1] == 2 && value.size() == 20 && raw_data.size() >= kHeaderSize) {
        // 原始报文第 4～19 字节依次为魔数和事务 ID，正好构成 IPv6 掩码。
        boost::asio::ip::address_v6::bytes_type ip;
        for (std::size_t i = 0; i < ip.size(); ++i) {
            ip[i] = value[4 + i] ^ raw_data[4 + i];
        }
        address = {boost::asio::ip::address_v6(ip), port};
    } else {
        return false;
    }
    return true;
}

bool StunPacket::add_integrity(const std::vector<uint8_t>& key, AttributeType type)
{
    auto value = integrity_value(serialize(), key, type);
    if (value.empty()) {
        return false;
    }
    attributes.push_back({type, static_cast<uint16_t>(value.size()), std::move(value)});
    length = static_cast<uint16_t>(body_size(attributes));
    return true;
}

bool StunPacket::verify_integrity(const std::vector<uint8_t>& key, AttributeType type) const
{
    std::size_t offset = kHeaderSize;
    for (auto it = attributes.begin(); it != attributes.end(); ++it) {
        if (it->type == type) {
            // 不允许业务层读取未受保护的尾部属性。指纹由事务层单独校验。
            const auto trailing = attributes.end() - it - 1;
            if (trailing > 1 || (trailing == 1 && attributes.back().type != AttributeType::Fingerprint)) {
                return false;
            }
            if (offset > raw_data.size()) {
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
