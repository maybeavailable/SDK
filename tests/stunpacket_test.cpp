#include "stun/stunpacket/stunpacket.h"
#include <algorithm>
#include <boost/core/lightweight_test.hpp>

namespace {

// 项目文档中的绑定请求和包含映射地址的成功响应。
const std::vector<uint8_t> request = {
    0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42,
    0x7a, 0x91, 0x3c, 0xd2, 0x54, 0x06, 0xe8, 0x1b, 0x0f, 0xb7, 0x45, 0x62
};
const std::vector<uint8_t> response = {
    0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42,
    0x7a, 0x91, 0x3c, 0xd2, 0x54, 0x06, 0xe8, 0x1b, 0x0f, 0xb7, 0x45, 0x62,
    0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xe2, 0x42, 0xea, 0x12, 0xd5, 0x4b
};

void test_binding()
{
    StunPacket outgoing(StunMessageType::BindingRequest, {});
    std::copy(request.begin() + 8, request.end(), outgoing.transaction_id);
    BOOST_TEST(outgoing.serialize() == request);

    StunPacket packet;
    BOOST_TEST(packet.GetType() == StunMessageType::Invalid);
    BOOST_TEST(packet.serialize().empty());
    for (auto byte : packet.transaction_id) {
        BOOST_TEST_EQ(byte, 0);
    }
    BOOST_TEST(packet.parse(response.data(), response.size()));
    BOOST_TEST(packet.GetType() == StunMessageType::BindingSuccessResponse);
    BOOST_TEST_EQ(packet.length, 12);
    BOOST_TEST_EQ(packet.GetMagicCookie(), 0x2112a442u);
    BOOST_TEST(std::equal(request.begin() + 8, request.end(), packet.GetTransactionId()));
    BOOST_TEST_EQ(packet.GetAttributes().size(), 1u);
    if (!packet.attributes.empty()) {
        const auto& attr = packet.attributes.front();
        BOOST_TEST(attr.type == AttributeType::XorMappedAddress);
        BOOST_TEST_EQ(attr.length, 8);
        BOOST_TEST_EQ(attr.padding, 0);
        BOOST_TEST(attr.value == std::vector<uint8_t>(response.begin() + 24, response.end()));
    }
    BOOST_TEST(packet.serialize() == response);
    BOOST_TEST(packet.parse(request.data(), request.size()));
    BOOST_TEST(packet.attributes.empty());
    BOOST_TEST(packet.serialize() == request);
}

void test_attributes()
{
    StunPacket packet(StunMessageType::BindingRequest, {
        {AttributeType::Username, 0, {'a', ':', 'b'}},
        {AttributeType::UseCandidate, 0, {}},
        {static_cast<AttributeType>(0x9001), 0, {0xff}}
    });
    std::copy(request.begin() + 8, request.end(), packet.transaction_id);
    auto expected = request;
    expected[3] = 20;
    expected.insert(expected.end(), {
        0x00, 0x06, 0x00, 0x03, 'a', ':', 'b', 0,
        0x00, 0x25, 0x00, 0x00,
        0x90, 0x01, 0x00, 0x01, 0xff, 0, 0, 0
    });
    BOOST_TEST(packet.serialize() == expected);

    // 接收时忽略填充值并保留原始报文，发送时重新补零。
    auto wire = expected;
    wire[27] = 0x20;
    wire.back() = 0xff;
    StunPacket parsed;
    BOOST_TEST(parsed.parse(wire.data(), wire.size()));
    BOOST_TEST(parsed.raw_data == wire);
    BOOST_TEST(parsed.serialize() == expected);
    BOOST_TEST_EQ(parsed.attributes.size(), 3u);
    if (parsed.attributes.size() == 3) {
        BOOST_TEST_EQ(parsed.attributes[0].padding, 1);
        BOOST_TEST(parsed.attributes[1].value.empty());
        BOOST_TEST_EQ(parsed.attributes[2].padding, 3);
    }
}

void test_invalid_messages()
{
    StunPacket packet;
    BOOST_TEST(packet.parse(response.data(), response.size()));
    BOOST_TEST(!packet.parse(nullptr, 20));
    BOOST_TEST(!packet.parse(request.data(), 19));
    BOOST_TEST(!packet.parse(response.data(), response.size() - 1));
    auto invalid = request;
    invalid[0] = 0x40;
    BOOST_TEST(!packet.parse(invalid.data(), invalid.size()));
    invalid = request;
    invalid[4] = 0;
    BOOST_TEST(!packet.parse(invalid.data(), invalid.size()));
    invalid = request;
    invalid[3] = 1;
    invalid.push_back(0);
    BOOST_TEST(!packet.parse(invalid.data(), invalid.size()));
    // 最后一个属性声明的长度超出报文，前面的属性也不能覆盖旧状态。
    invalid = request;
    invalid[3] = 8;
    invalid.insert(invalid.end(), {0x00, 0x25, 0, 0, 0x00, 0x06, 0xff, 0xff});
    BOOST_TEST(!packet.parse(invalid.data(), invalid.size()));
    BOOST_TEST(packet.raw_data == response);
    BOOST_TEST(packet.serialize() == response);
}

void test_length_limit()
{
    // 最大对齐消息体为 65532 字节，单个属性还需占用四字节属性头。
    StunPacket packet(StunMessageType::AllocateRequest,
                      {{AttributeType::Data, 0, std::vector<uint8_t>(65528)}});
    BOOST_TEST_EQ(packet.serialize().size(), 20u + 65532u);
    packet.attributes.front().value.push_back(1);
    BOOST_TEST(packet.serialize().empty());
}

void test_message_types_and_is_stun()
{
    BOOST_TEST(StunPacket::is_stun(request.data(), request.size()));
    BOOST_TEST(StunPacket::is_stun(response.data(), response.size()));
    BOOST_TEST(!StunPacket::is_stun(nullptr, 20));
    BOOST_TEST(!StunPacket::is_stun(request.data(), 19));
    // ChannelData (0x4000) 最高两位为 01，不是 STUN。
    const std::vector<uint8_t> channel_frame(20, 0x40);
    BOOST_TEST(!StunPacket::is_stun(channel_frame.data(), channel_frame.size()));

    StunPacket perm(StunMessageType::CreatePermissionRequest, {});
    BOOST_TEST(perm.is_request() && !perm.is_indication() &&
               !perm.is_success_response() && !perm.is_error_response());
    BOOST_TEST_EQ(perm.method(), 0x0008u);
    BOOST_TEST(StunPacket::success_response_type(perm.GetType()) ==
               StunMessageType::CreatePermissionSuccessResponse);
    BOOST_TEST(StunPacket::error_response_type(perm.GetType()) ==
               StunMessageType::CreatePermissionErrorResponse);

    StunPacket bind_ch(StunMessageType::ChannelBindSuccessResponse, {});
    BOOST_TEST(bind_ch.is_success_response() && !bind_ch.is_request());
    BOOST_TEST_EQ(bind_ch.method(), 0x0009u);
    BOOST_TEST(StunPacket::success_response_type(StunMessageType::ChannelBindRequest) ==
               StunMessageType::ChannelBindSuccessResponse);
    BOOST_TEST(StunPacket::error_response_type(StunMessageType::ChannelBindRequest) ==
               StunMessageType::ChannelBindErrorResponse);

    StunPacket send_ind(StunMessageType::SendIndication, {});
    BOOST_TEST(send_ind.is_indication() && !send_ind.is_request());
    BOOST_TEST_EQ(send_ind.method(), 0x0006u);
    BOOST_TEST(StunPacket::success_response_type(send_ind.GetType()) == StunMessageType::Invalid);

    StunPacket data_ind(StunMessageType::DataIndication, {});
    BOOST_TEST(data_ind.is_indication());
    BOOST_TEST_EQ(data_ind.method(), 0x0007u);

    StunPacket err(StunMessageType::ChannelBindErrorResponse, {});
    BOOST_TEST(err.is_error_response());
    BOOST_TEST(StunPacket::error_response_type(StunMessageType::Invalid) == StunMessageType::Invalid);
}

void test_ipv4_address_codecs()
{
    using boost::asio::ip::make_address;
    using Endpoint = boost::asio::ip::udp::endpoint;

    const Endpoint expected(make_address("203.0.113.9"), 50000);
    const auto xor_attr = StunPacket::encode_xor_address(AttributeType::XorMappedAddress, expected);
    BOOST_TEST(xor_attr.has_value());
    if (xor_attr) {
        const std::vector<uint8_t> expected_bytes{0x00, 0x01, 0xe2, 0x42, 0xea, 0x12, 0xd5, 0x4b};
        BOOST_TEST(xor_attr->value == expected_bytes);
        StunPacket packet(StunMessageType::BindingSuccessResponse, {*xor_attr});
        Endpoint decoded;
        BOOST_TEST(packet.decode_xor_address(*xor_attr, decoded));
        BOOST_TEST(decoded == expected);
    }

    const auto plain_attr = StunPacket::encode_address(AttributeType::AlternateServer, expected);
    BOOST_TEST(plain_attr.has_value());
    if (plain_attr) {
        Endpoint decoded;
        BOOST_TEST(StunPacket::decode_address(*plain_attr, decoded));
        BOOST_TEST(decoded == expected);
    }

    // 不支持 IPv6 地址的编解码。
    const Endpoint ipv6_ep(make_address("2001:db8::1"), 50000);
    BOOST_TEST(!StunPacket::encode_xor_address(AttributeType::XorMappedAddress, ipv6_ep).has_value());
    BOOST_TEST(!StunPacket::encode_address(AttributeType::MappedAddress, ipv6_ep).has_value());
    StunPacket parsed;
    BOOST_TEST(parsed.parse(response.data(), response.size()));
    std::vector<uint8_t> ipv6_value(20, 0);
    ipv6_value[1] = 2;
    const Attributes ipv6_attr{AttributeType::XorMappedAddress, 20, ipv6_value};
    Endpoint dummy;
    BOOST_TEST(!parsed.decode_xor_address(ipv6_attr, dummy));
    BOOST_TEST(!StunPacket::decode_address(ipv6_attr, dummy));
}

void test_structured_attribute_codecs()
{
    using boost::asio::ip::make_address;
    using Endpoint = boost::asio::ip::udp::endpoint;

    const auto err_attr = StunPacket::encode_error_code(StunErrorCode::RoleConflict, "role conflict");
    const auto err = StunPacket::decode_error_code(err_attr);
    BOOST_TEST(err.has_value());
    if (err) {
        BOOST_TEST(err->code == StunErrorCode::RoleConflict);
        BOOST_TEST_EQ(err->reason, "role conflict");
    }
    BOOST_TEST(!StunPacket::decode_error_code({AttributeType::ErrorCode, 3, {0, 0, 4}}).has_value());
    BOOST_TEST(!StunPacket::decode_error_code({AttributeType::ErrorCode, 4, {0, 0, 2, 0}}).has_value());
    BOOST_TEST(!StunPacket::decode_error_code({AttributeType::ErrorCode, 4, {0, 0, 4, 100}}).has_value());

    const std::vector<AttributeType> unknown_list{AttributeType::DontFragment, AttributeType::ChannelNumber};
    const auto unknown_attr = StunPacket::encode_unknown_attributes(unknown_list);
    const auto decoded_unknown = StunPacket::decode_unknown_attributes(unknown_attr);
    BOOST_TEST(decoded_unknown.has_value() && *decoded_unknown == unknown_list);
    BOOST_TEST(!StunPacket::decode_unknown_attributes({AttributeType::UnknownAttributes, 3, {0, 1, 2}}).has_value());

    const auto prio_attr = StunPacket::encode_uint32(AttributeType::Priority, 1862270975u);
    const auto prio = StunPacket::decode_uint32(prio_attr);
    BOOST_TEST(prio.has_value() && *prio == 1862270975u);
    BOOST_TEST(!StunPacket::decode_uint32({AttributeType::Priority, 2, {0, 1}}).has_value());

    const auto tie_attr = StunPacket::encode_uint64(AttributeType::IceControlling, 0x0123456789abcdefULL);
    const auto tie = StunPacket::decode_uint64(tie_attr);
    BOOST_TEST(tie.has_value() && *tie == 0x0123456789abcdefULL);
    BOOST_TEST(!StunPacket::decode_uint64({AttributeType::IceControlling, 4, {0, 1, 2, 3}}).has_value());

    const auto ch_attr = StunPacket::encode_channel_number(0x4001);
    BOOST_TEST(ch_attr.has_value());
    if (ch_attr) {
        const auto ch = StunPacket::decode_channel_number(*ch_attr);
        BOOST_TEST(ch.has_value() && *ch == 0x4001u);
    }
    BOOST_TEST(!StunPacket::encode_channel_number(0x3fff).has_value());
    BOOST_TEST(!StunPacket::encode_channel_number(0x5000).has_value());
    BOOST_TEST(!StunPacket::decode_channel_number({AttributeType::ChannelNumber, 4, {0x50, 0x00, 0, 0}}).has_value());

    const auto user_attr = StunPacket::encode_string(AttributeType::Username, "b456:a123");
    BOOST_TEST_EQ(StunPacket::decode_string(user_attr), "b456:a123");

    // CreatePermission 支持携带多个 XOR-PEER-ADDRESS，通过 find_attributes 全部取出。
    const auto peer1 = StunPacket::encode_xor_address(
        AttributeType::XorPeerAddress, Endpoint(make_address("198.51.100.8"), 60000)).value();
    const auto peer2 = StunPacket::encode_xor_address(
        AttributeType::XorPeerAddress, Endpoint(make_address("198.51.100.9"), 60001)).value();
    StunPacket perm(StunMessageType::CreatePermissionRequest, {peer1, peer2});
    const auto peers = perm.find_attributes(AttributeType::XorPeerAddress);
    BOOST_TEST_EQ(peers.size(), 2u);
}

void test_integrity_and_fingerprint()
{
    const std::vector<uint8_t> key{'i', 'c', 'e', '-', 'p', 'w', 'd'};
    StunPacket outgoing(StunMessageType::BindingRequest, {
        StunPacket::encode_string(AttributeType::Username, "b456:a123"),
        StunPacket::encode_uint32(AttributeType::Priority, 1862270975u),
        StunPacket::encode_uint64(AttributeType::IceControlling, 42u),
        {AttributeType::UseCandidate, 0, {}}
    });
    BOOST_TEST(outgoing.add_integrity(key, AttributeType::MessageIntegrity));
    BOOST_TEST(outgoing.add_integrity(key, AttributeType::MessageIntegritySha256));
    BOOST_TEST(outgoing.add_fingerprint());

    auto wire = outgoing.serialize();
    StunPacket parsed;
    BOOST_TEST(parsed.parse(wire.data(), wire.size()));
    BOOST_TEST(parsed.verify_fingerprint());
    BOOST_TEST(parsed.verify_integrity(key, AttributeType::MessageIntegrity));
    BOOST_TEST(parsed.verify_integrity(key, AttributeType::MessageIntegritySha256));

    // 篡改任一字节后指纹与完整性均失败。
    auto tampered = wire;
    tampered[25] ^= 0x01;
    StunPacket bad;
    BOOST_TEST(bad.parse(tampered.data(), tampered.size()));
    BOOST_TEST(!bad.verify_fingerprint());
    BOOST_TEST(!bad.verify_integrity(key, AttributeType::MessageIntegrity));
    BOOST_TEST(!bad.verify_integrity(key, AttributeType::MessageIntegritySha256));

    // 完整性之后附带普通属性应拒绝校验。
    StunPacket trailing(StunMessageType::BindingRequest, {});
    BOOST_TEST(trailing.add_integrity(key, AttributeType::MessageIntegrity));
    trailing.attributes.push_back(StunPacket::encode_string(AttributeType::Software, "bad"));
    const auto trailing_wire = trailing.serialize();
    StunPacket parsed_trailing;
    BOOST_TEST(parsed_trailing.parse(trailing_wire.data(), trailing_wire.size()));
    BOOST_TEST(!parsed_trailing.verify_integrity(key, AttributeType::MessageIntegrity));
}

}  // 匿名命名空间

int main()
{
    test_binding();
    test_attributes();
    test_invalid_messages();
    test_length_limit();
    test_message_types_and_is_stun();
    test_ipv4_address_codecs();
    test_structured_attribute_codecs();
    test_integrity_and_fingerprint();
    return boost::report_errors();
}
