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

}  // 匿名命名空间

int main()
{
    test_binding();
    test_attributes();
    test_invalid_messages();
    test_length_limit();
    return boost::report_errors();
}
