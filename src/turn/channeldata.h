#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>
#include "stun/stunpacket/stunpacket.h"

// RFC 8656 §12.4。UDP 传输下的 TURN ChannelData 四字节帧格式。
struct TurnChannelData {
    static constexpr std::size_t kHeaderSize = 4;
    static constexpr uint16_t kMinChannelNumber = StunPacket::kMinChannelNumber;
    static constexpr uint16_t kMaxChannelNumber = StunPacket::kMaxChannelNumber;

    // 轻量识别一条 UDP 载荷是否具备合法 ChannelData 头部，供同端口分流使用。
    static bool is_channel_data(const uint8_t* data, std::size_t size);

    // 解析一条 UDP ChannelData 报文（忽略可选尾部填充），失败时保留原有内容。
    bool parse(const uint8_t* data, std::size_t size);

    // 编码为 UDP ChannelData 报文，通道号非法或载荷超限时返回空数组。
    std::vector<uint8_t> serialize() const;

    uint16_t channel_number = 0;
    std::vector<uint8_t> payload;
};
