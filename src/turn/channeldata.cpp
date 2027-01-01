#include "channeldata.h"
#include <algorithm>
#include <boost/endian/conversion.hpp>

bool TurnChannelData::is_channel_data(const uint8_t* data, std::size_t size)
{
    if (!data || size < kHeaderSize) {
        return false;
    }
    const auto channel = boost::endian::load_big_u16(data);
    const auto length = boost::endian::load_big_u16(data + 2);
    return channel >= kMinChannelNumber && channel <= kMaxChannelNumber &&
           length <= size - kHeaderSize;
}

bool TurnChannelData::parse(const uint8_t* data, std::size_t size)
{
    if (!is_channel_data(data, size)) {
        return false;
    }
    const auto channel = boost::endian::load_big_u16(data);
    const auto length = boost::endian::load_big_u16(data + 2);
    channel_number = channel;
    payload.assign(data + kHeaderSize, data + kHeaderSize + length);
    return true;
}

std::vector<uint8_t> TurnChannelData::serialize() const
{
    if (channel_number < kMinChannelNumber || channel_number > kMaxChannelNumber ||
        payload.size() > UINT16_MAX) {
        return {};
    }
    std::vector<uint8_t> data(kHeaderSize + payload.size());
    boost::endian::store_big_u16(data.data(), channel_number);
    boost::endian::store_big_u16(data.data() + 2, static_cast<uint16_t>(payload.size()));
    std::copy(payload.begin(), payload.end(), data.data() + kHeaderSize);
    return data;
}
