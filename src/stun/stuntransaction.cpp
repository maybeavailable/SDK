#include "stuntransaction.h"
#include <utility>
#include <boost/crc.hpp>
#include <boost/endian/conversion.hpp>

namespace {

std::optional<StunErrorCode> decode_error_code(const Attributes& attr)
{
    const auto& value = attr.value;
    if (value.size() >= 4) {
        const int category = value[2] & 7;
        if (category >= 3 && category <= 6 && value[3] < 100) {
            return static_cast<StunErrorCode>(category * 100 + value[3]);
        }
    }
    return std::nullopt;
}

bool valid_fingerprint(const StunPacket& packet, const Attributes& attr)
{
    if (&attr != &packet.attributes.back() || attr.value.size() != 4) {
        return false;
    }
    // 指纹覆盖报文中位于该属性之前的全部原始字节。
    boost::crc_32_type crc;
    crc.process_bytes(packet.raw_data.data(), packet.raw_data.size() - 8);
    return (crc.checksum() ^ 0x5354554eu) == boost::endian::load_big_u32(attr.value.data());
}

}  // 匿名命名空间

StunTransaction::StunTransaction(UdpPort& port, const UdpPort::Endpoint& server,
                                 const StunPacket& request, RetryPolicy policy, Callback on_complete,
                                 ResponseValidator validate)
    : port_(port), request_type_(request.GetType()), request_(request.serialize()),
      policy_(policy), next_wait_(policy.initial_rto), on_complete_(std::move(on_complete)),
      validate_(std::move(validate))
{
    result_.server = server;
}

bool StunTransaction::send_request()
{
    auto on_send = [this](UdpPort::ErrorCode ec, std::size_t) {
        if (ec) {
            result_.transport_error = ec;
            finish(StunTransactionState::TransportError);
        }
    };

    // 端口关闭时可能收不到发送回调，等待时间从本次提交发送算起。
    sent_at_ = TaskQueue::now();
    if (request_.empty() ||
        !port_.send_to(result_.server, request_, SafeTask(safety_.flag(), std::move(on_send)))) {
        return false;
    }
    result_.state = StunTransactionState::Pending;
    ++result_.send_count;
    auto wait = next_wait_;
    if (result_.send_count == policy_.max_send_count) {
        wait = policy_.initial_rto * policy_.final_wait_multiplier;
    } else {
        next_wait_ = next_wait_ * 2;
    }
    return port_.network().post_task_at(
        SafeTask(safety_.flag(), [this] { on_timeout(); }), sent_at_ + wait);
}

void StunTransaction::on_timeout()
{
    if (port_.local_address().port() == 0) {
        finish(StunTransactionState::Cancelled);
    } else if (result_.send_count == policy_.max_send_count) {
        finish(validation_failed_ ? StunTransactionState::InvalidResponse : StunTransactionState::TimedOut);
    } else if (!send_request()) {
        result_.transport_error = boost::asio::error::operation_aborted;
        finish(StunTransactionState::TransportError);
    }
}

bool StunTransaction::handle_response(const UdpPort::Packet& packet, StunPacket response)
{
    // 响应保留请求的方法位，成功和错误响应分别置入对应的类别位。
    const auto method = static_cast<uint16_t>(request_type_);
    const auto type = static_cast<uint16_t>(response.GetType());
    const bool success = type == (method | 0x0100);
    if (packet.remote != result_.server || (!success && type != (method | 0x0110))) {
        return false;
    }

    const Attributes* error = nullptr;
    for (const auto& attr : response.GetAttributes()) {
        if (attr.type == AttributeType::Fingerprint && !valid_fingerprint(response, attr)) {
            return false;
        }
        if (attr.type == AttributeType::ErrorCode && !error) {
            error = &attr;
        }
    }
    const auto code = !success && error ? decode_error_code(*error) : std::nullopt;
    if (validate_ && !validate_(response, code)) {
        validation_failed_ = true;
        return false;
    }
    auto state = StunTransactionState::Succeeded;
    if (!success) {
        result_.error_code = code;
        state = code ? StunTransactionState::ErrorResponse : StunTransactionState::InvalidResponse;
    } else if (result_.send_count == 1 && packet.received_at.IsFinite() && packet.received_at >= sent_at_) {
        result_.rtt = packet.received_at - sent_at_;
    }
    result_.response = std::move(response);
    finish(state);
    return true;
}

void StunTransaction::finish(StunTransactionState state)
{
    // 管理器会在完成通知中移除本事务，调用前先把回调移到栈上。
    result_.state = state;
    auto complete = std::move(on_complete_);
    complete(std::move(result_));
}
