#include "stuntransaction.h"
#include <utility>

StunTransaction::StunTransaction(UdpPort& port, const UdpPort::Endpoint& server,
                                 const StunPacket& request, RetryPolicy policy, Callback on_complete,
                                 ResponseValidator validate, PacketSender sender)
    : port_(port), request_type_(request.GetType()), request_(request.serialize()),
      policy_(policy), next_wait_(policy.initial_rto), on_complete_(std::move(on_complete)),
      validate_(std::move(validate)), sender_(std::move(sender))
{
    result_.server = server;
}

bool StunTransaction::send_request()
{
    auto flag = safety_.flag();
    auto on_send = [this](UdpPort::ErrorCode ec, std::size_t) {
        if (ec) {
            result_.transport_error = ec;
            finish(StunTransactionState::TransportError);
        }
    };

    // 端口关闭时可能收不到发送回调，等待时间从本次提交发送算起。
    sent_at_ = TaskQueue::now();
    auto send_callback = SafeTask(flag, std::move(on_send));
    const bool sent = !request_.empty() &&
        (sender_ ? sender_(result_.server, request_, std::move(send_callback))
                 : port_.send_to(result_.server, request_, std::move(send_callback)));
    if (!flag->alive()) {
        return true;
    }
    if (!sent) {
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
        SafeTask(flag, [this] { on_timeout(); }), sent_at_ + wait);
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
    const bool success = response.GetType() == StunPacket::success_response_type(request_type_);
    if (packet.remote != result_.server ||
        (!success && response.GetType() != StunPacket::error_response_type(request_type_))) {
        return false;
    }

    const auto fingerprints = response.find_attributes(AttributeType::Fingerprint);
    if (!fingerprints.empty() && (fingerprints.size() > 1 || !response.verify_fingerprint())) {
        return false;
    }
    const auto* error = !success ? response.find_attribute(AttributeType::ErrorCode) : nullptr;
    const auto decoded = error ? StunPacket::decode_error_code(*error) : std::nullopt;
    const auto code = decoded ? std::optional<StunErrorCode>(decoded->code) : std::nullopt;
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
