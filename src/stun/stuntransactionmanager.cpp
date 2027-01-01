#include "stuntransactionmanager.h"
#include <algorithm>
#include <utility>

namespace {

StunTransaction::TransactionId transaction_id(const StunPacket& packet)
{
    StunTransaction::TransactionId id;
    std::copy_n(packet.GetTransactionId(), id.size(), id.begin());
    return id;
}

}  // 匿名命名空间

StunTransactionManager::StunTransactionManager(UdpPort& port)
    : port_(port), network_checker_(port.network())
{
}

std::optional<StunTransactionManager::TransactionId> StunTransactionManager::request(
    const UdpPort::Endpoint& server, const StunPacket& request, StunTransaction::Callback on_complete,
    StunTransaction::RetryPolicy policy, StunTransaction::ResponseValidator validate,
    StunTransaction::PacketSender sender)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (!on_complete || port_.local_address().port() == 0 ||
        server.port() == 0 || server.address().is_unspecified()) {
        return std::nullopt;
    }
    if (!policy.initial_rto.IsFinite() || policy.initial_rto <= TimeDelta::Zero() ||
        policy.max_send_count < 1 || policy.final_wait_multiplier < 1) {
        return std::nullopt;
    }
    // STUN 的两个消息类别位均为零时才是请求，指示和响应不创建事务。
    if (!request.is_request()) {
        return std::nullopt;
    }

    const auto id = transaction_id(request);
    auto complete = [this, id, callback = std::move(on_complete)](StunTransaction::Result result) {
        // 先移除事务，允许回调立即发起新请求或销毁管理器。
        transactions_.erase(id);
        result.id = id;
        callback(std::move(result));
    };
    auto [it, inserted] = transactions_.try_emplace(
        id, port_, server, request, policy, SafeTask(safety_.flag(), std::move(complete)),
        std::move(validate), std::move(sender));
    if (!inserted) {
        return std::nullopt;
    }
    if (!it->second.send_request()) {
        transactions_.erase(it);
        return std::nullopt;
    }
    return id;
}

bool StunTransactionManager::handle_packet(const UdpPort::Packet& packet)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    StunPacket response;
    if (transactions_.empty() || !response.parse(packet.data.data(), packet.data.size())) {
        return false;
    }
    auto it = transactions_.find(transaction_id(response));
    return it != transactions_.end() && it->second.handle_response(packet, std::move(response));
}

bool StunTransactionManager::cancel(const TransactionId& id)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto it = transactions_.find(id);
    if (it == transactions_.end()) {
        return false;
    }
    it->second.finish(StunTransactionState::Cancelled);
    return true;
}

void StunTransactionManager::discard(const TransactionId& id)
{
    if (port_.network().is_current()) {
        transactions_.erase(id);
    } else {
        port_.network().post_task(SafeTask(safety_.flag(), [this, id] { transactions_.erase(id); }));
    }
}
