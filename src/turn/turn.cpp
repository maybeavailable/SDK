#include "turn.h"
#include "turnallocation.h"
#include <algorithm>
#include <utility>

namespace {

using Operation = TurnAllocation::Operation;
using State = StunTransactionState;
using Endpoint = UdpPort::Endpoint;

}  // 匿名命名空间

Turn::Turn(StunTransactionManager& transactions, StunTransaction::RetryPolicy policy)
    : transactions_(transactions), policy_(policy), network_checker_(transactions.port().network())
{
}

Turn::~Turn()
{
    (void)safety_.cancel_and_wait();
    for (const auto& entry : allocations_) {
        if (entry.second->pending) {
            transactions_.discard(*entry.second->pending);
        }
    }
}

bool Turn::allocate(const Endpoint& server, std::string username, std::string password, Callback on_complete)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    if (!on_complete || username.empty() != password.empty() || allocations_.count(server)) {
        return false;
    }
    auto allocation = std::make_unique<TurnAllocation>(server, std::move(username), std::move(password));
    allocation->on_complete = std::move(on_complete);
    if (!send(*allocation)) {
        return false;
    }
    allocations_.emplace(server, std::move(allocation));
    return true;
}

std::optional<Turn::Result> Turn::allocation(const Endpoint& server,
                                             std::optional<std::string_view> username) const
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto it = allocations_.find(server);
    if (it == allocations_.end() || it->second->operation == Operation::Release ||
        (username && it->second->username() != *username) ||
        it->second->current.expires_at <= TaskQueue::now() || !transactions_.port().local_address().port()) {
        return std::nullopt;
    }
    return it->second->current;
}

void Turn::set_on_allocation_lost(Callback on_lost)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    on_lost_ = std::move(on_lost);
}

bool Turn::refresh(const Endpoint& server, Callback on_complete)
{
    return start_refresh(server, false, std::move(on_complete));
}

bool Turn::release(const Endpoint& server, Callback on_complete)
{
    return start_refresh(server, true, std::move(on_complete));
}

bool Turn::start_refresh(const Endpoint& server, bool release, Callback on_complete)
{
    RTC_DCHECK_RUN_ON(&network_checker_);
    auto it = allocations_.find(server);
    if (it == allocations_.end() || it->second->pending || it->second->current.expires_at <= TaskQueue::now()) {
        return false;
    }
    auto& allocation = *it->second;
    const auto previous = allocation.operation;
    allocation.operation = release ? Operation::Release : Operation::Refresh;
    allocation.retried_nonce = false;
    if (!send(allocation)) {
        allocation.operation = previous;
        return false;
    }
    allocation.on_complete = std::move(on_complete);
    return true;
}

bool Turn::send(TurnAllocation& allocation)
{
    const auto type = allocation.operation == Operation::Allocate
        ? StunMessageType::AllocateRequest : StunMessageType::RefreshRequest;
    StunPacket request(type, {});
    StunTransaction::ResponseValidator validate;
    if (!allocation.prepare(request, validate)) {
        return false;
    }
    auto callback = SafeTask(safety_.flag(), [this](StunTransaction::Result tx) { received(std::move(tx)); });
    allocation.pending = transactions_.request(allocation.current.server, request, std::move(callback),
                                                policy_, std::move(validate));
    return allocation.pending.has_value();
}

void Turn::received(StunTransaction::Result tx)
{
    auto& allocation = *allocations_.at(tx.server);
    allocation.pending.reset();
    Result result;
    result.server = tx.server;
    result.state = tx.state;
    result.error_code = tx.error_code;
    result.transport_error = tx.transport_error;

    const bool challenge = tx.error_code == StunErrorCode::Unauthenticated && allocation.can_authenticate();
    const bool stale = tx.error_code == StunErrorCode::StaleNonce && allocation.authenticated() &&
                       !allocation.retried_nonce;
    if (challenge || stale) {
        // 每次操作只处理一次过期 NONCE，重新认证时生成新的事务 ID。
        allocation.retried_nonce = stale;
        if (!allocation.update_credentials(tx.response)) {
            result.state = State::InvalidResponse;
        } else if (send(allocation)) {
            return;
        } else {
            result.state = State::TransportError;
            result.error_code.reset();
            result.transport_error = boost::asio::error::operation_aborted;
        }
    } else if (tx.state == State::Succeeded) {
        if (!allocation.read_success(tx.response, result)) {
            result.state = State::InvalidResponse;
        }
    } else if (allocation.operation == Operation::Release && tx.error_code == StunErrorCode::AllocationMismatch) {
        // 释放响应可能丢失，重传得到 437 表示分配已不存在。
        result.state = State::Succeeded;
        result.error_code.reset();
    }
    finish(allocation, std::move(result));
}

void Turn::schedule_refresh(const Result& result)
{
    auto& network = transactions_.port().network();
    const auto server = result.server;
    const auto expires = result.expires_at;
    // 通常提前一分钟续期，短分配在有效期过半时续期。
    const auto margin = std::min(TimeDelta::Seconds(60), TimeDelta::Seconds(result.lifetime_seconds) / 2);
    network.post_task_at(SafeTask(safety_.flag(), [this, server, expires] {
        auto it = allocations_.find(server);
        if (it == allocations_.end() || it->second->current.expires_at != expires || it->second->pending) {
            return;
        }
        if (TaskQueue::now() < expires && !refresh(server)) {
            Result failed;
            failed.server = server;
            failed.state = transactions_.port().local_address().port() ? State::TransportError : State::Cancelled;
            finish(*it->second, std::move(failed));
        }
    }), expires - margin);

    // 即使服务器不再应答，也不能让重传跨过原分配的到期时间。
    network.post_task_at(SafeTask(safety_.flag(), [this, server, expires] {
        auto it = allocations_.find(server);
        if (it == allocations_.end() || it->second->current.expires_at != expires) {
            return;
        }
        auto& allocation = *it->second;
        if (allocation.pending) {
            transactions_.discard(*allocation.pending);
        }
        Result expired;
        expired.server = server;
        expired.state = State::TimedOut;
        finish(allocation, std::move(expired));
    }), expires);
}

void Turn::finish(TurnAllocation& allocation, Result result)
{
    auto callback = std::exchange(allocation.on_complete, nullptr);
    if (result.state == State::Succeeded && allocation.operation != Operation::Release) {
        allocation.current = result;
        schedule_refresh(result);
    } else {
        if (result.state != State::Succeeded && allocation.current.state == State::Succeeded && !callback) {
            callback = on_lost_;
        }
        allocations_.erase(result.server);
    }
    if (callback) {
        callback(std::move(result));
    }
}
