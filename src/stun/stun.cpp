#include "stun.h"
#include <utility>

namespace {

Stun::Result binding_result(const StunTransaction::Result& tx)
{
    Stun::Result result{tx.state, tx.server, {}, tx.error_code, tx.transport_error, tx.send_count, tx.rtt};
    if (tx.state != StunTransactionState::Succeeded && tx.state != StunTransactionState::ErrorResponse) {
        return result;
    }

    const bool success = tx.state == StunTransactionState::Succeeded;
    const Attributes* mapped = nullptr;
    for (const auto& attr : tx.response.GetAttributes()) {
        if (success && attr.type == AttributeType::XorMappedAddress) {
            if (!mapped) {
                mapped = &attr;
            }
            continue;
        }
        if (!success && (attr.type == AttributeType::ErrorCode || attr.type == AttributeType::Realm ||
                         attr.type == AttributeType::Nonce || attr.type == AttributeType::UnknownAttributes)) {
            continue;
        }
        if (attr.type != AttributeType::MappedAddress && static_cast<uint16_t>(attr.type) < 0x8000) {
            result.state = StunTransactionState::InvalidResponse;
            result.error_code.reset();
            result.rtt.reset();
            return result;
        }
    }
    if (success && (!mapped || !tx.response.decode_xor_address(*mapped, result.mapped_address))) {
        result.state = StunTransactionState::InvalidResponse;
        result.rtt.reset();
    }
    return result;
}

}  // 匿名命名空间

Stun::Stun(StunTransactionManager& transactions, RetryPolicy policy)
    : transactions_(transactions), policy_(policy)
{
}

Stun::~Stun()
{
    (void)safety_.cancel_and_wait();
    for (const auto& id : pending_) {
        transactions_.discard(id);
    }
}

std::optional<Stun::TransactionId> Stun::request_binding(const UdpPort::Endpoint& server,
                                                        Callback on_complete)
{
    if (!on_complete) {
        return std::nullopt;
    }
    auto complete = [this, callback = std::move(on_complete)](StunTransaction::Result result) {
        pending_.erase(result.id);
        callback(binding_result(result));
    };
    auto id = transactions_.request(server, StunPacket(StunMessageType::BindingRequest, {}),
                                    SafeTask(safety_.flag(), std::move(complete)), policy_);
    if (id) {
        pending_.insert(*id);
    }
    return id;
}

bool Stun::cancel(const TransactionId& id)
{
    return pending_.count(id) && transactions_.cancel(id);
}
