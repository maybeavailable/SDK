#include "udpport.h"
#include <mutex>
#include <utility>

struct UdpPort::State {
    std::mutex mtx;
    Endpoint local_address;
    bool closed = false;
};

UdpPort::UdpPort(TaskQueue& network)
    : network_(network), state_(std::make_shared<State>()), socket_(network)
{
}

UdpPort::Endpoint UdpPort::local_address() const
{
    std::lock_guard<std::mutex> lock(state_->mtx);
    return state_->local_address;
}

bool UdpPort::bind(const Endpoint& local, BindCallback on_bind, ReceiveCallback on_receive)
{
    if (!on_bind) {
        return false;
    }
    auto bound = [state = state_, on_bind = std::move(on_bind)](ErrorCode ec, Endpoint address) {
        if (!ec) {
            std::lock_guard<std::mutex> lock(state->mtx);
            if (state->closed) {
                return;
            }
            state->local_address = address;
        }
        on_bind(ec, address);
    };
    return socket_.bind(local, std::move(bound), std::move(on_receive));
}

bool UdpPort::send_to(const Endpoint& remote, Buffer data, SendCallback on_send)
{
    return socket_.send_to(remote, std::move(data), std::move(on_send));
}

void UdpPort::close()
{
    socket_.close();
    std::lock_guard<std::mutex> lock(state_->mtx);
    state_->closed = true;
    state_->local_address = {};
}
