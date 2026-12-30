#include "udpsocket.h"
#include "taskqueue/sequence_checker.h"
#include <array>
#include <utility>
#include <boost/asio/buffer.hpp>

// 异步操作保留缓冲区和来源地址，避免未完成的收包在队列停止后仍占用端口。
struct UdpSocket::State {
    State(TaskQueue& network, const std::shared_ptr<Socket>& socket,
          std::shared_ptr<PendingTaskSafetyFlag> flag)
        : network_checker(network), socket(socket), flag(std::move(flag)) {}

    SequenceChecker network_checker;
    std::weak_ptr<Socket> socket;
    std::array<uint8_t, 65536> buffer;
    Endpoint remote;
    std::shared_ptr<PendingTaskSafetyFlag> flag;
};

UdpSocket::UdpSocket(TaskQueue& network)
    : network_(network), socket_(std::make_shared<Socket>(network.io_context()))
{
    state_ = std::make_shared<State>(network_, socket_, safety_.flag());
}

UdpSocket::~UdpSocket()
{
    close();
}

bool UdpSocket::bind(const Endpoint& local, BindCallback on_bind, ReceiveCallback on_receive)
{
    if (!state_->flag->alive() || !on_bind) {
        return false;
    }
    auto bind_task = [state = state_, local, on_bind = std::move(on_bind),
                      on_receive = std::move(on_receive)]() mutable {
        RTC_DCHECK_RUN_ON(&state->network_checker);
        auto socket = state->socket.lock();
        if (!socket) {
            return;
        }
        ErrorCode ec;
        Endpoint bound;
        socket->open(local.protocol(), ec);
        if (!ec) {
            socket->bind(local, ec);
            if (!ec) {
                bound = socket->local_endpoint(ec);
            }
            if (ec) {
                ErrorCode ignored;
                socket->close(ignored);
            }
        }
        if (state->flag->alive()) {
            on_bind(ec, bound);
        }
        if (!ec && on_receive) {
            receive(std::move(state), std::move(on_receive));
        }
    };
    return network_.post_task(SafeTask(state_->flag, std::move(bind_task)));
}

void UdpSocket::receive(std::shared_ptr<State> state, ReceiveCallback callback)
{
    RTC_DCHECK_RUN_ON(&state->network_checker);
    auto socket = state->socket.lock();
    if (!socket || !state->flag->alive()) {
        return;
    }
    socket->async_receive_from(boost::asio::buffer(state->buffer), state->remote,
        SafeTask(state->flag, [state, callback = std::move(callback)]
        (ErrorCode ec, std::size_t size) mutable {
            RTC_DCHECK_RUN_ON(&state->network_checker);
            if (ec) {
                callback(ec, {});
            } else {
                // 数据包独立持有有效字节，可直接转交其他队列。
                Packet packet{state->remote, TaskQueue::now(),
                              Buffer(state->buffer.begin(), state->buffer.begin() + size)};
                callback({}, std::move(packet));
            }
            receive(std::move(state), std::move(callback));
        }));
}

bool UdpSocket::send_to(const Endpoint& remote, Buffer data, SendCallback on_send)
{
    if (!state_->flag->alive()) {
        return false;
    }
    auto payload = std::make_shared<Buffer>(std::move(data));
    auto send_task = [state = state_, remote, payload, on_send = std::move(on_send)]() mutable {
        RTC_DCHECK_RUN_ON(&state->network_checker);
        auto socket = state->socket.lock();
        if (!socket) {
            return;
        }
        auto complete = [
#ifndef NDEBUG
            state,
#endif
            payload, on_send = std::move(on_send)](ErrorCode ec, std::size_t size) {
            RTC_DCHECK_RUN_ON(&state->network_checker);
            if (on_send) {
                on_send(ec, size);
            }
        };
        socket->async_send_to(boost::asio::buffer(*payload), remote,
                              SafeTask(state->flag, std::move(complete)));
    };
    return network_.post_task(SafeTask(state_->flag, std::move(send_task)));
}

void UdpSocket::close()
{
    if (!safety_.cancel()) {
        return;
    }
    // 最后一个强引用随任务释放。队列已停止时，投递失败也会直接释放套接字。
    network_.post_task([
#ifndef NDEBUG
        state = state_,
#endif
        socket = std::move(socket_)] {
        RTC_DCHECK_RUN_ON(&state->network_checker);
        ErrorCode ignored;
        socket->close(ignored);
    });
}
