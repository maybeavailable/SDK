#include "udpsocket.h"
#include "taskqueue/sequence_checker.h"
#include <array>
#include <utility>
#include <boost/asio/buffer.hpp>

// 异步操作保留缓冲区和来源地址，避免未完成的收包在队列停止后仍占用端口。
struct UdpSocket::State : std::enable_shared_from_this<State> {
    State(TaskQueue& network, const std::shared_ptr<Socket>& socket,
          std::shared_ptr<PendingTaskSafetyFlag> flag)
        : network_checker(network), socket(socket), flag(std::move(flag)) {}

    void receive(ReceiveCallback callback)
    {
        RTC_DCHECK_RUN_ON(&network_checker);
        auto active = socket.lock();
        if (!active || !flag->alive()) {
            return;
        }
        active->async_receive_from(boost::asio::buffer(buffer), remote,
            SafeTask(flag, [self = shared_from_this(), callback = std::move(callback)]
            (ErrorCode ec, std::size_t size) mutable {
                RTC_DCHECK_RUN_ON(&self->network_checker);
                if (ec) {
                    callback(ec, {});
                } else {
                    // 数据包独立持有有效字节，可直接转交其他队列。
                    Packet packet{self->remote, TaskQueue::now(),
                                  Buffer(self->buffer.begin(), self->buffer.begin() + size)};
                    callback({}, std::move(packet));
                }
                self->receive(std::move(callback));
            }));
    }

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
            state->receive(std::move(on_receive));
        }
    };
    return network_.post_task(SafeTask(state_->flag, std::move(bind_task)));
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
