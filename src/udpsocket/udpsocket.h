#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>
#include <boost/asio/ip/udp.hpp>
#include "taskqueue/taskqueue.h"

class UdpSocket {
public:
    using Endpoint = boost::asio::ip::udp::endpoint;
    using ErrorCode = boost::system::error_code;
    using Buffer = std::vector<uint8_t>;

    struct Packet {
        Endpoint remote;
        Timestamp received_at;
        Buffer data;
    };

    using BindCallback = std::function<void(ErrorCode, Endpoint)>;
    using ReceiveCallback = std::function<void(ErrorCode, Packet)>;
    using SendCallback = std::function<void(ErrorCode, std::size_t)>;

    // 注入的网络队列必须比套接字存活得更久。
    explicit UdpSocket(TaskQueue& network);
    ~UdpSocket();
    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    // 可跨线程调用。返回值表示是否成功投递，操作结果在网络队列上回调。
    // 端口为零时由系统分配，绑定回调返回实际地址。提供接收回调后持续收包。
    bool bind(const Endpoint& local, BindCallback on_bind, ReceiveCallback on_receive = {});

    // 绑定成功后发送一个数据报，缓冲区由套接字持有到发送完成。
    bool send_to(const Endpoint& remote, Buffer data, SendCallback on_send = {});

    // 异步关闭后拒绝新请求，取消未完成的收发和回调，已进入的回调可继续执行。
    void close();

private:
    using Socket = boost::asio::ip::udp::socket;
    struct State;

    static void receive(std::shared_ptr<State> state, ReceiveCallback callback);

    TaskQueue& network_;
    std::shared_ptr<Socket> socket_;
    std::shared_ptr<State> state_;
    ScopedTaskSafety safety_;
};
