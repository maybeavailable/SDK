#pragma once
#include <memory>
#include "udpsocket/udpsocket.h"

// 同一本地端口的候选收集和后续通信共用一个套接字。
class UdpPort {
public:
    using Endpoint = UdpSocket::Endpoint;
    using ErrorCode = UdpSocket::ErrorCode;
    using Buffer = UdpSocket::Buffer;
    using Packet = UdpSocket::Packet;
    using BindCallback = UdpSocket::BindCallback;
    using ReceiveCallback = UdpSocket::ReceiveCallback;
    using SendCallback = UdpSocket::SendCallback;

    // 网络队列必须比端口存活得更久。
    explicit UdpPort(TaskQueue& network);

    TaskQueue& network() const { return network_; }
    // 返回绑定成功后的实际地址，未绑定或已关闭时端口号为零。
    Endpoint local_address() const;

    // 绑定和收发结果在网络队列上回调，由上层统一分发收到的数据报。
    bool bind(const Endpoint& local, BindCallback on_bind, ReceiveCallback on_receive = {});
    bool send_to(const Endpoint& remote, Buffer data, SendCallback on_send = {});
    void close();

private:
    struct State;

    TaskQueue& network_;
    std::shared_ptr<State> state_;
    UdpSocket socket_;
};
