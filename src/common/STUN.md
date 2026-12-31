# STUN Binding 的 UDP 发送间隔、回包与超时

STUN Binding 用来查询接收方看到的源 IP 和端口。用本项目的 `UdpPort` 查询时，先绑定本地端口，再向 STUN 服务器发送一次 Binding Request。**一旦收到匹配且有效的响应，就结束这次事务。** 只有在等待期内没有有效响应时，才重发同一份请求。

以初始重传超时 `RTO = 500 ms` 为例，从首发算起，发送时刻为 **0、0.5、1.5、3.5、7.5、15.5、31.5 秒**。如果始终没有有效响应，**39.5 秒**时判定超时。这是 [RFC 8489 §6.2.1](https://www.rfc-editor.org/rfc/rfc8489.html#section-6.2.1) 的普通 UDP 查询示例。ICE 调度、路径保活和发送许可检查各有自己的计时规则。

| 场景 | 发给谁、发什么 | 何时发 |
| --- | --- | --- |
| 查询外部映射地址 | STUN 服务器，Binding Request | 可以发起事务时首发，无有效响应时指数退避 |
| ICE 收集多个候选、检查多个候选对 | 不同服务器或对端候选，分别发起事务 | 默认按 `Ta = 50 ms` 调度新事务，每笔事务独立计算 RTO |
| ICE 处理期间维护 `srflx` 候选 | 原 STUN 服务器，新的 Binding Request | 在映射失效前刷新，规范未给这类刷新统一的固定周期 |
| 正在使用的路径空闲保活 | 对端，Binding Indication | 距离上次发包达到 `Tr` 时发送，推荐 `Tr = 15 s` |
| WebRTC 发送许可检查 | 对端，经过认证的 Binding Request | 默认每次随机间隔 4～6 s，每次只发一包，30 s 无有效许可响应则停止发送应用数据 |

本文聚焦 UDP。完整建连顺序、候选对选择和 TURN 中继可查阅 [STUN 与 ICE 建连流程](STUN_ICE.md)。

## 1. 一笔 UDP 请求何时发、何时停

### 1.1 先确定三个参数

| 参数 | 含义 | 普通 UDP 查询的推荐起点 |
| --- | --- | --- |
| `RTO` | 首发到第一次重传之间的等待时间 | 无历史估计时通常从 500 ms 起步 |
| `Rc` | 同一事务最多发送多少次，包含首发 | 7 次，即首发一次、最多重传六次 |
| `Rm` | 最后一次发送后等待多久，以初始 RTO 为单位 | 16，即最后再等 `16 × RTO` |

根据 [RFC 8489 §6.2.1](https://www.rfc-editor.org/rfc/rfc8489.html#section-6.2.1)，客户端应允许配置 `Rc` 和 `Rm`。表中采用推荐值。DNS 解析、等待绑定、等待 ICE 允许发起事务的时间另计。

### 1.2 没有回包时的完整时间表

第 1 次发送记为 `t = 0`。下面所有时间均以毫秒为单位，假定队列没有额外调度延迟。

| 发送序号 | 操作 | 距上一次发送 | 距首发的累计时间 | 本次发送后等待 | 等待结束时的动作 |
| ---: | --- | ---: | ---: | ---: | --- |
| 1 | 首发 | — | 0 | 500 | 第 1 次重传 |
| 2 | 第 1 次重传 | 500 | 500 | 1000 | 第 2 次重传 |
| 3 | 第 2 次重传 | 1000 | 1500 | 2000 | 第 3 次重传 |
| 4 | 第 3 次重传 | 2000 | 3500 | 4000 | 第 4 次重传 |
| 5 | 第 4 次重传 | 4000 | 7500 | 8000 | 第 5 次重传 |
| 6 | 第 5 次重传 | 8000 | 15500 | 16000 | 第 6 次重传 |
| 7 | 第 6 次重传 | 16000 | 31500 | 8000 | 39500 ms 时超时结束 |

**最容易写错的是最后一行。** 第七次发送已经用完次数，等待时间切换为 `Rm × RTO = 8000 ms`。到期只报告超时，不发送第八个包。39.5 秒是这组参数下的单笔事务预算，不能据此直接宣布整个 ICE 会话失败。

若发送序号 `n` 从 1 开始，使用下列公式就能生成时间表。实现时可以直接让等待间隔逐次翻倍。

```text
第 n 次发送时刻 = (2^(n-1) - 1) × RTO             1 ≤ n ≤ Rc
最终超时时刻    = (2^(Rc-1) - 1 + Rm) × RTO
```

例如 `RTO = 800 ms` 且另外两项不变，最后一次发送在 50.4 秒，最终超时在 63.2 秒。若产品另设更短的收集时限，应明确记录为上层主动结束，便于和协议超时区分。

### 1.3 收到较慢的响应怎么办

假设首次请求在 0 ms 发出，500 ms 重传，699 ms 收到有效响应。两次发送用相同的事务 ID，客户端接受响应并取消 1500 ms 的重传。此时无法确定响应对应哪次发送，因此 **699 ms 和 199 ms 都不能作为这笔事务的 RTT 样本**。

- 新事务使用新的、不可预测的 96 位事务 ID。重传时复用同一个套接字、目标 IP 和端口、事务 ID 以及已编码的完整请求。切换目标或修改认证属性时建立新事务。
- 用一次发送就成功的事务估计往返时间。按 [RFC 6298 §2](https://www.rfc-editor.org/rfc/rfc6298.html#section-2) 维护平滑 RTT 和波动量，并应用 [STUN 的计时修订](https://www.rfc-editor.org/rfc/rfc8489.html#section-6.2.1)，保留毫秒精度。按服务器 **IP** 缓存 RTO，过去 10 分钟与该 IP 没有事务就丢弃估计。
- 普通客户端没有其他限速机制时，建议对同一服务器最多保留 10 笔未完成事务。普通 UDP 查询收到明确关联到本次请求的硬 ICMP 错误时，提前判定失败。TCP 和 TLS over TCP 由传输层重传，STUN 层只等响应，推荐默认超时 `Ti = 39.5 s`。见 [RFC 8489 §6.2](https://www.rfc-editor.org/rfc/rfc8489.html#section-6.2)。

## 2. ICE 的四类计时规则

### 2.1 新事务的调度间隔 Ta

同一 ICE 代理默认每隔 50 ms 获得一次启动新事务的机会。没有待处理的候选或检查时，无需发包。若协商了不同的 `Ta`，双方采用提议值中较大者。多个 ICE 代理并发时，所有代理合计的事务发起间隔至少为 5 ms。见 [RFC 8445 §14.2](https://www.rfc-editor.org/rfc/rfc8445.html#section-14.2)。

例如三个地址查询 A、B、C 都已就绪，初始 RTO 均为 500 ms，且均未收到响应。

| 事务 | 首发 | 第一次重传 | 第二次重传 |
| --- | ---: | ---: | ---: |
| A | 0 ms | 500 ms | 1500 ms |
| B | 50 ms | 550 ms | 1550 ms |
| C | 100 ms | 600 ms | 1600 ms |

若 B 在 180 ms 成功，只撤销 B 的等待。A、C 的时间表保持不变。不能每隔 50 ms 重发同一个请求。

### 2.2 ICE 事务的初始 RTO

[RFC 8445 §14.3](https://www.rfc-editor.org/rfc/rfc8445.html#section-14.3) 推荐按阶段计算，ICE 的 RTO 下限为 **500 ms**。

| 阶段 | 推荐公式 | 示例，取 `Ta = 50 ms` |
| --- | --- | --- |
| 收集服务器反射和中继候选 | `max(500 ms, Ta × C)` | `C = 12` 时取 600 ms |
| 候选对连通性检查 | `max(500 ms, Ta × N × (W + P))` | `N = 4, W = 2, P = 1` 时取 600 ms |

`C` 为服务器反射候选和中继候选数量。`N` 为要执行的连通性检查总数。`W` 和 `P` 分别统计整个检查列表集合中处于 `Waiting` 和 `In-Progress` 的检查。新建事务时读取这些计数，已发请求按各自的重传计时器推进。

### 2.3 维护服务器映射与对端路径

- **候选收集后、ICE 完成前**，通过 Binding 学到的 `srflx` 需要维持映射。沿用原端口，向原服务器发起新的 Binding 事务。刷新间隔应留出网络延迟和重传余量。TURN 分配按服务器返回的 `LIFETIME` 提前发送 Refresh。见 [RFC 8445 §5.1.1.4](https://www.rfc-editor.org/rfc/rfc8445.html#section-5.1.1.4) 和 [RFC 8656 §8](https://www.rfc-editor.org/rfc/rfc8656.html#section-8)。
- **对端路径空闲时**，从最后一次在该路径上发包的时刻算起，达到 `Tr` 才发送 Binding Indication。`Tr` 推荐 15 秒，可以更长，不能更短。选定路径后只维护选中的候选对。该指示不认证、无需响应、不重传，建议仅附加 FINGERPRINT。见 [RFC 8445 §11](https://www.rfc-editor.org/rfc/rfc8445.html#section-11)。

### 2.4 WebRTC 对端发送许可

使用 Consent Freshness 时，即使一直在发送媒体，也要向对端发送经过短期凭据认证的 Binding Request。每次从默认 5 秒的 80%～120% 范围内重新随机取值，即 4～6 秒，最短为 4 秒。**每次使用新事务 ID，每笔只发一次**。这些请求同时维持 NAT 映射，同一路径无需再叠加周期性的 Binding Indication。

30 秒有效期从最近一次有效、匹配、认证成功的许可响应算起。发送下一笔请求、收到媒体包或收到错误响应都不能续期。到期后停止在该五元组上发送应用数据，丢弃未完成的许可事务。迟到响应不能恢复已过期的许可。收到有效且通过认证的 `403 Forbidden` 时立即停止。见 [RFC 7675 §4](https://www.rfc-editor.org/rfc/rfc7675.html#section-4) 和 [§5](https://www.rfc-editor.org/rfc/rfc7675.html#section-5)。

## 3. 从一组请求和响应读出映射地址

以 `stun:stun.l.google.com:19302` 为例。配置时把 `host` 填为 `stun.l.google.com`，端口填 `19302`。不要把整个 URI 传给主机名解析器。普通 STUN 的默认端口为 3478，配置中指定端口时使用指定值。解析和选址规则见 [RFC 8489 §8.1](https://www.rfc-editor.org/rfc/rfc8489.html#section-8.1)。

以下是 [stunpacket_test.cpp](../../tests/stunpacket_test.cpp) 中的固定样例，便于逐字节核对。线上每笔新事务都要重新生成事务 ID。

```text
请求，20 字节
00 01 00 00  21 12 a4 42  7a 91 3c d2  54 06 e8 1b  0f b7 45 62

成功响应，32 字节
01 01 00 0c  21 12 a4 42  7a 91 3c d2  54 06 e8 1b  0f b7 45 62
00 20 00 08  00 01 e2 42  ea 12 d5 4b
```

### 3.1 固定头和变长属性

所有多字节整数按网络字节序读取。UDP 下按一份数据报承载一条 STUN 消息处理。规则见 [RFC 8489 §5](https://www.rfc-editor.org/rfc/rfc8489.html#section-5) 和 [§14](https://www.rfc-editor.org/rfc/rfc8489.html#section-14)。

| 偏移，字节 | 字段 | 如何读本例 |
| --- | --- | --- |
| 0～1 | 消息类型 | 最高两位为零。Binding 的请求为 `0x0001`，成功为 `0x0101`，错误为 `0x0111`，单向指示为 `0x0011` |
| 2～3 | 消息体长度 | 响应的 `0x000c` 表示 12 字节，含属性头和填充。总长应为 `20 + 12` |
| 4～7 | Magic Cookie | 固定为 `0x2112A442` |
| 8～19 | 事务 ID | 响应原样回显请求中的 12 字节 |
| 20～23 | 第一个属性头 | 类型 `0x0020` 为 XOR-MAPPED-ADDRESS，属性值长度 `0x0008` 为 8 字节 |
| 24～31 | 属性值 | 保留字节、地址族、异或后的端口和 IPv4 地址 |

属性按 `Type(2) + Length(2) + Value + Padding` 排列。属性的 Length 只计算 Value。每个属性占 `4 + ((Length + 3) & ~3)` 字节，使用足够宽的整数计算并检查边界。发送时填零，接收时跳过填充。值长 5 字节的属性总共占 12 字节，值长为零的 USE-CANDIDATE 仍占 4 字节。UDP 发包还应考虑路径 MTU，协议长度字段能表示的上限不等于网络可无分片承载的大小。

### 3.2 解码 XOR-MAPPED-ADDRESS

先核对地址族和 Value 长度，再按 [RFC 8489 §14.2](https://www.rfc-editor.org/rfc/rfc8489.html#section-14.2) 解码。首字节保留，第二个字节标识地址族。

| 项目 | 解码方式 | 本例结果 |
| --- | --- | --- |
| 端口，IPv4 和 IPv6 相同 | `0xe242 XOR 0x2112` | `0xc350`，即 50000 |
| IPv4，族 `0x01`，值长 8 | `0xea12d54b XOR 0x2112a442` | `0xcb007109`，即 `203.0.113.9` |
| IPv6，族 `0x02`，值长 20 | 地址的 16 字节依次与 4 字节 Cookie 和 12 字节事务 ID 拼接成的序列异或 | 得到 IPv6 地址 |

要发布的映射地址是 `203.0.113.9:50000`。`Packet.remote` 是发来响应的服务器地址。`UdpPort::local_address()` 是本地绑定地址。若绑定到 `0.0.0.0`，还需要识别实际出接口才能填写准确的基址。服务器只能报告它观察到的源地址，NAT 或代理对其他目的地址可能采用不同映射。对端能否到达该地址仍需 ICE 检查。

## 4. 怎样认定事务成功

### 4.1 从 UDP 收包到结束事务

| 收到的内容 | 处理方式 |
| --- | --- |
| 头部、长度、属性边界或要求的指纹不合法 | 丢弃该包，维持原来的等待截止时间 |
| Binding Request 或 Indication | 交给相应的请求或指示处理逻辑。Request 按场景验证并应答，Indication 不回包 |
| 普通地址查询收到与目标端点、事务 ID、方法或当前轮次不匹配的响应 | 不认领该响应，检查其他接收方或丢弃。重复或迟到的包不能触发第二次完成 |
| 匹配的 Binding 成功响应 | 校验所需认证和属性，解出可用的 XOR-MAPPED-ADDRESS 后再发布 `srflx`。缺失或格式错误时报告无效响应 |
| 匹配的错误响应 | 解析 ERROR-CODE，停止该事务的无响应重传，再按错误类型决定后续动作 |
| 响应含未知属性 | `0x8000` 及以上的未知可选属性可忽略。未知必选属性会使收到该响应的事务失败 |

收包通用检查见 [RFC 8489 §6.3](https://www.rfc-editor.org/rfc/rfc8489.html#section-6.3)。对于**对端 ICE 检查**，匹配并认证响应后还要检查双向地址对称性。若源、目的 IP 和端口没有对应交换，该候选对检查失败。通过 TURN 中继时应检查解封装后的对端地址。见 [RFC 8445 §7.2.5.2.1](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.2.5.2.1)。

### 4.2 普通地址查询与对端认证

允许匿名查询的服务器可以接受上面 20 字节的请求。对端连通性检查还要遵循 [RFC 8445 §7](https://www.rfc-editor.org/rfc/rfc8445.html#section-7)。

- 发送方把 `USERNAME` 写成 `对端ufrag:本地ufrag`，用对端的 ICE 密码生成完整性认证。接收方使用自己的密码验证入站请求。密码不写进报文或日志。
- `PRIORITY` 使用 `prflx` 类型偏好计算。按角色携带 `ICE-CONTROLLING` 或 `ICE-CONTROLLED`。控制方在提名时才携带 `USE-CANDIDATE`。
- 校验 `MESSAGE-INTEGRITY` 时使用收到的原始字节，临时把头部长度调整到该属性末尾，认证输入止于它之前。ICE 检查还要验证最后一个属性 `FINGERPRINT`。计算指纹时使用包含指纹属性的最终头部长度，计算该属性之前的 CRC-32，再异或 `0x5354554e`。指纹用于识别报文，身份认证依赖完整性校验。参见 [RFC 8489 §14.5](https://www.rfc-editor.org/rfc/rfc8489.html#section-14.5) 和 [§14.7](https://www.rfc-editor.org/rfc/rfc8489.html#section-14.7)。
- 要求短期凭据的 UDP 事务若收到缺失或错误的完整性认证，应丢弃该响应并继续原有计时。若只收到这类无效响应，结束时报告完整性校验失败，便于和网络静默超时区分。见 [RFC 8489 §9.1.4](https://www.rfc-editor.org/rfc/rfc8489.html#section-9.1.4)。

### 4.3 常见错误和重试

`ERROR-CODE` 至少有 4 个值字节。取 `class = value[2] & 7` 和 `number = value[3]`，校验 class 在 3～6 内且 number 不超过 99，得到 `class × 100 + number`。例如 `00 00 04 57` 对应 487。见 [RFC 8489 §14.8](https://www.rfc-editor.org/rfc/rfc8489.html#section-14.8)。

| 情况 | 建议处理 |
| --- | --- |
| 400、420 | 检查报文和服务端指出的未知属性。修正请求后再发起新事务 |
| 401、438 | 长期凭据流程中，按挑战更新 REALM、NONCE 和认证信息，再用新 ID 请求。对端 ICE 短期凭据错误应检查本轮信令参数 |
| 487 | ICE 角色冲突。按规则切换角色、更新冲突裁决数、重算候选对优先级并调度新检查 |
| 5xx | 可按策略有限重试。无更具体规定时建议至多重试 4 次，和无响应时的 `Rc` 分开计数 |
| 一台服务器超时 | 结束这一笔查询，允许其他接口或服务器继续。已取得的 Host 候选仍可参与检查 |

错误处理依据 [RFC 8489 §6.3.4](https://www.rfc-editor.org/rfc/rfc8489.html#section-6.3.4)、[长期凭据机制](https://www.rfc-editor.org/rfc/rfc8489.html#section-9.2) 和 [ICE 角色冲突处理](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.2.5.1)。

## 5. 在 SDK 中使用 Stun

### 5.1 发起 Binding 查询

[Stun](../stun/stun.h) 复用上层持有的 [UdpPort](../udpport/udpport.h) 和它的网络队列。一个客户端可同时查询多台服务器，也允许同时向同一服务器发起多笔查询。每次调用都生成独立的事务 ID，分别管理重传与超时。

使用 [IceAgent](../ice/iceagent.h) 时可直接调用 `agent.stun().request_binding(...)`，收包分发由 `IceAgent::bind` 设置。也可以按下面的顺序自行创建端口、事务管理器和客户端。保持这些对象存活，把 `on_receive` 传给 `port.bind`，在 `port.network()` 上发起请求。

```cpp
UdpPort port{context.network()};
StunTransactionManager transactions{port};
Stun stun{transactions};
Turn turn{transactions};

auto on_receive = [&transactions](UdpPort::ErrorCode ec, UdpPort::Packet packet) {
    if (ec) {
        // 上层处理端口接收错误。
        return;
    }
    if (transactions.handle_packet(packet)) {
        return;
    }
    // 交给其他协议处理，例如对端发来的 ICE Binding 请求。
};
```

绑定成功后，向已解析的 `UdpPort::Endpoint server` 发起查询。调用方可以保留返回的 ID，供提前取消时使用。

```cpp
auto id = stun.request_binding(server, [](Stun::Result result) {
    if (result.state == StunTransactionState::Succeeded) {
        // 使用 result.mapped_address 获取映射 IP 和端口。
    } else {
        // 根据 result.state 区分服务端错误、发送失败、无效响应、超时和取消。
    }
});
if (!id) {
    // 查询未启动，不会收到完成回调。
}
```

需要收集候选时，用 `CandidateGatherer gatherer{port, stun, turn}` 借用这三个对象。收包入口保持不变。收集器从绑定端口收集 `host`，向 `stun_servers` 发起 Binding 获取 `srflx`，向 `turn_servers` 发起 [Allocate](STUN_ICE.md#52-收集阶段申请中继地址) 获取 `relay` 和映射地址。两类请求共用同一事务表，每个服务器配置从域名解析到最终响应只占一个待完成名额。认证重试和重传不增加 `pending`。

### 5.2 在同一端口上复用事务管理器

| 组件 | 职责 |
| --- | --- |
| [StunPacket](../stun/stunpacket/stunpacket.h) | 编解码消息头与属性，保留原始报文 |
| [StunTransaction](../stun/stuntransaction.h) | 管理单笔请求的发送、重传、超时和 RTT，核对来源、方法和指纹，读取错误码 |
| [StunTransactionManager](../stun/stuntransactionmanager.h) | 按 ID 登记并分发响应，拒绝重复登记，完成回调前移除事务 |
| [Stun](../stun/stun.cpp) | 构造 Binding 请求，检查 Binding 响应属性，解码映射地址 |
| [Turn](../turn/turn.h) | 管理各服务器的 UDP 分配，发起 Allocate 和 Refresh，负责续期和释放 |
| [TurnAllocation](../turn/turnallocation.h) | 保存单个分配的地址、到期时间和认证材料，构造请求并校验结果 |
| [IceAgent](../ice/iceagent.h) | 持有端口、事务表和两个客户端，分发数据报，按轮创建和销毁收集器 |

同一端口只调用一次 `transactions.handle_packet(packet)`。销毁收集器后，事务管理器仍可把续期和释放的响应交给 `Turn`。其他协议可通过 `IceAgent::bind` 的第三个参数接收未匹配的数据报和接收错误。

调用 `transactions.request(server, request, on_complete, policy)` 时，每笔请求可指定自己的重传策略。新请求使用新的事务 ID。指示和响应不能用来启动请求事务。`StunTransaction::Result::response` 保留匹配的报文，供调用方检查具体方法要求的属性。通用层的 `Succeeded` 表示收到了匹配的成功响应。上层仍需检查业务属性，例如 Binding 缺少有效映射地址时，`Stun::Result` 会报告 `InvalidResponse`。

### 5.3 事务的计时和结束

- `Stun::RetryPolicy` 默认取 `initial_rto = 500 ms`、`max_send_count = 7`、`final_wait_multiplier = 16`。可在构造时传入其他策略。最后一包发出后等待 `16 × 500 ms = 8 s`，完整时间表见第 1 节。
- [单笔事务](../stun/stuntransaction.cpp) 只序列化一次请求并保存原始字节。每次提交发送时安排一次到期任务。`send_count` 统计提交次数。首发即成功且收发时间有效时，`rtt` 为 `Packet.received_at` 减去本地提交时刻，包含本地排队时间。重传后跳过采样。当前没有自动更新后续请求的初始 RTO。
- 收到响应时核对报文格式、消息类型、事务 ID、来源端点和可选的 `FINGERPRINT`。不匹配或指纹有误时返回 `false`，查询继续等待。成功时解码 IPv4 或 IPv6 的 `XOR-MAPPED-ADDRESS`。服务端错误见 `error_code`，本地发送错误见 `transport_error`。匹配的响应缺少必要信息时返回 `InvalidResponse`。
- 完成回调前先移除事务，迟到的响应和计时任务不会再次通知。`stun.cancel(*id)` 对仍在等待的查询同步回调一次 `Cancelled`。已经提交给端口的发送无法撤回。关闭端口后，仍在等待的事务在下次计时到期时检测到关闭。
- 销毁 `Stun` 时只静默放弃自己的查询，其他客户端继续使用共享事务表。若需要取消通知，在关闭网络队列前主动调用 `cancel`。要立即释放服务器上的中继分配，在关闭端口前调用 `turn.release(server, callback)` 并等候结果。

## 6. 联调与验收

### 6.1 本项目的外网实测

临时测试程序通过 `UdpPort` 和 `StunPacket` 访问 `stun:stun.l.google.com:19302`。下表的耗时从开始测试该事务算起，包含少量本地绑定和调度时间。重传和 XOR 地址解码在测试程序里完成。

| 测试 | 发送次数 | 收到匹配响应的时间 | 能否用于估计 RTT |
| --- | ---: | ---: | --- |
| 第一次 | 2 | 约 699 ms | 已重传，跳过 |
| 第二次 | 2 | 约 1340 ms | 已重传，跳过 |
| 第三次 | 1 | 约 576 ms | 可用实际发送与接收的时间差取样 |

三次都从预期端点收到 32 字节的 `0x0101` 响应，事务 ID 一致，均包含 8 字节的 IPv4 XOR-MAPPED-ADDRESS。第三次只发一包，测试程序将等待窗口设为 5 秒。若只等 500 ms 就宣布失败，这次有效响应会被错过。测试环境可能经过代理，这些时间只能说明该次联调结果。

改用 `Stun::request_binding` 访问同一服务器后，一次实测在约 553 ms 收到有效映射地址，共发送 2 次。由于发生了重传，`Result::rtt` 为空。

### 6.2 自动化测试

[stun_test.cpp](../../tests/stun_test.cpp) 使用本地 UDP 应答端和构造的响应测试重传、并发乱序、重复响应、来源和事务 ID 匹配、IPv4 与 IPv6 地址、指纹、错误码、取消、超时、端口关闭和回调内销毁。另用 Binding 和 Allocate 报文验证不同方法能共用一个管理器，且各自的计时与响应匹配独立。[turn_test.cpp](../../tests/turn_test.cpp) 覆盖长期凭据认证、收集完成后的自动续期、重复收集、过期 NONCE、释放和多服务器分配隔离。下表可用于进一步验证时间边界和收集器集成。

优先使用本地可控的 UDP 应答端和可推进的测试时钟。外网测试适合单独联调，避免把公共服务器可达性作为常规单元测试的通过条件。

| 场景 | 预期结果 |
| --- | --- |
| 200 ms 响应 | 只发一次，500 ms 的旧任务不得重发 |
| 699 ms 响应，随后重复响应 | 只发两次，两次端口、目标、ID 和字节完全相同。只回调一次，不采样 RTT |
| 全部丢包，采用第 1 节参数 | 共发七次，最后一次在 31500 ms，39500 ms 超时 |
| 39000 ms 收到有效响应 | 最后等待期内仍可成功，随后超时任务失效 |
| 收到错误 ID、损坏长度或迟到的旧轮次响应 | 不更新当前候选，不重置等待时间 |
| IPv4、IPv6、未知属性、非零填充 | 地址族与值长匹配，正确跨过填充，保留原始字节 |
| DNS 失败、端口关闭、回调内销毁收集器 | 无悬挂任务或重复结算，已取消对象不再收到后续回调 |

排查问题时，按事务记录相对时间、目标端点、发送序号、当前等待间隔、响应类型、匹配结果和结束原因。记录本地发送失败与远端无响应的区别。共享日志前对公网映射地址脱敏，不记录 ICE 密码或 TURN 凭据。
