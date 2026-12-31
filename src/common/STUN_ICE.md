# 从 STUN 到媒体传输的完整建连流程

本文以 UDP 和双端完整 ICE（Full ICE）为例。SDK 已提供 [UdpSocket](../udpsocket/udpsocket.h)、[STUN Binding 客户端](../stun/stun.h)、[TURN Allocate 客户端](../turn/turn.h) 和 [ICE 类型](ice_types.h)。下文描述协议处理与收集流程，示例地址仅用于说明。

## 建连全流程

**UDP 打洞失败时，ICE 继续检查其他候选对，包括带 TURN 中继的路径。** 建议配置 TURN 后，在收集阶段就并行申请中继地址。这样会提前占用服务器资源，但直连不通时可以省去等待分配和交换中继地址的时间。

下图以一个媒体组件、优先直连的策略为例。使用 Trickle ICE 时，收集、交换和检查可以重叠。图中 DTLS 采用本 SDK 第一版建议的启动时机。

```mermaid
flowchart TD
    Init["绑定本地端口，准备 ICE 凭据与 DTLS 证书"] --> Gather["收集 host、STUN 映射和可选的 TURN 中继地址"]
    Gather --> Signal["信令交换凭据、候选、证书指纹和 DTLS 角色"]
    Signal --> Check["候选配对，按优先级执行双向 Binding 检查"]
    Check --> Valid{"已有可提名的有效路径？"}
    Valid -->|直连可用| Direct["优先选择直连"]
    Valid -->|中继可用且决定采用| Relay["选择单侧或双侧 TURN 中继"]
    Valid -->|暂无| More{"还有检查、新候选或等待时间？"}
    More -->|有| Check
    More -->|已耗尽| Fail["本轮 ICE 失败，通知上层"]
    Direct --> Nominate["控制方发送带 USE-CANDIDATE 的检查"]
    Relay --> Nominate
    Nominate -->|提名成功| Selected["确定选中路径"]
    Nominate -->|提名失败| More
    Selected --> DTLS["DTLS 握手，校验对端证书指纹"]
    DTLS -->|成功| Media["导出密钥，收发 SRTP 和 SRTCP"]
    DTLS -->|握手失败或指纹不匹配| Stop["终止安全会话，不发送媒体"]
    Media --> Maintain["持续检查通信许可，按需刷新 TURN 资源"]
```

| 同一种 STUN Binding 请求 | 发往哪里 | 成功后能确定什么 |
| --- | --- | --- |
| 查询映射（第 1–2 节） | STUN 服务器 | 服务器看到了哪个源地址 |
| 连通性检查（第 3–5 节） | 对端候选地址，可能经 TURN 转发 | 这条路径能否完成经过认证的请求和响应 |
| 提名（第 4.2 节） | 控制方挑选的有效路径 | 双方按 ICE 规则确认要使用的路径，随后进入第 6 节 |

**先看一个包如何变成一条候选。** 本机把 UDP 套接字绑定到 `192.168.1.10:5000`，从这个套接字向 `192.0.2.1:3478` 发送 Binding 请求。服务器看到请求来自 `203.0.113.9:50000`，把这个地址写进响应。客户端解析后得到一条 `srflx` 候选，通过信令交给对端。对端能否通过这个地址与本机通信，还要经过 ICE 连通性检查。

| 本例中的地址 | 在 SDK 中从哪里取得 | 含义 |
| --- | --- | --- |
| `192.168.1.10:5000` | `bind()` 成功回调的 `bound` | 本地套接字地址，也是这条映射候选的基址 |
| `192.0.2.1:3478` | 收到响应时的 `Packet.remote` | 本次响应的发送方，即 STUN 服务器 |
| `203.0.113.9:50000` | 从 `Packet.data` 解码 `XOR-MAPPED-ADDRESS` | 服务器观察到的客户端地址，用于构造 `srflx` |

## 1. STUN 报文格式

### 1.1 固定头部

一个 UDP 数据报承载一条 STUN 消息。按 [RFC 8489 第 5 节](https://www.rfc-editor.org/rfc/rfc8489.html#section-5)解析时，先读 20 字节固定头，再读属性。多字节整数使用网络字节序（大端）。

```text
 bit  0               8               16              24             31
     +-------------------------------+-------------------------------+
   0 | 0 0 |      Message Type       |         Message Length        |
     +-------------------------------+-------------------------------+
   4 |                   Magic Cookie = 0x2112A442                   |
     +---------------------------------------------------------------+
   8 |                                                               |
  12 |                     Transaction ID (96 bits)                  |
  16 |                                                               |
     +---------------------------------------------------------------+
  20 |                     Attributes (TLV) ...                      |
     +---------------------------------------------------------------+
```

| 字节偏移 | 长度 | 解析规则 |
| --- | --- | --- |
| 0 | 2 | 最高两位为 0。剩余 14 位交错编码方法和消息类别，常用完整值见下表 |
| 2 | 2 | `Message Length` 只计头部之后的字节，**包含属性填充**，必须是 4 的倍数 |
| 4 | 4 | 固定值 `0x2112A442`，线上的字节是 `21 12 A4 42` |
| 8 | 12 | 每个新事务随机生成不可预测的 ID。同一事务的重传沿用原 ID，响应回显请求 ID |

[StunMessageType](../stun/stunpacket/stunpacket.h) 中的值按主机字节序表示。写入数据包时转换成大端，不能直接复制 C++ 结构体的内存。

| 方法 | 请求 | 指示 | 成功响应 | 错误响应 |
| --- | --- | --- | --- | --- |
| Binding，查询映射或检查连通性 | `0x0001` | `0x0011` | `0x0101` | `0x0111` |
| Allocate，向 TURN 申请中继地址 | `0x0003` | — | `0x0103` | `0x0113` |
| Refresh，续期或释放中继分配 | `0x0004` | — | `0x0104` | `0x0114` |

Binding Indication 是单向消息，接收方不返回响应。要获取映射地址，发送 Binding Request。

### 1.2 属性格式

每个属性按 Type、Length、Value（TLV）排列，末尾补齐到 4 字节边界。详见 [RFC 8489 第 14 节](https://www.rfc-editor.org/rfc/rfc8489.html#section-14)。

```text
+-------------------------------+-------------------------------+
|        Type (16 bits)         |       Length (16 bits)        |
+-------------------------------+-------------------------------+
|                 Value (Length bytes) ...                      |
+---------------------------------------------------------------+
|                 Padding (0 to 3 bytes)                        |
+---------------------------------------------------------------+
```

**属性 Length 只计 Value**，不含 4 字节属性头和 Padding。例如值长 5 字节时，发送方填 3 个零，整个属性占 12 字节。接收方跳过填充，不依赖填充值。

| Type | 属性 | 用途 |
| --- | --- | --- |
| `0x0006` | USERNAME | ICE 短期凭据的用户名 |
| `0x0008` | MESSAGE-INTEGRITY | 使用双方约定的凭据验证消息完整性 |
| `0x0009` | ERROR-CODE | 错误类别、编号及 UTF-8 原因文本 |
| `0x0016` | XOR-RELAYED-ADDRESS | TURN 分配给客户端的中继地址 |
| `0x0020` | XOR-MAPPED-ADDRESS | 接收请求的一方看到的源地址 |
| `0x0024` | PRIORITY | 检查中若发现新的 `prflx`，供对端赋予该候选的优先级 |
| `0x0025` | USE-CANDIDATE | 控制方提名候选对，Value 长度为 0 |
| `0x8028` | FINGERPRINT | 放在末尾，辅助识别 STUN 和校验报文，不能替代身份认证 |
| `0x8029` / `0x802A` | ICE-CONTROLLED / ICE-CONTROLLING | 被控方 / 控制方角色，值为 64 位冲突裁决数 |

**解析时先检查边界。** 确认 UDP 载荷至少 20 字节，检查最高两位、Cookie、长度对齐和 `20 + Message Length == Packet.data.size()`。从偏移 20 开始，逐个检查剩余字节能否容纳属性头，再用足够宽的整数计算 `4 + ((Length + 3) & ~3)`，确认不越界后再读取并前移。遇到未知属性时，`0x8000` 及以上可跳过，低于 `0x8000` 的属性需按消息类别处理，例如请求中未知的必选属性通常触发 `420 Unknown Attribute`。参见 [RFC 8489 第 6.3 节](https://www.rfc-editor.org/rfc/rfc8489.html#section-6.3)。

### 1.3 从十六进制响应解出地址

下面是一组可用于单元测试的最小报文。仅演示向允许匿名查询的 STUN 服务器收集地址。**对端之间的 ICE 检查需要额外的认证和 ICE 属性**，见第 4 节。

请求共 20 字节，属性区长度为 0。

```text
00 01 00 00  21 12 a4 42  7a 91 3c d2  54 06 e8 1b  0f b7 45 62
```

成功响应共 32 字节。`00 0c` 表示属性区占 12 字节，`00 20 00 08` 表示随后是 8 字节的 XOR-MAPPED-ADDRESS 值。

```text
01 01 00 0c  21 12 a4 42  7a 91 3c d2  54 06 e8 1b  0f b7 45 62
00 20 00 08  00 01 e2 42  ea 12 d5 4b
```

| Value 偏移 | 示例字节 | 解码 |
| --- | --- | --- |
| 0 | `00` | 保留字节，接收方忽略 |
| 1 | `01` | `01` 为 IPv4，`02` 为 IPv6 |
| 2–3 | `e2 42` | `0xE242 XOR 0x2112 = 0xC350 = 50000` |
| 4–7 | `ea 12 d5 4b` | `0xEA12D54B XOR 0x2112A442 = 0xCB007109`，即 `203.0.113.9` |

IPv4 的 Value 长度为 8。IPv6 的 Value 长度为 20，端口算法相同，16 字节地址与 `Magic Cookie || Transaction ID` 按网络字节顺序逐字节异或。检查地址族与长度一致后再解码。详见 [RFC 8489 第 14.2 节](https://www.rfc-editor.org/rfc/rfc8489.html#section-14.2)。

## 2. STUN Binding 事务流程

逐次发送时间表、ICE 保活和 SDK 计时器处理见 [STUN Binding 的 UDP 发送间隔、回包与超时](STUN.md)。

```mermaid
sequenceDiagram
    participant A as 本机 UDP 套接字
    participant N as NAT
    participant S as STUN 服务器
    A->>N: Binding Request，源 192.168.1.10:5000
    N->>S: 转换源地址为 203.0.113.9:50000
    S-->>N: Success Response，携带观察到的源地址
    N-->>A: 转发到原套接字，响应内事务 ID 不变
    A->>A: 校验响应，解出映射并生成 srflx
```

1. **建事务。** `bind()` 成功后保留套接字，生成事务 ID，记录请求方法、目标服务器、套接字、所属 ICE 轮次和超时信息。发送前登记事务，状态从 `New` 进入 `Pending`。
2. **发送。** 调用 `send_to()`。返回 `true` 只表示投递成功，发送回调成功也只说明本地完成发送。等待有效响应期间，事务仍处于 `Pending`。
3. **分发。** 用 `Packet.remote` 核对响应来源，用 `Packet.data` 检查格式、方法、消息类别和事务 ID，按场景验证完整性与指纹。收到对端的 Binding 请求时走请求处理分支。迟到、重复、来源或 ID 不匹配的响应不能结束当前事务。
4. **完成。** 成功响应中提取有效映射。错误响应中读取 `ERROR-CODE`。完成时撤销重传计时器并移除事务，避免重复通知。`Packet.received_at` 可用于记录响应到达时间。

| `StunTransactionState` | 触发条件 | 处理 |
| --- | --- | --- |
| `Pending` | 等待有效响应，重传预算尚未耗尽 | 重发原报文，保持 ID 和套接字不变 |
| `Succeeded` | 有效成功响应 | 收集阶段生成或复用 `srflx`，检查阶段更新候选对 |
| `ErrorResponse` | 有效错误响应 | 保留 [StunErrorCode](../stun/stuntransaction.h)，按方法和错误决定后续动作 |
| `InvalidResponse` | 匹配的响应缺少有效映射地址或错误码，或含有不支持的必选属性 | 结束该事务，不生成候选 |
| `TransportError` | 本地投递或网络收发失败 | 记录本地错误，结束受影响的事务 |
| `TimedOut` | 最后一次发送后仍未在规定时间内收到有效响应 | 结束本次事务，其他接口或服务器可以继续 |
| `Cancelled` | 主动关闭、取消收集或 ICE 重启 | 清理事务与计时器，忽略旧轮次回调 |

**重传示例。** 按 [RFC 8489 第 6.2.1 节](https://www.rfc-editor.org/rfc/rfc8489.html#section-6.2.1)，若初始 RTO 为 500 ms、总发送次数为 7，发送时刻为 0、500、1500、3500、7500、15500、31500 ms，最后在 39500 ms 超时。ICE 收集与连通性检查分别按 [RFC 8445 第 14 节](https://www.rfc-editor.org/rfc/rfc8445.html#section-14)计算节奏和 RTO，不能把这一组示例时间写死。

**错误解码。** `ERROR-CODE` 的 Value 至少 4 字节，前 21 位保留，随后是 3 位 Class 和 8 位 Number，剩余为原因文本。取 `Class = value[2] & 0x07`、`Number = value[3]`，校验 Class 为 3–6、Number 为 0–99，再计算 `100 * Class + Number`。例如前四字节 `00 00 04 57` 表示 `487 Role Conflict`。它用于 ICE 角色冲突，处理时按规则调整角色、重新计算候选对优先级并安排新检查。超时和本地发送失败没有服务器错误码。

## 3. ICE Candidate 的格式

STUN 属性使用二进制编码。ICE Candidate 则描述一个可用于连通性检查的传输地址及其属性。采用 SDP 信令时，每条候选写成一行 `a=candidate`，格式见 [RFC 8839 第 5.1 节](https://www.rfc-editor.org/rfc/rfc8839.html#section-5.1)。

```text
a=candidate:<foundation> <component-id> <transport> <priority> <address> <port> typ <type> [raddr <related-address> rport <related-port>] [<name> <value>]...
```

下面三行依次表示本机地址、前面解出的映射地址和另一次 TURN 分配得到的中继地址。这里假设 TURN 观察到的映射与 STUN 查询结果相同。

```sdp
a=candidate:1 1 UDP 2130706431 192.168.1.10 5000 typ host
a=candidate:2 1 UDP 1694498815 203.0.113.9 50000 typ srflx raddr 192.168.1.10 rport 5000
a=candidate:3 1 UDP 16777215 198.51.100.20 61000 typ relay raddr 203.0.113.9 rport 50000
```

| 字段 | 含义与实现要点 |
| --- | --- |
| `foundation` | 1–32 个字母、数字、`+` 或 `/`。用于把同类来源的候选分组。比较类型、基址 IP、传输协议及适用的 STUN/TURN 服务器 IP，不能把它当成候选唯一 ID |
| `component-id` | 1–256。RTP 常用 1，独立 RTCP 常用 2，启用 RTP/RTCP 复用时通常只用 1 |
| `transport` | 候选传输协议，本例为 UDP。它描述对端如何使用这个地址 |
| `priority` | 正整数，范围为 1 到 `2^31 - 1`，同一数据流内应唯一，越大越优先 |
| `address port` | 对端尝试检查的目标地址与端口。IPv6 地址在此直接写出，端口另占一列 |
| `typ <type>` | 固定关键字 `typ` 后接 `host`、`srflx`、`prflx` 或 `relay` |
| `raddr rport` | 关联地址和端口。`host` 省略这一对字段，反射和中继候选按下表填写。出于隐私需要可将关联地址写为 `0.0.0.0` 或 `::`，端口写为 `9` |
| 扩展字段 | 以名称和值成对出现，解析时跳过未知扩展，避免按固定总列数拒绝有效候选 |

### 3.1 候选类型、基址与关联地址

**基址（base）**用于确定本地从哪里发起检查。**关联地址（related address）**用于在信令中描述候选的来源。两者在中继候选上不同。

| [IceCandidateType](ice_types.h) | SDP | 获取方式 | 基址 | 关联地址 |
| --- | --- | --- | --- | --- |
| `Host` | `host` | 绑定本地接口获得实际 IP 和端口 | 自身 | 省略 |
| `ServerReflexive` | `srflx` | STUN Binding 或 TURN Allocate 返回的映射 | 发起请求的 host | 基址 |
| `PeerReflexive` | `prflx` | 与对端做连通性检查时发现新映射 | 对本地候选为发起检查的基址 | 基址 |
| `Relay` | `relay` | TURN Allocate 返回的中继地址 | 中继地址自身 | 同一次 Allocate 返回的映射地址 |

本地实现还需要保留候选与实际套接字或 TURN 分配的关联。这些对象不写入 SDP。使用 `srflx` 时，应复用生成该映射的本地套接字。使用 `relay` 时，通过对应的 TURN 分配发送，不能在本机绑定中继服务器的 IP。

#### Foundation 如何分组

[CandidateGatherer](../candidate/candidate.cpp) 用候选类型、基址 IP、UDP 协议和适用的服务器 IP 计算分组值。服务器使用域名解析后的 IP。候选端口、服务器端口和组件编号都不参与计算。两个 `srflx` 即使映射端口不同，只要基址 IP、协议和服务器 IP 相同，就共享 Foundation。两条候选仍可各自发布。去重时需要同时比较完整的传输地址和基址。

ICE 组合本地与远端的 Foundation 得到候选对分组。初始化检查列表时，通常先让每组中的一个候选对进入等待检查状态，其余候选对暂时冻结。优先级另外计算。详见 [RFC 8445 第 5.1.1.3 节](https://www.rfc-editor.org/rfc/rfc8445.html#section-5.1.1.3) 和 [第 6.1.2.6 节](https://www.rfc-editor.org/rfc/rfc8445.html#section-6.1.2.6)。

### 3.2 候选优先级

[RFC 8445 第 5.1.2 节](https://www.rfc-editor.org/rfc/rfc8445.html#section-5.1.2) 推荐用类型偏好、本地偏好和组件编号计算优先级。

```text
priority = 16777216 * type_preference
         +      256 * local_preference
         +      (256 - component_id)
```

- 类型偏好推荐取 `host = 126`、`prflx = 110`、`srflx = 100`、`relay = 0`。
- 本地偏好取 0–65535。单接口示例取 65535，多接口或多个同类候选需要分配不同偏好，保证同一数据流的候选优先级唯一。
- 本例 `srflx` 的优先级为 `16777216 × 100 + 256 × 65535 + 255 = 1694498815`。检查请求里的 `PRIORITY` 则按潜在 `prflx` 计算，本例为 `1862270975`。

## 4. 从收集到选路

### 4.1 本地收集与信令交换

```mermaid
flowchart TD
    Start["New，准备本轮 ICE 凭据"] --> Gather["Gathering，枚举接口并绑定 UDP"]
    Gather -->|绑定成功| Host["host 本地地址"]
    Host --> Publish["计算优先级、去重并交给信令层"]
    Host --> Binding["向 STUN 发送 Binding"]
    Host --> Allocate["向 TURN 发送 Allocate（可选）"]
    Binding -->|成功| Mapped["srflx 映射地址"]
    Allocate -->|成功| Mapped
    Allocate -->|成功| Relay["relay 中继地址"]
    Mapped --> Publish
    Relay --> Publish
    Gather -->|绑定失败| Error["记录本次失败"]
    Binding -->|失败或超时| Error
    Allocate -->|失败或超时| Error
    Publish --> Check{"所有收集任务都结束了吗？"}
    Error --> Check
    Check -->|否| Wait["继续等待其他任务"]
    Check -->|是| Finish["Complete，通知信令层本轮候选结束"]
```

1. **准备本轮凭据。** 生成本地 `ice-ufrag` 和 `ice-pwd`，通过信令与对端交换。它们属于本轮 ICE，独立于 `a=candidate` 行。重启 ICE 时更新凭据并隔离旧事务。
2. **收集 host。** 按可用接口和地址族绑定套接字，可指定端口 0 让系统分配。使用绑定成功回调返回的实际端口。不要把通配地址 `0.0.0.0` 或 `::` 当成可达的 host 地址发布。
3. **收集 srflx 和 relay。** 对适用的接口与服务器组合发起事务。STUN Binding 按第 2 节处理，TURN Allocate 按第 5.2 节处理。两类事务可以独立完成。
4. **去重和发布。** 同一组件内，传输地址和基址均相同的候选冗余，优先保留高优先级者。例如没有地址转换时，`srflx` 可能与 `host` 重复。普通 ICE 可收集后统一发送。[Trickle ICE](https://www.rfc-editor.org/rfc/rfc8838.html#section-9) 允许边收集、边发送、边检查。
5. **结束本轮。** 等全部收集任务成功、失败或超时后，将 `IceGatheringState` 置为 `Complete`。使用 Trickle ICE 时，按数据流和 ICE 轮次传递结束标记（SDP 中为 `a=end-of-candidates`）。同一轮已发出结束标记后不再追加候选，见 [RFC 8838 第 13 节](https://www.rfc-editor.org/rfc/rfc8838.html#section-13)。

**失败范围要分清。** 一个接口超时可记录 `IceGatheringErrorCode::TimedOut`，其余候选仍可能有效。所有 host 候选都无法到达某个服务器时，按 [WebRTC 的候选错误规则](https://www.w3.org/TR/webrtc/#dom-rtcpeerconnectioniceerrorevent-errorcode) 对该 URL 每轮报告一次 `ServerUnreachable`（701）。整轮结束时如果候选为空，再报告 `NoCandidates`。这些本地错误不能编码为 STUN ERROR-CODE。

### 4.2 候选配对、连通性检查与提名

**`Complete` 仅表示本地收集结束。** 当双方都有候选和 ICE 凭据时，就可以检查路径。下面展示 A 为控制方、B 为被控方的一种成功时序。检查阶段的 Binding 在对端之间进行，目标是远端候选地址。

```mermaid
sequenceDiagram
    participant A as A 控制方
    participant S as 信令服务
    participant B as B 被控方
    A->>S: A 的凭据与候选
    S->>B: 交给 B
    B->>S: B 的凭据与候选
    S->>A: 交给 A
    A->>B: Binding Request，ICE-CONTROLLING
    B-->>A: Binding Success，返回看到的 A 地址
    B->>A: 触发反向检查，ICE-CONTROLLED
    A-->>B: Binding Success，返回看到的 B 地址
    A->>B: 新的 Binding Request，携带 USE-CANDIDATE
    B-->>A: Binding Success，提名成功
```

1. **配对。** 组合组件相同、地址族一致、传输兼容的本地和远端候选，按 [RFC 8445 第 6 节](https://www.rfc-editor.org/rfc/rfc8445.html#section-6)进行排序、裁剪和调度。令 `G` 和 `D` 分别为控制方与被控方的候选优先级。候选对优先级为 `2^32 × min(G,D) + 2 × max(G,D) + (G > D ? 1 : 0)`，实现时用 64 位整数运算。
2. **发起检查。** 假设 A 和 B 的用户名片段分别为 `a123` 和 `b456`。A 向 B 发请求时，`USERNAME` 为 `b456:a123`，使用 B 的 `ice-pwd` 计算 `MESSAGE-INTEGRITY`，密码本身不放入报文。请求还带有 `PRIORITY`、本端角色属性和末尾的 `FINGERPRINT`。从中继发起检查时先建立相应的 TURN 权限。
3. **验证与发现。** B 验证请求后返回带映射地址、消息完整性和指纹的成功响应，并按规则触发反向检查。A 还要验证响应的源、目的地址与请求的目的、源地址分别对应。若已认证请求的源地址不在远端候选列表中，B 可以学到远端 `prflx`。若 A 从有效响应中解出的映射不在本地候选列表中，A 可以学到本地 `prflx`。这就是初始收集阶段通常看不到 `prflx` 的原因。
4. **提名与选路。** 控制方从有效候选对中选择路径，用带 `USE-CANDIDATE` 的新检查提名。被控方验证并按检查结果确认提名。首个成功响应并不自动决定最终路径。选定前可以使用有效候选对，选定后只使用选中的候选对。详见 [RFC 8445 第 7 节](https://www.rfc-editor.org/rfc/rfc8445.html#section-7)、[第 8 节](https://www.rfc-editor.org/rfc/rfc8445.html#section-8)和[第 12.1 节](https://www.rfc-editor.org/rfc/rfc8445.html#section-12.1)。

## 5. UDP 打洞失败后如何使用 TURN

### 5.1 先判断哪一步失败

继续用 A 的本地套接字 `192.168.1.10:5000`。假设 A 的 NAT 按目标分配端口，同一个套接字访问不同目的地时可能出现以下结果。

| A 发往 | 接收方看到的 A | 影响 |
| --- | --- | --- |
| STUN 服务器 `192.0.2.1:3478` | `203.0.113.9:50000` | A 把端口 50000 写入信令 |
| B 的映射地址 `198.51.100.8:60000` | `203.0.113.9:51000` | B 发往 50000 的检查可能到不了 A |

双方都会主动发送检查，有些 NAT 只有在本地先向对端发包后才允许回包。如果 B 收到来自 51000 的有效请求，就有机会通过第 4.2 节的 `prflx` 机制建立直连。如果映射、过滤规则或防火墙使双向检查始终无法完成，ICE 还可使用中继候选对。

**一次超时只影响相应的检查。** 继续调度其他接口、地址族和中继候选对。若中继路径已经验证可用，控制方可以按建连时延预算决定何时提名，无须等每条直连路径都超时。

### 5.2 收集阶段申请中继地址

A 连接 TURN 服务地址 `198.51.100.20:3478`，使用服务器提供的 TURN 长期凭据申请 UDP 分配。下图是常见的首次认证流程。TURN 凭据与双方通过信令交换的 `ice-pwd` 分开管理。

```mermaid
sequenceDiagram
    participant A as 客户端 A
    participant T as TURN 服务
    participant B as 客户端 B
    A->>T: Allocate Request，REQUESTED-TRANSPORT 为 UDP
    T-->>A: 401，返回 REALM 和 NONCE
    A->>T: 重建 Allocate，保留 UDP 请求并加入 USERNAME、REALM、NONCE 和完整性校验
    T-->>A: Allocate Success，返回中继地址、映射地址、LIFETIME
    A->>B: 通过信令发布 relay 候选 198.51.100.20:61000
    B->>A: 通过信令发布可供检查的候选地址
```

- `XOR-RELAYED-ADDRESS` 是对端发包的目标，本例为 `198.51.100.20:61000`。A 自己仍通过原来的 TURN 客户端连接与服务端通信。
- `XOR-MAPPED-ADDRESS` 是 TURN 看到的 A 的地址，可用于生成 `srflx`，也是这条 `relay` 的关联地址。即使配置了独立 STUN 服务器，也应读取本次 Allocate 的结果。
- `LIFETIME` 指示分配有效期。首次 `401` 可用于获取认证参数。遇到 `438 Stale Nonce` 时更新 NONCE，再发起新事务。认证反复失败时应终止该尝试，保留错误码并尝试其他可用服务器。

报文字段与认证流程见 [RFC 8656 第 7 节](https://www.rfc-editor.org/rfc/rfc8656.html#section-7) 和 [RFC 8489 第 9.2 节](https://www.rfc-editor.org/rfc/rfc8489.html#section-9.2)。

#### 在 SDK 中收集三类 UDP 候选

让 [IceAgent](../ice/iceagent.h) 随会话存活。它持有一个 UDP 端口和一个共享事务表，负责把响应分发给 STUN 和 TURN。将 STUN、TURN 服务器分别填入 `stun_servers` 和 `turn_servers`，两项都可留空。端口绑定成功后，在网络队列上启动收集。

```cpp
IceAgent agent{context.network()};
GatherConfig config;
config.stun_servers.push_back({stun_host, 3478});
config.turn_servers.push_back({turn_host, 3478, username, password});
agent.bind(local, [&agent, config = std::move(config)](UdpPort::ErrorCode ec, UdpPort::Endpoint) mutable {
    if (ec) {
        return;
    }
    agent.gather_candidates(std::move(config), [](const Candidate& candidate) {
        // 根据 candidate.type() 区分本地地址、映射地址和中继地址。
        // candidate.ip() 和 candidate.port() 给出本条候选的传输地址。
    }, [] {
        // 本轮收集器已销毁，此时可以再次收集。
    }, [](const CandidateGatherer::Error& error) {
        // error.url 标识服务器，error.stun_error 保留服务端返回的错误码。
    });
});
```

[收集器](../candidate/candidate.cpp) 异步解析每台服务器，使用与本地端口同地址族的首个结果。绑定通配地址时，收集器枚举同地址族的活动接口，并为每个服务器查询系统选择的出站 IP，以该 IP 和原 UDP 端口作为映射候选的基址。单个通配端口按系统路由发包。要分别测试每个接口，可为每个具体本地地址绑定独立的 `UdpPort`。

映射地址与基址相同时保留 `host`。Binding 和 Allocate 得到相同映射且基址相同时只发布一个 `srflx`。单台服务器失败不影响其他任务。每轮只触发一次完成回调，如果整轮没有候选，完成前会通过可选错误回调报告 `NoCandidates`。

#### 维护和释放 TURN 分配

绑定成功后，可在网络队列上通过 `auto& turn = agent.turn()` 访问客户端。`server` 是解析后的 UDP 端点。`turn.allocation(server)` 返回当前可用的分配。再次收集时，同一端口、服务器端点和用户名会复用有效分配。更换账号前先释放旧分配。

也可以直接调用 `turn.allocate(server, username, password, callback)`。对同一服务器，同一时间只能有一份分配和一笔在途操作。请求返回 `false` 表示未发起，不触发完成回调。

| [Turn::Result](../turn/turn.h) 字段 | 含义 | 本例 |
| --- | --- | --- |
| `server` | 实际连接的 TURN 服务地址 | `198.51.100.20:3478` |
| `relayed_address` | 对端可以发往的中继地址 | `198.51.100.20:61000` |
| `mapped_address` | 服务端看到的客户端地址 | 来自本次 Allocate 响应 |
| `lifetime_seconds` | 分配的有效期，单位为秒 | 采用服务器返回值 |
| `expires_at` | 按网络队列时钟估算的到期时刻 | 收到成功响应的时间加有效期 |

首次 `401` 和每笔操作认证后的 `438` 各允许重试一次。认证成功后，[TurnAllocation](../turn/turnallocation.h) 保留密钥和认证属性供后续请求使用。认证后的成功响应须通过完整性校验。只有成功且未释放的分配可用于中继。

- 自动续期遵循 [RFC 8656 §8](https://www.rfc-editor.org/rfc/rfc8656.html#section-8) 的建议，通常提前 60 秒发送 Refresh。SDK 对不足 120 秒的分配选择在有效期过半时续期。服务端返回 600 秒时，约第 540 秒发出请求。续期成功后按新的 `LIFETIME` 重新计时。
- 主动续期使用 `turn.refresh(server, callback)`。续期失败或到期时移除这一台服务器的分配。未传入操作回调时，通过 `turn.set_on_allocation_lost(callback)` 注册的回调通知上层。
- 主动释放使用 `turn.release(server, callback)`，发送 `LIFETIME=0` 的 Refresh。释放时收到 `437` 也表示该分配已不存在。等待释放结果后再关闭端口。析构只清理本地事务和计时任务。

目前已实现 UDP 分配、续期和释放。下一节描述的权限管理、中继数据收发和 ICE 检查仍待实现。

### 5.3 在中继路径上完成 ICE 检查和提名

假设只有 A 使用中继，B 的候选为 `198.51.100.8:60000`。A 先为 B 的 IP 建立权限，再把第 4.2 节的 ICE Binding 请求装入 TURN 消息。图中省略反向检查的重复报文。

```mermaid
sequenceDiagram
    participant A as A 控制方
    participant T as A 的 TURN 服务器
    participant B as B 被控方
    A->>T: CreatePermission，XOR-PEER-ADDRESS 指向 B
    T-->>A: CreatePermission Success
    A->>T: Send Indication，DATA 内为 Binding Request
    T->>B: 从中继端口 61000 发出 Binding Request
    B-->>T: 向中继端口 61000 返回 Binding Success
    T-->>A: Data Indication，携带 B 的地址和响应
    Note over A,B: 双方验证检查结果，控制方决定提名这条路径
    A->>T: Send Indication，内层检查带 USE-CANDIDATE
    T->>B: 转发提名检查
    B-->>T: Binding Success
    T-->>A: Data Indication，返回提名结果
```

**实现时要区分两层地址。** A 在 UDP 接收回调中看到的 `Packet.remote` 是 TURN 服务地址。解析 `Data Indication` 后，`XOR-PEER-ADDRESS` 才是 B 的地址，`DATA` 才是 B 的原始报文。ICE 必须使用解封装后的对端地址和内层事务 ID 验证响应。B 收到的是来自 A 中继地址的普通 UDP 数据报。

`CreatePermission` 按对端 IP 授权。后续可用 `ChannelBind` 把通道号绑定到具体 IP 和端口，通过 `ChannelData` 减少封装开销。收到 `ChannelData` 时从通道表恢复对端地址。两种方式都要把内层数据交给同一套 STUN、DTLS、SRTP/SRTCP 分流逻辑。详见 [TURN 权限](https://www.rfc-editor.org/rfc/rfc8656.html#section-9)、[Send/Data](https://www.rfc-editor.org/rfc/rfc8656.html#section-11) 和 [Channels](https://www.rfc-editor.org/rfc/rfc8656.html#section-12)。

### 5.4 本地网络禁止 UDP 时

| 网络条件 | 可尝试的路径 |
| --- | --- |
| 直连不通，但客户端能用 UDP 访问 TURN | `A → TURN A → B`，客户端到中继使用 UDP |
| A 的网络禁止 UDP | A 经 TCP 或 TLS/TCP 连接 TURN A，由 TURN A 向 B 发送 UDP |
| A、B 的网络都禁止 UDP | 双方各自申请分配，使用 `A → TURN A → TURN B → B`，两侧分别为对方的中继 IP 建立权限 |
| 无法直连，TURN 也不可达或分配失败 | 继续处理其他候选，按第 5.5 节判断本轮是否失败 |

对本文的 UDP 分配，客户端到 TURN 的传输方式可以改变，TURN 到对端仍使用 UDP。因此即使 A 通过 TLS/TCP 连接 TURN，发布的中继候选仍可写 `UDP`。只有服务器配置了相应监听和证书时才可尝试 TLS/TCP 443。当前 [UdpSocket](../udpsocket/udpsocket.h) 只处理 UDP，TCP/TLS 还需要独立的连接和报文分帧实现。详见 [RFC 8656 第 3.1 节](https://www.rfc-editor.org/rfc/rfc8656.html#section-3.1)。

### 5.5 直连和中继都不通时，何时报告失败

下表中后两类状态是建议加入 SDK 的类型。现有的 `IceGatheringState::Complete` 只记录收集进度，不能用它代替连接状态。

| 层级 | 状态示例 | 处理范围 |
| --- | --- | --- |
| `StunTransactionState` | `TimedOut` | 本次请求的重传和等待已结束 |
| `IceCandidatePairState` | `Frozen`、`Waiting`、`InProgress`、`Succeeded`、`Failed` | 记录单条路径的检查进度，其他候选对独立推进 |
| `IceConnectionState` | `New`、`Checking`、`Connected`、`Completed`、`Disconnected`、`Failed`、`Closed` | 汇总整条 ICE 连接的状态，区分短暂失联、建连失败和主动关闭 |

对于首次建连时缺少有效路径的情况，按以下顺序判断。

1. 连通性检查开始时启动 PAC 等待计时器，给对端发来的检查留出发现 `prflx` 的时间。计时器运行期间，即使检查列表暂时为空，也不能把运行中的列表判为失败。
2. 使用 Trickle ICE 时，等待本地收集完成和远端本轮结束标记。若信令可能缺失结束标记，应设置相应的等待超时。
3. 在上述等待条件满足后，确认所有候选对的检查均已结束，且仍有必需组件缺少有效路径，再判定相应检查列表失败。PAC 到期本身不会终止仍在进行的检查。
4. 本轮无法建立所需路径时，向上层报告失败原因并清理本轮事务、计时器和无用分配。网络或服务器配置发生变化后，可通过信令交换新的 ICE 凭据，启动 ICE Restart。

判定规则见 [RFC 8838 第 8 节](https://www.rfc-editor.org/rfc/rfc8838.html#section-8) 和 [RFC 8863 第 4–5 节](https://www.rfc-editor.org/rfc/rfc8863.html#section-4)。

## 6. 路径选定后的 DTLS 和媒体传输

### 6.1 哪一端发送 ClientHello

第 4.2 节中的 ICE 控制方负责提名。**DTLS 的主动方由 SDP 的 `a=setup` 单独协商。** 例如 A 的 Offer 为 `actpass`，B 的 Answer 为 `active`，则 B 发送 ClientHello，即使 A 是 ICE 控制方。

1. 双方通过信令交换 `a=fingerprint`，准备接收来自已验证路径的 DTLS 报文。向 STUN 服务器查询到映射地址，仍不足以启动对端握手。
2. 建议 SDK 第一版在路径选定后主动握手，同时允许在已有有效路径上处理先到的 ClientHello。直连时通过原套接字收发，中继时走第 5.3 节的封装。两端完成同一次 DTLS 握手，TURN 转发握手数据。同一组件有多条有效路径时无需逐对握手。
3. 握手中协商 SRTP 保护配置，并核对对端证书与信令指纹。指纹不匹配时终止会话。验证成功后导出双方的密钥和盐，按 DTLS 客户端与服务端方向初始化 SRTP 和 SRTCP。
4. 发送侧先保护 RTP/RTCP，再交给选定路径。接收侧先去掉可能存在的 TURN 封装，再分发 STUN、DTLS 和受保护的媒体报文。SRTP/SRTCP 通过验证和解密后才能交给媒体层。

详见 [RFC 8842 的 ICE 与 DTLS 交互](https://www.rfc-editor.org/rfc/rfc8842.html#section-6)、[WebRTC 传输要求](https://www.rfc-editor.org/rfc/rfc8835.html#section-3.5) 和 [DTLS-SRTP 密钥导出](https://www.rfc-editor.org/rfc/rfc5764.html#section-4.2)。

### 6.2 连接建立后仍需维护的状态

| 对象 | 如何维护 | 过期或关闭时的处理 |
| --- | --- | --- |
| 对端通信许可 | WebRTC 按 [RFC 7675 第 5.1 节](https://www.rfc-editor.org/rfc/rfc7675.html#section-5.1) 定期发送经过认证的 Binding 请求 | 30 秒内没有有效许可响应时，停止在该路径上发送应用数据 |
| TURN 分配 | 按响应的 `LIFETIME` 提前发送 [Refresh](https://www.rfc-editor.org/rfc/rfc8656.html#section-8)，发送媒体不会延长分配寿命 | 不再需要时使用 `LIFETIME=0` 的 Refresh 主动释放 |
| TURN 权限 | 有效期 300 秒，提前用 CreatePermission 或 ChannelBind 续期 | 权限失效会导致转发中断，单独刷新分配无法恢复权限 |
| TURN 通道 | 有效期 600 秒，使用 ChannelBind 续期，同时注意更短的权限有效期 | 通道失效后重新绑定，或在权限有效时改用 Send/Data |

建议用 `IceTransport` 统一管理选中的候选对和收发路径。上层 `DtlsTransport` 只收发对端数据报，底层根据候选类型调用 `UdpSocket` 或 `TurnClient`。关闭时先停止新检查和媒体发送，按需释放 TURN 分配，再取消定时器并关闭底层连接。

## 7. SDK 联调检查表

| 测试场景 | 预期结果 |
| --- | --- |
| 输入第 1.3 节的请求和响应 | ID 一致，解出 `203.0.113.9:50000`，生成第 3 节第二行候选 |
| 属性值长 5 字节，后面还有一个属性 | 下一属性起点相对当前属性头偏移 12 字节 |
| Cookie 错误、长度越界或地址族与值长不符 | 不越界读取，不生成候选 |
| 收到不匹配的事务 ID 或已完成事务的重复响应 | 不结束其他事务，不重复发布候选 |
| STUN 不可达，本地绑定成功 | 仍可发布 host，收集最终进入 `Complete` |
| 收集结束但尚无可用候选对 | 不能报告连接已建立 |
| 直连检查超时，TURN 已分配 | 继续检查中继路径，提名成功后通过中继完成 DTLS |
| 收到 TURN Data Indication | 从内层数据和对端地址匹配 ICE 事务，不把 TURN 服务地址当成 B |
| 双端都只能通过 TLS/TCP 访问 TURN | 两侧分配与权限均就绪后，验证双中继检查和媒体收发 |
| 所有已知路径失败，但 PAC 仍在计时 | 保持检查，允许对端请求触发新的候选对 |
| 收集及等待均结束，仍缺少必需组件的有效路径 | 报告 ICE 失败，不主动发起 DTLS |
| 路径已选定但证书指纹不符 | 终止 DTLS 会话，禁止发送媒体 |
| 仅刷新 TURN 分配，未刷新权限 | 检测到权限失效，避免误判为 DTLS 握手错误 |
| ICE 重启或 `UdpSocket::close()` 后旧计时器到期 | 不再重传，不修改新一轮状态 |
