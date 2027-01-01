# ICE 连通性检查、多网卡管理与链路选举实现指南（对标 WebRTC）

本文档面向本 SDK 的下一阶段开发，基于已完成的 [IceAgent](../ice/iceagent.h)、[CandidateGatherer](../candidate/candidate.h)、[Stun](../stun/stun.h) 和 [Turn](../turn/turn.h)，对标 **RFC 8445（Full ICE）**、**RFC 8838（Trickle ICE）**、**RFC 7675（Consent Freshness）** 以及 **Google libwebrtc** 的工程实践，定义以下能力的实现方案：

- **多网卡独立管理与网络热切换**（Per-Interface `UdpPort` + 网卡变更监听）
- **多组件支持**（兼容 `component = 1` RTP 与独立 `component = 2` RTCP，支持 `rtcp-mux` 按需开关）
- **对标 libwebrtc 的连续提名（Continuous Nomination）与动态择优热切**（快速首连 + 后台探测 + 防抖切路 + 热备保活）

当前 SDK 底层聚焦 **UDP + IPv4**。底层 STUN/TURN 报文、重传和通道帧细节见 [STUN.md](STUN.md) 与 [STUN_ICE.md](STUN_ICE.md)。

---

## 1. 整体架构升级（从单端口升级到多组件 × 多网卡）

### 1.1 已有基础与重构边界

| 已有组件 | 当前状态 | 本阶段复用与改造点 |
| --- | --- | --- |
| [UdpPort](../udpport/udpport.h) | 单个 UDP 端口封装 | **直接复用**：由每个 `(网卡 IP, component_id)` 各自持有一个实例，绑定具体网卡 IP（不再依赖单通配口） |
| [StunTransactionManager](../stun/stuntransactionmanager.h) / [Stun](../stun/stun.h) / [Turn](../turn/turn.h) | 完整支持 UDP/IPv4 STUN 双向检查与 TURN 权限/通道/转发 | **直接复用**：每个 `UdpPort` 配套一套，天然隔离各网卡和各组件的事务表与 TURN 分配 |
| [CandidateGatherer](../candidate/candidate.h) | 目前写死 `component = 1` 且仅回调 `Candidate` | **小幅改造**：参数化 `component_id`（1 或 2）、支持按网卡类型传入 `local_preference` 基值，并在回调中透出 `turn_server` 与 `port_id` |
| [IceAgent](../ice/iceagent.h) | 当前只持有单套 `port_`/`stun_`/`turn_` | **架构升级**：升级为会话级协调器，持有全局 ICE 凭据/角色、`NetworkMonitor` 与按组件划分的 `IceComponent`（RTP / 可选 RTCP） |

### 1.2 目标分层架构

所有状态变更继续运行在同一个 `TaskQueue`（`network_`）上无锁串行：

```mermaid
flowchart TD
    App["上层应用 / DTLS / RTP / RTCP"]
    Agent["IceAgent (全局 ufrag/pwd、role、tie_breaker、全局 Ta 调度、汇总 IceConnectionState)"]
    NetMon["NetworkMonitor (枚举网卡、识别 Ethernet/WiFi/Cellular、监听上下线)"]
    Comp1["IceComponent #1 (RTP)<br/>CheckList / ValidList / SelectedPair / Consent"]
    Comp2["IceComponent #2 (RTCP, 可选)<br/>CheckList / ValidList / SelectedPair / Consent"]
    P1A["IcePort (eth0, comp=1)<br/>UdpPort + TxMgr + Stun + Turn"]
    P1B["IcePort (wlan0, comp=1)<br/>UdpPort + TxMgr + Stun + Turn"]
    P2A["IcePort (eth0, comp=2)<br/>UdpPort + TxMgr + Stun + Turn"]
    P2B["IcePort (wlan0, comp=2)<br/>UdpPort + TxMgr + Stun + Turn"]

    App <-->|"send(comp_id, data) / on_data(comp_id, pkt)"| Agent
    Agent --> NetMon
    Agent --> Comp1
    Agent --> Comp2
    Comp1 --> P1A
    Comp1 --> P1B
    Comp2 --> P2A
    Comp2 --> P2B
```

> **为什么多网卡必须为每张网卡独立绑定 `UdpPort`？**
> 单一通配地址 `0.0.0.0` 端口永远只走操作系统默认路由表（例如只走有线或只走 Wi-Fi），无法在多张网卡上并行打洞，也无法在 Wi-Fi 信号劣化前预热 4G 备用链路。把每个 `UdpPort` 绑定到具体网卡 IP 后，操作系统会强制从该网卡出站，同时实现真正的多路径并发探测与毫秒级断网热切。

---

## 2. 核心数据模型与状态机

### 2.1 在 [ice_types.h](ice_types.h) 中新增基础枚举

```cpp
enum class IceRole {
    Controlled,
    Controlling
};

enum class NetworkType {
    Ethernet, // 最高本地偏好
    Wifi,
    Cellular, // 蜂窝移动网络（默认低于 Wi-Fi，减少流量消耗）
    Vpn,
    Unknown
};

// RFC 8445 §6.1.2.6：单条候选对状态
enum class IceCandidatePairState {
    Frozen,     // 冻结，等待同组或跨组件解冻
    Waiting,    // 就绪，等待调度器发 Ping
    InProgress, // STUN Binding 检查事务在途
    Succeeded,  // 出站检查成功
    Failed      // 超时、传输失败或不可恢复错误
};

// WebRTC RTCIceConnectionState：单个组件及整条会话的对外连接状态
enum class IceConnectionState {
    New,          // 初始态，尚未开始检查
    Checking,     // 正在检查，尚无可用路径
    Connected,    // 所有必需组件均已有可用路径（可开始 DTLS / 媒体）
    Completed,    // 收集与检查收敛，所有必需组件均已锁定路径
    Disconnected, // 任一必需组件失去可写性（Consent 超时/403/网卡断开），尝试恢复
    Failed,       // 任一必需组件耗尽所有候选仍无可用路径
    Closed        // 主动关闭
};
```

### 2.2 网络接口、端口上下文与候选对模型

```cpp
struct NetworkInterface {
    std::string name;                    // 如 "eth0", "wlan0"
    boost::asio::ip::address_v4 address; // 本地 IPv4 地址
    NetworkType type = NetworkType::Unknown;
    uint16_t cost = 0;                   // 网络开销权重（Ethernet < Wifi < Cellular）
};

// 绑定在单一 (网卡 IP, component_id) 上的完整 STUN/TURN 栈
struct IcePort {
    uint32_t port_id = 0;
    uint8_t component_id = 1;            // 1 = RTP, 2 = RTCP
    NetworkInterface interface;

    UdpPort port;
    StunTransactionManager transactions;
    Stun stun;
    Turn turn;
    std::unique_ptr<CandidateGatherer> gatherer;
    bool active = true;                  // 网卡移除时置 false
};

struct LocalCandidate {
    uint32_t port_id = 0;                // 归属的 IcePort
    Candidate candidate;                 // 含 component_id、foundation、priority
    UdpPort::Endpoint endpoint;          // 候选自身地址
    UdpPort::Endpoint base;              // 基址（host 为自身，srflx 为端口本地地址，relay 为中继地址）
    std::optional<UdpPort::Endpoint> turn_server; // 仅 relay 有效
    NetworkType network_type = NetworkType::Unknown;
    uint16_t network_cost = 0;
};

struct IceCandidatePair {
    uint64_t id = 0;
    uint8_t component_id = 1;
    LocalCandidate local;
    Candidate remote;
    UdpPort::Endpoint remote_endpoint;

    std::string foundation;              // local.foundation + ":" + remote.foundation
    uint64_t priority = 0;               // 64 位 RFC 8445 候选对优先级
    IceCandidatePairState state = IceCandidatePairState::Frozen;

    // 连通性与可写性状态（对标 libwebrtc Connection）
    bool valid = false;                  // 已通过出站 Binding 检查
    bool receiving = false;              // 最近窗口内收到过对端包（STUN 或应用数据）
    bool nominated = false;              // 控制方发出提名且成功，或被控方确认提名
    bool remote_nominated = false;       // 被控方收到带 USE-CANDIDATE 的合法请求
    uint64_t remote_nomination_seq = 0;  // 被控方记录最新一次收到提名的序号，防乱序回退
    bool permission_pending = false;     // relay 正在等待 CreatePermission

    std::optional<Stun::TransactionId> pending_tx;
    std::optional<TimeDelta> smoothed_rtt; // 平滑 RTT（用于择优切路与防抖）
    Timestamp last_ping_sent;
    Timestamp last_ping_response;          // 用于判断 writable / Consent 30s 有效期
    Timestamp last_data_received;
    int failed_pings = 0;
};
```

---

## 3. 多网卡管理（`NetworkMonitor` 与 `IcePort` 生命周期）

### 3.1 网卡枚举与本地偏好分配

1. **枚举策略**：
   - Linux 使用 `getifaddrs()` 过滤 `IFF_UP && !IFF_LOOPBACK && AF_INET`；通过 `/sys/class/net/<name>/wireless`、`type` 或接口名前缀（`eth`/`en`、`wl`、`ww`/`rmnet`/`tun`）推断 `NetworkType`。
   - Windows 使用 `GetAdaptersAddresses()` 读取 `IfType`（`IF_TYPE_ETHERNET_CSMACD`、`IF_TYPE_IEEE80211`、`IF_TYPE_WWANPP` 等）。
   - 为不同网卡类型划分 `local_preference` 区间（0–65535）与 `network_cost`，确保同类候选中 **Ethernet > Wi-Fi > VPN > Cellular**，同时保证同一组件内每条候选 `priority` 唯一。
2. **变更监听（热插拔）**：
   - Linux：在 `TaskQueue` 的 `io_context` 上挂载 `AF_NETLINK` (`NETLINK_ROUTE`, `RTMGRP_IPV4_IFADDR | RTMGRP_LINK`) 异步监听网卡 IP 上下线；降级方案可用定时轮询（如每 2 秒比对一次 `getifaddrs` 快照）。
   - Windows：注册 `NotifyIpInterfaceChange` 并将变更事件投递到 `network_` 队列。
3. **网卡增删的运行时响应**：
   - **新增活跃网卡**：
     - 对每个已启用的 `IceComponent`（component 1，及独立 RTCP 时的 component 2）创建新的 `IcePort`，绑定 `{interface.address, 0}`；
     - 绑定成功后自动启动增量 `CandidateGatherer` 收集 `host`/`srflx`/`relay`，新候选通过 Trickle 回调通知信令，并立即与已有远端候选配对加入 Check List；
     - 若此前已处于 `Connected` 状态，自动重新激活高频 Ping 探测新网卡路径，条件满足时无缝热切。
   - **网卡移除 / IP 变更**：
     - 将该网卡对应的 `IcePort::active` 置为 `false`，取消其所有在途 STUN/TURN 事务、释放本地候选并标记关联候选对为 `Failed`（不等待 39.5 秒超时）；
     - 若该端口上正好承载着某个组件的 `selected_pair_`，**立即触发紧急选路切换**到备用网卡/备用路径（若存在热备有效路径，可在毫秒级无缝接管！）。

---

## 4. 独立 RTCP 组件支持（`component = 1` 与 `component = 2`）

### 4.1 组件配置模式

在 `IceAgent` 初始化配置中提供显式开关：

```cpp
struct IceConfig {
    bool rtcp_mux = true;         // true: 仅创建 component=1；false: 同时创建 component=1(RTP) 和 component=2(RTCP)
    IceRole role = IceRole::Controlling;
    TimeDelta ta = TimeDelta::Millis(50);
    TimeDelta backup_ping_interval = TimeDelta::Millis(2500);
    TimeDelta switch_cooldown = TimeDelta::Seconds(2);
    TimeDelta rtt_switch_threshold = TimeDelta::Millis(20);
};
```

- **`rtcp_mux = true`（现代 WebRTC 默认）**：只创建 `component = 1`，RTP 与 RTCP 复用同一选中链路。
- **`rtcp_mux = false`（独立 RTCP 兼容模式）**：同时创建 `component = 1`（RTP）和 `component = 2`（RTCP）：
  - 两个组件**共享**同一对 `local_ufrag`/`local_pwd`、`remote_ufrag`/`remote_pwd`、`role`、`tie_breaker`；
  - 两个组件**各自独立**绑定每张网卡上的 UDP 端口、收集自己的候选、维护自己的 Check List / Valid List / `selected_pair_` / Consent 保活；
  - 上层接口按 `component_id` 收发：
    - `send_application_data(uint8_t component_id, UdpPort::Buffer data, UdpPort::SendCallback on_send = {})`
    - `on_application_data(uint8_t component_id, UdpPort::Packet packet)`

### 4.2 跨组件配对与 RFC 8445 解冻规则

1. **严格按 `component_id` 隔离配对**：
   - `component = 1` 的本地候选只能与 `component = 1` 的远端候选配对；
   - `component = 2` 的本地候选只能与 `component = 2` 的远端候选配对；
   - 每个组件内部各自按 `(local.base, remote_endpoint)` 去重（`srflx` 归并到其 `host` 基址，保留高优先级；`relay` 保留独立基址）并按 64 位优先级降序排列。
2. **Foundation 跨组件解冻（RFC 8445 §6.1.2.6）**：
   - 同网卡、同类型、同服务器的 `component = 1` 和 `component = 2` 候选具有**相同 `foundation`**（[candidate_foundation](../candidate/candidate.cpp#L97) 已确保端口和组件号不参与计算）。
   - **初始冻结态**：
     - 在 `component = 1` 中：每个 `foundation` 分组内优先级最高的候选对置为 **`Waiting`**，其余置为 `Frozen`；
     - 在 `component = 2` 中：初始**全部置为 `Frozen`**。
   - **成功触发解冻**：
     - 一旦 `component = 1` 中某个 `foundation = F` 的候选对进入 `Succeeded`：
       1. 解冻 `component = 1` 中同 `F` 的其余 `Frozen` 对；
       2. **同步解冻 `component = 2` 中所有 `foundation == F` 的 `Frozen` 对为 `Waiting`**！
     - 若 `component = 2` 仍有 `Frozen` 对但没有任何 `Waiting` 对（例如 `component = 1` 尚未解冻到某分组），按调度器兜底规则解冻 `component = 2` 中最高优先级的 `Frozen` 对。
3. **跨组件状态汇总（RFC 8445 §8）**：
   - **`Connected`**：**所有已启用的组件**（启用独立 RTCP 时要求 component 1 与 component 2 **同时**）均已有有效且可写的 `selected_pair_`；
   - **`Completed`**：所有组件均已完成收集/检查收敛并锁定选中路径；
   - **`Disconnected`**：任一必需组件的 `selected_pair_` 丢失可写性且暂无可用替代路径；
   - **`Failed`**：任一必需组件在收集与检查全部耗尽后 Valid List 仍为空。
4. **全局 `Ta` 节奏共享**：
   - 多组件并发检查时，由 `IceAgent` 统一按 `Ta = 50ms` 轮询各组件（Triggered Queue 优先，随后在 component 1 与 component 2 间轮转选取最高优先级待检查对），符合 RFC 8445 §14.2，避免双组件同时突发送包撑爆弱网。

---

## 5. 双向检查、角色冲突与入站处理

### 5.1 发起检查（直连 vs TURN 中继）

对选中的待检查对 `pair`，归属端口为 `IcePort& p = port(pair.local.port_id)`：

1. **初始 RTO**（RFC 8445 §14.3）：`max(500 ms, Ta * N * (W + P))`（`N/W/P` 跨所有组件汇总统计）。
2. **构造 `Stun::BindingRequestOptions`**：
   - `username = remote_ufrag_ + ":" + local_ufrag_`
   - `password = remote_pwd_`
   - `priority = candidate_priority(PeerReflexive, local_pref, pair.component_id)`
   - `role = local_role_`，`tie_breaker = tie_breaker_`
   - `use_candidate`：普通探测为 `false`；提名请求（或控制方针对已选中路径的持续提名 Ping）为 `true`
   - `use_fingerprint = true`
3. **发包路由**：
   - **直连候选**：`opts.sender` 留空，调用 `p.stun.request_binding(pair.remote_endpoint, opts, cb)`；
   - **中继候选**：若 `!p.turn.has_permission(*turn_server, peer_ip)`，先异步调 `p.turn.create_permission(...)`，成功后设 `opts.sender = p.turn.make_sender(*turn_server)` 再发起 `p.stun.request_binding(...)`。

### 5.2 入站请求与出站响应处理

每个 `IcePort` 都会把 `p.stun.set_on_binding_request(...)` 绑定到所属 `IceComponent::on_incoming_binding(port_id, incoming_turn_server, req)`：

- **角色冲突（`487 Role Conflict`）**：
  - 发生于任一组件，都会触发 **整个 `IceAgent`** 级别的角色切换（`Controlling <-> Controlled`，`tie_breaker_` 保持不变），并重算所有组件的 Check List 优先级，将该对放回 Triggered Queue 重试。
- **远端/本地 `prflx` 发现**：
  - 入站请求来源 `req.remote` 不在当前组件远端候选表 → 生成该组件的远端 `prflx` 候选；
  - 出站成功响应的 `res.mapped_address` 不在当前组件本地候选表 → 生成该组件的本地 `prflx` 候选（关联本次 `port_id` 与 `base`）。
- **Triggered Check（反向触发检查）**：
  - 按 `(port_id, incoming_turn_server, req.remote)` 定位或创建当前组件的候选对，置 `Waiting` 并推入 Triggered Check Queue（NAT 打洞关键）。
- **RTT 更新**：
  - 每次无重传成功响应拿到 `res.rtt` 后，按指数加权平均更新 `pair.smoothed_rtt`（例如 `srtt = 0.75 * srtt + 0.25 * sample`），供选路打分使用。

---

## 6. 提名与切路策略（对标 libwebrtc）

相比传统“等待直连宽限期 + 仅提名一次”，本方案采用 **libwebrtc 风格的 Continuous Nomination（快速首连 + 持续择优热切 + 双速 Ping）**，同时严格使用标准 `USE-CANDIDATE` 保证与浏览器 100% 互通。

```mermaid
sequenceDiagram
    participant A as A (Controlling, Wi-Fi + 4G)
    participant T as TURN (4G)
    participant B as B (Controlled)

    Note over A: 阶段 1：Strong Ping (50ms 节奏) 并行探测全部路径
    A->>T: 4G TURN 中继检查 (先通!)
    T->>B: 转发
    B-->>T: Binding Success
    T-->>A: Binding Success
    Note over A: 立刻选中 4G TURN 并发送 USE-CANDIDATE<br/>第一时间进入 Connected 启动 DTLS/首帧!
    A->>T: USE-CANDIDATE + ChannelBind
    T->>B: 转发提名
    B-->>T: Binding Success (B 确认选中)

    Note over A: 阶段 2：后台继续探测更高优先级的 Wi-Fi 直连路径
    A->>B: Wi-Fi 直连 Binding Request
    B-->>A: Binding Success (Wi-Fi 直连打通且 RTT 更优!)
    Note over A: 满足切路条件 (中继 -> 直连)<br/>发起新提名热切到 Wi-Fi 直连，媒体不断流!
    A->>B: Wi-Fi Binding Request + USE-CANDIDATE
    B-->>A: Binding Success (B 跟随热切到 Wi-Fi)

    Note over A: 阶段 3：稳态运行<br/>Wi-Fi 走 Consent (4~6s)，4G TURN 降频热备 Ping (2.5s)
    Note over A: 突发：Wi-Fi 网卡断开!
    Note over A: 立即检测到网卡下线 -> 毫秒级秒切回已热备的 4G TURN!
    A->>T: 4G TURN USE-CANDIDATE
    T->>B: 转发提名
    B-->>T: Binding Success
```

### 6.1 候选对综合评分器（Comparator，对标 libwebrtc `CompareConnections`）

在控制方排序有效路径时，按以下严格优先级逐级比较两条候选对 `A` 和 `B`：

1. **端口活跃度与可写性（最优先）**：
   - `active_port && writable`（未超写超时，且最近成功收到 Ping 响应） > 非可写；
2. **中继 vs 直连（以及网络成本）**：
   - 直连路径（`local != Relay && remote != Relay`） > 中继路径；
   - 同为直连或同为中继时，比较 **`network_cost`**（Ethernet < Wi-Fi < VPN < Cellular）；
3. **RTT 明显优势**：
   - 若两条路径均已测得 `smoothed_rtt` 且差值超过阈值（例如 `|rtt_a - rtt_b| >= 20 ms`），优先选更低 RTT；
4. **RFC 8445 候选对优先级**：
   - 比较 64 位 `pair.priority`（体现 `host > prflx > srflx > relay` 与接口偏好）。

### 6.2 控制方：快速首连 + 持续提名 + 防抖热切

1. **首次建连（零等待首帧）**：
   - 当前组件 `selected_pair_ == nullptr` 时，只要出现**第一条**可写有效路径（无论是直连还是 TURN 中继），**立刻**切为 `selected_pair_` 并发送带 `USE-CANDIDATE` 的提名检查；
   - 若该路径是 `relay`，同步发起 `turn.bind_channel()` 切到 `ChannelData`。
2. **持续择优与热切防抖（Hysteresis）**：
   - 已有 `selected_pair_` 后，若后台探测发现更优路径 `best`（`best != selected_pair_`），按以下规则决定是否热切：
     - **紧急切换（立即切，不受冷却期限制）**：
       - 当前 `selected_pair_` 所在网卡被移除、变为不可写（连续 Ping 超时 / Consent 超时 / 收到认证 `403`）；
     - **类型升级（立即切）**：
       - 当前是中继路径，`best` 是可写的直连路径（且 `best.smoothed_rtt` 不比当前差超过 50ms）；
     - **同级优化切换（需满足防抖）**：
       - 距离上次切路已超过冷却期 `switch_cooldown`（默认 **2 秒**）；
       - 且满足：`best` 网络成本更低（如蜂窝切回 Wi-Fi/有线），或 `best.smoothed_rtt` 比当前低至少 `rtt_switch_threshold`（默认 **20 ms** 且至少低 **20%**）。
   - 执行热切时：
     - 向 `best` 发送带 `USE-CANDIDATE` 的 Binding 请求（必要时同步 `bind_channel`）；
     - 一旦确认（或按 libwebrtc 乐观切换，确认 `best` 已可写即切出站路由并同步发 `USE-CANDIDATE` 通知对端切换回包路径），更新 `selected_pair_ = best`；
     - **上层 DTLS/SRTP 无需重启**，媒体流继续无缝传输。

### 6.3 被控方：跟随控制方持续提名

- 被控方收到合法且通过认证、携带 `USE-CANDIDATE` 的入站 `BindingRequest` 时：
  1. 递增 `nomination_seq_`，记录到对应候选对的 `remote_nomination_seq` 并置 `remote_nominated = true`；
  2. 如果该候选对已可写（`valid == true`），**立刻将 `selected_pair_` 更新为该最新被提名的候选对**（支持控制方从 4G TURN 热切到 Wi-Fi 直连，以及断网切回 4G）；
  3. 如果该候选对尚未完成出站反向检查，将其放入 Triggered Queue，出站检查一成功立即切过去（仅当它仍是最新提名序号时，防止旧乱序提名把新路径顶掉）。

### 6.4 双速 Ping 调度与热备保活（Strong / Weak Ping）

| 状态 | 对象 | 调度间隔 | 目的 |
| --- | --- | --- | --- |
| **建连 / 寻优期**（Strong Ping） | 尚未检查完或待发现更优直连的候选对 | `Ta = 48~50 ms` | 最快打通首条链路并尽快发现直连/有线更优路径 |
| **已选定路径**（Consent Freshness） | `selected_pair_` | **4–6 秒**随机（单包无重传，RFC 7675） | 维持 NAT 映射 + 校验对端发送许可；30s 无回包或认证 `403` 立即停发并切路 |
| **热备路径**（Backup Ping） | 非选中但仍有效的备用路径（如备用网卡、备用 TURN） | **2.5–5 秒**（可配置，最多保留前 K=2~4 条热备） | 保持备用路径的 NAT 映射和 TURN 权限鲜活，主链路一断可毫秒级秒切 |

> 当所有组件都已选定最优直连路径、且没有更高优先级未探测路径时，自动从 Strong Ping 降频到稳态（仅维护 `selected_pair_` Consent 与少量热备 Backup Ping），大幅降低稳态带宽与电量消耗。

---

## 7. 失败收敛与 ICE Restart

### 7.1 失败判定（按组件独立判断，整会话汇总）

对每个已启用的 `IceComponent`：
- 当 `local_gathering_complete`（所有活跃网卡收集完成）+ `remote_gathering_complete`（或 PAC 定时器 5~10s 到期）+ 该组件无 `Frozen`/`Waiting`/`InProgress` 对 + Valid List 为空 → 该组件失败 → 整条 `IceAgent` 进入 `Failed`。

### 7.2 ICE Restart

调用 `restart_ice()` 时：
1. 调用 `regenerate_credentials()` 生成新 `local_ufrag_` / `local_pwd_`，同步给所有活跃 `IcePort` 的 `Stun`；
2. 递增 `generation_` 轮次号，取消所有组件与端口上旧轮次的检查事务、提名事务和 Consent 事务；
3. 清空各组件的 Check List、Valid List、Triggered Queue 和远端候选表；
   - *(进阶可选)*：可仿照 libwebrtc 在新轮次尚未选出新路径前，短暂保留旧 `selected_pair_` 发送媒体以做到无感知重启，待新轮次选定路径后再释放旧路径；第一版可先清空并重建；
4. 保留各 `IcePort` 上未过期的有效 TURN 分配（下次收集直接复用），对所有活跃网卡重新发起候选收集与配对。

---

## 8. 推荐的代码拆分与分步实施路线

建议将新增代码清晰落在 `src/ice/` 下，避免把所有逻辑堆进 `iceagent.cpp`：

| 文件（建议） | 职责 |
| --- | --- |
| [src/common/ice_types.h](ice_types.h) | 新增 `IceRole`、`NetworkType`、`IceCandidatePairState`、`IceConnectionState` |
| `src/ice/network_monitor.h/.cpp` | 枚举本地 IPv4 网卡、识别网卡类型/开销、监听网卡上下线变更 |
| `src/ice/ice_port.h/.cpp` | 封装单个 `(网卡 IP, component_id)` 对应的 `UdpPort` + `StunTransactionManager` + `Stun` + `Turn` + `CandidateGatherer` |
| `src/ice/ice_component.h/.cpp` | 管理单组件（RTP 或 RTCP）的 Check List、Valid List、Triggered Queue、Comparator、Continuous Nomination 热切、Consent 与热备保活 |
| [src/ice/iceagent.h](../ice/iceagent.h) / [src/ice/iceagent.cpp](../ice/iceagent.cpp) | 管理全局凭据/角色、`NetworkMonitor`、组件集合（1 或 1+2）、跨组件 Foundation 解冻、全局 `Ta` 调度与统一状态/收发回调 |
| [src/candidate/candidate.h](../candidate/candidate.h) / [src/candidate/candidate.cpp](../candidate/candidate.cpp) | 支持指定 `component_id`、自定义 `local_preference` 起点，并回调中继候选对应的 `turn_server` |

### 分步里程碑（M1–M5）与验收测试清单

| 里程碑 | 核心目标 | 验收测试场景 |
| --- | --- | --- |
| **M1：多网卡端口与多组件收集** | `NetworkMonitor` + `IcePort` + `CandidateGatherer` 支持 `component_id` | 1) 单/多本地 IP 分别独立绑定端口收集 `host`/`srflx`/`relay`<br>2) `rtcp_mux = false` 时同时产出 `component = 1` 和 `component = 2` 候选，同源候选共享 `foundation` |
| **M2：CheckList 与跨组件解冻** | `IceComponent` 配对、64 位优先级、基址去重、跨组件解冻 | 1) `host`+`srflx` 按 `(base, remote)` 去重<br>2) 初始仅 `component = 1` 解冻，`component = 2` 全 `Frozen`<br>3) `component = 1` 某 foundation 成功后精准解冻 `component = 2` 同 foundation |
| **M3：双向检查与快速首连** | 全局 `Ta` 调度、`487` 仲裁、`prflx` 发现、Triggered Check、独立 RTCP 双组件互通 | 1) 双方同为 `Controlling` 时自动按 `tie_breaker` 裁决并建连<br>2) 仅单侧先发检查触发对端 `prflx` + Triggered Check 打通<br>3) `rtcp_mux = false` 时 RTP 与 RTCP 各自独立选路并双向收发数据，两者都通后整会话才 `Connected` |
| **M4：连续提名、热切与多网卡容灾** | Continuous Nomination、Comparator 防抖、热备 Ping、网卡热插拔 | 1) 4G/TURN 中继先通立即 `Connected` + `ChannelBind`，随后 Wi-Fi 直连通了自动热切到直连（控制方发新 `USE-CANDIDATE`，被控方跟随切换）<br>2) 模拟 RTT 抖动不触发乒乓震荡；RTT 稳定大幅改善且过冷却期后平滑热切<br>3) 模拟主网卡端口关闭/下线，毫秒级秒切回已热备的备用路径 |
| **M5：Consent 与 ICE Restart** | RFC 7675 许可检查（按组件独立）、`403`/30s 断链、`restart_ice()` | 1) 选中路径 30s 无回包或收到认证 `403` 立即停发并切路或进 `Disconnected`<br>2) `restart_ice()` 刷新凭据并忽略旧轮次迟到包，无缝重建双组件连通 |
