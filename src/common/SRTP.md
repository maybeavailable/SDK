# SRTP / SRTCP 加密传输层实现指南

本文档面向本 SDK 的 SRTP / SRTCP 媒体加密层开发，基于项目已集成的 **libsrtp 2.4.2**（`third_part/libsrtp`）、已完成的 [IceAgent](../ice/iceagent.h) 和 [DtlsTransport](../dtls/dtls_transport.h)，对标 **RFC 3711（SRTP）**、**RFC 5764（DTLS-SRTP）**、**RFC 7714（AEAD-GCM）** 和 **RFC 5761 / RFC 7983（RTP/RTCP/DTLS 同端口复用）** 给出完整实现设计。

---

## 1. 整体架构与模块拆分

参照 libwebrtc 的 `SrtpSession` + `DtlsSrtpTransport` 分层思路，将 SRTP 拆为职责清晰的两层，均运行在同一个 `TaskQueue`（`network_`）上无锁串行：

1. **`SrtpSession`**（`src/srtp/srtp_session.h/.cpp`）：**纯密码学封装，无网络依赖**。封装 `libsrtp2` 单向 `srtp_t` 会话（只负责出站加密或只负责入站解密），管理全局 `srtp_init()`、策略配置、原地加解密、密钥更新、反重放与统计计数。
2. **`SrtpTransport`**（`src/srtp/srtp_transport.h/.cpp`）：**传输编排与分流层**。组合 `IceAgent`、`DtlsTransport`（按 `rtcp_mux` 持有 1 套或 2 套）与双向 `SrtpSession`，统一承接 RFC 7983 / RFC 5761 分流，向上层媒体引擎提供极简的 `send_rtp` / `send_rtcp` / `on_rtp` / `on_rtcp` 接口（以及供后续 SCTP 使用的 DTLS 数据通道）。

```mermaid
flowchart TD
    Media["上层媒体引擎 (RTP / RTCP) & 未来 SCTP"]
    SrtpT["SrtpTransport<br/>统一分流 & 自动对接 DTLS 密钥"]
    Dtls1["DtlsTransport (comp=1)"]
    Dtls2["DtlsTransport (comp=2, 仅 rtcp_mux=false)"]
    SrtpRtp["SrtpSession (Send + Recv)<br/>RTP (+ rtcp_mux 时的 RTCP)"]
    SrtpRtcp["SrtpSession (Send + Recv)<br/>独立 RTCP (仅 rtcp_mux=false)"]
    Ice["IceAgent (多网卡 / TURN / 无缝重启)"]

    Media <-->|"send_rtp / send_rtcp / on_rtp / on_rtcp"| SrtpT
    SrtpT <-->|"20..63 (DTLS)"| Dtls1
    SrtpT <-->|"20..63 (comp=2 DTLS)"| Dtls2
    Dtls1 -->|"on_srtp_keys()"| SrtpRtp
    Dtls2 -->|"on_srtp_keys()"| SrtpRtcp
    SrtpT <-->|"protect / unprotect"| SrtpRtp
    SrtpT <-->|"protect_rtcp / unprotect_rtcp"| SrtpRtcp
    SrtpT <-->|"send_application_data / on_application_data"| Ice
```

---

## 2. `SrtpSession` 密码学封装设计（基于 `libsrtp 2.4.2`）

### 2.1 全局初始化与单向会话原则

- **线程安全全局初始化**：`libsrtp2` 要求在创建任何会话前调用一次 `srtp_init()`，使用 `std::call_once` 封装 `ensure_srtp_initialized()`。
- **收发分离（RFC 3711 / libsrtp 强制约定）**：
  - 出站会话：`policy.ssrc.type = ssrc_any_outbound`，绑定 `keys.send_key`，仅调用 `srtp_protect()` / `srtp_protect_rtcp()`；
  - 入站会话：`policy.ssrc.type = ssrc_any_inbound`，绑定 `keys.recv_key`，仅调用 `srtp_unprotect()` / `srtp_unprotect_rtcp()`。
  - **绝不能**把 `ssrc_any_inbound` 和 `ssrc_any_outbound` 混在同一个 `srtp_t` 会话中（避免 SSRC 碰撞导致密钥流复用）。

### 2.2 套件映射与 `srtp_policy_t` 关键参数

将 [DtlsTransport](../dtls/dtls_transport.h#L27-L32) 导出的 `SrtpCryptoSuite` 精确映射为 `libsrtp2` 的 `srtp_profile_t`：

| `SrtpCryptoSuite` | `libsrtp2` `srtp_profile_t` | RTP Auth Tag | RTCP Auth Tag | 主密钥 + 盐 |
| --- | --- | ---: | ---: | ---: |
| `AeadAes128Gcm` | `srtp_profile_aead_aes_128_gcm` | 16 B | 16 B | 16 + 12 = 28 B |
| `AeadAes256Gcm` | `srtp_profile_aead_aes_256_gcm` | 16 B | 16 B | 32 + 12 = 44 B |
| `Aes128CmSha1_80` | `srtp_profile_aes128_cm_sha1_80` | 10 B | 10 B | 16 + 14 = 30 B |
| `Aes128CmSha1_32` | `srtp_profile_aes128_cm_sha1_32` | **4 B** | **10 B** | 16 + 14 = 30 B |

> **关键细节（RFC 5764 §4.1.2）**：在 `Aes128CmSha1_32` 下，RTP 使用 4 字节认证 Tag，而 RTCP **仍必须使用 10 字节（80-bit）认证 Tag**。因此必须分别调用 `libsrtp2` 内置的：
> - `srtp_crypto_policy_set_from_profile_for_rtp(&policy.rtp, profile)`
> - `srtp_crypto_policy_set_from_profile_for_rtcp(&policy.rtcp, profile)`
> 而不是手工把同一个 `srtp_crypto_policy_t` 赋给 `rtp` 和 `rtcp`。

`srtp_policy_t` 必填配置：

```cpp
srtp_policy_t policy;
std::memset(&policy, 0, sizeof(policy));
srtp_crypto_policy_set_from_profile_for_rtp(&policy.rtp, profile);
srtp_crypto_policy_set_from_profile_for_rtcp(&policy.rtcp, profile);
policy.ssrc.type = is_outbound ? ssrc_any_outbound : ssrc_any_inbound;
policy.ssrc.value = 0;
policy.key = key_copy.data();   // 长度必须等于 master_key_len + master_salt_len
policy.window_size = 1024;      // WebRTC 推荐反重放窗口，容忍高码率视频乱序
policy.allow_repeat_tx = 1;     // 允许相同序号重传（兼容后续 NACK / RTX）
policy.enc_xtn_hdr = encrypted_ext_ids.empty() ? nullptr : encrypted_ext_ids.data();
policy.enc_xtn_hdr_count = static_cast<int>(encrypted_ext_ids.size());
policy.next = nullptr;
```

### 2.3 原地加解密与缓冲区安全边界

`libsrtp2` 采用**原地（in-place）加解密**，调用前后必须做好长度校验与容量预留：

| 操作 | 最小输入长度 | 尾部预留开销 | libsrtp2 调用 | 输出处理 |
| --- | ---: | ---: | --- | --- |
| **加密 RTP** | 12 B（固定 RTP 头） | `SRTP_MAX_TRAILER_LEN`（144 B） | `srtp_protect(session_, buf.data(), &len)` | 成功则 `buf.resize(len)` |
| **解密 RTP** | 12 B + tag | 无需额外预留 | `srtp_unprotect(session_, buf.data(), &len)` | 成功则 `buf.resize(len)` |
| **加密 RTCP** | 8 B（固定 RTCP 头） | `SRTP_MAX_TRAILER_LEN + 4`（含 4B SRTCP Index） | `srtp_protect_rtcp(session_, buf.data(), &len)` | 成功则 `buf.resize(len)` |
| **解密 RTCP** | 8 B + 4 B + tag | 无需额外预留 | `srtp_unprotect_rtcp(session_, buf.data(), &len)` | 成功则 `buf.resize(len)` |

> **安全擦除**：`srtp_create` / `srtp_update` 内部会自行拷贝密钥材料，调用完毕后立即用 `OPENSSL_cleanse` 擦除本地临时 `key_copy`；析构时调用 `srtp_dealloc(session_)` 释放资源。

### 2.4 `SrtpSession` 建议接口（`src/srtp/srtp_session.h`）

```cpp
class SrtpSession {
public:
    enum class Direction { Outbound, Inbound };

    struct Stats {
        uint64_t rtp_packets = 0;
        uint64_t rtcp_packets = 0;
        uint64_t auth_failures = 0;   // srtp_err_status_auth_fail（篡改/密钥错）
        uint64_t replay_failures = 0; // srtp_err_status_replay_fail / replay_old
        uint64_t other_errors = 0;
    };

    explicit SrtpSession(Direction direction);
    ~SrtpSession();

    // 初始化或无缝更新会话密钥（支持保留 ROC 计数器与 RFC 6904 头部扩展加密 ID）。
    bool set_key(SrtpCryptoSuite suite, const std::vector<uint8_t>& key,
                 const std::vector<int>& encrypted_header_ext_ids = {});
    bool update_key(SrtpCryptoSuite suite, const std::vector<uint8_t>& key,
                    const std::vector<int>& encrypted_header_ext_ids = {});

    bool protect_rtp(UdpPort::Buffer& packet);
    bool unprotect_rtp(UdpPort::Buffer& packet);
    bool protect_rtcp(UdpPort::Buffer& packet);
    bool unprotect_rtcp(UdpPort::Buffer& packet);

    bool active() const { return session_ != nullptr; }
    const Stats& stats() const { return stats_; }
    void reset();

private:
    bool configure(SrtpCryptoSuite suite, const std::vector<uint8_t>& key,
                   const std::vector<int>& encrypted_header_ext_ids, bool is_update);
    void record_error(int status);

    const Direction direction_;
    srtp_t session_ = nullptr;
    Stats stats_;
};
```

---

## 3. `SrtpTransport` 传输编排与分流设计

### 3.1 同时兼容 `rtcp_mux = true` 与独立 RTCP（`rtcp_mux = false`）

`SrtpTransport` 借用外部持有的 `IceAgent&`（以及一份本地 `DtlsCertificate`），自动根据 `ice.component_ids()` 判断单组件还是双组件模式：

- **`rtcp_mux = true`（仅 `component = 1`）**：
  - 创建 1 个 `DtlsTransport`（comp=1）+ 1 对 `SrtpSession`（`rtp_send_` / `rtp_recv_`）；
  - `send_rtp` 与 `send_rtcp` 共用 `rtp_send_`，均发往 `ice_.send_application_data(1, ...)`；
  - 收包时按 `DtlsTransport::is_rtcp_packet()` 分发到 `rtp_recv_->unprotect_rtcp` 或 `rtp_recv_->unprotect_rtp`。
- **`rtcp_mux = false`（`component = 1` RTP + `component = 2` 独立 RTCP）**：
  - 创建 2 个 `DtlsTransport`（comp=1 与 comp=2，共用同一份本地 `DtlsCertificate`）；
  - 创建 2 对独立的 `SrtpSession`（RTP 组由 comp=1 的 DTLS 密钥驱动，RTCP 组由 comp=2 的 DTLS 密钥驱动）；
  - `send_rtp` 走 `rtp_send_` → `ice_.send_application_data(1, ...)`；
  - `send_rtcp` 走 `rtcp_send_` → `ice_.send_application_data(2, ...)`；
  - 收包时按 `comp_id == 1` 走 `rtp_recv_->unprotect_rtp`，`comp_id == 2` 走 `rtcp_recv_->unprotect_rtcp`。

### 3.2 完整入站分流与密钥激活时序

```mermaid
sequenceDiagram
    participant Net as 对端 UDP
    participant Ice as IceAgent
    participant T as SrtpTransport
    participant Dtls as DtlsTransport
    participant Srtp as SrtpSession (Send/Recv)
    participant App as 媒体引擎 / SCTP

    Note over Ice,T: 1. ICE 首次进入 Connected -> 自动触发 dtls->start()
    Ice-->>T: on_connection_state_changed(Connected)
    T->>Dtls: start()

    Note over Net,Dtls: 2. 握手阶段：20..63 报文自动路由给 DtlsTransport
    Net->>Ice: DTLS 握手报文
    Ice->>T: on_application_data(comp, pkt)
    T->>Dtls: is_dtls_packet() == true -> handle_packet()
    Dtls-->>T: on_srtp_keys(keys)
    T->>Srtp: send.set_key(keys.send_key) / recv.set_key(keys.recv_key)
    T-->>App: on_writable_changed(true)

    Note over Net,App: 3. 媒体收发阶段：128..191 走 SRTP/SRTCP，20..63 走 DTLS 应用数据
    App->>T: send_rtp(plain_rtp)
    T->>Srtp: protect_rtp(buf)
    T->>Ice: send_application_data(1, cipher_srtp)

    Net->>Ice: SRTP / SRTCP 密文包
    Ice->>T: on_application_data(comp, pkt)
    T->>Srtp: unprotect_rtp / unprotect_rtcp
    Srtp-->>T: 校验认证 Tag + 反重放通过 -> 明文 RTP / RTCP
    T-->>App: on_rtp(plain) / on_rtcp(plain)
```

### 3.3 边界与异常处理策略

1. **握手完成前收到 SRTP 包**：若 `recv_session` 尚未 `active()`，直接安静丢弃并计数（绝不缓存积压音视频帧导致延迟）。
2. **认证失败 / 重放攻击**：`srtp_unprotect` / `srtp_unprotect_rtcp` 返回非 `srtp_err_status_ok` 时立即丢弃该包，累加 `auth_failures` / `replay_failures`，不向上层交付任何损坏数据。
3. **多网卡热切 & 无缝 ICE Restart**：
   - 底层路径切换或不断流重启期间，**绝不重置 `SrtpSession`**，保持现有加密密钥、ROC（Rollover Counter）和反重放窗口连续，确保音视频切换零断流、零花屏。
   - 仅当 `DtlsTransport` 显式重新导出新密钥时，调用 `update_key()` 平滑更新。
4. **DTLS 应用数据透传（预留 SCTP DataChannel）**：
   - 提供 `send_dtls_data(Buffer)`（转发给 `comp=1` 的 `DtlsTransport::send_application_data`）和 `set_on_dtls_data(cb)`，使未来集成 `lksctp` 时无需再改底层接线。

### 3.4 `SrtpTransport` 建议对外接口（`src/srtp/srtp_transport.h`）

```cpp
class SrtpTransport {
public:
    using PacketCallback = std::function<void(UdpPort::Buffer)>;
    using WritableCallback = std::function<void(bool writable)>;
    using DtlsStateCallback = std::function<void(uint8_t component_id, DtlsTransportState)>;

    SrtpTransport(IceAgent& ice, std::shared_ptr<DtlsCertificate> local_certificate,
                  DtlsTransport::Config dtls_config = {});
    ~SrtpTransport();

    // 配置所有组件的 DTLS 角色与对端证书指纹（可在 ICE 建连前或后调用）
    bool set_dtls_role(DtlsRole role);
    bool set_remote_fingerprint(const DtlsFingerprint& fingerprint);
    bool set_remote_fingerprint(std::string_view algorithm, std::string_view hex);

    // 启动 DTLS 握手（也会在绑定 IceAgent 状态回调时随 ICE Connected 自动启动）
    bool start_dtls();

    // 供媒体层收发已加密保护的 RTP / RTCP
    bool send_rtp(UdpPort::Buffer rtp_packet, UdpPort::SendCallback on_send = {});
    bool send_rtcp(UdpPort::Buffer rtcp_packet, UdpPort::SendCallback on_send = {});

    // 供未来 SCTP DataChannel 走 DTLS 通道收发
    bool send_dtls_data(const UdpPort::Buffer& data);

    // 可写状态（rtcp_mux=true 时 comp=1 SRTP 就绪即可写；false 时 RTP 与 RTCP 均就绪才完全可写）
    bool is_rtp_writable() const;
    bool is_rtcp_writable() const;
    bool is_writable() const;

    void set_on_rtp(PacketCallback cb);
    void set_on_rtcp(PacketCallback cb);
    void set_on_dtls_data(PacketCallback cb);
    void set_on_writable_changed(WritableCallback cb);
    void set_on_dtls_state_changed(DtlsStateCallback cb);

    void close();

private:
    // 管理 comp=1（及可选 comp=2）的 DtlsTransport + Outbound/Inbound SrtpSession
};
```

> **重要交互注意**：`SrtpTransport` 会接管 `IceAgent::set_on_application_data(...)` 来做 RFC 7983 分流，但**不要覆盖上层可能注册的 `IceAgent::set_on_connection_state_changed(...)`**——建议让上层在 `IceConnectionState::Connected` 时调用 `srtp_transport.start_dtls()`，或给 `SrtpTransport` 提供 `on_ice_state_changed(IceConnectionState)` 转发入口，避免双回调互覆！

---

## 4. 分步实施路线与测试验收清单

| 里程碑 | 交付文件 | 核心测试场景（`tests/srtp_test.cpp`） |
| --- | --- | --- |
| **M1：`SrtpSession` 密码学单测** | `src/srtp/srtp_session.h/.cpp` | 1) 验证 4 种套件（`AeadAes128Gcm`、`AeadAes256Gcm`、`Aes128CmSha1_80`、`Aes128CmSha1_32`）RTP 与 RTCP 加解密往返一致，且密文 ≠ 明文、长度符合各自 Tag 开销（重点验证 `SHA1_32` 下 RTP=+4B、RTCP=+14B）<br>2) 篡改密文或认证 Tag 1 字节 → 解密失败且 `auth_failures == 1`<br>3) 重放同一份密文包 → 首次成功、第二次拦截且 `replay_failures == 1`<br>4) 非法短包（RTP < 12B / RTCP < 8B）安全返回 `false`；`update_key()` 后无缝切新密钥 |
| **M2：`SrtpTransport` 全链路单组件（`rtcp_mux = true`）** | `src/srtp/srtp_transport.h/.cpp` | 双 `IceAgent` + 双 `SrtpTransport` 自动完成 ICE 建连 → DTLS 握手 → 自动激活 SRTP → 双向收发真实格式 RTP（12B 头 + 载荷）与 RTCP（SR/RR 8B+）并精确分流回调，同时共存 DTLS 应用数据 |
| **M3：独立 RTCP（`rtcp_mux = false`）与多网卡热切 / 无缝重启** | `tests/srtp_test.cpp` | 1) `rtcp_mux = false` 下 RTP（comp=1）与 RTCP（comp=2）分别握手并独立加密互通<br>2) 挂接 TURN 中继 + 多网卡热切 + 无缝 ICE Restart，验证切换期间 SRTP/SRTCP 连续发包不断流、不丢 ROC、不报 `auth_failures` |
