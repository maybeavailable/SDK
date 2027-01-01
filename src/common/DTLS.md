# DTLS 与 DTLS-SRTP 密钥导出实现指南

本文档面向本 SDK 的 DTLS 传输层开发，基于项目已集成的 **OpenSSL 3.0.2**（`third_part/openssl`）、已完成的 [IceAgent](../ice/iceagent.h) 以及即将对接的 **libsrtp 2.4.2**（`third_part/libsrtp`）和 **lksctp**（`third_part/sctp`），对标 **RFC 8842（DTLS 与 ICE 交互）**、**RFC 5764（DTLS-SRTP）**、**RFC 7714（AEAD-GCM）** 和 **RFC 7983（同端口分流）** 给出可直接落地的实现方案。

---

## 1. DTLS 在本 SDK 中的定位与架构

### 1.1 WebRTC 中 DTLS 的两项职责

1. **DTLS-SRTP（音视频媒体）**：完成双向身份认证并导出双向 SRTP/SRTCP 主密钥与盐，随后交给 `libsrtp2` 加密音视频流。**音视频 RTP/RTCP 包本身不走 DTLS 加密。**
2. **SCTP over DTLS（DataChannel，后续扩展）**：在 DTLS 握手完成后，通过 `SSL_write` / `SSL_read` 在同一 DTLS 通道上安全承载 SCTP 数据报。

### 1.2 为什么必须使用自定义内存 BIO（而不是 OpenSSL UDP Socket）

本 SDK 底层是支持 **多网卡热切、TURN `ChannelData` 转发、同端口多协议复用** 的 [IceAgent](../ice/iceagent.h)，OpenSSL 绝不能直接操作操作系统 socket。应采用与 libwebrtc 一致的 **自定义 BIO 驱动模型**，且与 `IceAgent` 共用同一个 `TaskQueue`（`network_`）无锁串行：

```mermaid
flowchart TD
    Ice["IceAgent (comp=1 RTP / comp=2 可选 RTCP)<br/>send_application_data() / on_application_data()"]
    Demux["RFC 7983 首字节分流<br/>20..63 -> DTLS | 128..191 -> SRTP/SRTCP"]
    Dtls["DtlsTransport (OpenSSL 3.0 SSL + 自定义 BIO + 重传定时器)"]
    Cert["DtlsCertificate (ECDSA P-256 自签名证书 + SHA-256 指纹)"]
    Srtp["SrtpTransport (libsrtp2 媒体加解密)"]
    Sctp["SctpTransport (未来 DataChannel)"]

    Ice -->|"on_application_data(comp, pkt)"| Demux
    Demux -->|"20..63 (DTLS)"| Dtls
    Demux -->|"128..191 (SRTP/SRTCP)"| Srtp
    Dtls -->|"自定义 BIO write -> 保留单包边界"| Ice
    Dtls -->|"使用本地证书并校验对端指纹"| Cert
    Dtls -->|"握手成功后导出双向密钥/盐"| Srtp
    Dtls <-->|"SSL_read / SSL_write"| Sctp
    Srtp -->|"加密后的 SRTP/SRTCP"| Ice
```

### 1.3 与多组件（`rtcp_mux`）的关系

- **`rtcp_mux = true`（推荐默认）**：仅 `component = 1` 创建一个 `DtlsTransport`，导出的一组密钥同时用于 RTP 和 RTCP。
- **`rtcp_mux = false`（独立 RTCP 兼容）**：`component = 1`（RTP）和 `component = 2`（RTCP）各自拥有一个独立的 `DtlsTransport`，**复用同一份本地 `DtlsCertificate`**，分别完成 DTLS 握手并导出各自组件的密钥。

---

## 2. 证书生成与指纹（`DtlsCertificate`）

WebRTC（RFC 8827）要求端到端使用自签名 X.509 证书，不依赖公网 CA 体系；推荐使用 **ECDSA P-256（prime256v1）**，证书体积小（~400 字节），握手报文不易触发分片。

### 2.1 OpenSSL 3.0.2 生成要点（避免使用已废弃的 `EC_KEY_*`）

1. **生成密钥对**：使用 OpenSSL 3.0 推荐 API `EVP_EC_gen("P-256")`（返回 `EVP_PKEY*`）。
2. **签发自签名 X.509 v3 证书**：
   - `X509_new()`，设置版本为 v3（`X509_set_version(cert, 2)`）；
   - 用 `RAND_bytes` 生成 64 位正随机序列号（`ASN1_INTEGER_set_uint64`）；
   - 有效期设为 **`[now - 1 day, now + 30 days]`**（向前留 1 天容差，避免对端设备时钟偏慢误判未生效）；
   - 设置简短 Subject / Issuer（如 `CN=WebRTC`），绑定公钥 `X509_set_pubkey`，用 `X509_sign(cert, pkey, EVP_sha256())` 自签名。
3. **计算 SHA-256 指纹**：
   - 调用 `X509_digest(cert, EVP_sha256(), digest, &len)` 得到 32 字节摘要；
   - 格式化为标准 SDP 指纹字符串（大写十六进制冒号分隔）：`AA:BB:CC:...:FF`（配合算法名 `sha-256` 即 `a=fingerprint:sha-256 AA:BB:...`）。

### 2.2 建议接口（`src/dtls/dtls_certificate.h`）

```cpp
struct DtlsFingerprint {
    std::string algorithm;          // 小写，如 "sha-256"
    std::vector<uint8_t> digest;    // 原始二进制摘要（sha-256 为 32 字节）

    std::string to_hex_string() const; // "AA:BB:..."
    static std::optional<DtlsFingerprint> parse(std::string_view algorithm, std::string_view hex);
};

class DtlsCertificate {
public:
    // 生成一份 ECDSA P-256 自签名证书，默认有效期 30 天。
    static std::shared_ptr<DtlsCertificate> generate(int lifetime_days = 30);

    X509* x509() const;
    EVP_PKEY* pkey() const;
    const DtlsFingerprint& fingerprint() const; // SHA-256

private:
    // 内部用 unique_ptr + 自定义 deleter 管理 X509* 和 EVP_PKEY*
};
```

> 本地证书可以在整个会话内跨组件、跨 ICE Restart 长期复用，无需在重连时重新生成。

---

## 3. DTLS 角色协商与状态机（RFC 8842）

### 3.1 角色协商（独立于 ICE 角色！）

DTLS 谁先发 `ClientHello` **不由 `IceRole` 决定**，而是由 SDP 信令中的 `a=setup` 决定：

| 信令 `a=setup` | 本端 `DtlsRole` | OpenSSL 状态设置 | 行为 |
| --- | --- | --- | --- |
| `active` | `DtlsRole::Client` | `SSL_set_connect_state(ssl)` | 主动发送 `ClientHello` |
| `passive` | `DtlsRole::Server` | `SSL_set_accept_state(ssl)` | 等待对端 `ClientHello` |
| `actpass`（Offer 初始值） | 待定 | 尚未启动 | 收到 Answer 后根据对方 `active`/`passive` 取反确定 |

### 3.2 `DtlsTransportState` 状态机

```mermaid
stateDiagram-v2
    [*] --> New
    New --> Connecting: 角色已确定且 ICE 可写（或收到对端 ClientHello）
    Connecting --> Connected: 握手完成 && 对端证书指纹校验通过 && SRTP 密钥导出成功
    Connecting --> Failed: 握手报错 / 超时 / 对端无证书 / 指纹不匹配
    New --> Closed: close()
    Connecting --> Closed: close()
    Connected --> Closed: close() 或收到对端 close_notify Alert
    Failed --> Closed: close()
```

### 3.3 实战关键：先到 `ClientHello` 缓存（Early Packet Buffering）

在实际建连中非常常见的一个竞态：
- A（DTLS Client）的 ICE 先变为 `Connected`，立刻发出 `ClientHello`；
- B（DTLS Server）侧虽然已经收到了这个 UDP 包，但本地的 `set_role(Server)` 或 `IceConnectionState::Connected` 回调晚了几个毫秒。

如果 B 直接丢弃这个先到的 `ClientHello`，A 要等 **1 秒** 才会触发 DTLS 重传。
**标准解法（libwebrtc 标配）**：
- 在 `DtlsTransport` 尚未进入 `Connecting` 前收到 `20..63` 的 DTLS 包，暂存到 `cached_packets_`（最多缓存最近 4 个包，防内存滥用）；
- 一旦本地角色就绪且进入 `Connecting`，立即把 `cached_packets_` 依次喂入输入队列驱动握手，实现零延迟首轮握手。

---

## 4. OpenSSL 3.0 自定义 BIO、MTU 与重传定时器

### 4.1 为什么不能直接把 `BIO_s_mem()` 当 `wbio` 用（重要避坑）

OpenSSL 一次 `SSL_do_handshake()` 调用可能连续产出**多条独立的 DTLS 记录/UDP 数据报**（例如 Server 端一次 flight 会发出 `ServerHello`、`Certificate`、`ServerKeyExchange`、`CertificateRequest`、`ServerHelloDone`）。

- 如果用标准 `BIO_s_mem()` 做写 BIO，OpenSSL 多次写入的字节会被粘成一个连续字节流，无法拆回单个 UDP 数据报；
- **正确做法：使用自定义回调 `BIO_METHOD`（dgram 风格）**：
  - **`bwrite`**：OpenSSL 每写出一帧 DTLS 数据报就触发一次 `bwrite(bio, data, len)`，我们直接把它原样拷贝成 `UdpPort::Buffer` 调用 `send_packet_(std::move(buf))`（即 `IceAgent::send_application_data(component_id, ...)`），**天然 100% 保留每个 UDP 数据报边界**！
  - **`bread`**：从 `DtlsTransport` 内部的单包接收队列 `incoming_packets_`（`std::deque<UdpPort::Buffer>`）队首弹出一个完整数据报返回给 OpenSSL；队列空时设置 `BIO_set_retry_read(bio)` 并返回 `-1`。
  - **`ctrl`**：处理 `BIO_CTRL_FLUSH`（返回 `1`）、`BIO_CTRL_DGRAM_GET_MTU` / `BIO_CTRL_DGRAM_QUERY_MTU`（返回 `1200`）和 `BIO_CTRL_DGRAM_GET_FALLBACK_MTU`（返回 `1200`）。

### 4.2 `SSL_CTX` 与 `SSL` 关键配置（OpenSSL 3.0.2）

```cpp
SSL_CTX* ctx = SSL_CTX_new(DTLS_method());
// 1. 强制最低 DTLS 1.2（符合 RFC 8827）
SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION);
// 2. 加载本地 ECDSA P-256 证书和私钥
SSL_CTX_use_certificate(ctx, cert->x509());
SSL_CTX_use_PrivateKey(ctx, cert->pkey());
// 3. 要求对端必须提供证书，但跳过 CA 链校验（由我们校验 SHA-256 指纹）
SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                   [](int /*preverify_ok*/, X509_STORE_CTX*) { return 1; });
SSL_CTX_set_verify_depth(ctx, 4);
// 4. 协商 DTLS-SRTP 套件：优先 AEAD AES-128-GCM，兼容 AES-256-GCM 与 AES-CM-SHA1
SSL_CTX_set_tlsext_use_srtp(
    ctx, "SRTP_AEAD_AES_128_GCM:SRTP_AEAD_AES_256_GCM:SRTP_AES128_CM_SHA1_80:SRTP_AES128_CM_SHA1_32");
// 5. 启用现代加密套件并关闭不安全/压缩特性
SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_QUERY_MTU);
SSL_CTX_set_cipher_list(
    ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:"
         "ECDHE-ECDSA-CHACHA20-POLY1305:DEFAULT:!aNULL:!eNULL:!MD5:!3DES:!RC4:!PSK");

SSL* ssl = SSL_new(ctx);
// 6. 显式设置链路 MTU = 1200，保证即便经 TURN 封装也不会触发 IP 分片
DTLS_set_link_mtu(ssl, 1200);
SSL_set_mtu(ssl, 1200);
```

### 4.3 驱动 DTLS 重传定时器（UDP 丢包恢复必需）

在自定义 BIO 模式下，OpenSSL 不会自动启动后台计时器，必须由 `TaskQueue` 驱动：

1. 每次调用 `SSL_do_handshake(ssl)` 后，如果返回未完成且 `SSL_get_error == SSL_ERROR_WANT_READ`，立即调用 `schedule_dtls_timeout()`；
2. 在 `schedule_dtls_timeout()` 中调用 `timeval tv{}; if (DTLSv1_get_timeout(ssl, &tv) == 1)`：
   - 计算延迟 `delay = TimeDelta::Seconds(tv.tv_sec) + TimeDelta::Micros(tv.tv_usec)`；
   - 通过 `TaskQueue::post_delayed_task` 安排回调（用递增的 `timeout_token_` 取消/覆盖旧的挂起定时器，避免重复触发）；
3. 定时到期回调执行：
   - 调用 `int ret = DTLSv1_handle_timeout(ssl);`
   - `ret > 0`：OpenSSL 已通过 `bwrite` 重传了上一个握手 flight，继续调用 `schedule_dtls_timeout()` 安排下一轮退避；
   - `ret < 0`：重传次数耗尽或内部错误 → 握手失败，进入 `Failed`；
4. 握手成功后立即取消挂起定时器。

> **额外保护**：给整次 DTLS 握手加一个总超时上限（如 15~30 秒），防止极端丢包下无限卡在 `Connecting`。

---

## 5. 对端证书指纹校验（防中间人攻击）

OpenSSL 的 `SSL_do_handshake(ssl)` 返回 `1` 仅表示 TLS 协议层握手完毕，**绝不能此时就信任对端**，必须完成指纹核对：

1. 调用 `X509* peer_cert = SSL_get1_peer_certificate(ssl);`（OpenSSL 3.0 推荐接口，用完需 `X509_free`）；如果为空 → 立即 `fail()`。
2. 检查信令提供的 `remote_fingerprint_`：
   - 只接受安全哈希算法：`sha-256`、`sha-384`、`sha-512`（拒绝 `md5` / `sha-1`）；
   - 如果握手完成时 `remote_fingerprint_` 尚未通过信令设置，暂保持 `Connecting`（标记 `handshake_done_ = true`），待 `set_remote_fingerprint()` 被调用时立刻触发校验！
3. 计算对端证书摘要 `X509_digest(peer_cert, evp_md, actual, &actual_len)`；
4. 使用常量时间比较 `CRYPTO_memcmp(actual, expected.data(), actual_len) == 0`：
   - **不一致**：调用 `SSL_shutdown(ssl)` 发送 Alert，清理状态进入 **`Failed`**，**禁止导出 SRTP 密钥，禁止通知 `Connected`**；
   - **一致**：进入第 6 节导出 SRTP 密钥，导出成功后通知上层并进入 **`Connected`**！

---

## 6. DTLS-SRTP 密钥导出（RFC 5764 §4.2，对接 `libsrtp2`）

### 6.1 Profile 与密钥长度对照表

通过 `SRTP_PROTECTION_PROFILE* profile = SSL_get_selected_srtp_profile(ssl);` 获取协商结果：

| OpenSSL Profile ID | 对应 `libsrtp2` 策略 | Key 长度 | Salt 长度 | 单方向总长 | 导出总长 (`2×`) |
| --- | --- | ---: | ---: | ---: | ---: |
| `SRTP_AEAD_AES_128_GCM` | `srtp_crypto_policy_set_aes_gcm_128_16_auth` | 16 B | 12 B | 28 B | **56 B** |
| `SRTP_AEAD_AES_256_GCM` | `srtp_crypto_policy_set_aes_gcm_256_16_auth` | 32 B | 12 B | 44 B | **88 B** |
| `SRTP_AES128_CM_SHA1_80` | `srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80` | 16 B | 14 B | 30 B | **60 B** |
| `SRTP_AES128_CM_SHA1_32` | `srtp_crypto_policy_set_aes_cm_128_hmac_sha1_32` | 16 B | 14 B | 30 B | **60 B** |

### 6.2 导出与方向切片（最容易写反的地方！）

调用 OpenSSL 导出原始密钥材料（label 固定为 `"EXTRACTOR-dtls_srtp"`，长度 19，无 context）：

```cpp
constexpr char kSrtpLabel[] = "EXTRACTOR-dtls_srtp";
std::vector<uint8_t> material(2 * (key_len + salt_len));
if (SSL_export_keying_material(ssl, material.data(), material.size(),
                               kSrtpLabel, sizeof(kSrtpLabel) - 1,
                               nullptr, 0, 0) != 1) {
    // 导出失败
}
```

OpenSSL 导出的原始字节排布是 **先两边 Key、再两边 Salt**，而 `libsrtp2` 每个方向需要 **`Key || Salt` 紧邻拼接**：

```text
OpenSSL 导出 material:
+----------------+----------------+-----------------+-----------------+
|   client_key   |   server_key   |   client_salt   |   server_salt   |
|    (key_len)   |    (key_len)   |    (salt_len)   |    (salt_len)   |
+----------------+----------------+-----------------+-----------------+

拼接为 libsrtp2 所需的双向主密钥（key || salt）:
  client_write = client_key || client_salt
  server_write = server_key || server_salt

按本端 DTLS 角色分配方向:
  本端是 Client -> send_key = client_write,  recv_key = server_write
  本端是 Server -> send_key = server_write,  recv_key = client_write
```

> **安全细节**：切片完成后立即调用 `OPENSSL_cleanse(material.data(), material.size())` 擦除栈/堆上的临时密钥材料，并且永远不要在日志中打印密钥字节。

---

## 7. 与 `IceAgent` 及后续 `SrtpTransport` 的集成细节

### 7.1 同端口协议分流（RFC 7983 & RFC 5761）

在 `IceAgent::set_on_application_data([&](uint8_t comp_id, UdpPort::Packet pkt) { ... })` 中，STUN 和 TURN `ChannelData` 已经被 `IcePort` 消费完毕，剩余包只需看首字节 `b0 = pkt.data[0]`：

```cpp
bool is_dtls_packet(const uint8_t* data, std::size_t size) {
    // RFC 7983 §7 + DTLS 1.2 记录头至少 13 字节
    return data && size >= 13 && data[0] >= 20 && data[0] <= 63;
}

bool is_rtp_or_rtcp_packet(const uint8_t* data, std::size_t size) {
    return data && size >= 12 && data[0] >= 128 && data[0] <= 191;
}

bool is_rtcp_packet(const uint8_t* data, std::size_t size) {
    // RFC 5761：rtcp-mux 场景下按第 2 字节（含 marker 位）判断是否为 RTCP
    return is_rtp_or_rtcp_packet(data, size) && data[1] >= 192 && data[1] <= 223;
}
```

### 7.2 与 ICE 路径切换 / 无缝 ICE Restart 的配合

- **多网卡热切、中继热切直连、无缝 ICE Restart**：
  - `DtlsTransport` 只绑定了 `send_packet` 回调（指向 `IceAgent::send_application_data(comp_id, ...)`），完全不感知底层 IP/端口/TURN 变化；
  - 只要对端证书指纹没变，**DTLS 连接和已导出的 SRTP 密钥全程保持有效，绝不需要重新握手！**
- **何时触发握手**：
  - 当 `IceAgent` 的对应组件首次进入 `Connected`（且本端已确定 `DtlsRole`）时，调用 `dtls.start_handshake()`；
  - 若作为 `Server` 在进入 `Connected` 前已经收到 `ClientHello`，按第 3.3 节缓存并在就绪后立即处理；
  - 若握手期间 ICE 临时断链（`Disconnected`）后恢复，DTLS 重传定时器会自动继续完成握手。

### 7.3 DTLS 应用数据收发（为后续 SCTP DataChannel 预留）

- **发送**：`bool send_application_data(UdpPort::Buffer data)` → 仅在 `state_ == Connected` 时调用 `SSL_write(ssl_, data.data(), data.size())`，密文通过自定义 `wbio` 自动发给 `IceAgent`。
- **接收**：握手完成后，每次有 DTLS 包喂入 `handle_packet()`，循环调用 `SSL_read(ssl_, buf, sizeof(buf))` 读取明文，通过 `on_application_data_(std::move(plain))` 回调给上层（如未来 SCTP）。若收到 `SSL_RECEIVED_SHUTDOWN`（对端发送 `close_notify`），状态切为 `Closed`。

---

## 8. 推荐的代码拆分与分步实施路线

建议在 `src/dtls/` 下新增两个独立、职责清晰的模块：

| 文件（建议） | 职责 |
| --- | --- |
| `src/dtls/dtls_certificate.h/.cpp` | ECDSA P-256 自签名证书生成、`DtlsFingerprint` 摘要计算、SDP 十六进制格式化与解析 |
| `src/dtls/dtls_transport.h/.cpp` | `DtlsRole`、`DtlsTransportState`、`SrtpCryptoSuite`、`SrtpKeyingMaterial`、OpenSSL 3.0 自定义回调 BIO、握手状态机、重传定时器、Early Packet 缓存、证书指纹校验、SRTP 密钥导出、DTLS 应用数据收发 |
| `tests/dtls_test.cpp` | 覆盖全部单元测试与挂接真实 `IceAgent`（直连 & TURN 中继）的端到端集成测试 |

### 分步里程碑与测试验收清单

| 里程碑 | 目标 | 核心测试场景 |
| --- | --- | --- |
| **M1：证书与指纹** | 实现 `DtlsCertificate` | 生成 ECDSA P-256 证书，验证 X509 签名有效、SHA-256 指纹为 32B、`to_hex_string` ↔ `parse` 往返一致、拒绝非法十六进制与弱算法 |
| **M2：自定义 BIO 握手与密钥导出** | 实现 `DtlsTransport` 核心状态机与重传 | 1) 内存直连双端（Client + Server）完成 DTLS 1.2 握手，验证协商出 `SRTP_AEAD_AES_128_GCM`<br>2) 交叉核对密钥：`client.send_key == server.recv_key` 且 `client.recv_key == server.send_key` 且两者互不相等<br>3) 握手后通过 `send_application_data` / `on_application_data` 双向收发加密明文 |
| **M3：安全与异常边界** | 指纹校验、丢包重传、Early Packet、关闭 | 1) 故意篡改对端指纹 1 字节 → 双方进入 `Failed`，绝不导出密钥、绝不进入 `Connected`<br>2) 延迟设置 `remote_fingerprint` → 握手后挂起等待，补全正确指纹后才进入 `Connected`<br>3) Client 先发 `ClientHello` 时 Server 尚未启动 → Early Packet 缓存生效，Server 启动后立刻完成握手<br>4) 随机丢弃握手首包 → `DTLSv1_handle_timeout` 定时重传并最终握手成功<br>5) 一端 `close()` 发 `close_notify` → 对端干净切至 `Closed` |
| **M4：与 `IceAgent` 端到端联调** | 接入 RFC 7983 分流，联调双 `IceAgent` | 1) 双 `IceAgent`（直连 & 经 TURN `ChannelData`）自动完成 ICE 建连 + DTLS 握手 + 导出 SRTP 密钥 + 双向 DTLS 加密数据互传<br>2) 独立 RTCP（`rtcp_mux = false`）双组件分别完成各自 DTLS 握手<br>3) 握手完成后触发多网卡热切 / 无缝 ICE Restart，验证 DTLS 不断链、无需重握手且加密数据持续互通 |
