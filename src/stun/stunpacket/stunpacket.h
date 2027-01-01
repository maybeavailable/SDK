#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <boost/asio/ip/udp.hpp>

// RFC 8489 §5、RFC 8656。STUN/ICE/TURN 完整消息类型值，按主机字节序表示。
enum class StunMessageType : std::uint16_t {
    Invalid                         = 0xffff, // 未解析的本地状态，不能编码为 STUN 消息
    BindingRequest                  = 0x0001, // 请求公网映射地址或检查连通性
    BindingIndication               = 0x0011, // 单向指示，无需响应
    BindingSuccessResponse          = 0x0101, // Binding 成功
    BindingErrorResponse            = 0x0111, // Binding 失败
    AllocateRequest                 = 0x0003, // 请求 TURN 中继地址
    AllocateSuccessResponse         = 0x0103, // TURN 分配成功
    AllocateErrorResponse           = 0x0113, // TURN 分配失败
    RefreshRequest                  = 0x0004, // 续期或释放 TURN 分配
    RefreshSuccessResponse          = 0x0104, // TURN 续期或释放成功
    RefreshErrorResponse            = 0x0114, // TURN 续期或释放失败
    CreatePermissionRequest         = 0x0008, // 请求 TURN 对端权限
    CreatePermissionSuccessResponse = 0x0108, // TURN 权限创建成功
    CreatePermissionErrorResponse   = 0x0118, // TURN 权限创建失败
    ChannelBindRequest              = 0x0009, // 请求绑定 TURN 通道
    ChannelBindSuccessResponse      = 0x0109, // TURN 通道绑定成功
    ChannelBindErrorResponse        = 0x0119, // TURN 通道绑定失败
    SendIndication                  = 0x0016, // 向对端发送 TURN 中继数据
    DataIndication                  = 0x0017  // 从对端接收 TURN 中继数据
};

// IANA STUN Error Codes，包含 ICE 和 TURN 扩展。
// ERROR-CODE 属性解码后的值为 Class * 100 + Number，成功响应不携带错误码。
enum class StunErrorCode : std::uint16_t {
    TryAlternate                 = 300, // 尝试备用服务器
    BadRequest                   = 400, // 请求格式错误
    Unauthenticated              = 401, // 未通过认证
    Forbidden                    = 403, // 服务器策略禁止
    MobilityForbidden            = 405, // 不允许迁移 TURN 分配
    UnknownAttribute             = 420, // 存在无法识别的必选属性
    AllocationMismatch           = 437, // TURN 分配不匹配
    StaleNonce                   = 438, // Nonce 已失效
    AddressFamilyNotSupported    = 440, // 不支持请求的地址族
    WrongCredentials             = 441, // 凭据与已有分配不符
    UnsupportedTransportProtocol = 442, // 不支持请求的传输协议
    PeerAddressFamilyMismatch    = 443, // 对端地址族与分配不匹配
    ConnectionAlreadyExists      = 446, // 连接已存在
    ConnectionTimeoutOrFailure   = 447, // TURN 服务器连接对端超时或失败
    AllocationQuotaReached       = 486, // 已达到分配配额
    RoleConflict                 = 487, // ICE 控制角色冲突
    ServerError                  = 500, // 服务器内部错误
    InsufficientCapacity         = 508  // 服务器资源不足
};

// RFC 8489、RFC 8656、RFC 8445。STUN/ICE/TURN 常用属性类型，按主机字节序表示。
enum class AttributeType : std::uint16_t { // STUN 属性类型
    MappedAddress          = 0x0001, // 映射地址
    Username               = 0x0006, // 用户名，用于身份认证
    MessageIntegrity       = 0x0008, // 消息完整性认证
    ErrorCode              = 0x0009, // 错误码
    UnknownAttributes      = 0x000A, // 对端无法识别的必选属性
    ChannelNumber          = 0x000C, // TURN 通道编号
    Lifetime               = 0x000D, // TURN 分配生命周期
    XorPeerAddress         = 0x0012, // TURN 对端地址
    Data                   = 0x0013, // TURN 承载的数据
    Realm                  = 0x0014, // 认证域
    Nonce                  = 0x0015, // 认证随机值
    XorRelayedAddress      = 0x0016, // TURN 中继地址
    RequestedTransport     = 0x0019, // 请求的传输协议
    DontFragment           = 0x001A, // TURN 禁止分片标志
    MessageIntegritySha256 = 0x001C, // 使用 SHA-256 校验消息完整性
    PasswordAlgorithm      = 0x001D, // 客户端选定的口令算法
    Userhash               = 0x001E, // 匿名用户名
    XorMappedAddress       = 0x0020, // 异或编码的映射地址
    Priority               = 0x0024, // ICE 候选优先级参数
    UseCandidate           = 0x0025, // 提名候选对
    PasswordAlgorithms     = 0x8002, // 服务端支持的口令算法
    AlternateDomain        = 0x8003, // 备用服务器域名
    Icmp                   = 0x8004, // TURN ICMP 错误信息
    Software               = 0x8022, // 软件信息
    AlternateServer        = 0x8023, // 备用服务器地址
    Fingerprint            = 0x8028, // 报文指纹
    IceControlled          = 0x8029, // ICE 被控角色
    IceControlling         = 0x802A  // ICE 控制角色
};

struct Attributes {
    AttributeType type;
    uint16_t length = 0; // 属性值长度，不含属性头和填充
    std::vector<uint8_t> value;
    int padding = 0; // 补齐到四字节边界的字节数
};

struct StunPacket {
    static constexpr uint32_t kMagicCookie = 0x2112A442;
    static constexpr uint16_t kMinChannelNumber = 0x4000;
    static constexpr uint16_t kMaxChannelNumber = 0x4fff;

    struct ErrorCodeValue {
        StunErrorCode code = StunErrorCode::ServerError;
        std::string reason;
    };

    // 接收时直接从报文读取事务 ID，无需预先生成。
    StunPacket() = default;
    StunPacket(StunMessageType type, const std::vector<Attributes>& attrs);

    // 轻量识别一条 UDP 载荷是否具备合法 STUN 固定头，供同端口分流使用。
    static bool is_stun(const uint8_t* data, std::size_t size);

    void GenerateTransactionId();
    const uint8_t* GetTransactionId() const { return transaction_id; }
    StunMessageType GetType() const { return type; }
    uint32_t GetMagicCookie() const { return magic_cookie; }
    const std::vector<Attributes>& GetAttributes() const { return attributes; }

    bool is_request() const;
    bool is_indication() const;
    bool is_success_response() const;
    bool is_error_response() const;
    uint16_t method() const;
    static StunMessageType success_response_type(StunMessageType request);
    static StunMessageType error_response_type(StunMessageType request);

    const Attributes* find_attribute(AttributeType type) const;
    std::vector<const Attributes*> find_attributes(AttributeType type) const;

    // 仅支持 IPv4 地址属性编解码（XOR-MAPPED / XOR-PEER / XOR-RELAYED 及 MAPPED / ALTERNATE-SERVER）。
    bool decode_xor_address(const Attributes& attr, boost::asio::ip::udp::endpoint& address) const;
    static std::optional<Attributes> encode_xor_address(AttributeType type,
                                                        const boost::asio::ip::udp::endpoint& address);
    static bool decode_address(const Attributes& attr, boost::asio::ip::udp::endpoint& address);
    static std::optional<Attributes> encode_address(AttributeType type,
                                                    const boost::asio::ip::udp::endpoint& address);

    // ERROR-CODE / UNKNOWN-ATTRIBUTES / 整数 / 通道号 / 字符串属性编解码。
    static std::optional<ErrorCodeValue> decode_error_code(const Attributes& attr);
    static Attributes encode_error_code(StunErrorCode code, std::string_view reason = {});
    static std::optional<std::vector<AttributeType>> decode_unknown_attributes(const Attributes& attr);
    static Attributes encode_unknown_attributes(const std::vector<AttributeType>& types);
    static std::optional<uint32_t> decode_uint32(const Attributes& attr);
    static Attributes encode_uint32(AttributeType type, uint32_t value);
    static std::optional<uint64_t> decode_uint64(const Attributes& attr);
    static Attributes encode_uint64(AttributeType type, uint64_t value);
    static std::optional<uint16_t> decode_channel_number(const Attributes& attr);
    static std::optional<Attributes> encode_channel_number(uint16_t channel);
    static std::string decode_string(const Attributes& attr);
    static Attributes encode_string(AttributeType type, std::string_view value);

    // 完整性属性在其他业务属性之后添加；指纹属性须位于报文末尾。验证时使用收到的原始报文。
    bool add_integrity(const std::vector<uint8_t>& key, AttributeType type = AttributeType::MessageIntegrity);
    bool verify_integrity(const std::vector<uint8_t>& key, AttributeType type = AttributeType::MessageIntegrity) const;
    bool add_fingerprint();
    bool verify_fingerprint() const;

    // 解析一条完整的 UDP STUN 消息，失败时保留原有内容。
    bool parse(const uint8_t* data, std::size_t size);

    // 按当前属性值重新计算长度和填充，无法编码时返回空数组。
    std::vector<uint8_t> serialize() const;

    StunMessageType type = StunMessageType::Invalid;
    uint16_t length = 0;  // 消息体长度，不包括头部
    uint32_t magic_cookie = kMagicCookie;
    uint8_t transaction_id[12]{};  // 用于匹配请求和响应
    std::vector<Attributes> attributes; // STUN 消息中的属性列表

    std::vector<uint8_t> raw_data; // 最近一次成功解析的原始报文，包含原始填充
};
