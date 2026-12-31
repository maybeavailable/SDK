#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>
#include <boost/asio/ip/udp.hpp>

// RFC 8489 §5、RFC 8656。候选收集用到的完整消息类型值，按主机字节序表示。
enum class StunMessageType : std::uint16_t {
    Invalid                = 0xffff, // 未解析的本地状态，不能编码为 STUN 消息
    BindingRequest         = 0x0001, //请求公网映射地址或检查连通性
    BindingIndication      = 0x0011,  //单向指示，无需响应
    BindingSuccessResponse = 0x0101,  //Binding 成功
    BindingErrorResponse   = 0x0111,  //Binding 失败
    AllocateRequest         = 0x0003,  //请求 TURN 中继地址
    AllocateSuccessResponse = 0x0103,  //TURN 分配成功
    AllocateErrorResponse   = 0x0113, // TURN 分配失败
    RefreshRequest          = 0x0004, // 续期或释放 TURN 分配
    RefreshSuccessResponse  = 0x0104, // TURN 续期或释放成功
    RefreshErrorResponse    = 0x0114  // TURN 续期或释放失败
};


// RFC 8489、RFC 8656、RFC 8445。STUN/ICE/TURN 常用属性类型，按主机字节序表示。
enum class AttributeType : std::uint16_t { // STUN 属性类型
    MappedAddress          = 0x0001, // 映射地址
    Username               = 0x0006, // 用户名，用于身份认证
    MessageIntegrity       = 0x0008, // 消息完整性认证
    ErrorCode              = 0x0009, // 错误码
    UnknownAttributes      = 0x000A, // 对端无法识别的必选属性
    Lifetime               = 0x000D, // TURN 分配生命周期
    XorPeerAddress         = 0x0012, // TURN 对端地址
    Data                   = 0x0013, // TURN 承载的数据
    Realm                  = 0x0014, // 认证域
    Nonce                  = 0x0015, // 认证随机值
    XorRelayedAddress      = 0x0016, // TURN 中继地址
    RequestedTransport     = 0x0019, // 请求的传输协议
    MessageIntegritySha256 = 0x001C, // 使用 SHA-256 校验消息完整性
    PasswordAlgorithm      = 0x001D, // 客户端选定的口令算法
    Userhash               = 0x001E, // 匿名用户名
    XorMappedAddress       = 0x0020, // 异或编码的映射地址
    Priority               = 0x0024, // ICE 候选优先级参数
    UseCandidate           = 0x0025, // 提名候选对
    PasswordAlgorithms     = 0x8002, // 服务端支持的口令算法
    Software               = 0x8022, // 软件信息
    Fingerprint            = 0x8028, // 报文指纹
    IceControlled          = 0x8029, // ICE 被控角色
    IceControlling         = 0x802A, // ICE 控制角色
};


struct Attributes {
    AttributeType type;
    uint16_t length = 0; // 属性值长度，不含属性头和填充
    std::vector<uint8_t> value;
    int padding = 0; // 补齐到四字节边界的字节数
};

struct StunPacket {
    static constexpr uint32_t kMagicCookie = 0x2112A442;

    // 接收时直接从报文读取事务 ID，无需预先生成。
    StunPacket() = default;
    StunPacket(StunMessageType type, const std::vector<Attributes>& attrs);

    void GenerateTransactionId();
    const uint8_t* GetTransactionId() const { return transaction_id; }
    StunMessageType GetType() const { return type; }
    uint32_t GetMagicCookie() const { return magic_cookie; }
    const std::vector<Attributes>& GetAttributes() const { return attributes; }

    const Attributes* find_attribute(AttributeType type) const;
    bool decode_xor_address(const Attributes& attr, boost::asio::ip::udp::endpoint& address) const;

    // 完整性属性在其他业务属性之后添加。验证时使用收到的原始报文。
    bool add_integrity(const std::vector<uint8_t>& key, AttributeType type = AttributeType::MessageIntegrity);
    bool verify_integrity(const std::vector<uint8_t>& key, AttributeType type = AttributeType::MessageIntegrity) const;

    // 解析一条完整的 STUN 消息，失败时保留原有内容。
    bool parse(const uint8_t* data, std::size_t size);

    // 按当前属性值重新计算长度和填充，无法编码时返回空数组。
    std::vector<uint8_t> serialize() const;

    StunMessageType type = StunMessageType::Invalid;
    uint16_t length = 0;  //消息体长度，不包括头部
    uint32_t magic_cookie = kMagicCookie;
    uint8_t transaction_id[12]{};  // 用于匹配请求和响应
    std::vector<Attributes> attributes; // STUN 消息中的属性列表

    std::vector<uint8_t> raw_data; // 最近一次成功解析的原始报文，包含原始填充
};
