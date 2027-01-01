#pragma once
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <openssl/evp.h>
#include <openssl/x509.h>

struct DtlsFingerprint {
    std::string algorithm;       // 小写算法名，如 "sha-256"
    std::vector<uint8_t> digest; // 原始二进制摘要字节

    std::string to_hex_string() const;
    static std::optional<DtlsFingerprint> parse(std::string_view algorithm, std::string_view hex);

    // 仅接受 WebRTC 安全摘要算法（sha-256 / sha-384 / sha-512），拒绝 md5 / sha-1。
    static const EVP_MD* resolve_evp_md(std::string_view algorithm);
    static std::optional<DtlsFingerprint> compute(const X509* cert, std::string_view algorithm = "sha-256");

    bool operator==(const DtlsFingerprint& other) const
    {
        return algorithm == other.algorithm && digest == other.digest;
    }
    bool operator!=(const DtlsFingerprint& other) const { return !(*this == other); }
};

// ECDSA P-256 自签名 X.509 v3 证书，可在会话内跨组件、跨 ICE Restart 复用。
class DtlsCertificate {
public:
    static std::shared_ptr<DtlsCertificate> generate(int lifetime_days = 30);

    ~DtlsCertificate();
    DtlsCertificate(const DtlsCertificate&) = delete;
    DtlsCertificate& operator=(const DtlsCertificate&) = delete;

    X509* x509() const { return cert_; }
    EVP_PKEY* pkey() const { return pkey_; }
    const DtlsFingerprint& fingerprint() const { return fingerprint_; }

private:
    DtlsCertificate(X509* cert, EVP_PKEY* pkey, DtlsFingerprint fingerprint);

    X509* cert_ = nullptr;
    EVP_PKEY* pkey_ = nullptr;
    DtlsFingerprint fingerprint_;
};
