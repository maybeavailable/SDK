#include "dtls_certificate.h"
#include "log/log.h"
#include <algorithm>
#include <cctype>
#include <utility>
#include <openssl/bn.h>
#include <openssl/rand.h>

namespace {

std::string to_lower(std::string_view text)
{
    std::string out(text.size(), '\0');
    for (std::size_t i = 0; i < text.size(); ++i) {
        out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(text[i])));
    }
    return out;
}

int hex_nibble(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

}  // 匿名命名空间

std::string DtlsFingerprint::to_hex_string() const
{
    static constexpr char kHex[] = "0123456789ABCDEF";
    if (digest.empty()) {
        return {};
    }
    std::string out;
    out.reserve(digest.size() * 3 - 1);
    for (std::size_t i = 0; i < digest.size(); ++i) {
        if (i > 0) {
            out.push_back(':');
        }
        out.push_back(kHex[(digest[i] >> 4) & 0x0f]);
        out.push_back(kHex[digest[i] & 0x0f]);
    }
    return out;
}

const EVP_MD* DtlsFingerprint::resolve_evp_md(std::string_view algorithm)
{
    const auto lower = to_lower(algorithm);
    if (lower == "sha-256") return EVP_sha256();
    if (lower == "sha-384") return EVP_sha384();
    if (lower == "sha-512") return EVP_sha512();
    return nullptr;
}

std::optional<DtlsFingerprint> DtlsFingerprint::parse(std::string_view algorithm, std::string_view hex)
{
    const auto* md = resolve_evp_md(algorithm);
    if (!md) {
        return std::nullopt;
    }
    const auto expected_len = static_cast<std::size_t>(EVP_MD_size(md));
    if (hex.size() != expected_len * 3 - 1) {
        return std::nullopt;
    }

    std::vector<uint8_t> bytes;
    bytes.reserve(expected_len);
    for (std::size_t i = 0; i < expected_len; ++i) {
        const std::size_t pos = i * 3;
        if (i > 0 && hex[pos - 1] != ':') {
            return std::nullopt;
        }
        const int hi = hex_nibble(hex[pos]);
        const int lo = hex_nibble(hex[pos + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return DtlsFingerprint{to_lower(algorithm), std::move(bytes)};
}

std::optional<DtlsFingerprint> DtlsFingerprint::compute(const X509* cert, std::string_view algorithm)
{
    const auto* md = resolve_evp_md(algorithm);
    if (!cert || !md) {
        return std::nullopt;
    }
    std::vector<uint8_t> digest(static_cast<std::size_t>(EVP_MD_size(md)));
    unsigned int len = 0;
    if (X509_digest(cert, md, digest.data(), &len) != 1 || len != digest.size()) {
        return std::nullopt;
    }
    return DtlsFingerprint{to_lower(algorithm), std::move(digest)};
}

DtlsCertificate::DtlsCertificate(X509* cert, EVP_PKEY* pkey, DtlsFingerprint fingerprint)
    : cert_(cert), pkey_(pkey), fingerprint_(std::move(fingerprint))
{
}

DtlsCertificate::~DtlsCertificate()
{
    if (cert_) {
        X509_free(cert_);
    }
    if (pkey_) {
        EVP_PKEY_free(pkey_);
    }
}

std::shared_ptr<DtlsCertificate> DtlsCertificate::generate(int lifetime_days)
{
    if (lifetime_days <= 0) {
        return nullptr;
    }

    // OpenSSL 3.0 推荐接口：直接生成 ECDSA P-256 密钥对
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    if (!pkey) {
        RTCLOG_ERROR("Failed to generate ECDSA P-256 key for DTLS certificate");
        return nullptr;
    }

    X509* cert = X509_new();
    if (!cert) {
        EVP_PKEY_free(pkey);
        return nullptr;
    }

    auto cleanup = [&] {
        X509_free(cert);
        EVP_PKEY_free(pkey);
    };

    uint64_t serial = 0;
    if (RAND_bytes(reinterpret_cast<uint8_t*>(&serial), sizeof(serial)) != 1) {
        cleanup();
        return nullptr;
    }
    serial &= 0x7fffffffffffffffULL;
    if (serial == 0) {
        serial = 1;
    }

    if (X509_set_version(cert, 2) != 1 ||
        ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), serial) != 1 ||
        !X509_gmtime_adj(X509_getm_notBefore(cert), -86400L) ||
        !X509_gmtime_adj(X509_getm_notAfter(cert), static_cast<long>(lifetime_days) * 86400L) ||
        X509_set_pubkey(cert, pkey) != 1) {
        cleanup();
        return nullptr;
    }

    X509_NAME* name = X509_get_subject_name(cert);
    if (!name ||
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("WebRTC"), -1, -1, 0) != 1 ||
        X509_set_issuer_name(cert, name) != 1 ||
        X509_sign(cert, pkey, EVP_sha256()) == 0) {
        cleanup();
        return nullptr;
    }

    auto fp = DtlsFingerprint::compute(cert, "sha-256");
    if (!fp) {
        cleanup();
        return nullptr;
    }
    return std::shared_ptr<DtlsCertificate>(new DtlsCertificate(cert, pkey, std::move(*fp)));
}
