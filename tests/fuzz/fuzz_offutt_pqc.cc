/*
 * Userspace ASan/UBSan + libFuzzer harness mirroring Offutt URL pinning,
 * fail-closed ShouldRequireOffuttPqc(), PEM/raw ML-DSA-87 public key loader,
 * FIPS 204 ML-DSA-87 size/signature checks, OmahaParserXml attribute parsing,
 * offline-signed freshness (epoch/expiry), v2 payload signatures bound to
 * app/board/channel/version/delta source, strict version increase, and
 * hybrid PQC payload validation from:
 *   patches/chromiumos/0002-update-engine-offutt-pinning.patch
 */
#include <cassert>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <vector>

#if defined(__has_include) && __has_include(<openssl/evp.h>) && __has_include(<openssl/bio.h>) && __has_include(<openssl/pem.h>) && __has_include(<openssl/opensslv.h>)
#define HAVE_OPENSSL_HEADERS 1
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#else
#define HAVE_OPENSSL_HEADERS 0
#endif

namespace {

constexpr char kOffuttPayloadSigDomain[] = "offutt-payload-v2:";
constexpr char kOffuttPayloadPqcSigDomain[] = "offutt-payload-pqc-v2:";
constexpr char kOffuttFreshnessSigDomain[] = "offutt-freshness-v1:";
constexpr int64_t kOffuttMaxCatalogTtlSecs = 30LL * 86400LL;
#if HAVE_OPENSSL_HEADERS && defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
constexpr char kOffuttPayloadMldsaContext[] = "offutt-payload-pqc-v2";
constexpr char kOffuttFreshnessMldsaContext[] = "offutt-freshness-v1";
#endif
constexpr size_t kOffuttMaxFieldBytes = 255;
constexpr size_t kMlDsa87PublicKeyBytes = 2592;
constexpr size_t kMlDsa87SignatureBytes = 4627;

std::string TrimAscii(const std::string &s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        start++;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        end--;
    }
    return s.substr(start, end - start);
}

bool IsAllowedOffuttUpdateUrl(const std::string &update_url) {
    return update_url.rfind("https://offutt.ca/", 0) == 0;
}

// Mirrors PATCH-OTA-MIRROR LoadVerifiedEnterpriseMirrorUrl() in 0002-update-engine-offutt-pinning.patch.
bool IsValidMirrorAuthoritySimulated(const std::string &authority) {
    if (authority.empty()) {
        return false;
    }
    std::string host;
    std::string port_str;
    if (authority.front() == '[') {
        size_t close = authority.find(']');
        if (close == std::string::npos || close <= 1) {
            return false;
        }
        host = authority.substr(1, close - 1);
        for (unsigned char c : host) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':')) {
                return false;
            }
        }
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') {
                return false;
            }
            port_str = authority.substr(close + 2);
            if (port_str.empty()) {
                return false;
            }
        }
    } else {
        size_t colon = authority.find(':');
        if (colon != std::string::npos) {
            if (authority.find(':', colon + 1) != std::string::npos) {
                return false;
            }
            host = authority.substr(0, colon);
            port_str = authority.substr(colon + 1);
            if (port_str.empty()) {
                return false;
            }
        } else {
            host = authority;
        }
        if (host.empty() || host.front() == '.' || host.back() == '.' || host.find("..") != std::string::npos) {
            return false;
        }
        for (unsigned char c : host) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) {
                return false;
            }
        }
    }
    if (!port_str.empty()) {
        uint64_t port = 0;
        for (char c : port_str) {
            if (c < '0' || c > '9') {
                return false;
            }
            port = port * 10 + static_cast<uint64_t>(c - '0');
            if (port > 65535) {
                return false;
            }
        }
        if (port == 0) {
            return false;
        }
    }
    return true;
}

std::string LoadVerifiedEnterpriseMirrorUrlSimulated(bool conf_present, const std::string &conf_text,
                                                     int64_t now_epoch) {
    if (!conf_present) {
        return std::string();
    }
    bool verified = false;
    bool has_expires = false;
    int64_t expires_epoch = 0;
    std::string mirror_url;

    size_t pos = 0;
    while (pos <= conf_text.size()) {
        size_t nl = conf_text.find('\n', pos);
        std::string line = (nl == std::string::npos) ? conf_text.substr(pos) : conf_text.substr(pos, nl - pos);
        std::string trimmed = TrimAscii(line);
        if (!trimmed.empty() && trimmed[0] != '#') {
            size_t eq = trimmed.find('=');
            if (eq != std::string::npos) {
                std::string key = TrimAscii(trimmed.substr(0, eq));
                std::string val = TrimAscii(trimmed.substr(eq + 1));
                if (key == "ENTERPRISE_MIRROR_VERIFIED") {
                    verified = (val == "true");
                } else if (key == "OFFUTT_MIRROR_EXPIRES_EPOCH") {
                    uint64_t parsed = 0;
                    if (!val.empty() && val.size() <= 19) {
                        bool ok = true;
                        for (char c : val) {
                            if (c < '0' || c > '9') {
                                ok = false;
                                break;
                            }
                            uint64_t d = static_cast<uint64_t>(c - '0');
                            if (parsed > (static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) - d) / 10ULL) {
                                ok = false;
                                break;
                            }
                            parsed = parsed * 10ULL + d;
                        }
                        if (ok) {
                            expires_epoch = static_cast<int64_t>(parsed);
                            has_expires = true;
                        }
                    }
                } else if (key == "OFFUTT_MIRROR_URL") {
                    mirror_url = val;
                }
            }
        }
        if (nl == std::string::npos) {
            break;
        }
        pos = nl + 1;
    }

    if (now_epoch <= 0 || !verified || !has_expires || expires_epoch <= now_epoch ||
        expires_epoch - now_epoch > kOffuttMaxCatalogTtlSecs) {
        return std::string();
    }
    if (mirror_url.size() <= 9 || mirror_url.size() > 512 || mirror_url.rfind("https://", 0) != 0 ||
        mirror_url.back() != '/') {
        return std::string();
    }
    for (unsigned char c : mirror_url) {
        if (c <= 0x20 || c >= 0x7f || c == '@' || c == '?' || c == '#' || c == '\\') {
            return std::string();
        }
    }
    size_t slash = mirror_url.find('/', 8);
    if (slash == std::string::npos || slash <= 8 || !IsValidMirrorAuthoritySimulated(mirror_url.substr(8, slash - 8))) {
        return std::string();
    }
    if (mirror_url.find("/../") != std::string::npos ||
        (mirror_url.size() >= 3 && mirror_url.compare(mirror_url.size() - 3, 3, "/..") == 0)) {
        return std::string();
    }
    return mirror_url;
}

bool IsAllowedOffuttUrlWithMirror(const std::string &url, bool conf_present, const std::string &conf_text,
                                  int64_t now_epoch) {
    if (IsAllowedOffuttUpdateUrl(url)) {
        return true;
    }
    std::string mirror = LoadVerifiedEnterpriseMirrorUrlSimulated(conf_present, conf_text, now_epoch);
    return !mirror.empty() && url.rfind(mirror, 0) == 0;
}

bool ShouldRequireOffuttPqcSimulated(bool conf_present, const std::string &conf_text) {
    // Mirrors ShouldRequireOffuttPqc() in 0002-update-engine-offutt-pinning.patch:
    // Fail closed unless update_engine.conf exists and explicitly sets
    // REQUIRE_PQC_HYBRID_SIG=false.
    bool require_pqc = true;
    if (!conf_present) {
        return require_pqc;
    }
    size_t pos = 0;
    while (pos <= conf_text.size()) {
        size_t nl = conf_text.find('\n', pos);
        std::string line = (nl == std::string::npos) ? conf_text.substr(pos) : conf_text.substr(pos, nl - pos);
        std::string trimmed = TrimAscii(line);
        if (!trimmed.empty() && trimmed[0] != '#') {
            size_t eq = trimmed.find('=');
            if (eq != std::string::npos) {
                std::string key = TrimAscii(trimmed.substr(0, eq));
                std::string val = TrimAscii(trimmed.substr(eq + 1));
                if (key == "REQUIRE_PQC_HYBRID_SIG") {
                    if (val == "false") {
                        require_pqc = false;
                    } else if (val == "true") {
                        require_pqc = true;
                    }
                }
            }
        }
        if (nl == std::string::npos) {
            break;
        }
        pos = nl + 1;
    }
    return require_pqc;
}

bool ParseStrictUint64(const std::string &s, uint64_t *out) {
    if (s.empty() || s.size() > 20) return false;
    uint64_t val = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        uint64_t digit = static_cast<uint64_t>(c - '0');
        if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) return false;
        val = val * 10ULL + digit;
    }
    *out = val;
    return true;
}

// Mirrors base::HexStringToBytes: even length, [0-9a-fA-F] only.
bool HexDecodeStrict(const std::string &input, std::string *out) {
    if (input.empty() || input.size() % 2 != 0) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out->clear();
    out->reserve(input.size() / 2);
    for (size_t i = 0; i < input.size(); i += 2) {
        int hi = nibble(input[i]);
        int lo = nibble(input[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out->push_back(static_cast<char>((hi << 4) | lo));
    }
    return true;
}

bool Base64DecodeStrict(const std::string &input, std::string *out) {
    static const int kDec[256] = {
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63, 52, 53, 54, 55,
        56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1, -1, 0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12,
        13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1, -1, 26, 27, 28, 29, 30, 31, 32,
        33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    };
    if (input.empty() || (input.size() % 4) != 0) return false;
    size_t pad = 0;
    if (input[input.size() - 1] == '=') pad++;
    if (input[input.size() - 2] == '=') pad++;
    std::string decoded;
    decoded.reserve((input.size() / 4) * 3);
    for (size_t i = 0; i < input.size(); i += 4) {
        uint32_t v = 0;
        for (size_t j = 0; j < 4; j++) {
            unsigned char ch = static_cast<unsigned char>(input[i + j]);
            if (ch == '=') {
                if (i + 4 != input.size()) return false;
                if (j < 2) return false;
                v <<= 6;
            } else {
                int d = kDec[ch];
                if (d < 0) return false;
                v = (v << 6) | static_cast<uint32_t>(d);
            }
        }
        decoded.push_back(static_cast<char>((v >> 16) & 0xff));
        if (input[i + 2] != '=') decoded.push_back(static_cast<char>((v >> 8) & 0xff));
        if (input[i + 3] != '=') decoded.push_back(static_cast<char>(v & 0xff));
    }
    if (pad == 1 && input[input.size() - 2] == '=') return false;
    *out = std::move(decoded);
    return true;
}

std::string HexEncodeLower(const std::string &raw) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(raw.size() * 2);
    for (unsigned char c : raw) {
        out.push_back(kHex[c >> 4]);
        out.push_back(kHex[c & 0x0f]);
    }
    return out;
}

std::string Base64Encode(const std::string &raw) {
    static const char kEnc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((raw.size() + 2) / 3) * 4);
    for (size_t i = 0; i < raw.size(); i += 3) {
        uint32_t b0 = static_cast<unsigned char>(raw[i]);
        uint32_t b1 = (i + 1 < raw.size()) ? static_cast<unsigned char>(raw[i + 1]) : 0;
        uint32_t b2 = (i + 2 < raw.size()) ? static_cast<unsigned char>(raw[i + 2]) : 0;
        uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kEnc[(triple >> 18) & 0x3f]);
        out.push_back(kEnc[(triple >> 12) & 0x3f]);
        out.push_back((i + 1 < raw.size()) ? kEnc[(triple >> 6) & 0x3f] : '=');
        out.push_back((i + 2 < raw.size()) ? kEnc[triple & 0x3f] : '=');
    }
    return out;
}

bool ExtractCustomMlDsa87RawKey(const std::string &pem, std::string *raw_out) {
    constexpr char kBeginHdr[] = "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----";
    constexpr char kEndHdr[] = "-----END OFFUTT ML-DSA-87 PUBLIC KEY-----";
    size_t start = pem.find(kBeginHdr);
    size_t end = pem.find(kEndHdr);
    if (start == std::string::npos || end == std::string::npos || end <= start) return false;
    size_t body_off = start + std::strlen(kBeginHdr);
    if (end < body_off) return false;
    std::string body = pem.substr(body_off, end - body_off);
    std::string clean;
    clean.reserve(body.size());
    for (char c : body) {
        if (c != '\n' && c != '\r' && c != ' ' && c != '\t') clean.push_back(c);
    }
    return Base64DecodeStrict(clean, raw_out);
}

bool ExtractValidatedMlDsa87RawKey(const std::string &pem, std::string *raw_out) {
    if (!ExtractCustomMlDsa87RawKey(pem, raw_out)) {
        return false;
    }
    return raw_out->size() == kMlDsa87PublicKeyBytes;
}

#if HAVE_OPENSSL_HEADERS
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free)>;

bool VerifyEd25519WithSpkiPem(const std::string &ed_pem, const std::string &sig_bytes, const std::string &msg) {
    BioPtr bio(BIO_new_mem_buf(ed_pem.data(), static_cast<int>(ed_pem.size())), &BIO_free);
    if (!bio) return false;
    EvpPkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!pkey || !ctx || EVP_PKEY_is_a(pkey.get(), "ED25519") != 1) return false;
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) return false;
    return EVP_DigestVerify(ctx.get(), reinterpret_cast<const uint8_t *>(sig_bytes.data()), sig_bytes.size(),
                            reinterpret_cast<const uint8_t *>(msg.data()), msg.size()) == 1;
}

#if defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using EvpSignaturePtr = std::unique_ptr<EVP_SIGNATURE, decltype(&EVP_SIGNATURE_free)>;

bool VerifyMlDsa87WithPem(const std::string &ml_pem, const std::string &sig_bytes, const std::string &msg,
                          const char *context) {
    if (sig_bytes.size() != kMlDsa87SignatureBytes) {
        return false;
    }
    EvpPkeyPtr ml_pkey(nullptr, &EVP_PKEY_free);
    BioPtr bio(BIO_new_mem_buf(ml_pem.data(), static_cast<int>(ml_pem.size())), &BIO_free);
    if (bio) {
        ml_pkey.reset(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    }
    if (!ml_pkey) {
        std::string raw;
        if (!ExtractValidatedMlDsa87RawKey(ml_pem, &raw)) {
            return false;
        }
        ml_pkey.reset(EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-87", nullptr,
                                                     reinterpret_cast<const uint8_t *>(raw.data()), raw.size()));
    }
    if (!ml_pkey || EVP_PKEY_is_a(ml_pkey.get(), "ML-DSA-87") != 1) {
        return false;
    }
    EvpPkeyCtxPtr ml_ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, ml_pkey.get(), nullptr), &EVP_PKEY_CTX_free);
    EvpSignaturePtr ml_alg(EVP_SIGNATURE_fetch(nullptr, "ML-DSA-87", nullptr), &EVP_SIGNATURE_free);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                             const_cast<char *>(context), std::strlen(context)),
                           OSSL_PARAM_construct_end()};
    if (!ml_ctx || !ml_alg || EVP_PKEY_verify_message_init(ml_ctx.get(), ml_alg.get(), params) != 1) {
        return false;
    }
    return EVP_PKEY_verify(ml_ctx.get(), reinterpret_cast<const uint8_t *>(sig_bytes.data()), sig_bytes.size(),
                           reinterpret_cast<const uint8_t *>(msg.data()), msg.size()) == 1;
}
#endif
#endif

struct MockPackage {
    std::string name;
    std::string hash;
    std::string size;
    std::vector<std::string> payload_urls;
};

struct MockOmahaAttrs {
    std::string update_url;
    std::vector<std::string> url_codebases;
    std::vector<MockPackage> packages;
    std::string action_sha256;
    std::string offutt_sha512;
    std::string sig_ed25519;
    std::string sig_mldsa87;
    std::string ed_pem;
    std::string ml_pem;
    bool conf_present = false;
    std::string conf_text;
    // Device identity (OmahaRequestParams) and response fields added for v2.
    std::string app_id = "{717A4105-A3D6-46E2-9E41-717A41050001}";
    std::string board = "amd64-titanium";
    std::string channel = "stable-channel";
    std::string current_version = "2026.12.04.0";
    std::string manifest_version;
    std::string is_delta_payload;
    std::string offutt_epoch;
    std::string offutt_expires;
    std::string freshness_ed25519;
    std::string freshness_mldsa87;
    int64_t now_unix = 1765000000;
    uint64_t max_epoch = 0;
};

std::string AsciiLower(std::string s) {
    for (auto &c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string AsciiUpper(std::string s) {
    for (auto &c : s)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

// Mirrors AppendOffuttField(): len_le_u16 || bytes, at most 255 bytes.
bool AppendField(std::string *msg, const std::string &field) {
    if (field.size() > kOffuttMaxFieldBytes) return false;
    msg->push_back(static_cast<char>(field.size() & 0xff));
    msg->push_back(static_cast<char>((field.size() >> 8) & 0xff));
    msg->append(field);
    return true;
}

void AppendLe64(std::string *msg, uint64_t v) {
    for (int i = 0; i < 8; i++)
        msg->push_back(static_cast<char>((v >> (8 * i)) & 0xff));
}

// Mirrors NormalizeOffuttChannel() / offutt-core normalize_channel_name().
std::string NormalizeChannel(const std::string &channel) {
    std::string c = AsciiLower(TrimAscii(channel));
    const std::string suffix = "-channel";
    if (c.size() >= suffix.size() && c.compare(c.size() - suffix.size(), suffix.size(), suffix) == 0)
        c.resize(c.size() - suffix.size());
    return c;
}

// Mirrors ParseOffuttVersion() / offutt-core ReleaseVersion::parse():
// 1..=8 dot-separated ASCII-decimal uint64_t parts.
bool ParseVersion(const std::string &text, std::vector<uint64_t> *out) {
    out->clear();
    if (text.empty()) return false;
    size_t start = 0;
    while (true) {
        size_t dot = text.find('.', start);
        std::string part = text.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        uint64_t v = 0;
        if (part.empty() || !ParseStrictUint64(part, &v)) return false;
        out->push_back(v);
        if (out->size() > 8) return false;
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    return !out->empty();
}

// Mirrors offutt-core ReleaseVersion::cmp(): strip trailing zero segments.
int CompareVersions(const std::vector<uint64_t> &a, const std::vector<uint64_t> &b) {
    size_t alen = a.size();
    size_t blen = b.size();
    while (alen > 0 && a[alen - 1] == 0)
        alen--;
    while (blen > 0 && b[blen - 1] == 0)
        blen--;
    size_t max_len = alen > blen ? alen : blen;
    for (size_t i = 0; i < max_len; i++) {
        uint64_t av = i < alen ? a[i] : 0;
        uint64_t bv = i < blen ? b[i] : 0;
        if (av < bv) return -1;
        if (av > bv) return 1;
    }
    return 0;
}

bool ParseStrictInt64(const std::string &s, int64_t *out) {
    if (!s.empty() && s[0] == '-') {
        uint64_t mag = 0;
        if (!ParseStrictUint64(s.substr(1), &mag) || mag > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
            return false;
        *out = -static_cast<int64_t>(mag);
        return true;
    }
    uint64_t v = 0;
    if (!ParseStrictUint64(s, &v) || v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) return false;
    *out = static_cast<int64_t>(v);
    return true;
}

bool BuildFreshnessMessage(const MockOmahaAttrs &a, uint64_t epoch, int64_t expires, std::string *msg) {
    *msg = kOffuttFreshnessSigDomain;
    if (!AppendField(msg, AsciiUpper(a.app_id)) || !AppendField(msg, AsciiLower(a.board))) return false;
    AppendLe64(msg, epoch);
    AppendLe64(msg, static_cast<uint64_t>(expires));
    return true;
}

bool BuildBindingFields(const MockOmahaAttrs &a, bool is_delta, std::string *fields) {
    fields->clear();
    return AppendField(fields, AsciiUpper(a.app_id)) && AppendField(fields, AsciiLower(a.board)) &&
           AppendField(fields, NormalizeChannel(a.channel)) && AppendField(fields, TrimAscii(a.manifest_version)) &&
           AppendField(fields, is_delta ? TrimAscii(a.current_version) : std::string());
}

bool IsXmlSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool IsXmlNameChar(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
           c == ':' || c == '.';
}

// Exercises OmahaParserXml element and attribute boundary parsing without
// external XML dependencies, handling malformed/truncated attributes safely.
void ParseOmahaXmlFragment(const std::string &xml, MockOmahaAttrs *out) {
    size_t i = 0;
    const size_t n = xml.size();
    while (i < n) {
        size_t lt = xml.find('<', i);
        if (lt == std::string::npos) {
            break;
        }
        size_t p = lt + 1;
        if (p >= n) {
            break;
        }
        if (xml[p] == '/' || xml[p] == '?' || xml[p] == '!') {
            size_t gt = xml.find('>', p);
            if (gt == std::string::npos) {
                break;
            }
            i = gt + 1;
            continue;
        }
        size_t name_start = p;
        while (p < n && IsXmlNameChar(xml[p])) {
            p++;
        }
        std::string tag = xml.substr(name_start, p - name_start);
        std::map<std::string, std::string> attrs;

        while (p < n) {
            while (p < n && IsXmlSpace(xml[p])) {
                p++;
            }
            if (p >= n || xml[p] == '>') {
                break;
            }
            if (xml[p] == '/') {
                p++;
                while (p < n && IsXmlSpace(xml[p])) {
                    p++;
                }
                break;
            }
            size_t kstart = p;
            while (p < n && IsXmlNameChar(xml[p])) {
                p++;
            }
            if (p == kstart) {
                p++;
                continue;
            }
            std::string key = xml.substr(kstart, p - kstart);
            while (p < n && IsXmlSpace(xml[p])) {
                p++;
            }
            std::string val;
            if (p < n && xml[p] == '=') {
                p++;
                while (p < n && IsXmlSpace(xml[p])) {
                    p++;
                }
                if (p < n && (xml[p] == '"' || xml[p] == '\'')) {
                    char quote = xml[p++];
                    size_t vstart = p;
                    while (p < n && xml[p] != quote) {
                        p++;
                    }
                    val = xml.substr(vstart, p - vstart);
                    if (p < n && xml[p] == quote) {
                        p++;
                    }
                } else {
                    size_t vstart = p;
                    while (p < n && !IsXmlSpace(xml[p]) && xml[p] != '>' && xml[p] != '/') {
                        p++;
                    }
                    val = xml.substr(vstart, p - vstart);
                }
            }
            attrs[key] = std::move(val);
        }

        if (tag == "updatecheck") {
            if (auto it = attrs.find("OffuttEpoch"); it != attrs.end()) out->offutt_epoch = it->second;
            if (auto it = attrs.find("OffuttExpires"); it != attrs.end()) out->offutt_expires = it->second;
            if (auto it = attrs.find("OffuttFreshnessEd25519"); it != attrs.end()) out->freshness_ed25519 = it->second;
            if (auto it = attrs.find("OffuttFreshnessMlDsa87"); it != attrs.end()) out->freshness_mldsa87 = it->second;
        } else if (tag == "manifest") {
            if (auto it = attrs.find("version"); it != attrs.end()) out->manifest_version = it->second;
        } else if (tag == "url") {
            if (auto c_it = attrs.find("codebase"); c_it != attrs.end()) {
                out->url_codebases.push_back(c_it->second);
            }
        } else if (tag == "package") {
            MockPackage pkg;
            auto n_it = attrs.find("name");
            // Upstream omaha_parser_data.cc: kAttrHashSha256 = "hash_sha256".
            auto h_it = attrs.find("hash_sha256");
            auto s_it = attrs.find("size");
            if (n_it != attrs.end()) pkg.name = n_it->second;
            if (h_it != attrs.end()) pkg.hash = h_it->second;
            if (s_it != attrs.end()) pkg.size = s_it->second;
            out->packages.push_back(std::move(pkg));
        } else if (tag == "action") {
            auto ev = attrs.find("event");
            if (ev == attrs.end() || ev->second == "postinstall") {
                if (auto it = attrs.find("sha256"); it != attrs.end()) out->action_sha256 = it->second;
                if (auto it = attrs.find("OffuttSha512"); it != attrs.end()) out->offutt_sha512 = it->second;
                if (auto it = attrs.find("OffuttSignatureEd25519"); it != attrs.end()) out->sig_ed25519 = it->second;
                if (auto it = attrs.find("OffuttSignatureMlDsa87"); it != attrs.end()) out->sig_mldsa87 = it->second;
                if (auto it = attrs.find("IsDeltaPayload"); it != attrs.end()) out->is_delta_payload = it->second;
            }
        }

        if (p < n && xml[p] == '>') {
            i = p + 1;
        } else {
            size_t gt = xml.find('>', p);
            if (gt == std::string::npos) {
                break;
            }
            i = gt + 1;
        }
    }
    for (auto &pkg : out->packages) {
        for (const auto &codebase : out->url_codebases) {
            if (!codebase.empty()) {
                pkg.payload_urls.push_back(codebase + pkg.name);
            }
        }
    }
}

bool VerifyHybrid(const std::string &ed_pem, const std::string &ml_pem, const std::string &ed_sig,
                  const std::string &ml_sig, const std::string &msg_ed, const std::string &msg_pqc, bool freshness) {
    std::string ml_raw;
    bool has_valid_custom_ml_key = ExtractValidatedMlDsa87RawKey(ml_pem, &ml_raw);
    (void)has_valid_custom_ml_key;
    (void)freshness;
#if HAVE_OPENSSL_HEADERS
    if (!VerifyEd25519WithSpkiPem(ed_pem, ed_sig, msg_ed)) return false;
#if defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
    return VerifyMlDsa87WithPem(ml_pem, ml_sig, msg_pqc,
                                freshness ? kOffuttFreshnessMldsaContext : kOffuttPayloadMldsaContext);
#else
    (void)ml_sig;
    (void)msg_pqc;
    return has_valid_custom_ml_key;
#endif
#else
    (void)ed_pem;
    (void)ed_sig;
    (void)ml_sig;
    (void)msg_ed;
    (void)msg_pqc;
    return has_valid_custom_ml_key;
#endif
}

bool DecodeSigs(const std::string &ed_b64, const std::string &ml_b64, std::string *ed_sig, std::string *ml_sig) {
    return Base64DecodeStrict(ed_b64, ed_sig) && ed_sig->size() == 64 && Base64DecodeStrict(ml_b64, ml_sig) &&
           ml_sig->size() == kMlDsa87SignatureBytes;
}

// Mirrors VerifyOffuttFreshness(): runs on every response, including
// "noupdate". On success *new_max_epoch is the epoch to persist.
bool VerifyFreshnessSimulated(const MockOmahaAttrs &a, uint64_t *new_max_epoch) {
    *new_max_epoch = a.max_epoch;
    if (!ShouldRequireOffuttPqcSimulated(a.conf_present, a.conf_text)) return true;
    uint64_t epoch = 0;
    int64_t expires = 0;
    if (!ParseStrictUint64(a.offutt_epoch, &epoch) || !ParseStrictInt64(a.offutt_expires, &expires)) return false;
    std::string ed_sig, ml_sig, msg;
    if (!DecodeSigs(a.freshness_ed25519, a.freshness_mldsa87, &ed_sig, &ml_sig)) return false;
    if (!BuildFreshnessMessage(a, epoch, expires, &msg)) return false;
    if (!VerifyHybrid(a.ed_pem, a.ml_pem, ed_sig, ml_sig, msg, msg, true)) return false;
    if (expires <= a.now_unix) return false;
    if (expires - a.now_unix > kOffuttMaxCatalogTtlSecs) return false;
    if (epoch < a.max_epoch) return false;
    *new_max_epoch = epoch;
    return true;
}

// Mirrors VerifyOffuttPayloadDownloadUrls() + VerifyOffuttHybridPqcResponse().
bool VerifyOffuttAttrsSimulated(const MockOmahaAttrs &a) {
    if (!IsAllowedOffuttUpdateUrl(a.update_url)) return false;
    if (a.packages.empty()) return false;
    for (const auto &pkg : a.packages) {
        if (pkg.payload_urls.empty()) return false;
        for (const auto &url : pkg.payload_urls) {
            if (!IsAllowedOffuttUpdateUrl(url)) return false;
        }
    }
    if (!ShouldRequireOffuttPqcSimulated(a.conf_present, a.conf_text)) {
        return true;
    }
    if (a.packages.size() != 1) return false;
    if (a.offutt_sha512.empty() || a.sig_ed25519.empty() || a.sig_mldsa87.empty()) return false;

    std::string sha512_bytes, ed_sig, ml_sig;
    if (!Base64DecodeStrict(a.offutt_sha512, &sha512_bytes) || sha512_bytes.size() != 64 ||
        !DecodeSigs(a.sig_ed25519, a.sig_mldsa87, &ed_sig, &ml_sig))
        return false;

    // Strict version increase (update_engine has no downgrade protection).
    std::vector<uint64_t> cur, tgt;
    if (!ParseVersion(TrimAscii(a.current_version), &cur) || !ParseVersion(TrimAscii(a.manifest_version), &tgt) ||
        CompareVersions(tgt, cur) <= 0)
        return false;

    const bool is_delta = a.is_delta_payload == "true";
    const auto &pkg = a.packages[0];
    if (pkg.hash.empty() || pkg.size.empty()) return false;
    uint64_t payload_size = 0;
    if (!ParseStrictUint64(pkg.size, &payload_size)) return false;

    // update_engine decodes <package hash_sha256> with base::HexStringToBytes.
    std::string sha256_bytes;
    if (!HexDecodeStrict(pkg.hash, &sha256_bytes) || sha256_bytes.size() != 32) return false;
    if (!a.action_sha256.empty()) {
        std::string action_sha256_bytes;
        if (!Base64DecodeStrict(a.action_sha256, &action_sha256_bytes) || action_sha256_bytes != sha256_bytes)
            return false;
    }

    std::string fields;
    if (!BuildBindingFields(a, is_delta, &fields)) return false;

    std::string msg_ed(kOffuttPayloadSigDomain);
    msg_ed.append(sha256_bytes);
    AppendLe64(&msg_ed, payload_size);
    msg_ed.append(fields);

    std::string msg_pqc(kOffuttPayloadPqcSigDomain);
    msg_pqc.append(sha256_bytes);
    msg_pqc.append(sha512_bytes);
    AppendLe64(&msg_pqc, payload_size);
    msg_pqc.append(fields);

    return VerifyHybrid(a.ed_pem, a.ml_pem, ed_sig, ml_sig, msg_ed, msg_pqc, false);
}

} // namespace

extern "C" int titaniumos_fuzz_self_test(void) {
    assert(IsAllowedOffuttUpdateUrl("https://offutt.ca/service/update2"));
    assert(!IsAllowedOffuttUpdateUrl("https://offutt.ca.evil.com/service/update2"));
    assert(!IsAllowedOffuttUpdateUrl("http://offutt.ca/service/update2"));
    assert(!IsAllowedOffuttUpdateUrl("https://offutt.ca"));

    // Fail-closed ShouldRequireOffuttPqc() contract
    assert(ShouldRequireOffuttPqcSimulated(false, ""));
    assert(ShouldRequireOffuttPqcSimulated(true, ""));
    assert(ShouldRequireOffuttPqcSimulated(true, "# REQUIRE_PQC_HYBRID_SIG=false\n"));
    assert(ShouldRequireOffuttPqcSimulated(true, "REQUIRE_PQC_HYBRID_SIG=maybe\n"));
    assert(ShouldRequireOffuttPqcSimulated(true, "REQUIRE_PQC_HYBRID_SIG=true\n"));
    assert(!ShouldRequireOffuttPqcSimulated(true, "REQUIRE_PQC_HYBRID_SIG=false\n"));

    std::string raw;
    assert(!ExtractCustomMlDsa87RawKey(
        "-----END OFFUTT ML-DSA-87 PUBLIC KEY----------BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----", &raw));
    assert(ExtractCustomMlDsa87RawKey(
        "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----\nAAAA\n-----END OFFUTT ML-DSA-87 PUBLIC KEY-----", &raw));
    assert(raw.size() == 3);

    std::string valid_ml_pem = "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----\n" +
                               Base64Encode(std::string(kMlDsa87PublicKeyBytes, '\x11')) +
                               "\n-----END OFFUTT ML-DSA-87 PUBLIC KEY-----\n";
    std::string short_ml_pem = "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----\n" +
                               Base64Encode(std::string(kMlDsa87PublicKeyBytes - 1, '\x11')) +
                               "\n-----END OFFUTT ML-DSA-87 PUBLIC KEY-----\n";
    std::string long_ml_pem = "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----\n" +
                              Base64Encode(std::string(kMlDsa87PublicKeyBytes + 1, '\x11')) +
                              "\n-----END OFFUTT ML-DSA-87 PUBLIC KEY-----\n";
    assert(ExtractValidatedMlDsa87RawKey(valid_ml_pem, &raw) && raw.size() == kMlDsa87PublicKeyBytes);
    assert(!ExtractValidatedMlDsa87RawKey(short_ml_pem, &raw));
    assert(!ExtractValidatedMlDsa87RawKey(long_ml_pem, &raw));

    // Omaha XML attribute boundary parsing (including multi-package & malformed quotes)
    MockOmahaAttrs xml_attrs;
    ParseOmahaXmlFragment("<response><app><updatecheck status=\"ok\"><urls>"
                          "<url codebase=\"https://offutt.ca/payloads/\"/>"
                          "</urls><manifest version=\"2026.12.08.0\"><packages>"
                          "<package name=\"p1.bin\" hash_sha256=\"h1\" size=\"1024\"/>"
                          "<package name='p2.bin' hash_sha256='h2' size='2048'/>"
                          "</packages><actions><action event=\"postinstall\" sha256=\"h1\" "
                          "OffuttSha512=\"s512\" OffuttSignatureEd25519=\"sed\" "
                          "OffuttSignatureMlDsa87=\"sml\"/></actions></manifest></updatecheck></app></response>",
                          &xml_attrs);
    assert(xml_attrs.packages.size() == 2);
    assert(xml_attrs.packages[0].hash == "h1" && xml_attrs.packages[0].size == "1024");
    assert(xml_attrs.packages[0].payload_urls.size() == 1 &&
           xml_attrs.packages[0].payload_urls[0] == "https://offutt.ca/payloads/p1.bin");
    assert(xml_attrs.packages[1].hash == "h2" && xml_attrs.packages[1].size == "2048");
    assert(xml_attrs.packages[1].payload_urls.size() == 1 &&
           xml_attrs.packages[1].payload_urls[0] == "https://offutt.ca/payloads/p2.bin");
    assert(xml_attrs.action_sha256 == "h1");
    assert(xml_attrs.offutt_sha512 == "s512");
    assert(xml_attrs.sig_ed25519 == "sed");
    assert(xml_attrs.sig_mldsa87 == "sml");

    MockOmahaAttrs broken_xml;
    ParseOmahaXmlFragment("<package hash_sha256=\"unterminated/><action event=postinstall sha256=", &broken_xml);
    assert(broken_xml.packages.size() == 1);

#if HAVE_OPENSSL_HEADERS
    /* Generate a live ephemeral Ed25519 keypair, sign domain-separated message, verify valid + tampered */
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> kp(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"),
                                                           &EVP_PKEY_free);
    assert(kp != nullptr);

    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
    assert(PEM_write_bio_PUBKEY(bio.get(), kp.get()) == 1);
    BUF_MEM *bptr = nullptr;
    BIO_get_mem_ptr(bio.get(), &bptr);
    assert(bptr != nullptr);
    std::string pub_pem(bptr->data, bptr->length);

    std::string sha256_32(32, '\x42');
    std::string sha512_64(64, '\x55');
    uint8_t le_size[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    std::string msg =
        std::string(kOffuttPayloadSigDomain) + sha256_32 + std::string(reinterpret_cast<const char *>(le_size), 8);

    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> mctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    assert(EVP_DigestSignInit(mctx.get(), nullptr, nullptr, nullptr, kp.get()) == 1);
    size_t sig_len = 64;
    std::string sig(64, '\0');
    assert(EVP_DigestSign(mctx.get(), reinterpret_cast<uint8_t *>(&sig[0]), &sig_len,
                          reinterpret_cast<const uint8_t *>(msg.data()), msg.size()) == 1);
    assert(VerifyEd25519WithSpkiPem(pub_pem, sig, msg));
    sig[0] ^= 0x01;
    assert(!VerifyEd25519WithSpkiPem(pub_pem, sig, msg));
    sig[0] ^= 0x01;

    std::string ml_sig_b64 = Base64Encode(std::string(kMlDsa87SignatureBytes, '\x22'));
    std::string ml_pem_in_use = valid_ml_pem;
#if defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ml_kp(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"),
                                                              &EVP_PKEY_free);
    assert(ml_kp != nullptr);
    std::unique_ptr<BIO, decltype(&BIO_free)> ml_bio(BIO_new(BIO_s_mem()), &BIO_free);
    assert(PEM_write_bio_PUBKEY(ml_bio.get(), ml_kp.get()) == 1);
    BUF_MEM *ml_bptr = nullptr;
    BIO_get_mem_ptr(ml_bio.get(), &ml_bptr);
    assert(ml_bptr != nullptr);
    ml_pem_in_use.assign(ml_bptr->data, ml_bptr->length);

    std::string msg_pqc = std::string(kOffuttPayloadPqcSigDomain) + sha256_32 + sha512_64 +
                          std::string(reinterpret_cast<const char *>(le_size), 8);
    EvpPkeyCtxPtr sctx(EVP_PKEY_CTX_new_from_pkey(nullptr, ml_kp.get(), nullptr), &EVP_PKEY_CTX_free);
    EvpSignaturePtr salg(EVP_SIGNATURE_fetch(nullptr, "ML-DSA-87", nullptr), &EVP_SIGNATURE_free);
    OSSL_PARAM sparams[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                              const_cast<char *>(kOffuttPayloadMldsaContext),
                                                              std::strlen(kOffuttPayloadMldsaContext)),
                            OSSL_PARAM_construct_end()};
    assert(sctx && salg);
    assert(EVP_PKEY_sign_message_init(sctx.get(), salg.get(), sparams) == 1);
    size_t ml_sig_len = kMlDsa87SignatureBytes;
    std::string ml_sig_raw(kMlDsa87SignatureBytes, '\0');
    assert(EVP_PKEY_sign(sctx.get(), reinterpret_cast<uint8_t *>(&ml_sig_raw[0]), &ml_sig_len,
                         reinterpret_cast<const uint8_t *>(msg_pqc.data()), msg_pqc.size()) == 1);
    assert(ml_sig_len == kMlDsa87SignatureBytes);
    ml_sig_b64 = Base64Encode(ml_sig_raw);
    assert(VerifyMlDsa87WithPem(ml_pem_in_use, ml_sig_raw, msg_pqc, kOffuttPayloadMldsaContext));
    assert(!VerifyMlDsa87WithPem(ml_pem_in_use, ml_sig_raw, msg_pqc, kOffuttFreshnessMldsaContext));
    ml_sig_raw[0] ^= 0x01;
    assert(!VerifyMlDsa87WithPem(ml_pem_in_use, ml_sig_raw, msg_pqc, kOffuttPayloadMldsaContext));
#endif

    (void)ml_sig_b64;

    // Cross-implementation vectors: SHA-256 of the signing messages must match
    // offutt-core crypto::cross_impl_vectors exactly.
    {
        MockOmahaAttrs v;
        v.app_id = "{717a4105-a3d6-46e2-9e41-717a41050001}";
        v.board = "AMD64-Titanium";
        v.channel = "Stable-Channel";
        v.manifest_version = "2026.12.05.0";
        v.current_version = "2026.12.04.0";
        std::string fields;
        assert(BuildBindingFields(v, true, &fields));
        std::string m_ed = std::string(kOffuttPayloadSigDomain) + sha256_32;
        AppendLe64(&m_ed, 1);
        m_ed += fields;
        std::string m_pqc = std::string(kOffuttPayloadPqcSigDomain) + sha256_32 + sha512_64;
        AppendLe64(&m_pqc, 1);
        m_pqc += fields;
        v.board = "amd64-titanium";
        std::string m_fresh;
        assert(BuildFreshnessMessage(v, 42, 1765497600, &m_fresh));
        auto sha256_hex = [](const std::string &m) {
            unsigned char md[32];
            unsigned int md_len = 0;
            assert(EVP_Digest(m.data(), m.size(), md, &md_len, EVP_sha256(), nullptr) == 1);
            return HexEncodeLower(std::string(reinterpret_cast<char *>(md), md_len));
        };
        assert(sha256_hex(m_ed) == "4fcb5e379c694fdf305e38e585151f4733e3d4a2497d710e1c989694ecbe325e");
        assert(sha256_hex(m_pqc) == "6bb2639659db6e5428fd5406fd31fb1d4f6da9a5d831d34582518004bbf46ebf");
        assert(sha256_hex(m_fresh) == "ced89931cfadcb0abf97a7a5faa3c7514455f87c5943cd7cae2fae29c2521aaa");
    }

    auto sign_ed = [&](const std::string &m) {
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> c(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        size_t l = 64;
        std::string out(64, '\0');
        assert(EVP_DigestSignInit(c.get(), nullptr, nullptr, nullptr, kp.get()) == 1);
        assert(EVP_DigestSign(c.get(), reinterpret_cast<uint8_t *>(&out[0]), &l,
                              reinterpret_cast<const uint8_t *>(m.data()), m.size()) == 1);
        return Base64Encode(out);
    };
    auto sign_ml = [&](const std::string &m, bool freshness) {
#if defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
        const char *ctx_str = freshness ? kOffuttFreshnessMldsaContext : kOffuttPayloadMldsaContext;
        EvpPkeyCtxPtr c(EVP_PKEY_CTX_new_from_pkey(nullptr, ml_kp.get(), nullptr), &EVP_PKEY_CTX_free);
        EvpSignaturePtr alg(EVP_SIGNATURE_fetch(nullptr, "ML-DSA-87", nullptr), &EVP_SIGNATURE_free);
        OSSL_PARAM prm[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                              const_cast<char *>(ctx_str), std::strlen(ctx_str)),
                            OSSL_PARAM_construct_end()};
        assert(c && alg && EVP_PKEY_sign_message_init(c.get(), alg.get(), prm) == 1);
        size_t l = kMlDsa87SignatureBytes;
        std::string out(kMlDsa87SignatureBytes, '\0');
        assert(EVP_PKEY_sign(c.get(), reinterpret_cast<uint8_t *>(&out[0]), &l,
                             reinterpret_cast<const uint8_t *>(m.data()), m.size()) == 1);
        return Base64Encode(out);
#else
        (void)m;
        (void)freshness;
        return Base64Encode(std::string(kMlDsa87SignatureBytes, '\x22'));
#endif
    };
    // Signs the v2 payload signatures for a's identity, version and delta flag.
    auto sign_payload = [&](MockOmahaAttrs *a) {
        std::string fields;
        assert(BuildBindingFields(*a, a->is_delta_payload == "true", &fields));
        std::string m_ed = std::string(kOffuttPayloadSigDomain) + sha256_32;
        AppendLe64(&m_ed, 1);
        m_ed += fields;
        std::string m_pqc = std::string(kOffuttPayloadPqcSigDomain) + sha256_32 + sha512_64;
        AppendLe64(&m_pqc, 1);
        m_pqc += fields;
        a->sig_ed25519 = sign_ed(m_ed);
        a->sig_mldsa87 = sign_ml(m_pqc, false);
    };
    auto sign_freshness = [&](MockOmahaAttrs *a, uint64_t epoch, int64_t expires) {
        std::string m;
        assert(BuildFreshnessMessage(*a, epoch, expires, &m));
        a->offutt_epoch = std::to_string(epoch);
        a->offutt_expires = std::to_string(expires);
        a->freshness_ed25519 = sign_ed(m);
        a->freshness_mldsa87 = sign_ml(m, true);
    };

    MockOmahaAttrs base_attrs;
    base_attrs.update_url = "https://offutt.ca/service/update2";
    base_attrs.packages = {{"payload.bin", HexEncodeLower(sha256_32), "1", {"https://offutt.ca/payloads/payload.bin"}}};
    base_attrs.action_sha256 = Base64Encode(sha256_32);
    base_attrs.offutt_sha512 = Base64Encode(sha512_64);
    base_attrs.manifest_version = "2026.12.05.0";
    base_attrs.current_version = "2026.12.04.0";
    base_attrs.is_delta_payload = "false";
    base_attrs.ed_pem = pub_pem;
    base_attrs.ml_pem = ml_pem_in_use;
    sign_payload(&base_attrs);
    sign_freshness(&base_attrs, 7, base_attrs.now_unix + 3600);
    assert(VerifyOffuttAttrsSimulated(base_attrs));

    // v2 binding: the server cannot re-label a payload. Any change to the
    // device's channel, board, app ID, the target version or the delta flag
    // breaks the signature.
    {
        MockOmahaAttrs t = base_attrs;
        t.channel = "beta-channel";
        assert(!VerifyOffuttAttrsSimulated(t));
        t = base_attrs;
        t.board = "amd64-generic";
        assert(!VerifyOffuttAttrsSimulated(t));
        t = base_attrs;
        t.app_id = "{87EFFACE-864D-49A5-9BB3-4B050A7C227A}";
        assert(!VerifyOffuttAttrsSimulated(t));
        t = base_attrs;
        t.manifest_version = "2026.12.06.0";
        assert(!VerifyOffuttAttrsSimulated(t));
        t = base_attrs;
        t.is_delta_payload = "true";
        assert(!VerifyOffuttAttrsSimulated(t));
        // Canonicalisation: case and the "-channel" suffix don't matter.
        t = base_attrs;
        t.app_id = AsciiLower(t.app_id);
        t.board = "AMD64-TITANIUM";
        t.channel = " Stable ";
        assert(VerifyOffuttAttrsSimulated(t));
    }

    // Delta payloads are bound to the running version as their source.
    {
        MockOmahaAttrs d = base_attrs;
        d.is_delta_payload = "true";
        sign_payload(&d);
        assert(VerifyOffuttAttrsSimulated(d));
        d.current_version = "2026.12.03.0";
        assert(!VerifyOffuttAttrsSimulated(d));
    }

    // Anti-rollback: target must be strictly newer and well formed.
    // Shared golden vectors mirrored in Offutt `crates/offutt-core/src/version.rs`.
    {
        MockOmahaAttrs t = base_attrs;
        t.current_version = "2026.12.05.0";
        assert(!VerifyOffuttAttrsSimulated(t));
        t.current_version = "2026.12.06.0";
        assert(!VerifyOffuttAttrsSimulated(t));
        t.current_version = "16913.0.0";
        assert(!VerifyOffuttAttrsSimulated(t));
        t = base_attrs;
        t.manifest_version = "2026.12.05.0.1.2.3.4.5"; // 9 segments rejected
        sign_payload(&t);
        assert(!VerifyOffuttAttrsSimulated(t));
        t = base_attrs;
        t.current_version = "2026.12.05";
        assert(!VerifyOffuttAttrsSimulated(t)); // trailing-zero equal rejected
        t = base_attrs;
        t.manifest_version = "2026.12.05.0.1"; // 5 segments valid
        sign_payload(&t);
        assert(VerifyOffuttAttrsSimulated(t));
        t = base_attrs;
        t.current_version = "16093.44.0"; // 3-part ChromiumOS valid
        sign_payload(&t);
        assert(!VerifyOffuttAttrsSimulated(t)); // 2026 < 16093
        std::vector<uint64_t> a_parts, b_parts;
        for (const char *ok : {"1", "16093.44.0", "2026.12.05", "2026.12.05.0", "2026.12.05.0.1", "1.2.3.4.5.6.7.8",
                               "18446744073709551615.0.0.0", "0.0.0.0"}) {
            assert(ParseVersion(ok, &a_parts));
        }
        for (const char *bad : {"", ".1.2", "1.2.", "2026..05", "2026.12.-1.0", "2026.12.+1.0", "2026.12.05-beta",
                                "1.2.3.4.5.6.7.8.9", "18446744073709551616.0.0.0", "2026.12. 5.0"}) {
            assert(!ParseVersion(bad, &a_parts));
        }
        assert(ParseVersion("2026.12.05", &a_parts) && ParseVersion("2026.12.05.0", &b_parts));
        assert(CompareVersions(a_parts, b_parts) == 0);
        assert(ParseVersion("2026.12.10.0", &a_parts) && ParseVersion("2026.12.9.9", &b_parts));
        assert(CompareVersions(b_parts, a_parts) < 0);
    }

    // Freshness: verified on every response, including noupdate.
    {
        uint64_t new_max = 0;
        assert(VerifyFreshnessSimulated(base_attrs, &new_max) && new_max == 7);
        MockOmahaAttrs f = base_attrs;
        f.max_epoch = 7;
        assert(VerifyFreshnessSimulated(f, &new_max) && new_max == 7);
        f.max_epoch = 8;
        assert(!VerifyFreshnessSimulated(f, &new_max)); // rolled-back catalog
        f = base_attrs;
        f.now_unix = base_attrs.now_unix + 3600;
        assert(!VerifyFreshnessSimulated(f, &new_max)); // expired / replayed
        f = base_attrs;
        f.offutt_epoch = "8";
        assert(!VerifyFreshnessSimulated(f, &new_max)); // epoch not signed
        f = base_attrs;
        f.offutt_expires = std::to_string(base_attrs.now_unix + 999999);
        assert(!VerifyFreshnessSimulated(f, &new_max)); // expiry not signed
        f = base_attrs;
        sign_freshness(&f, 9, f.now_unix + kOffuttMaxCatalogTtlSecs + 1);
        assert(!VerifyFreshnessSimulated(f, &new_max)); // TTL exceeds 30d ceiling
        f = base_attrs;
        sign_freshness(&f, 9, f.now_unix + kOffuttMaxCatalogTtlSecs);
        assert(VerifyFreshnessSimulated(f, &new_max) && new_max == 9);
        f = base_attrs;
        f.board = "amd64-generic";
        assert(!VerifyFreshnessSimulated(f, &new_max)); // other board
        f = base_attrs;
        f.freshness_ed25519.clear();
        assert(!VerifyFreshnessSimulated(f, &new_max));
        f = base_attrs;
        f.offutt_epoch = "-1";
        assert(!VerifyFreshnessSimulated(f, &new_max));
        f = base_attrs;
        f.offutt_expires.clear();
        assert(!VerifyFreshnessSimulated(f, &new_max));
        f.conf_present = true;
        f.conf_text = "REQUIRE_PQC_HYBRID_SIG=false\n";
        assert(VerifyFreshnessSimulated(f, &new_max));
    }

    // XML round trip: freshness on a noupdate <updatecheck> is parsed.
    {
        MockOmahaAttrs x;
        ParseOmahaXmlFragment("<response><app><updatecheck status=\"noupdate\" OffuttEpoch=\"" +
                                  base_attrs.offutt_epoch + "\" OffuttExpires=\"" + base_attrs.offutt_expires +
                                  "\" OffuttFreshnessEd25519=\"" + base_attrs.freshness_ed25519 +
                                  "\" OffuttFreshnessMlDsa87=\"" + base_attrs.freshness_mldsa87 +
                                  "\"/></app></response>",
                              &x);
        x.ed_pem = pub_pem;
        x.ml_pem = ml_pem_in_use;
        uint64_t new_max = 0;
        assert(VerifyFreshnessSimulated(x, &new_max) && new_max == 7);
    }

    // Reject non-Offutt payload download URLs (including secondary mirror URLs)
    MockOmahaAttrs bad_dl_url = base_attrs;
    bad_dl_url.packages[0].payload_urls = {"https://evil.example/payload.bin"};
    assert(!VerifyOffuttAttrsSimulated(bad_dl_url));
    bad_dl_url.packages[0].payload_urls = {"https://offutt.ca.evil.com/payload.bin"};
    assert(!VerifyOffuttAttrsSimulated(bad_dl_url));
    bad_dl_url.packages[0].payload_urls = {"http://offutt.ca/payload.bin"};
    assert(!VerifyOffuttAttrsSimulated(bad_dl_url));
    bad_dl_url.packages[0].payload_urls = {"https://offutt.ca/payloads/payload.bin",
                                           "https://mirror.evil.example/payload.bin"};
    assert(!VerifyOffuttAttrsSimulated(bad_dl_url));

    // Reject empty payload download URL list
    MockOmahaAttrs empty_dl_urls = base_attrs;
    empty_dl_urls.packages[0].payload_urls.clear();
    assert(!VerifyOffuttAttrsSimulated(empty_dl_urls));

    // Reject wrong key type via explicit EVP_PKEY_is_a checks
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ec_kp(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"),
                                                              &EVP_PKEY_free);
    assert(ec_kp != nullptr);
    assert(EVP_PKEY_is_a(kp.get(), "ED25519") == 1);
    assert(EVP_PKEY_is_a(ec_kp.get(), "ED25519") == 0);
    std::unique_ptr<BIO, decltype(&BIO_free)> ec_bio(BIO_new(BIO_s_mem()), &BIO_free);
    assert(PEM_write_bio_PUBKEY(ec_bio.get(), ec_kp.get()) == 1);
    BUF_MEM *ec_bptr = nullptr;
    BIO_get_mem_ptr(ec_bio.get(), &ec_bptr);
    assert(ec_bptr != nullptr);
    std::string ec_pub_pem(ec_bptr->data, ec_bptr->length);
    assert(!VerifyEd25519WithSpkiPem(ec_pub_pem, sig, msg));
    MockOmahaAttrs wrong_ed_key = base_attrs;
    wrong_ed_key.ed_pem = ec_pub_pem;
    assert(!VerifyOffuttAttrsSimulated(wrong_ed_key));
#if defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
    assert(EVP_PKEY_is_a(ml_kp.get(), "ML-DSA-87") == 1);
    assert(EVP_PKEY_is_a(kp.get(), "ML-DSA-87") == 0);
    assert(!VerifyMlDsa87WithPem(pub_pem, ml_sig_raw, msg_pqc, kOffuttPayloadMldsaContext));
    MockOmahaAttrs wrong_ml_key = base_attrs;
    wrong_ml_key.ml_pem = pub_pem;
    assert(!VerifyOffuttAttrsSimulated(wrong_ml_key));
#endif

    // Reject wrong ML-DSA-87 signature length
    MockOmahaAttrs bad_sig_len = base_attrs;
    bad_sig_len.sig_mldsa87 = Base64Encode(std::string(kMlDsa87SignatureBytes - 1, '\x22'));
    assert(!VerifyOffuttAttrsSimulated(bad_sig_len));

    // Reject empty packages
    MockOmahaAttrs empty_pkgs = base_attrs;
    empty_pkgs.packages.clear();
    assert(!VerifyOffuttAttrsSimulated(empty_pkgs));

    // Reject unverified secondary package (empty or tampered hash)
    MockOmahaAttrs unverified_second = base_attrs;
    unverified_second.packages.push_back({"p2.bin", "", "1", {"https://offutt.ca/payloads/p2.bin"}});
    assert(!VerifyOffuttAttrsSimulated(unverified_second));
    unverified_second.packages[1].hash = HexEncodeLower(std::string(32, '\x99'));
    assert(!VerifyOffuttAttrsSimulated(unverified_second));

    // <package hash_sha256> must be hex (update_engine HexStringToBytes):
    // a Base64 package hash is rejected, as is a hex hash that disagrees with
    // the Base64 <action sha256>.
    MockOmahaAttrs b64_pkg_hash = base_attrs;
    b64_pkg_hash.packages[0].hash = Base64Encode(sha256_32);
    assert(!VerifyOffuttAttrsSimulated(b64_pkg_hash));
    MockOmahaAttrs action_mismatch = base_attrs;
    action_mismatch.action_sha256 = Base64Encode(std::string(32, '\x77'));
    assert(!VerifyOffuttAttrsSimulated(action_mismatch));
    MockOmahaAttrs upper_hex = base_attrs;
    for (auto &ch : upper_hex.packages[0].hash)
        ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    assert(VerifyOffuttAttrsSimulated(upper_hex));
#endif
    // PATCH-OTA-MIRROR deterministic self-tests:
    const int64_t now_ep = 1766232000;
    const std::string valid_mirror_conf = "ENTERPRISE_MIRROR_VERIFIED=true\n"
                                          "OFFUTT_MIRROR_URL=https://offutt.nas.corp.internal/\n"
                                          "OFFUTT_MIRROR_EXPIRES_EPOCH=1766318400\n";
    // Unmanaged (no conf) allows only offutt.ca.
    assert(IsAllowedOffuttUrlWithMirror("https://offutt.ca/service/update2", false, "", now_ep));
    assert(!IsAllowedOffuttUrlWithMirror("https://offutt.nas.corp.internal/service/update2", false, "", now_ep));
    // Valid unexpired mirror allows prefix match and rejects prefix spoofing / HTTP / expired / creds.
    assert(IsAllowedOffuttUrlWithMirror("https://offutt.nas.corp.internal/service/update2", true, valid_mirror_conf,
                                        now_ep));
    assert(IsAllowedOffuttUrlWithMirror("https://offutt.nas.corp.internal/payloads/a.bin", true, valid_mirror_conf,
                                        now_ep));
    assert(!IsAllowedOffuttUrlWithMirror("https://offutt.nas.corp.internal.evil/payloads/a.bin", true,
                                         valid_mirror_conf, now_ep));
    assert(!IsAllowedOffuttUrlWithMirror("https://offutt.nas.corp.internal/service/update2", true, valid_mirror_conf,
                                         1766318400));
    assert(!IsAllowedOffuttUrlWithMirror("https://offutt.nas.corp.internal/service/update2", true,
                                         "ENTERPRISE_MIRROR_VERIFIED=false\nOFFUTT_MIRROR_URL=https://"
                                         "offutt.nas.corp.internal/\nOFFUTT_MIRROR_EXPIRES_EPOCH=1766318400\n",
                                         now_ep));
    assert(!IsAllowedOffuttUrlWithMirror("http://offutt.nas.corp.internal/service/update2", true,
                                         "ENTERPRISE_MIRROR_VERIFIED=true\nOFFUTT_MIRROR_URL=http://"
                                         "offutt.nas.corp.internal/\nOFFUTT_MIRROR_EXPIRES_EPOCH=1766318400\n",
                                         now_ep));
    assert(!IsAllowedOffuttUrlWithMirror("https://user@offutt.nas.corp.internal/service/update2", true,
                                         "ENTERPRISE_MIRROR_VERIFIED=true\nOFFUTT_MIRROR_URL=https://"
                                         "user@offutt.nas.corp.internal/\nOFFUTT_MIRROR_EXPIRES_EPOCH=1766318400\n",
                                         now_ep));
    assert(!IsAllowedOffuttUrlWithMirror("https://offutt.nas.corp.internal/service/update2", true,
                                         "ENTERPRISE_MIRROR_VERIFIED=true\nOFFUTT_MIRROR_URL=https://"
                                         "offutt.nas.corp.internal\nOFFUTT_MIRROR_EXPIRES_EPOCH=1766318400\n",
                                         now_ep));
    // Reject empty/invalid hosts (PATCH-OTA-MIRROR empty-host bypass fix).
    for (const char *bad_url :
         {"https://", "https:///", "https://:443/", "https://bad..host/", "https://ok.corp/../x/"}) {
        std::string conf = std::string("ENTERPRISE_MIRROR_VERIFIED=true\nOFFUTT_MIRROR_URL=") + bad_url +
                           "\nOFFUTT_MIRROR_EXPIRES_EPOCH=1766318400\n";
        assert(!IsAllowedOffuttUrlWithMirror("https://evil.example/service/update2", true, conf, now_ep));
    }
    // Reject mirror TTL > 30 days.
    assert(!IsAllowedOffuttUrlWithMirror("https://offutt.nas.corp.internal/service/update2", true,
                                         "ENTERPRISE_MIRROR_VERIFIED=true\nOFFUTT_MIRROR_URL=https://"
                                         "offutt.nas.corp.internal/\nOFFUTT_MIRROR_EXPIRES_EPOCH=1770000000\n",
                                         now_ep));
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Split input on '\0' into fields to exercise all parsers cleanly */
    std::vector<std::string> fields(17);
    size_t idx = 0;
    for (size_t i = 0; i < size && idx < fields.size(); i++) {
        if (data[i] == 0) {
            idx++;
        } else {
            fields[idx].push_back(static_cast<char>(data[i]));
        }
    }

    std::string raw_all(reinterpret_cast<const char *>(data), size);
    std::string raw_key_out;
    (void)ExtractValidatedMlDsa87RawKey(raw_all, &raw_key_out);
    (void)ShouldRequireOffuttPqcSimulated(true, raw_all);
    (void)IsAllowedOffuttUrlWithMirror(fields[0], true, raw_all, 1766232000);

    MockOmahaAttrs attrs;
    if (!fields[0].empty() && fields[0][0] == '<') {
        ParseOmahaXmlFragment(fields[0], &attrs);
        attrs.update_url = fields[1];
        attrs.ed_pem = fields[2];
        attrs.ml_pem = fields[3];
        attrs.conf_present = !fields[4].empty();
        attrs.conf_text = fields[4];
    } else {
        attrs.update_url = fields[0];
        if (!fields[1].empty() || !fields[2].empty()) {
            std::string pkg_url =
                IsAllowedOffuttUpdateUrl(fields[0]) ? fields[0] : std::string("https://offutt.ca/payloads/payload.bin");
            attrs.packages.push_back({"payload.bin", fields[1], fields[2], {pkg_url}});
        }
        attrs.action_sha256 = fields[3];
        attrs.offutt_sha512 = fields[4];
        attrs.sig_ed25519 = fields[5];
        attrs.sig_mldsa87 = fields[6];
        attrs.ed_pem = fields[7];
        attrs.ml_pem = fields[8];
        if (!fields[9].empty() || !fields[10].empty()) {
            attrs.packages.push_back({"payload2.bin", fields[9], fields[10], {}});
        }
        attrs.conf_present = !fields[11].empty();
        attrs.conf_text = fields[11];
        attrs.manifest_version = fields[12];
        attrs.offutt_epoch = fields[13];
        attrs.offutt_expires = fields[14];
        attrs.freshness_ed25519 = fields[15];
        attrs.freshness_mldsa87 = fields[16];
    }
    uint64_t new_max_epoch = 0;
    (void)VerifyFreshnessSimulated(attrs, &new_max_epoch);
    (void)VerifyOffuttAttrsSimulated(attrs);
    return 0;
}
