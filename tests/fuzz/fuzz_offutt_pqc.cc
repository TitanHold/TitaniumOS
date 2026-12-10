/*
 * Userspace ASan/UBSan + libFuzzer harness mirroring Offutt URL pinning,
 * fail-closed ShouldRequireOffuttPqc(), PEM/raw ML-DSA-87 public key loader,
 * FIPS 204 ML-DSA-87 size/signature checks, OmahaParserXml attribute parsing,
 * and multi-package hybrid PQC payload validation from:
 *   patches/chromiumos/0002-update-engine-offutt-pinning.patch
 */
#include <cassert>
#include <cstdint>
#include <cctype>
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

constexpr char kOffuttPayloadSigDomain[] = "offutt-payload-v1:";
constexpr char kOffuttPayloadPqcSigDomain[] = "offutt-payload-pqc-v1:";
#if HAVE_OPENSSL_HEADERS && defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
constexpr char kOffuttPayloadMldsaContext[] = "offutt-payload-pqc-v1";
#endif
constexpr size_t kMlDsa87PublicKeyBytes = 2592;
constexpr size_t kMlDsa87SignatureBytes = 4627;

bool IsAllowedOffuttUpdateUrl(const std::string &update_url) {
    return update_url.rfind("https://offutt.ca/", 0) == 0;
}

std::string TrimAscii(const std::string &s) {
    size_t start = 0;
    while (start < s.size() &&
           (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        start++;
    }
    size_t end = s.size();
    while (end > start &&
           (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        end--;
    }
    return s.substr(start, end - start);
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
        std::string line = (nl == std::string::npos)
                               ? conf_text.substr(pos)
                               : conf_text.substr(pos, nl - pos);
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
    if (input.empty() || input.size() % 2 != 0)
        return false;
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
        if (hi < 0 || lo < 0)
            return false;
        out->push_back(static_cast<char>((hi << 4) | lo));
    }
    return true;
}

bool Base64DecodeStrict(const std::string &input, std::string *out) {
    static const int kDec[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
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
    static const char kEnc[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
    if (start == std::string::npos || end == std::string::npos || end <= start)
        return false;
    size_t body_off = start + std::strlen(kBeginHdr);
    if (end < body_off) return false;
    std::string body = pem.substr(body_off, end - body_off);
    std::string clean;
    clean.reserve(body.size());
    for (char c : body) {
        if (c != '\n' && c != '\r' && c != ' ' && c != '\t')
            clean.push_back(c);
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

bool VerifyEd25519WithSpkiPem(const std::string &ed_pem,
                               const std::string &sig_bytes,
                               const std::string &msg) {
    BioPtr bio(BIO_new_mem_buf(ed_pem.data(), static_cast<int>(ed_pem.size())), &BIO_free);
    if (!bio) return false;
    EvpPkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!pkey || !ctx || EVP_PKEY_is_a(pkey.get(), "ED25519") != 1) return false;
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1)
        return false;
    return EVP_DigestVerify(
               ctx.get(),
               reinterpret_cast<const uint8_t *>(sig_bytes.data()), sig_bytes.size(),
               reinterpret_cast<const uint8_t *>(msg.data()), msg.size()) == 1;
}

#if defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using EvpSignaturePtr = std::unique_ptr<EVP_SIGNATURE, decltype(&EVP_SIGNATURE_free)>;

bool VerifyMlDsa87WithPem(const std::string &ml_pem,
                          const std::string &sig_bytes,
                          const std::string &msg) {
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
        ml_pkey.reset(EVP_PKEY_new_raw_public_key_ex(
            nullptr, "ML-DSA-87", nullptr,
            reinterpret_cast<const uint8_t *>(raw.data()), raw.size()));
    }
    if (!ml_pkey || EVP_PKEY_is_a(ml_pkey.get(), "ML-DSA-87") != 1) {
        return false;
    }
    EvpPkeyCtxPtr ml_ctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, ml_pkey.get(), nullptr),
        &EVP_PKEY_CTX_free);
    EvpSignaturePtr ml_alg(EVP_SIGNATURE_fetch(nullptr, "ML-DSA-87", nullptr),
                           &EVP_SIGNATURE_free);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(
            OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
            const_cast<char *>(kOffuttPayloadMldsaContext),
            std::strlen(kOffuttPayloadMldsaContext)),
        OSSL_PARAM_construct_end()};
    if (!ml_ctx || !ml_alg ||
        EVP_PKEY_verify_message_init(ml_ctx.get(), ml_alg.get(), params) != 1) {
        return false;
    }
    return EVP_PKEY_verify(
        ml_ctx.get(),
        reinterpret_cast<const uint8_t *>(sig_bytes.data()), sig_bytes.size(),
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
};

bool IsXmlSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool IsXmlNameChar(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ':' || c == '.';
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

        if (tag == "url") {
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
                if (auto it = attrs.find("sha256"); it != attrs.end())
                    out->action_sha256 = it->second;
                if (auto it = attrs.find("OffuttSha512"); it != attrs.end())
                    out->offutt_sha512 = it->second;
                if (auto it = attrs.find("OffuttSignatureEd25519"); it != attrs.end())
                    out->sig_ed25519 = it->second;
                if (auto it = attrs.find("OffuttSignatureMlDsa87"); it != attrs.end())
                    out->sig_mldsa87 = it->second;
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

bool VerifyOffuttAttrsSimulated(const MockOmahaAttrs &a) {
    if (!IsAllowedOffuttUpdateUrl(a.update_url))
        return false;
    if (a.packages.empty())
        return false;
    for (const auto &pkg : a.packages) {
        if (pkg.payload_urls.empty())
            return false;
        for (const auto &url : pkg.payload_urls) {
            if (!IsAllowedOffuttUpdateUrl(url))
                return false;
        }
    }
    if (!ShouldRequireOffuttPqcSimulated(a.conf_present, a.conf_text)) {
        return true;
    }
    if (a.offutt_sha512.empty() || a.sig_ed25519.empty() || a.sig_mldsa87.empty())
        return false;

    std::string sha512_bytes, ed_sig, ml_sig, ml_raw;
    if (!Base64DecodeStrict(a.offutt_sha512, &sha512_bytes) || sha512_bytes.size() != 64 ||
        !Base64DecodeStrict(a.sig_ed25519, &ed_sig) || ed_sig.size() != 64 ||
        !Base64DecodeStrict(a.sig_mldsa87, &ml_sig) || ml_sig.size() != kMlDsa87SignatureBytes)
        return false;

    bool has_valid_custom_ml_key = ExtractValidatedMlDsa87RawKey(a.ml_pem, &ml_raw);
    (void)has_valid_custom_ml_key;

    for (const auto &pkg : a.packages) {
        if (pkg.hash.empty() || pkg.size.empty())
            return false;
        uint64_t payload_size = 0;
        if (!ParseStrictUint64(pkg.size, &payload_size))
            return false;

        // update_engine decodes <package hash_sha256> with base::HexStringToBytes.
        std::string sha256_bytes;
        if (!HexDecodeStrict(pkg.hash, &sha256_bytes) || sha256_bytes.size() != 32)
            return false;
        if (!a.action_sha256.empty()) {
            std::string action_sha256_bytes;
            if (!Base64DecodeStrict(a.action_sha256, &action_sha256_bytes) ||
                action_sha256_bytes != sha256_bytes)
                return false;
        }

        uint8_t le_size[8];
        for (int i = 0; i < 8; i++)
            le_size[i] = static_cast<uint8_t>((payload_size >> (8 * i)) & 0xffU);

        std::string msg_ed;
        msg_ed.append(kOffuttPayloadSigDomain);
        msg_ed.append(sha256_bytes);
        msg_ed.append(reinterpret_cast<const char *>(le_size), sizeof(le_size));

        std::string msg_pqc;
        msg_pqc.append(kOffuttPayloadPqcSigDomain);
        msg_pqc.append(sha256_bytes);
        msg_pqc.append(sha512_bytes);
        msg_pqc.append(reinterpret_cast<const char *>(le_size), sizeof(le_size));

#if HAVE_OPENSSL_HEADERS
        if (!VerifyEd25519WithSpkiPem(a.ed_pem, ed_sig, msg_ed))
            return false;
#if defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
        if (!VerifyMlDsa87WithPem(a.ml_pem, ml_sig, msg_pqc))
            return false;
#else
        (void)msg_pqc;
        if (!has_valid_custom_ml_key)
            return false;
#endif
#else
        (void)msg_ed;
        (void)msg_pqc;
        if (!has_valid_custom_ml_key)
            return false;
#endif
    }
    return true;
}

}  // namespace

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
        "-----END OFFUTT ML-DSA-87 PUBLIC KEY----------BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----",
        &raw));
    assert(ExtractCustomMlDsa87RawKey(
        "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----\nAAAA\n-----END OFFUTT ML-DSA-87 PUBLIC KEY-----",
        &raw));
    assert(raw.size() == 3);

    std::string valid_ml_pem =
        "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----\n" +
        Base64Encode(std::string(kMlDsa87PublicKeyBytes, '\x11')) +
        "\n-----END OFFUTT ML-DSA-87 PUBLIC KEY-----\n";
    std::string short_ml_pem =
        "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----\n" +
        Base64Encode(std::string(kMlDsa87PublicKeyBytes - 1, '\x11')) +
        "\n-----END OFFUTT ML-DSA-87 PUBLIC KEY-----\n";
    std::string long_ml_pem =
        "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----\n" +
        Base64Encode(std::string(kMlDsa87PublicKeyBytes + 1, '\x11')) +
        "\n-----END OFFUTT ML-DSA-87 PUBLIC KEY-----\n";
    assert(ExtractValidatedMlDsa87RawKey(valid_ml_pem, &raw) &&
           raw.size() == kMlDsa87PublicKeyBytes);
    assert(!ExtractValidatedMlDsa87RawKey(short_ml_pem, &raw));
    assert(!ExtractValidatedMlDsa87RawKey(long_ml_pem, &raw));

    // Omaha XML attribute boundary parsing (including multi-package & malformed quotes)
    MockOmahaAttrs xml_attrs;
    ParseOmahaXmlFragment(
        "<response><app><updatecheck status=\"ok\"><urls>"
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
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> kp(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), &EVP_PKEY_free);
    assert(kp != nullptr);

    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
    assert(PEM_write_bio_PUBKEY(bio.get(), kp.get()) == 1);
    BUF_MEM *bptr = nullptr;
    BIO_get_mem_ptr(bio.get(), &bptr);
    std::string pub_pem(bptr->data, bptr->length);

    std::string sha256_32(32, '\x42');
    std::string sha512_64(64, '\x55');
    uint8_t le_size[8] = {1, 0, 0, 0, 0, 0, 0, 0};
    std::string msg = std::string(kOffuttPayloadSigDomain) + sha256_32 +
                      std::string(reinterpret_cast<const char *>(le_size), 8);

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
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ml_kp(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"), &EVP_PKEY_free);
    assert(ml_kp != nullptr);
    std::unique_ptr<BIO, decltype(&BIO_free)> ml_bio(BIO_new(BIO_s_mem()), &BIO_free);
    assert(PEM_write_bio_PUBKEY(ml_bio.get(), ml_kp.get()) == 1);
    BUF_MEM *ml_bptr = nullptr;
    BIO_get_mem_ptr(ml_bio.get(), &ml_bptr);
    ml_pem_in_use.assign(ml_bptr->data, ml_bptr->length);

    std::string msg_pqc = std::string(kOffuttPayloadPqcSigDomain) + sha256_32 + sha512_64 +
                          std::string(reinterpret_cast<const char *>(le_size), 8);
    EvpPkeyCtxPtr sctx(EVP_PKEY_CTX_new_from_pkey(nullptr, ml_kp.get(), nullptr), &EVP_PKEY_CTX_free);
    EvpSignaturePtr salg(EVP_SIGNATURE_fetch(nullptr, "ML-DSA-87", nullptr), &EVP_SIGNATURE_free);
    OSSL_PARAM sparams[] = {
        OSSL_PARAM_construct_octet_string(
            OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
            const_cast<char *>(kOffuttPayloadMldsaContext),
            std::strlen(kOffuttPayloadMldsaContext)),
        OSSL_PARAM_construct_end()};
    assert(sctx && salg);
    assert(EVP_PKEY_sign_message_init(sctx.get(), salg.get(), sparams) == 1);
    size_t ml_sig_len = kMlDsa87SignatureBytes;
    std::string ml_sig_raw(kMlDsa87SignatureBytes, '\0');
    assert(EVP_PKEY_sign(sctx.get(),
                         reinterpret_cast<uint8_t *>(&ml_sig_raw[0]), &ml_sig_len,
                         reinterpret_cast<const uint8_t *>(msg_pqc.data()), msg_pqc.size()) == 1);
    assert(ml_sig_len == kMlDsa87SignatureBytes);
    ml_sig_b64 = Base64Encode(ml_sig_raw);
    assert(VerifyMlDsa87WithPem(ml_pem_in_use, ml_sig_raw, msg_pqc));
    ml_sig_raw[0] ^= 0x01;
    assert(!VerifyMlDsa87WithPem(ml_pem_in_use, ml_sig_raw, msg_pqc));
#endif

    // Multi-package fail-closed verification checks
    MockOmahaAttrs base_attrs;
    base_attrs.update_url = "https://offutt.ca/service/update2";
    base_attrs.packages = {{"payload.bin", HexEncodeLower(sha256_32), "1",
                            {"https://offutt.ca/payloads/payload.bin"}}};
    base_attrs.action_sha256 = Base64Encode(sha256_32);
    base_attrs.offutt_sha512 = Base64Encode(sha512_64);
    base_attrs.sig_ed25519 = Base64Encode(sig);
    base_attrs.sig_mldsa87 = ml_sig_b64;
    base_attrs.ed_pem = pub_pem;
    base_attrs.ml_pem = ml_pem_in_use;
    assert(VerifyOffuttAttrsSimulated(base_attrs));

    // Reject non-Offutt payload download URLs (including secondary mirror URLs)
    MockOmahaAttrs bad_dl_url = base_attrs;
    bad_dl_url.packages[0].payload_urls = {"https://evil.example/payload.bin"};
    assert(!VerifyOffuttAttrsSimulated(bad_dl_url));
    bad_dl_url.packages[0].payload_urls = {"https://offutt.ca.evil.com/payload.bin"};
    assert(!VerifyOffuttAttrsSimulated(bad_dl_url));
    bad_dl_url.packages[0].payload_urls = {"http://offutt.ca/payload.bin"};
    assert(!VerifyOffuttAttrsSimulated(bad_dl_url));
    bad_dl_url.packages[0].payload_urls = {
        "https://offutt.ca/payloads/payload.bin",
        "https://mirror.evil.example/payload.bin"};
    assert(!VerifyOffuttAttrsSimulated(bad_dl_url));

    // Reject empty payload download URL list
    MockOmahaAttrs empty_dl_urls = base_attrs;
    empty_dl_urls.packages[0].payload_urls.clear();
    assert(!VerifyOffuttAttrsSimulated(empty_dl_urls));

    // Reject wrong key type via explicit EVP_PKEY_is_a checks
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ec_kp(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"), &EVP_PKEY_free);
    assert(ec_kp != nullptr);
    assert(EVP_PKEY_is_a(kp.get(), "ED25519") == 1);
    assert(EVP_PKEY_is_a(ec_kp.get(), "ED25519") == 0);
    std::unique_ptr<BIO, decltype(&BIO_free)> ec_bio(BIO_new(BIO_s_mem()), &BIO_free);
    assert(PEM_write_bio_PUBKEY(ec_bio.get(), ec_kp.get()) == 1);
    BUF_MEM *ec_bptr = nullptr;
    BIO_get_mem_ptr(ec_bio.get(), &ec_bptr);
    std::string ec_pub_pem(ec_bptr->data, ec_bptr->length);
    assert(!VerifyEd25519WithSpkiPem(ec_pub_pem, sig, msg));
    MockOmahaAttrs wrong_ed_key = base_attrs;
    wrong_ed_key.ed_pem = ec_pub_pem;
    assert(!VerifyOffuttAttrsSimulated(wrong_ed_key));
#if defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x30500000L)
    assert(EVP_PKEY_is_a(ml_kp.get(), "ML-DSA-87") == 1);
    assert(EVP_PKEY_is_a(kp.get(), "ML-DSA-87") == 0);
    assert(!VerifyMlDsa87WithPem(pub_pem, ml_sig_raw, msg_pqc));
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
    unverified_second.packages.push_back(
        {"p2.bin", "", "1", {"https://offutt.ca/payloads/p2.bin"}});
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
    for (auto &ch : upper_hex.packages[0].hash) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    assert(VerifyOffuttAttrsSimulated(upper_hex));
#endif
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Split input on '\0' into fields to exercise all parsers cleanly */
    std::vector<std::string> fields(12);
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
            attrs.packages.push_back({"payload.bin", fields[1], fields[2], {}});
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
    }
    (void)VerifyOffuttAttrsSimulated(attrs);
    return 0;
}
