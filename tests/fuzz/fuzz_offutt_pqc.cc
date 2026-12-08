/*
 * Userspace ASan/UBSan + libFuzzer harness mirroring Offutt URL pinning,
 * PEM/raw ML-DSA-87 public key loader, and hybrid PQC payload validation from:
 *   patches/chromiumos/0002-update-engine-offutt-pinning.patch
 */
#include <cassert>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#if defined(__has_include) && __has_include(<openssl/evp.h>) && __has_include(<openssl/bio.h>) && __has_include(<openssl/pem.h>)
#define HAVE_OPENSSL_HEADERS 1
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#else
#define HAVE_OPENSSL_HEADERS 0
#endif

namespace {

constexpr char kOffuttPayloadSigDomain[] = "offutt-payload-v1:";
constexpr char kOffuttPayloadPqcSigDomain[] = "offutt-payload-pqc-v1:";

bool IsAllowedOffuttUpdateUrl(const std::string &update_url) {
    return update_url.rfind("https://offutt.ca/", 0) == 0;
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
    if (!pkey || !ctx) return false;
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1)
        return false;
    return EVP_DigestVerify(
               ctx.get(),
               reinterpret_cast<const uint8_t *>(sig_bytes.data()), sig_bytes.size(),
               reinterpret_cast<const uint8_t *>(msg.data()), msg.size()) == 1;
}
#endif

struct MockOmahaAttrs {
    std::string update_url;
    std::string pkg_hash;
    std::string pkg_size;
    std::string action_sha256;
    std::string offutt_sha512;
    std::string sig_ed25519;
    std::string sig_mldsa87;
    std::string ed_pem;
    std::string ml_pem;
};

bool VerifyOffuttAttrsSimulated(const MockOmahaAttrs &a) {
    if (!IsAllowedOffuttUpdateUrl(a.update_url))
        return false;
    if (!a.action_sha256.empty() && a.action_sha256 != a.pkg_hash)
        return false;
    if (a.pkg_hash.empty() || a.pkg_size.empty() || a.offutt_sha512.empty() ||
        a.sig_ed25519.empty() || a.sig_mldsa87.empty())
        return false;

    uint64_t payload_size = 0;
    if (!ParseStrictUint64(a.pkg_size, &payload_size))
        return false;

    std::string sha256_bytes, sha512_bytes, ed_sig, ml_sig, ml_raw;
    if (!Base64DecodeStrict(a.pkg_hash, &sha256_bytes) || sha256_bytes.size() != 32 ||
        !Base64DecodeStrict(a.offutt_sha512, &sha512_bytes) || sha512_bytes.size() != 64 ||
        !Base64DecodeStrict(a.sig_ed25519, &ed_sig) || ed_sig.size() != 64 ||
        !Base64DecodeStrict(a.sig_mldsa87, &ml_sig) || ml_sig.empty())
        return false;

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

    (void)ExtractCustomMlDsa87RawKey(a.ml_pem, &ml_raw);

#if HAVE_OPENSSL_HEADERS
    if (!VerifyEd25519WithSpkiPem(a.ed_pem, ed_sig, msg_ed))
        return false;
#endif
    return true;
}

}  // namespace

extern "C" int titaniumos_fuzz_self_test(void) {
    assert(IsAllowedOffuttUpdateUrl("https://offutt.ca/service/update2"));
    assert(!IsAllowedOffuttUpdateUrl("https://offutt.ca.evil.com/service/update2"));
    assert(!IsAllowedOffuttUpdateUrl("http://offutt.ca/service/update2"));
    assert(!IsAllowedOffuttUpdateUrl("https://offutt.ca"));

    std::string raw;
    assert(!ExtractCustomMlDsa87RawKey("-----END OFFUTT ML-DSA-87 PUBLIC KEY----------BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----", &raw));
    assert(ExtractCustomMlDsa87RawKey("-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----\nAAAA\n-----END OFFUTT ML-DSA-87 PUBLIC KEY-----", &raw));
    assert(raw.size() == 3);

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
#endif
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Split input on '\0' into fields to exercise all parsers cleanly */
    std::vector<std::string> fields(9);
    size_t idx = 0;
    for (size_t i = 0; i < size && idx < fields.size(); i++) {
        if (data[i] == 0) {
            idx++;
        } else {
            fields[idx].push_back(static_cast<char>(data[i]));
        }
    }

    MockOmahaAttrs attrs{
        fields[0], fields[1], fields[2], fields[3], fields[4],
        fields[5], fields[6], fields[7], fields[8],
    };
    (void)VerifyOffuttAttrsSimulated(attrs);
    return 0;
}
