/**
 * @file qrypton.hpp
 * @brief Modern, zero-overhead C++20 RAII bindings for Qrypton Post-Quantum Cryptography.
 *
 * All secret handles and decrypted buffers are move-only and deterministically wiped
 * on destruction via the Rust `qrypton-ffi` C ABI.
 */

#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "qrypton.h"

namespace qrypton {

inline constexpr std::size_t kKemPublicKeyLen = QRYPTON_KEM_PUBLIC_KEY_LEN;
inline constexpr std::size_t kKemCiphertextLen = QRYPTON_KEM_CIPHERTEXT_LEN;
inline constexpr std::size_t kKemSeedLen = QRYPTON_KEM_SECRET_SEED_LEN;
inline constexpr std::size_t kSharedSecretLen = QRYPTON_SHARED_SECRET_LEN;
inline constexpr std::size_t kVerifyingKeyLen = QRYPTON_SIG_VERIFYING_KEY_LEN;
inline constexpr std::size_t kSignatureLen = QRYPTON_SIG_SIGNATURE_LEN;
inline constexpr std::size_t kSigSeedLen = QRYPTON_SIG_SECRET_SEED_LEN;
inline constexpr std::size_t kSlhDsa256fVkLen = QRYPTON_SLH_DSA_256F_VK_LEN;
inline constexpr std::size_t kSlhDsa256fSkLen = QRYPTON_SLH_DSA_256F_SK_LEN;
inline constexpr std::size_t kSlhDsa256fSigLen = QRYPTON_SLH_DSA_256F_SIG_LEN;
inline constexpr std::size_t kSlhDsa256sVkLen = QRYPTON_SLH_DSA_256S_VK_LEN;
inline constexpr std::size_t kSlhDsa256sSkLen = QRYPTON_SLH_DSA_256S_SK_LEN;
inline constexpr std::size_t kSlhDsa256sSigLen = QRYPTON_SLH_DSA_256S_SIG_LEN;
inline constexpr std::size_t kAeadKeyLen = QRYPTON_AEAD_KEY_LEN;
inline constexpr std::size_t kFingerprintLen = QRYPTON_FINGERPRINT_LEN;
inline constexpr std::size_t kSessionIdLen = QRYPTON_SESSION_ID_LEN;
inline constexpr uint32_t kDefaultChunkSize = QRYPTON_DEFAULT_CHUNK_SIZE;
inline constexpr std::size_t kHkdfMaxOutputLen = QRYPTON_HKDF_MAX_OUTPUT_LEN;
inline constexpr std::size_t kHandshakeInitLen = QRYPTON_HANDSHAKE_INIT_LEN;
inline constexpr std::size_t kHandshakeResponseLen = QRYPTON_HANDSHAKE_RESPONSE_LEN;
inline constexpr std::size_t kAuthHandshakeInitLen = QRYPTON_AUTH_HANDSHAKE_INIT_LEN;
inline constexpr std::size_t kAuthHandshakeResponseLen = QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN;

class Error final : public std::runtime_error {
public:
    explicit Error(QryptonStatus code)
        : std::runtime_error(qrypton_status_message(code)), code_(code) {}

    [[nodiscard]] QryptonStatus code() const noexcept { return code_; }

private:
    QryptonStatus code_;
};

namespace detail {
inline void check(QryptonStatus st) {
    if (st != QRYPTON_OK) {
        throw Error(st);
    }
}

struct OwnedBuffer final {
    QryptonBuffer raw{nullptr, 0, 0, 0};

    OwnedBuffer() = default;
    ~OwnedBuffer() { qrypton_buffer_free(&raw); }

    OwnedBuffer(const OwnedBuffer &) = delete;
    OwnedBuffer &operator=(const OwnedBuffer &) = delete;

    OwnedBuffer(OwnedBuffer &&other) noexcept : raw(other.raw) {
        other.raw = {nullptr, 0, 0, 0};
    }

    OwnedBuffer &operator=(OwnedBuffer &&other) noexcept {
        if (this != &other) {
            qrypton_buffer_free(&raw);
            raw = other.raw;
            other.raw = {nullptr, 0, 0, 0};
        }
        return *this;
    }

    [[nodiscard]] std::vector<uint8_t> to_vector() const {
        if (raw.len == 0 || raw.data == nullptr) {
            return {};
        }
        return std::vector<uint8_t>(raw.data, raw.data + raw.len);
    }
};
} // namespace detail

/** Move-only self-zeroizing plaintext buffer backed by Rust's `QryptonBuffer`. */
class SecureBytes final {
public:
    SecureBytes() = default;
    explicit SecureBytes(detail::OwnedBuffer &&buf) noexcept : buf_(std::move(buf)) {}

    SecureBytes(const SecureBytes &) = delete;
    SecureBytes &operator=(const SecureBytes &) = delete;
    SecureBytes(SecureBytes &&) noexcept = default;
    SecureBytes &operator=(SecureBytes &&) noexcept = default;

    [[nodiscard]] std::span<const uint8_t> span() const noexcept {
        if (buf_.raw.len == 0 || buf_.raw.data == nullptr) {
            return {};
        }
        return {buf_.raw.data, buf_.raw.len};
    }

    [[nodiscard]] std::size_t size() const noexcept { return buf_.raw.len; }
    [[nodiscard]] bool empty() const noexcept { return buf_.raw.len == 0; }

    [[nodiscard]] std::string to_string() const {
        auto s = span();
        return std::string(reinterpret_cast<const char *>(s.data()), s.size());
    }

private:
    detail::OwnedBuffer buf_;
};

/** Fixed-size self-zeroizing array for shared secrets and backup seeds. */
template <std::size_t N>
class SecretArray final {
public:
    SecretArray() = default;
    ~SecretArray() { qrypton_secure_zero(data_.data(), data_.size()); }

    SecretArray(const SecretArray &) = delete;
    SecretArray &operator=(const SecretArray &) = delete;

    SecretArray(SecretArray &&other) noexcept : data_(other.data_) {
        qrypton_secure_zero(other.data_.data(), other.data_.size());
    }

    SecretArray &operator=(SecretArray &&other) noexcept {
        if (this != &other) {
            qrypton_secure_zero(data_.data(), data_.size());
            data_ = other.data_;
            qrypton_secure_zero(other.data_.data(), other.data_.size());
        }
        return *this;
    }

    [[nodiscard]] std::span<const uint8_t, N> span() const noexcept { return data_; }
    [[nodiscard]] uint8_t *raw_mut() noexcept { return data_.data(); }

private:
    std::array<uint8_t, N> data_{};
};

inline std::string_view version() noexcept { return qrypton_version(); }

inline void harden_process() { detail::check(qrypton_harden_process()); }

/** SP 800-90B health-tested kernel CSPRNG. */
class Rng final {
public:
    Rng() { detail::check(qrypton_rng_new(&handle_)); }
    ~Rng() { qrypton_rng_free(handle_); }

    Rng(const Rng &) = delete;
    Rng &operator=(const Rng &) = delete;
    Rng(Rng &&other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    Rng &operator=(Rng &&other) noexcept {
        if (this != &other) {
            qrypton_rng_free(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    void fill(std::span<uint8_t> out) {
        detail::check(qrypton_rng_fill(handle_, out.data(), out.size()));
    }

    [[nodiscard]] QryptonRngHandle *raw() noexcept { return handle_; }

private:
    QryptonRngHandle *handle_{nullptr};
};

/** Hybrid KEM Secret Key (X25519 + ML-KEM-1024). */
class KemSecretKey final {
public:
    using PublicKey = std::array<uint8_t, kKemPublicKeyLen>;
    using Ciphertext = std::array<uint8_t, kKemCiphertextLen>;

    static KemSecretKey generate(Rng &rng) {
        KemSecretKey key;
        detail::check(qrypton_kem_keypair_generate(rng.raw(), &key.handle_, key.pk_.data()));
        return key;
    }

    static KemSecretKey from_seed(std::span<const uint8_t, kKemSeedLen> seed) {
        KemSecretKey key;
        detail::check(qrypton_kem_secret_from_seed(seed.data(), &key.handle_, key.pk_.data()));
        return key;
    }

    ~KemSecretKey() { qrypton_kem_secret_free(handle_); }
    KemSecretKey(const KemSecretKey &) = delete;
    KemSecretKey &operator=(const KemSecretKey &) = delete;
    KemSecretKey(KemSecretKey &&other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)), pk_(other.pk_) {}
    KemSecretKey &operator=(KemSecretKey &&other) noexcept {
        if (this != &other) {
            qrypton_kem_secret_free(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
            pk_ = other.pk_;
        }
        return *this;
    }

    [[nodiscard]] const PublicKey &public_key() const noexcept { return pk_; }

    [[nodiscard]] SecretArray<kKemSeedLen> export_seed() const {
        SecretArray<kKemSeedLen> out;
        detail::check(qrypton_kem_secret_export_seed(handle_, out.raw_mut()));
        return out;
    }

    [[nodiscard]] SecretArray<kSharedSecretLen> decapsulate(
        std::span<const uint8_t, kKemCiphertextLen> ct) const {
        SecretArray<kSharedSecretLen> ss;
        detail::check(qrypton_kem_decapsulate(handle_, ct.data(), ss.raw_mut()));
        return ss;
    }

    [[nodiscard]] const QryptonKemSecretKeyHandle *raw() const noexcept { return handle_; }

private:
    KemSecretKey() = default;
    QryptonKemSecretKeyHandle *handle_{nullptr};
    PublicKey pk_{};
};

inline std::array<uint8_t, kFingerprintLen> kem_public_key_fingerprint(
    std::span<const uint8_t, kKemPublicKeyLen> public_key) {
    std::array<uint8_t, kFingerprintLen> fp{};
    detail::check(qrypton_kem_public_key_fingerprint(public_key.data(), fp.data()));
    return fp;
}

inline std::pair<KemSecretKey::Ciphertext, SecretArray<kSharedSecretLen>> kem_encapsulate(
    std::span<const uint8_t, kKemPublicKeyLen> recipient_pk, Rng &rng) {
    KemSecretKey::Ciphertext ct{};
    SecretArray<kSharedSecretLen> ss;
    detail::check(qrypton_kem_encapsulate(recipient_pk.data(), rng.raw(), ct.data(), ss.raw_mut()));
    return {ct, std::move(ss)};
}

/** Hybrid Signing Key (Ed25519 + ML-DSA-87). */
class SigningKey final {
public:
    using VerifyingKey = std::array<uint8_t, kVerifyingKeyLen>;
    using Signature = std::array<uint8_t, kSignatureLen>;

    static SigningKey generate(Rng &rng) {
        SigningKey key;
        detail::check(qrypton_sig_keypair_generate(rng.raw(), &key.handle_, key.vk_.data()));
        return key;
    }

    static SigningKey from_seed(std::span<const uint8_t, kSigSeedLen> seed) {
        SigningKey key;
        detail::check(qrypton_sig_secret_from_seed(seed.data(), &key.handle_, key.vk_.data()));
        return key;
    }

    ~SigningKey() { qrypton_sig_secret_free(handle_); }
    SigningKey(const SigningKey &) = delete;
    SigningKey &operator=(const SigningKey &) = delete;
    SigningKey(SigningKey &&other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)), vk_(other.vk_) {}
    SigningKey &operator=(SigningKey &&other) noexcept {
        if (this != &other) {
            qrypton_sig_secret_free(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
            vk_ = other.vk_;
        }
        return *this;
    }

    [[nodiscard]] const VerifyingKey &verifying_key() const noexcept { return vk_; }

    [[nodiscard]] SecretArray<kSigSeedLen> export_seed() const {
        SecretArray<kSigSeedLen> out;
        detail::check(qrypton_sig_secret_export_seed(handle_, out.raw_mut()));
        return out;
    }

    [[nodiscard]] Signature sign(
        std::span<const uint8_t> msg, std::span<const uint8_t> ctx, Rng &rng) const {
        Signature sig{};
        detail::check(qrypton_sig_sign(
            handle_, msg.data(), msg.size(), ctx.data(), ctx.size(), rng.raw(), sig.data()));
        return sig;
    }

    [[nodiscard]] const QryptonSigningKeyHandle *raw() const noexcept { return handle_; }

private:
    SigningKey() = default;
    QryptonSigningKeyHandle *handle_{nullptr};
    VerifyingKey vk_{};
};

inline std::array<uint8_t, kFingerprintLen> sig_verifying_key_fingerprint(
    std::span<const uint8_t, kVerifyingKeyLen> vk) {
    std::array<uint8_t, kFingerprintLen> fp{};
    detail::check(qrypton_sig_verifying_key_fingerprint(vk.data(), fp.data()));
    return fp;
}

inline void verify_signature(
    std::span<const uint8_t, kVerifyingKeyLen> vk,
    std::span<const uint8_t> msg,
    std::span<const uint8_t> ctx,
    std::span<const uint8_t, kSignatureLen> sig) {
    detail::check(qrypton_sig_verify(
        vk.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data()));
}

/** FIPS 205 SLH-DSA-SHAKE-256f Stateless Hash-Based Root Signing Key. */
class SlhDsa256fKey final {
public:
    using VerifyingKey = std::array<uint8_t, kSlhDsa256fVkLen>;

    static SlhDsa256fKey generate(Rng &rng) {
        SlhDsa256fKey key;
        detail::check(qrypton_slh_dsa_256f_keypair_generate(rng.raw(), &key.handle_, key.vk_.data()));
        return key;
    }

    static SlhDsa256fKey from_bytes(std::span<const uint8_t, kSlhDsa256fSkLen> raw) {
        SlhDsa256fKey key;
        detail::check(qrypton_slh_dsa_256f_secret_from_bytes(raw.data(), &key.handle_, key.vk_.data()));
        return key;
    }

    ~SlhDsa256fKey() { qrypton_slh_dsa_256f_secret_free(handle_); }
    SlhDsa256fKey(const SlhDsa256fKey &) = delete;
    SlhDsa256fKey &operator=(const SlhDsa256fKey &) = delete;
    SlhDsa256fKey(SlhDsa256fKey &&other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)), vk_(other.vk_) {}
    SlhDsa256fKey &operator=(SlhDsa256fKey &&other) noexcept {
        if (this != &other) {
            qrypton_slh_dsa_256f_secret_free(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
            vk_ = other.vk_;
        }
        return *this;
    }

    [[nodiscard]] const VerifyingKey &verifying_key() const noexcept { return vk_; }

    [[nodiscard]] SecretArray<kSlhDsa256fSkLen> export_bytes() const {
        SecretArray<kSlhDsa256fSkLen> out;
        detail::check(qrypton_slh_dsa_256f_secret_export_bytes(handle_, out.raw_mut()));
        return out;
    }

    [[nodiscard]] std::vector<uint8_t> sign(
        std::span<const uint8_t> msg, std::span<const uint8_t> ctx, Rng &rng) const {
        detail::OwnedBuffer buf;
        detail::check(qrypton_slh_dsa_256f_sign(
            handle_, msg.data(), msg.size(), ctx.data(), ctx.size(), rng.raw(), &buf.raw));
        return buf.to_vector();
    }

private:
    SlhDsa256fKey() = default;
    QryptonSlhDsa256fKeyHandle *handle_{nullptr};
    VerifyingKey vk_{};
};

inline std::array<uint8_t, kFingerprintLen> slh_dsa_256f_verifying_key_fingerprint(
    std::span<const uint8_t, kSlhDsa256fVkLen> vk) {
    std::array<uint8_t, kFingerprintLen> fp{};
    detail::check(qrypton_slh_dsa_256f_verifying_key_fingerprint(vk.data(), fp.data()));
    return fp;
}

inline void slh_dsa_256f_verify(
    std::span<const uint8_t, kSlhDsa256fVkLen> vk,
    std::span<const uint8_t> msg,
    std::span<const uint8_t> ctx,
    std::span<const uint8_t> sig) {
    detail::check(qrypton_slh_dsa_256f_verify(
        vk.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size()));
}

/** FIPS 205 SLH-DSA-SHAKE-256s Stateless Hash-Based Root Signing Key. */
class SlhDsa256sKey final {
public:
    using VerifyingKey = std::array<uint8_t, kSlhDsa256sVkLen>;

    static SlhDsa256sKey generate(Rng &rng) {
        SlhDsa256sKey key;
        detail::check(qrypton_slh_dsa_256s_keypair_generate(rng.raw(), &key.handle_, key.vk_.data()));
        return key;
    }

    static SlhDsa256sKey from_bytes(std::span<const uint8_t, kSlhDsa256sSkLen> raw) {
        SlhDsa256sKey key;
        detail::check(qrypton_slh_dsa_256s_secret_from_bytes(raw.data(), &key.handle_, key.vk_.data()));
        return key;
    }

    ~SlhDsa256sKey() { qrypton_slh_dsa_256s_secret_free(handle_); }
    SlhDsa256sKey(const SlhDsa256sKey &) = delete;
    SlhDsa256sKey &operator=(const SlhDsa256sKey &) = delete;
    SlhDsa256sKey(SlhDsa256sKey &&other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)), vk_(other.vk_) {}
    SlhDsa256sKey &operator=(SlhDsa256sKey &&other) noexcept {
        if (this != &other) {
            qrypton_slh_dsa_256s_secret_free(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
            vk_ = other.vk_;
        }
        return *this;
    }

    [[nodiscard]] const VerifyingKey &verifying_key() const noexcept { return vk_; }

    [[nodiscard]] SecretArray<kSlhDsa256sSkLen> export_bytes() const {
        SecretArray<kSlhDsa256sSkLen> out;
        detail::check(qrypton_slh_dsa_256s_secret_export_bytes(handle_, out.raw_mut()));
        return out;
    }

    [[nodiscard]] std::vector<uint8_t> sign(
        std::span<const uint8_t> msg, std::span<const uint8_t> ctx, Rng &rng) const {
        detail::OwnedBuffer buf;
        detail::check(qrypton_slh_dsa_256s_sign(
            handle_, msg.data(), msg.size(), ctx.data(), ctx.size(), rng.raw(), &buf.raw));
        return buf.to_vector();
    }

private:
    SlhDsa256sKey() = default;
    QryptonSlhDsa256sKeyHandle *handle_{nullptr};
    VerifyingKey vk_{};
};

inline std::array<uint8_t, kFingerprintLen> slh_dsa_256s_verifying_key_fingerprint(
    std::span<const uint8_t, kSlhDsa256sVkLen> vk) {
    std::array<uint8_t, kFingerprintLen> fp{};
    detail::check(qrypton_slh_dsa_256s_verifying_key_fingerprint(vk.data(), fp.data()));
    return fp;
}

inline void slh_dsa_256s_verify(
    std::span<const uint8_t, kSlhDsa256sVkLen> vk,
    std::span<const uint8_t> msg,
    std::span<const uint8_t> ctx,
    std::span<const uint8_t> sig) {
    detail::check(qrypton_slh_dsa_256s_verify(
        vk.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data(), sig.size()));
}

/** Zeroizing RFC 5869 HKDF-SHA3-512 key derivation. */
inline void hkdf_sha3_512(
    std::span<const uint8_t> salt,
    std::span<const uint8_t> ikm,
    std::span<const uint8_t> info,
    std::span<uint8_t> out_key) {
    detail::check(qrypton_hkdf_sha3_512(
        salt.data(), salt.size(), ikm.data(), ikm.size(), info.data(), info.size(),
        out_key.data(), out_key.size()));
}

/** Key-Committing AEAD Key (XChaCha20-Poly1305 + 256-bit CMT-4). */
class AeadKey final {
public:
    static AeadKey generate(Rng &rng) {
        AeadKey k;
        detail::check(qrypton_aead_key_generate(rng.raw(), &k.handle_));
        return k;
    }

    static AeadKey from_bytes(std::span<const uint8_t, kAeadKeyLen> raw) {
        AeadKey k;
        detail::check(qrypton_aead_key_from_bytes(raw.data(), &k.handle_));
        return k;
    }

    ~AeadKey() { qrypton_aead_key_free(handle_); }
    AeadKey(const AeadKey &) = delete;
    AeadKey &operator=(const AeadKey &) = delete;
    AeadKey(AeadKey &&other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    AeadKey &operator=(AeadKey &&other) noexcept {
        if (this != &other) {
            qrypton_aead_key_free(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] std::vector<uint8_t> encrypt(
        std::span<const uint8_t> plaintext, std::span<const uint8_t> aad, Rng &rng) const {
        detail::OwnedBuffer buf;
        detail::check(qrypton_aead_encrypt(
            handle_, rng.raw(), plaintext.data(), plaintext.size(), aad.data(), aad.size(),
            &buf.raw));
        return buf.to_vector();
    }

    [[nodiscard]] SecureBytes decrypt(
        std::span<const uint8_t> ciphertext, std::span<const uint8_t> aad) const {
        detail::OwnedBuffer buf;
        detail::check(qrypton_aead_decrypt(
            handle_, ciphertext.data(), ciphertext.size(), aad.data(), aad.size(), &buf.raw));
        return SecureBytes(std::move(buf));
    }

    uint64_t encrypt_file(
        const std::filesystem::path &input_path,
        const std::filesystem::path &output_path,
        std::span<const uint8_t> aad,
        uint32_t chunk_size,
        Rng &rng) const {
        const auto in_s = input_path.string();
        const auto out_s = output_path.string();
        uint64_t bytes = 0;
        detail::check(qrypton_aead_encrypt_file(
            handle_, in_s.c_str(), out_s.c_str(), aad.data(), aad.size(), chunk_size,
            rng.raw(), &bytes));
        return bytes;
    }

    uint64_t decrypt_file(
        const std::filesystem::path &input_path,
        const std::filesystem::path &output_path,
        std::span<const uint8_t> aad) const {
        const auto in_s = input_path.string();
        const auto out_s = output_path.string();
        uint64_t bytes = 0;
        detail::check(qrypton_aead_decrypt_file(
            handle_, in_s.c_str(), out_s.c_str(), aad.data(), aad.size(), &bytes));
        return bytes;
    }

private:
    AeadKey() = default;
    QryptonAeadKeyHandle *handle_{nullptr};
};

/** High-level Envelope API (Suite 0x0001 Anon & Suite 0x0002 Signcrypted). */
inline std::vector<uint8_t> seal(
    std::span<const uint8_t, kKemPublicKeyLen> recipient_pk,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad,
    Rng &rng) {
    detail::OwnedBuffer buf;
    detail::check(qrypton_seal(
        recipient_pk.data(), plaintext.data(), plaintext.size(), aad.data(), aad.size(),
        rng.raw(), &buf.raw));
    return buf.to_vector();
}

inline SecureBytes open(
    const KemSecretKey &recipient_sk,
    std::span<const uint8_t> envelope,
    std::span<const uint8_t> aad) {
    detail::OwnedBuffer buf;
    detail::check(qrypton_open(
        recipient_sk.raw(), envelope.data(), envelope.size(), aad.data(), aad.size(), &buf.raw));
    return SecureBytes(std::move(buf));
}

inline std::vector<uint8_t> seal_authenticated(
    const SigningKey &sender_sk,
    std::span<const uint8_t, kKemPublicKeyLen> recipient_pk,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad,
    Rng &rng) {
    detail::OwnedBuffer buf;
    detail::check(qrypton_seal_authenticated(
        sender_sk.raw(), recipient_pk.data(), plaintext.data(), plaintext.size(), aad.data(),
        aad.size(), rng.raw(), &buf.raw));
    return buf.to_vector();
}

inline SecureBytes open_authenticated(
    std::span<const uint8_t, kVerifyingKeyLen> sender_vk,
    const KemSecretKey &recipient_sk,
    std::span<const uint8_t> envelope,
    std::span<const uint8_t> aad) {
    detail::OwnedBuffer buf;
    detail::check(qrypton_open_authenticated(
        sender_vk.data(), recipient_sk.raw(), envelope.data(), envelope.size(), aad.data(),
        aad.size(), &buf.raw));
    return SecureBytes(std::move(buf));
}

inline std::vector<uint8_t> seal_stream(
    std::span<const uint8_t, kKemPublicKeyLen> recipient_pk,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad,
    uint32_t chunk_size,
    Rng &rng) {
    detail::OwnedBuffer buf;
    detail::check(qrypton_seal_stream(
        recipient_pk.data(), plaintext.data(), plaintext.size(), aad.data(), aad.size(),
        chunk_size, rng.raw(), &buf.raw));
    return buf.to_vector();
}

inline SecureBytes open_stream(
    const KemSecretKey &recipient_sk,
    std::span<const uint8_t> stream,
    std::span<const uint8_t> aad) {
    detail::OwnedBuffer buf;
    detail::check(qrypton_open_stream(
        recipient_sk.raw(), stream.data(), stream.size(), aad.data(), aad.size(), &buf.raw));
    return SecureBytes(std::move(buf));
}

inline std::vector<uint8_t> seal_stream_authenticated(
    const SigningKey &sender_sk,
    std::span<const uint8_t, kKemPublicKeyLen> recipient_pk,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad,
    uint32_t chunk_size,
    Rng &rng) {
    detail::OwnedBuffer buf;
    detail::check(qrypton_seal_stream_authenticated(
        sender_sk.raw(), recipient_pk.data(), plaintext.data(), plaintext.size(), aad.data(),
        aad.size(), chunk_size, rng.raw(), &buf.raw));
    return buf.to_vector();
}

inline SecureBytes open_stream_authenticated(
    std::span<const uint8_t, kVerifyingKeyLen> sender_vk,
    const KemSecretKey &recipient_sk,
    std::span<const uint8_t> stream,
    std::span<const uint8_t> aad) {
    detail::OwnedBuffer buf;
    detail::check(qrypton_open_stream_authenticated(
        sender_vk.data(), recipient_sk.raw(), stream.data(), stream.size(), aad.data(),
        aad.size(), &buf.raw));
    return SecureBytes(std::move(buf));
}

inline uint64_t seal_file(
    std::span<const uint8_t, kKemPublicKeyLen> recipient_pk,
    const std::filesystem::path &input_path,
    const std::filesystem::path &output_path,
    std::span<const uint8_t> aad,
    uint32_t chunk_size,
    Rng &rng) {
    const auto in_s = input_path.string();
    const auto out_s = output_path.string();
    uint64_t bytes = 0;
    detail::check(qrypton_seal_file(
        recipient_pk.data(), in_s.c_str(), out_s.c_str(), aad.data(), aad.size(),
        chunk_size, rng.raw(), &bytes));
    return bytes;
}

inline uint64_t open_file(
    const KemSecretKey &recipient_sk,
    const std::filesystem::path &input_path,
    const std::filesystem::path &output_path,
    std::span<const uint8_t> aad) {
    const auto in_s = input_path.string();
    const auto out_s = output_path.string();
    uint64_t bytes = 0;
    detail::check(qrypton_open_file(
        recipient_sk.raw(), in_s.c_str(), out_s.c_str(), aad.data(), aad.size(), &bytes));
    return bytes;
}

inline uint64_t seal_file_authenticated(
    const SigningKey &sender_sk,
    std::span<const uint8_t, kKemPublicKeyLen> recipient_pk,
    const std::filesystem::path &input_path,
    const std::filesystem::path &output_path,
    std::span<const uint8_t> aad,
    uint32_t chunk_size,
    Rng &rng) {
    const auto in_s = input_path.string();
    const auto out_s = output_path.string();
    uint64_t bytes = 0;
    detail::check(qrypton_seal_file_authenticated(
        sender_sk.raw(), recipient_pk.data(), in_s.c_str(), out_s.c_str(),
        aad.data(), aad.size(), chunk_size, rng.raw(), &bytes));
    return bytes;
}

inline uint64_t open_file_authenticated(
    std::span<const uint8_t, kVerifyingKeyLen> sender_vk,
    const KemSecretKey &recipient_sk,
    const std::filesystem::path &input_path,
    const std::filesystem::path &output_path,
    std::span<const uint8_t> aad) {
    const auto in_s = input_path.string();
    const auto out_s = output_path.string();
    uint64_t bytes = 0;
    detail::check(qrypton_open_file_authenticated(
        sender_vk.data(), recipient_sk.raw(), in_s.c_str(), out_s.c_str(),
        aad.data(), aad.size(), &bytes));
    return bytes;
}

/** PQ Double Ratchet Session. */
class Session;

class PendingSession final {
public:
    ~PendingSession() { qrypton_session_pending_free(handle_); }
    PendingSession(const PendingSession &) = delete;
    PendingSession &operator=(const PendingSession &) = delete;
    PendingSession(PendingSession &&other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}
    PendingSession &operator=(PendingSession &&other) noexcept {
        if (this != &other) {
            qrypton_session_pending_free(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] Session finish(std::span<const uint8_t, kHandshakeResponseLen> response) &&;

private:
    friend class Session;
    explicit PendingSession(QryptonPendingSessionHandle *h) noexcept : handle_(h) {}
    QryptonPendingSessionHandle *handle_{nullptr};
};

class PendingAuthenticatedSession final {
public:
    ~PendingAuthenticatedSession() { qrypton_session_pending_auth_free(handle_); }
    PendingAuthenticatedSession(const PendingAuthenticatedSession &) = delete;
    PendingAuthenticatedSession &operator=(const PendingAuthenticatedSession &) = delete;
    PendingAuthenticatedSession(PendingAuthenticatedSession &&other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}
    PendingAuthenticatedSession &operator=(PendingAuthenticatedSession &&other) noexcept {
        if (this != &other) {
            qrypton_session_pending_auth_free(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] Session finish(std::span<const uint8_t, kAuthHandshakeResponseLen> response) &&;

private:
    friend class Session;
    explicit PendingAuthenticatedSession(QryptonPendingAuthSessionHandle *h) noexcept : handle_(h) {}
    QryptonPendingAuthSessionHandle *handle_{nullptr};
};

class Session final {
public:
    using InitMsg = std::array<uint8_t, kHandshakeInitLen>;
    using ResponseMsg = std::array<uint8_t, kHandshakeResponseLen>;
    using AuthInitMsg = std::array<uint8_t, kAuthHandshakeInitLen>;
    using AuthResponseMsg = std::array<uint8_t, kAuthHandshakeResponseLen>;
    using SessionId = std::array<uint8_t, kSessionIdLen>;

    static std::pair<PendingSession, InitMsg> initiate(
        std::span<const uint8_t, kKemPublicKeyLen> responder_pk,
        std::span<const uint8_t> ctx,
        Rng &rng) {
        QryptonPendingSessionHandle *pending = nullptr;
        InitMsg init{};
        detail::check(qrypton_session_initiate(
            responder_pk.data(), ctx.data(), ctx.size(), rng.raw(), &pending, init.data()));
        return {PendingSession(pending), init};
    }

    static std::pair<Session, ResponseMsg> respond(
        const KemSecretKey &responder_sk,
        std::span<const uint8_t, kHandshakeInitLen> init,
        std::span<const uint8_t> ctx,
        Rng &rng) {
        QryptonSessionHandle *sess = nullptr;
        ResponseMsg resp{};
        detail::check(qrypton_session_respond(
            responder_sk.raw(), init.data(), ctx.data(), ctx.size(), rng.raw(), &sess,
            resp.data()));
        return {Session(sess), resp};
    }

    static std::pair<PendingAuthenticatedSession, AuthInitMsg> initiate_authenticated(
        const SigningKey &initiator_sig_sk,
        std::span<const uint8_t, kVerifyingKeyLen> responder_vk,
        std::span<const uint8_t, kKemPublicKeyLen> responder_pk,
        std::span<const uint8_t> ctx,
        Rng &rng) {
        QryptonPendingAuthSessionHandle *pending = nullptr;
        AuthInitMsg init{};
        detail::check(qrypton_session_initiate_authenticated(
            initiator_sig_sk.raw(), responder_vk.data(), responder_pk.data(),
            ctx.data(), ctx.size(), rng.raw(), &pending, init.data()));
        return {PendingAuthenticatedSession(pending), init};
    }

    static std::pair<Session, AuthResponseMsg> respond_authenticated(
        const SigningKey &responder_sig_sk,
        const KemSecretKey &responder_sk,
        std::span<const uint8_t, kVerifyingKeyLen> initiator_vk,
        std::span<const uint8_t, kAuthHandshakeInitLen> init,
        std::span<const uint8_t> ctx,
        Rng &rng) {
        QryptonSessionHandle *sess = nullptr;
        AuthResponseMsg resp{};
        detail::check(qrypton_session_respond_authenticated(
            responder_sig_sk.raw(), responder_sk.raw(), initiator_vk.data(), init.data(),
            ctx.data(), ctx.size(), rng.raw(), &sess, resp.data()));
        return {Session(sess), resp};
    }

    ~Session() { qrypton_session_free(handle_); }
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;
    Session(Session &&other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    Session &operator=(Session &&other) noexcept {
        if (this != &other) {
            qrypton_session_free(handle_);
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] SessionId session_id() const {
        SessionId sid{};
        detail::check(qrypton_session_id(handle_, sid.data()));
        return sid;
    }

    [[nodiscard]] uint64_t epoch() const {
        uint64_t ep = 0;
        detail::check(qrypton_session_epoch(handle_, &ep));
        return ep;
    }

    [[nodiscard]] std::vector<uint8_t> encrypt(
        std::span<const uint8_t> plaintext, std::span<const uint8_t> aad) {
        detail::OwnedBuffer buf;
        detail::check(qrypton_session_encrypt(
            handle_, plaintext.data(), plaintext.size(), aad.data(), aad.size(), &buf.raw));
        return buf.to_vector();
    }

    [[nodiscard]] std::vector<uint8_t> ratchet_send(
        std::span<const uint8_t> plaintext, std::span<const uint8_t> aad, Rng &rng) {
        detail::OwnedBuffer buf;
        detail::check(qrypton_session_ratchet_send(
            handle_, plaintext.data(), plaintext.size(), aad.data(), aad.size(), rng.raw(),
            &buf.raw));
        return buf.to_vector();
    }

    [[nodiscard]] SecureBytes decrypt(
        std::span<const uint8_t> wire, std::span<const uint8_t> aad) {
        detail::OwnedBuffer buf;
        detail::check(qrypton_session_decrypt(
            handle_, wire.data(), wire.size(), aad.data(), aad.size(), &buf.raw));
        return SecureBytes(std::move(buf));
    }

private:
    friend class PendingSession;
    friend class PendingAuthenticatedSession;
    explicit Session(QryptonSessionHandle *h) noexcept : handle_(h) {}
    QryptonSessionHandle *handle_{nullptr};
};

inline Session PendingSession::finish(std::span<const uint8_t, kHandshakeResponseLen> response) && {
    QryptonSessionHandle *sess = nullptr;
    detail::check(qrypton_session_pending_finish(&handle_, response.data(), &sess));
    return Session(sess);
}

inline Session PendingAuthenticatedSession::finish(
    std::span<const uint8_t, kAuthHandshakeResponseLen> response) && {
    QryptonSessionHandle *sess = nullptr;
    detail::check(qrypton_session_pending_auth_finish(&handle_, response.data(), &sess));
    return Session(sess);
}

} // namespace qrypton
