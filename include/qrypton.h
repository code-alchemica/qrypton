/**
 * @file qrypton.h
 * @brief Hardened C11 ABI for the Qrypton Zero-Trust Post-Quantum Cryptography library.
 *
 * Security invariants:
 *  - Secret keys, RNG handles, and ratchet sessions are opaque pointers whose memory
 *    resides solely inside Rust and is deterministically zeroized on `qrypton_*_free()`.
 *  - Every API function catches Rust panics internally; panics never unwind across FFI.
 *  - Plaintext buffers returned in `QryptonBuffer` carry `is_secret = 1` and are
 *    deterministically zeroized before deallocation in `qrypton_buffer_free()`.
 *  - All functions validate NULL pointers and exact wire lengths strictly.
 *
 * Wire format compatibility:
 *  Every language binding (C, C++20, Python, Go, Node.js/TypeScript, Java, Swift, C#, Ruby)
 *  delegates to this exact ABI and shares 100% identical `"QRYP"` wire formats.
 */

#ifndef QRYPTON_H
#define QRYPTON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Exact Wire & Key Sizes (bytes)
 * ------------------------------------------------------------------------- */

/** Hybrid KEM public key: X25519 (32 B) || ML-KEM-1024 (1568 B). */
#define QRYPTON_KEM_PUBLIC_KEY_LEN 1600u
/** Hybrid KEM ciphertext: X25519 ephemeral pk (32 B) || ML-KEM-1024 ct (1568 B). */
#define QRYPTON_KEM_CIPHERTEXT_LEN 1600u
/** Hybrid KEM secret backup seed: X25519 (32 B) || ML-KEM-1024 (64 B). */
#define QRYPTON_KEM_SECRET_SEED_LEN 96u
/** Combined hybrid KEM shared secret (256-bit). */
#define QRYPTON_SHARED_SECRET_LEN 32u

/** Hybrid verifying key: Ed25519 (32 B) || ML-DSA-87 (2592 B). */
#define QRYPTON_SIG_VERIFYING_KEY_LEN 2624u
/** Hybrid signature: Ed25519 (64 B) || ML-DSA-87 (4627 B). */
#define QRYPTON_SIG_SIGNATURE_LEN 4691u
/** Hybrid signing secret backup seed: Ed25519 (32 B) || ML-DSA-87 (32 B). */
#define QRYPTON_SIG_SECRET_SEED_LEN 64u

/** FIPS 205 SLH-DSA-SHAKE-256f verifying key (64 B). */
#define QRYPTON_SLH_DSA_256F_VK_LEN 64u
/** FIPS 205 SLH-DSA-SHAKE-256f serialized secret key (128 B). */
#define QRYPTON_SLH_DSA_256F_SK_LEN 128u
/** FIPS 205 SLH-DSA-SHAKE-256f signature (49,856 B). */
#define QRYPTON_SLH_DSA_256F_SIG_LEN 49856u

/** FIPS 205 SLH-DSA-SHAKE-256s verifying key (64 B). */
#define QRYPTON_SLH_DSA_256S_VK_LEN 64u
/** FIPS 205 SLH-DSA-SHAKE-256s serialized secret key (128 B). */
#define QRYPTON_SLH_DSA_256S_SK_LEN 128u
/** FIPS 205 SLH-DSA-SHAKE-256s signature (29,792 B). */
#define QRYPTON_SLH_DSA_256S_SIG_LEN 29792u

/** Key-committing AEAD symmetric key (256-bit). */
#define QRYPTON_AEAD_KEY_LEN 32u
/** Domain-separated SHA3-256 public key fingerprint. */
#define QRYPTON_FINGERPRINT_LEN 32u
/** Transcript-bound session identifier. */
#define QRYPTON_SESSION_ID_LEN 32u
/** Default STREAM plaintext chunk size (64 KiB). */
#define QRYPTON_DEFAULT_CHUNK_SIZE 65536u
/** Maximum RFC 5869 HKDF-SHA3-512 output length (255 * 64 = 16,320 B). */
#define QRYPTON_HKDF_MAX_OUTPUT_LEN 16320u

/** PQ Double Ratchet HandshakeInit wire length (1600 + 1600). */
#define QRYPTON_HANDSHAKE_INIT_LEN 3200u
/** PQ Double Ratchet HandshakeResponse wire length (1600 + 1600). */
#define QRYPTON_HANDSHAKE_RESPONSE_LEN 3200u
/** Mutually authenticated PQ Double Ratchet init wire length (3200 + 4691). */
#define QRYPTON_AUTH_HANDSHAKE_INIT_LEN 7891u
/** Mutually authenticated PQ Double Ratchet response wire length (3200 + 4691). */
#define QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN 7891u

/* -------------------------------------------------------------------------
 * Status Codes (Opaque, Zero-Leakage)
 * ------------------------------------------------------------------------- */

typedef int32_t QryptonStatus;

#define QRYPTON_OK                         0
#define QRYPTON_ERR_INVALID_LENGTH         1
#define QRYPTON_ERR_INVALID_ENCODING       2
#define QRYPTON_ERR_UNSUPPORTED_VERSION    3
#define QRYPTON_ERR_UNSUPPORTED_SUITE      4
#define QRYPTON_ERR_AUTHENTICATION_FAILED  5
#define QRYPTON_ERR_VERIFICATION_FAILED    6
#define QRYPTON_ERR_INVALID_KEY_AGREEMENT  7
#define QRYPTON_ERR_ENTROPY_FAILURE        8
#define QRYPTON_ERR_CONTEXT_TOO_LONG       9
#define QRYPTON_ERR_LIMIT_EXCEEDED         10
#define QRYPTON_ERR_INVALID_STATE          11
#define QRYPTON_ERR_CRYPTO_FAILURE         12
#define QRYPTON_ERR_HARDENING_UNAVAILABLE  13
#define QRYPTON_ERR_IO                     14
#define QRYPTON_ERR_NULL_POINTER           15
#define QRYPTON_ERR_INTERNAL               99

/* -------------------------------------------------------------------------
 * Opaque Secret Handles & Owned Buffer
 * ------------------------------------------------------------------------- */

typedef struct QryptonRngHandle QryptonRngHandle;
typedef struct QryptonKemSecretKeyHandle QryptonKemSecretKeyHandle;
typedef struct QryptonSigningKeyHandle QryptonSigningKeyHandle;
typedef struct QryptonSlhDsa256fKeyHandle QryptonSlhDsa256fKeyHandle;
typedef struct QryptonSlhDsa256sKeyHandle QryptonSlhDsa256sKeyHandle;
typedef struct QryptonAeadKeyHandle QryptonAeadKeyHandle;
typedef struct QryptonPendingSessionHandle QryptonPendingSessionHandle;
typedef struct QryptonPendingAuthSessionHandle QryptonPendingAuthSessionHandle;
typedef struct QryptonSessionHandle QryptonSessionHandle;

/**
 * Heap buffer owned by Rust. Always release via `qrypton_buffer_free(&buf)`.
 * When `is_secret != 0`, `qrypton_buffer_free` deterministically zeroizes all bytes
 * via volatile writes prior to freeing memory.
 */
typedef struct QryptonBuffer {
    uint8_t *data;
    size_t len;
    size_t cap;
    uint8_t is_secret;
} QryptonBuffer;

/* -------------------------------------------------------------------------
 * Runtime, Hardening & Buffer Lifecycle
 * ------------------------------------------------------------------------- */

/** Return NUL-terminated static semantic version string (e.g. "0.1.1"). */
const char *qrypton_version(void);

/** Return NUL-terminated static, log-safe message for a QryptonStatus code. */
const char *qrypton_status_message(QryptonStatus status);

/** Disable OS core dumps (RLIMIT_CORE = 0) when supported. */
QryptonStatus qrypton_harden_process(void);

/** Deterministically wipe `len` bytes at `ptr` using volatile writes. Safe on NULL/0. */
void qrypton_secure_zero(uint8_t *ptr, size_t len);

/** Zeroize (if secret) and free a QryptonBuffer. Idempotent and safe on NULL/empty. */
void qrypton_buffer_free(QryptonBuffer *buf);

/* -------------------------------------------------------------------------
 * CSPRNG (Kernel Entropy + SP 800-90B Health Tests + SHAKE256)
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_rng_new(QryptonRngHandle **out_rng);
QryptonStatus qrypton_rng_fill(QryptonRngHandle *rng, uint8_t *out_buf, size_t len);
void qrypton_rng_free(QryptonRngHandle *rng);

/* -------------------------------------------------------------------------
 * Hybrid KEM: X25519 + ML-KEM-1024 (FIPS 203)
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_kem_keypair_generate(
    QryptonRngHandle *rng,
    QryptonKemSecretKeyHandle **out_sk,
    uint8_t out_pk[QRYPTON_KEM_PUBLIC_KEY_LEN]
);

QryptonStatus qrypton_kem_secret_from_seed(
    const uint8_t seed[QRYPTON_KEM_SECRET_SEED_LEN],
    QryptonKemSecretKeyHandle **out_sk,
    uint8_t out_pk[QRYPTON_KEM_PUBLIC_KEY_LEN]
);

QryptonStatus qrypton_kem_secret_export_seed(
    const QryptonKemSecretKeyHandle *sk,
    uint8_t out_seed[QRYPTON_KEM_SECRET_SEED_LEN]
);

QryptonStatus qrypton_kem_public_key_export(
    const QryptonKemSecretKeyHandle *sk,
    uint8_t out_pk[QRYPTON_KEM_PUBLIC_KEY_LEN]
);

QryptonStatus qrypton_kem_public_key_fingerprint(
    const uint8_t pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    uint8_t out_fp[QRYPTON_FINGERPRINT_LEN]
);

QryptonStatus qrypton_kem_encapsulate(
    const uint8_t recipient_pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    QryptonRngHandle *rng,
    uint8_t out_ct[QRYPTON_KEM_CIPHERTEXT_LEN],
    uint8_t out_shared_secret[QRYPTON_SHARED_SECRET_LEN]
);

QryptonStatus qrypton_kem_decapsulate(
    const QryptonKemSecretKeyHandle *sk,
    const uint8_t ct[QRYPTON_KEM_CIPHERTEXT_LEN],
    uint8_t out_shared_secret[QRYPTON_SHARED_SECRET_LEN]
);

void qrypton_kem_secret_free(QryptonKemSecretKeyHandle *sk);

/* -------------------------------------------------------------------------
 * Hybrid Digital Signatures: Ed25519 + ML-DSA-87 (FIPS 204)
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_sig_keypair_generate(
    QryptonRngHandle *rng,
    QryptonSigningKeyHandle **out_sk,
    uint8_t out_vk[QRYPTON_SIG_VERIFYING_KEY_LEN]
);

QryptonStatus qrypton_sig_secret_from_seed(
    const uint8_t seed[QRYPTON_SIG_SECRET_SEED_LEN],
    QryptonSigningKeyHandle **out_sk,
    uint8_t out_vk[QRYPTON_SIG_VERIFYING_KEY_LEN]
);

QryptonStatus qrypton_sig_secret_export_seed(
    const QryptonSigningKeyHandle *sk,
    uint8_t out_seed[QRYPTON_SIG_SECRET_SEED_LEN]
);

QryptonStatus qrypton_sig_verifying_key_export(
    const QryptonSigningKeyHandle *sk,
    uint8_t out_vk[QRYPTON_SIG_VERIFYING_KEY_LEN]
);

QryptonStatus qrypton_sig_verifying_key_fingerprint(
    const uint8_t vk[QRYPTON_SIG_VERIFYING_KEY_LEN],
    uint8_t out_fp[QRYPTON_FINGERPRINT_LEN]
);

QryptonStatus qrypton_sig_sign(
    const QryptonSigningKeyHandle *sk,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *ctx,
    size_t ctx_len,
    QryptonRngHandle *rng,
    uint8_t out_sig[QRYPTON_SIG_SIGNATURE_LEN]
);

QryptonStatus qrypton_sig_verify(
    const uint8_t vk[QRYPTON_SIG_VERIFYING_KEY_LEN],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t sig[QRYPTON_SIG_SIGNATURE_LEN]
);

void qrypton_sig_secret_free(QryptonSigningKeyHandle *sk);

/* -------------------------------------------------------------------------
 * Stateless Hash-Based Root of Trust: FIPS 205 SLH-DSA-SHAKE-256f & 256s
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_slh_dsa_256f_keypair_generate(
    QryptonRngHandle *rng,
    QryptonSlhDsa256fKeyHandle **out_sk,
    uint8_t out_vk[QRYPTON_SLH_DSA_256F_VK_LEN]
);

QryptonStatus qrypton_slh_dsa_256f_secret_from_bytes(
    const uint8_t sk_bytes[QRYPTON_SLH_DSA_256F_SK_LEN],
    QryptonSlhDsa256fKeyHandle **out_sk,
    uint8_t out_vk[QRYPTON_SLH_DSA_256F_VK_LEN]
);

QryptonStatus qrypton_slh_dsa_256f_secret_export_bytes(
    const QryptonSlhDsa256fKeyHandle *sk,
    uint8_t out_sk_bytes[QRYPTON_SLH_DSA_256F_SK_LEN]
);

QryptonStatus qrypton_slh_dsa_256f_verifying_key_fingerprint(
    const uint8_t vk[QRYPTON_SLH_DSA_256F_VK_LEN],
    uint8_t out_fp[QRYPTON_FINGERPRINT_LEN]
);

QryptonStatus qrypton_slh_dsa_256f_sign(
    const QryptonSlhDsa256fKeyHandle *sk,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *ctx,
    size_t ctx_len,
    QryptonRngHandle *rng,
    QryptonBuffer *out_sig
);

QryptonStatus qrypton_slh_dsa_256f_verify(
    const uint8_t vk[QRYPTON_SLH_DSA_256F_VK_LEN],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t *sig,
    size_t sig_len
);

void qrypton_slh_dsa_256f_secret_free(QryptonSlhDsa256fKeyHandle *sk);

QryptonStatus qrypton_slh_dsa_256s_keypair_generate(
    QryptonRngHandle *rng,
    QryptonSlhDsa256sKeyHandle **out_sk,
    uint8_t out_vk[QRYPTON_SLH_DSA_256S_VK_LEN]
);

QryptonStatus qrypton_slh_dsa_256s_secret_from_bytes(
    const uint8_t sk_bytes[QRYPTON_SLH_DSA_256S_SK_LEN],
    QryptonSlhDsa256sKeyHandle **out_sk,
    uint8_t out_vk[QRYPTON_SLH_DSA_256S_VK_LEN]
);

QryptonStatus qrypton_slh_dsa_256s_secret_export_bytes(
    const QryptonSlhDsa256sKeyHandle *sk,
    uint8_t out_sk_bytes[QRYPTON_SLH_DSA_256S_SK_LEN]
);

QryptonStatus qrypton_slh_dsa_256s_verifying_key_fingerprint(
    const uint8_t vk[QRYPTON_SLH_DSA_256S_VK_LEN],
    uint8_t out_fp[QRYPTON_FINGERPRINT_LEN]
);

QryptonStatus qrypton_slh_dsa_256s_sign(
    const QryptonSlhDsa256sKeyHandle *sk,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *ctx,
    size_t ctx_len,
    QryptonRngHandle *rng,
    QryptonBuffer *out_sig
);

QryptonStatus qrypton_slh_dsa_256s_verify(
    const uint8_t vk[QRYPTON_SLH_DSA_256S_VK_LEN],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t *sig,
    size_t sig_len
);

void qrypton_slh_dsa_256s_secret_free(QryptonSlhDsa256sKeyHandle *sk);

/* -------------------------------------------------------------------------
 * Zeroizing Key Derivation: RFC 5869 HKDF-SHA3-512
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_hkdf_sha3_512(
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *ikm,
    size_t ikm_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t *out_key,
    size_t out_key_len
);

/* -------------------------------------------------------------------------
 * Key-Committing AEAD: XChaCha20-Poly1305 + 256-bit SHA3-256 CMT-4
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_aead_key_generate(
    QryptonRngHandle *rng,
    QryptonAeadKeyHandle **out_key
);

QryptonStatus qrypton_aead_key_from_bytes(
    const uint8_t key_bytes[QRYPTON_AEAD_KEY_LEN],
    QryptonAeadKeyHandle **out_key
);

/** Encrypt with a freshly generated single-use 192-bit nonce (misuse-resistant). */
QryptonStatus qrypton_aead_encrypt(
    const QryptonAeadKeyHandle *key,
    QryptonRngHandle *rng,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonBuffer *out_ciphertext
);

/** Decrypt into a zeroizing QryptonBuffer (`is_secret = 1`). */
QryptonStatus qrypton_aead_decrypt(
    const QryptonAeadKeyHandle *key,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonBuffer *out_plaintext
);

void qrypton_aead_key_free(QryptonAeadKeyHandle *key);

/** Encrypt an arbitrarily large file in O(chunk_size) RAM using symmetric STREAM AEAD. */
QryptonStatus qrypton_aead_encrypt_file(
    const QryptonAeadKeyHandle *key,
    const char *input_path,
    const char *output_path,
    const uint8_t *aad,
    size_t aad_len,
    uint32_t chunk_size,
    QryptonRngHandle *rng,
    uint64_t *out_bytes_processed
);

/** Decrypt a symmetric STREAM AEAD file in O(chunk_size) RAM; removes partial output on error. */
QryptonStatus qrypton_aead_decrypt_file(
    const QryptonAeadKeyHandle *key,
    const char *input_path,
    const char *output_path,
    const uint8_t *aad,
    size_t aad_len,
    uint64_t *out_bytes_processed
);

/* -------------------------------------------------------------------------
 * High-Level Qrypton Envelopes (Suite 0x0001 Anon & Suite 0x0002 Signcrypted)
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_seal(
    const uint8_t recipient_pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonRngHandle *rng,
    QryptonBuffer *out_envelope
);

QryptonStatus qrypton_open(
    const QryptonKemSecretKeyHandle *recipient_sk,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonBuffer *out_plaintext
);

QryptonStatus qrypton_seal_authenticated(
    const QryptonSigningKeyHandle *sender_sk,
    const uint8_t recipient_pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonRngHandle *rng,
    QryptonBuffer *out_envelope
);

QryptonStatus qrypton_open_authenticated(
    const uint8_t sender_vk[QRYPTON_SIG_VERIFYING_KEY_LEN],
    const QryptonKemSecretKeyHandle *recipient_sk,
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonBuffer *out_plaintext
);

/* -------------------------------------------------------------------------
 * Streaming Hybrid Envelopes (Suite 0x0003 Anon & Suite 0x0005 Authenticated)
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_seal_stream(
    const uint8_t recipient_pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    uint32_t chunk_size,
    QryptonRngHandle *rng,
    QryptonBuffer *out_stream
);

QryptonStatus qrypton_open_stream(
    const QryptonKemSecretKeyHandle *recipient_sk,
    const uint8_t *stream,
    size_t stream_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonBuffer *out_plaintext
);

QryptonStatus qrypton_seal_stream_authenticated(
    const QryptonSigningKeyHandle *sender_sk,
    const uint8_t recipient_pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    uint32_t chunk_size,
    QryptonRngHandle *rng,
    QryptonBuffer *out_stream
);

QryptonStatus qrypton_open_stream_authenticated(
    const uint8_t sender_vk[QRYPTON_SIG_VERIFYING_KEY_LEN],
    const QryptonKemSecretKeyHandle *recipient_sk,
    const uint8_t *stream,
    size_t stream_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonBuffer *out_plaintext
);

/* -------------------------------------------------------------------------
 * Constant-RAM File Streaming (Suite 0x0003 Anon & Suite 0x0005 Authenticated)
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_seal_file(
    const uint8_t recipient_pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    const char *input_path,
    const char *output_path,
    const uint8_t *aad,
    size_t aad_len,
    uint32_t chunk_size,
    QryptonRngHandle *rng,
    uint64_t *out_bytes_processed
);

QryptonStatus qrypton_open_file(
    const QryptonKemSecretKeyHandle *recipient_sk,
    const char *input_path,
    const char *output_path,
    const uint8_t *aad,
    size_t aad_len,
    uint64_t *out_bytes_processed
);

QryptonStatus qrypton_seal_file_authenticated(
    const QryptonSigningKeyHandle *sender_sk,
    const uint8_t recipient_pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    const char *input_path,
    const char *output_path,
    const uint8_t *aad,
    size_t aad_len,
    uint32_t chunk_size,
    QryptonRngHandle *rng,
    uint64_t *out_bytes_processed
);

QryptonStatus qrypton_open_file_authenticated(
    const uint8_t sender_vk[QRYPTON_SIG_VERIFYING_KEY_LEN],
    const QryptonKemSecretKeyHandle *recipient_sk,
    const char *input_path,
    const char *output_path,
    const uint8_t *aad,
    size_t aad_len,
    uint64_t *out_bytes_processed
);

/* -------------------------------------------------------------------------
 * PQ Double Ratchet Session (Ephemeral-Ephemeral Handshake + PFS + PCS)
 * ------------------------------------------------------------------------- */

QryptonStatus qrypton_session_initiate(
    const uint8_t responder_pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    const uint8_t *context,
    size_t context_len,
    QryptonRngHandle *rng,
    QryptonPendingSessionHandle **out_pending,
    uint8_t out_init[QRYPTON_HANDSHAKE_INIT_LEN]
);

QryptonStatus qrypton_session_respond(
    const QryptonKemSecretKeyHandle *responder_sk,
    const uint8_t init[QRYPTON_HANDSHAKE_INIT_LEN],
    const uint8_t *context,
    size_t context_len,
    QryptonRngHandle *rng,
    QryptonSessionHandle **out_session,
    uint8_t out_response[QRYPTON_HANDSHAKE_RESPONSE_LEN]
);

/**
 * Consume `*pending_ptr` (setting it to NULL immediately to enforce single-use)
 * and finish the initiator handshake.
 */
QryptonStatus qrypton_session_pending_finish(
    QryptonPendingSessionHandle **pending_ptr,
    const uint8_t response[QRYPTON_HANDSHAKE_RESPONSE_LEN],
    QryptonSessionHandle **out_session
);

void qrypton_session_pending_free(QryptonPendingSessionHandle *pending);

/* Mutually Authenticated Handshake (Ed25519 + ML-DSA-87 both peers) */

QryptonStatus qrypton_session_initiate_authenticated(
    const QryptonSigningKeyHandle *initiator_sig_sk,
    const uint8_t responder_vk[QRYPTON_SIG_VERIFYING_KEY_LEN],
    const uint8_t responder_pk[QRYPTON_KEM_PUBLIC_KEY_LEN],
    const uint8_t *context,
    size_t context_len,
    QryptonRngHandle *rng,
    QryptonPendingAuthSessionHandle **out_pending,
    uint8_t out_init[QRYPTON_AUTH_HANDSHAKE_INIT_LEN]
);

QryptonStatus qrypton_session_respond_authenticated(
    const QryptonSigningKeyHandle *responder_sig_sk,
    const QryptonKemSecretKeyHandle *responder_sk,
    const uint8_t initiator_vk[QRYPTON_SIG_VERIFYING_KEY_LEN],
    const uint8_t init[QRYPTON_AUTH_HANDSHAKE_INIT_LEN],
    const uint8_t *context,
    size_t context_len,
    QryptonRngHandle *rng,
    QryptonSessionHandle **out_session,
    uint8_t out_response[QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN]
);

/**
 * Consume `*pending_ptr` (setting it to NULL immediately to enforce single-use),
 * verify the responder's Ed25519 + ML-DSA-87 transcript signature, and establish the session.
 */
QryptonStatus qrypton_session_pending_auth_finish(
    QryptonPendingAuthSessionHandle **pending_ptr,
    const uint8_t response[QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN],
    QryptonSessionHandle **out_session
);

void qrypton_session_pending_auth_free(QryptonPendingAuthSessionHandle *pending);

QryptonStatus qrypton_session_id(
    const QryptonSessionHandle *session,
    uint8_t out_session_id[QRYPTON_SESSION_ID_LEN]
);

/**
 * Read the current PQ KEM ratchet epoch. It grows by one per KEM ratchet step sent or
 * received; on the responder it can move back when its own unacknowledged steps are
 * superseded by a crossing initiator step.
 */
QryptonStatus qrypton_session_epoch(
    const QryptonSessionHandle *session,
    uint64_t *out_epoch
);

QryptonStatus qrypton_session_encrypt(
    QryptonSessionHandle *session,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonBuffer *out_wire
);

/**
 * Perform a full X25519 + ML-KEM-1024 KEM ratchet step and encrypt `plaintext`.
 *
 * Either peer may call this at any time. If both step from the same epoch, the initiator's
 * step wins and the responder adopts it when the frames are decrypted; no frame is lost.
 *
 * Returns QRYPTON_ERR_LIMIT_EXCEEDED, changing nothing, while 16 earlier steps of this peer
 * are still unacknowledged: use qrypton_session_encrypt() until a frame the peer sent after
 * processing one of them has been decrypted.
 */
QryptonStatus qrypton_session_ratchet_send(
    QryptonSessionHandle *session,
    const uint8_t *plaintext,
    size_t plaintext_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonRngHandle *rng,
    QryptonBuffer *out_wire
);

/**
 * Authenticate and decrypt a symmetric-ratchet or KEM-ratchet frame.
 *
 * Frames must be passed in the order the peer produced them. A replayed frame, or one that
 * arrives ahead of an earlier frame, returns QRYPTON_ERR_AUTHENTICATION_FAILED and leaves
 * the session unchanged.
 */
QryptonStatus qrypton_session_decrypt(
    QryptonSessionHandle *session,
    const uint8_t *wire,
    size_t wire_len,
    const uint8_t *aad,
    size_t aad_len,
    QryptonBuffer *out_plaintext
);

void qrypton_session_free(QryptonSessionHandle *session);

#ifdef __cplusplus
}
#endif

#endif /* QRYPTON_H */
