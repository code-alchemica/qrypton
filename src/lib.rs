//! # Qrypton — Zero-Trust Post-Quantum Cryptography Library
//!
//! Qrypton is a memory-safe, misuse-resistant **Hybrid Post-Quantum Cryptography** library
//! designed under strict defense-in-depth principles. It never relies on a single hardness
//! assumption: confidentiality and authenticity hold as long as *either* the classical
//! primitive or the NIST PQC standard remains unbroken.
//!
//! ## Cryptographic Architecture
//! * **Hybrid KEM** ([`kem`]): **X25519 + ML-KEM-1024 (FIPS 203)** combined with a
//!   domain-separated Dual-PRF combiner (`HKDF-SHA3-512`, label `"QRYPTON-HYBRID-KEM-v1"`)
//!   binding both shared secrets, both public keys, both ciphertexts, and the [`CipherSuite`].
//! * **Hybrid Digital Signatures** ([`sig`]): **Ed25519 (RFC 8032 strict) + ML-DSA-87 (FIPS 204)**
//!   with non-short-circuiting logical-AND verification and BUFF verifying-key binding, plus
//!   optional **SLH-DSA-SHAKE-256f / 256s (FIPS 205)** stateless hash-based Root of Trust
//!   (`feature = "slh-dsa"`).
//! * **Key-Committing AEAD & STREAM** ([`aead`]): **XChaCha20-Poly1305** hardened with a
//!   256-bit SHA3-256 CMT-4 key+nonce+AAD commitment tag and per-nonce subkey derivation,
//!   plus forward-secure per-chunk re-keying **STREAM** online encryption.
//! * **Forward Secrecy & Post-Compromise Security** ([`ratchet`]): ephemeral-ephemeral hybrid
//!   handshake, per-message symmetric ratcheting, and on-demand X25519 + ML-KEM-1024 KEM
//!   ratcheting.
//! * **Entropy & Hardening** ([`rng`], [`hardening`]): OS kernel CSPRNG exclusively with
//!   constant-time NIST SP 800-90B Repetition Count and Adaptive Proportion health tests,
//!   SHAKE256 extraction, deterministic memory zeroization (`ZeroizeOnDrop`), and optional
//!   `mlock` page locking (`feature = "region"`) and `RLIMIT_CORE = 0` (`feature = "rlimit"`).

#![cfg_attr(
    not(all(feature = "hw-rng", target_arch = "x86_64")),
    forbid(unsafe_code)
)]
#![warn(missing_docs)]

pub mod aead;
pub mod error;
pub mod hardening;
pub mod kdf;
pub mod kem;
pub mod ratchet;
pub mod rng;
pub mod sig;
pub mod types;

pub use crate::error::{QryptonError, Result};
pub use crate::hardening::{HardeningReport, disable_core_dumps, harden_process};
pub use crate::kem::{
    QryptonEphemeralSecret, QryptonKemCiphertext, QryptonPublicKey, QryptonSecretKey,
};
pub use crate::ratchet::{
    AuthenticatedHandshakeInit, AuthenticatedHandshakeResponse, HandshakeInit, HandshakeResponse,
    PendingAuthenticatedSession, PendingSession, QryptonSession,
};
pub use crate::rng::QryptonRng;
pub use crate::sig::{QryptonSignature, QryptonSigningKey, QryptonVerifyingKey};
pub use crate::types::{
    CipherSuite, ENVELOPE_HEADER_LEN, EnvelopeHeader, MAX_ENVELOPE_PAYLOAD, QRYPTON_MAGIC,
    QRYPTON_VERSION, QryptonAeadKey, QryptonCiphertext, QryptonNonce, QryptonPlaintext,
    QryptonSharedSecret,
};

#[cfg(feature = "region")]
pub use crate::hardening::LockedSecret;

use crate::kem::KEM_CIPHERTEXT_LEN;
use crate::sig::SIGNATURE_LEN;
use crate::types::MIN_CIPHERTEXT_LEN;
use std::io::{Read, Write};

/// Fixed 7-byte prefix for streaming hybrid envelopes (`"QRYP" || version || suite`).
const STREAM_ENV_PREFIX_LEN: usize = 7;

/// Total preamble size preceding STREAM chunks (`7 B prefix + 1600 B hybrid KEM CT`).
pub const STREAM_ENVELOPE_PREAMBLE_LEN: usize = STREAM_ENV_PREFIX_LEN + KEM_CIPHERTEXT_LEN;

/// Total preamble size preceding authenticated STREAM chunks
/// (`7 B prefix + 1600 B hybrid KEM CT + 4691 B hybrid signature`).
pub const AUTH_STREAM_ENVELOPE_PREAMBLE_LEN: usize = STREAM_ENVELOPE_PREAMBLE_LEN + SIGNATURE_LEN;

/// Encrypt and authenticate `plaintext` for `recipient` using an anonymous hybrid envelope
/// (`CipherSuite::HybridKemAead = 0x0001`).
///
/// Wire format:
/// ```text
/// [0..15]      EnvelopeHeader ("QRYP" | 0x01 | 0x0001 | payload_len u64 BE)
/// [15..1615]   Hybrid KEM Ciphertext (X25519 32 B || ML-KEM-1024 1568 B)
/// [1615..]     Key-Committing AEAD Ciphertext (24 B nonce || 32 B commit || ct || 16 B tag)
/// ```
///
/// The full 15-byte header, recipient public key fingerprint, KEM ciphertext, and external
/// `aad` are all cryptographically bound into the AEAD key-commitment tag and Poly1305 tag.
///
/// # Errors
/// Propagates entropy, KEM, limit, or AEAD errors.
pub fn seal(
    recipient: &QryptonPublicKey,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut QryptonRng,
) -> Result<Vec<u8>> {
    let aead_ct_len = plaintext
        .len()
        .checked_add(MIN_CIPHERTEXT_LEN)
        .ok_or(QryptonError::LimitExceeded)?;
    let payload_len = KEM_CIPHERTEXT_LEN
        .checked_add(aead_ct_len)
        .ok_or(QryptonError::LimitExceeded)?;
    let header = EnvelopeHeader::new(CipherSuite::HybridKemAead, payload_len)?;
    let hdr_bytes = header.encode();

    let (kem_ct, shared) = kem::encapsulate_for_suite(CipherSuite::HybridKemAead, recipient, rng)?;
    let aead_key = shared.into_aead_key(b"QRYPTON-ENVELOPE-ANON-v1")?;
    let nonce = QryptonNonce::generate(rng)?;

    let kem_ct_bytes = kem_ct.to_bytes();
    let recipient_fp = recipient.fingerprint();
    let bound_aad = kdf::sha3_256_lp(&[
        b"QRYPTON-ENVELOPE-ANON-AAD-v1",
        &hdr_bytes,
        &recipient_fp,
        &kem_ct_bytes,
        aad,
    ]);

    let mut wire = Vec::with_capacity(ENVELOPE_HEADER_LEN.saturating_add(payload_len));
    wire.extend_from_slice(&hdr_bytes);
    wire.extend_from_slice(&kem_ct_bytes);
    aead::encrypt_into(&aead_key, nonce, plaintext, &bound_aad, &mut wire)?;
    Ok(wire)
}

/// Open and authenticate an anonymous hybrid envelope created by [`seal`].
///
/// Enforces exact wire framing (no truncation, no trailing bytes), rejects version/suite
/// downgrades, runs IND-CCA2 implicit-rejection KEM decapsulation, and verifies both the
/// 256-bit CMT-4 key-commitment tag and Poly1305 tag before returning a self-zeroizing
/// [`QryptonPlaintext`].
///
/// # Errors
/// Propagates header, length, encoding, suite, or [`QryptonError::AuthenticationFailed`] errors.
pub fn open(
    recipient_sk: &QryptonSecretKey,
    envelope: &[u8],
    aad: &[u8],
) -> Result<QryptonPlaintext> {
    let (header, hdr_bytes, payload) = EnvelopeHeader::split_frame(envelope)?;
    if header.suite != CipherSuite::HybridKemAead {
        return Err(QryptonError::UnsupportedSuite);
    }
    let min_payload = KEM_CIPHERTEXT_LEN.saturating_add(MIN_CIPHERTEXT_LEN);
    if payload.len() < min_payload {
        return Err(QryptonError::InvalidLength);
    }
    let (kem_slice, aead_slice) = payload.split_at(KEM_CIPHERTEXT_LEN);
    let kem_ct = QryptonKemCiphertext::from_bytes(kem_slice)?;
    let aead_ct = QryptonCiphertext::from_bytes(aead_slice)?;

    let shared = kem::decapsulate_for_suite(CipherSuite::HybridKemAead, recipient_sk, &kem_ct)?;
    let aead_key = shared.into_aead_key(b"QRYPTON-ENVELOPE-ANON-v1")?;

    let recipient_fp = recipient_sk.public_key().fingerprint();
    let bound_aad = kdf::sha3_256_lp(&[
        b"QRYPTON-ENVELOPE-ANON-AAD-v1",
        hdr_bytes,
        &recipient_fp,
        kem_slice,
        aad,
    ]);

    aead::decrypt_owned(&aead_key, aead_ct, &bound_aad)
}

/// Signcrypt `plaintext` from `sender` to `recipient` using an authenticated hybrid envelope
/// (`CipherSuite::HybridSigncrypted = 0x0002`, Encrypt-then-Sign).
///
/// Wire format:
/// ```text
/// [0..15]                EnvelopeHeader ("QRYP" | 0x01 | 0x0002 | payload_len u64 BE)
/// [15..1615]             Hybrid KEM Ciphertext (1600 B)
/// [1615..end-4691]       Key-Committing AEAD Ciphertext (>= 72 B)
/// [end-4691..end]        Hybrid Signature (Ed25519 64 B || ML-DSA-87 4627 B = 4691 B)
/// ```
///
/// Both the AEAD commitment and the hybrid signature bind the encoded header, recipient public
/// key fingerprint, sender verifying key fingerprint, KEM ciphertext, and external `aad`,
/// preventing downgrade, key-substitution, and surreptitious forwarding attacks.
///
/// # Errors
/// Propagates entropy, KEM, signature, limit, or AEAD errors.
pub fn seal_authenticated(
    sender_sk: &QryptonSigningKey,
    recipient_pk: &QryptonPublicKey,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut QryptonRng,
) -> Result<Vec<u8>> {
    let aead_ct_len = plaintext
        .len()
        .checked_add(MIN_CIPHERTEXT_LEN)
        .ok_or(QryptonError::LimitExceeded)?;
    let payload_len = KEM_CIPHERTEXT_LEN
        .checked_add(aead_ct_len)
        .and_then(|v| v.checked_add(SIGNATURE_LEN))
        .ok_or(QryptonError::LimitExceeded)?;
    let header = EnvelopeHeader::new(CipherSuite::HybridSigncrypted, payload_len)?;
    let hdr_bytes = header.encode();

    let (kem_ct, shared) =
        kem::encapsulate_for_suite(CipherSuite::HybridSigncrypted, recipient_pk, rng)?;
    let aead_key = shared.into_aead_key(b"QRYPTON-ENVELOPE-AUTH-v1")?;
    let nonce = QryptonNonce::generate(rng)?;

    let kem_ct_bytes = kem_ct.to_bytes();
    let recipient_fp = recipient_pk.fingerprint();
    let sender_fp = sender_sk.verifying_key().fingerprint();

    let bound_aad = kdf::sha3_256_lp(&[
        b"QRYPTON-ENVELOPE-AUTH-AAD-v1",
        &hdr_bytes,
        &recipient_fp,
        sender_fp,
        &kem_ct_bytes,
        aad,
    ]);

    let mut wire = Vec::with_capacity(ENVELOPE_HEADER_LEN.saturating_add(payload_len));
    wire.extend_from_slice(&hdr_bytes);
    wire.extend_from_slice(&kem_ct_bytes);
    let aead_start = wire.len();
    aead::encrypt_into(&aead_key, nonce, plaintext, &bound_aad, &mut wire)?;
    let aead_bytes = wire.get(aead_start..).ok_or(QryptonError::CryptoFailure)?;

    // Encrypt-then-Sign over the complete transcript including header, keys, KEM CT, AEAD CT, and AAD.
    let transcript = kdf::sha3_512_lp(&[
        b"QRYPTON-ENVELOPE-AUTH-SIG-v1",
        &hdr_bytes,
        &recipient_fp,
        sender_fp,
        &kem_ct_bytes,
        aead_bytes,
        aad,
    ]);
    let signature = sender_sk.sign(&transcript, b"qrypton-envelope-v1", rng)?;

    wire.extend_from_slice(&signature.to_bytes());
    Ok(wire)
}

/// Verify and decrypt an authenticated hybrid envelope created by [`seal_authenticated`].
///
/// Strictly follows **Verify-then-Decrypt**: the hybrid Ed25519 + ML-DSA-87 signature over
/// the complete envelope transcript is verified with non-short-circuiting AND logic *before*
/// KEM decapsulation or AEAD decryption runs.
///
/// # Errors
/// * [`QryptonError::VerificationFailed`] if the hybrid signature is invalid or the envelope
///   was forwarded to a different recipient.
/// * [`QryptonError::AuthenticationFailed`] if AEAD or key-commitment verification fails.
/// * Header/length/encoding errors for malformed input.
pub fn open_authenticated(
    sender_vk: &QryptonVerifyingKey,
    recipient_sk: &QryptonSecretKey,
    envelope: &[u8],
    aad: &[u8],
) -> Result<QryptonPlaintext> {
    let (header, hdr_bytes, payload) = EnvelopeHeader::split_frame(envelope)?;
    if header.suite != CipherSuite::HybridSigncrypted {
        return Err(QryptonError::UnsupportedSuite);
    }
    let min_payload = KEM_CIPHERTEXT_LEN
        .saturating_add(MIN_CIPHERTEXT_LEN)
        .saturating_add(SIGNATURE_LEN);
    if payload.len() < min_payload {
        return Err(QryptonError::InvalidLength);
    }

    let (kem_slice, rest) = payload.split_at(KEM_CIPHERTEXT_LEN);
    let aead_len = rest
        .len()
        .checked_sub(SIGNATURE_LEN)
        .ok_or(QryptonError::InvalidLength)?;
    let (aead_slice, sig_slice) = rest.split_at(aead_len);

    let recipient_fp = recipient_sk.public_key().fingerprint();
    let sender_fp = sender_vk.fingerprint();

    // 1. Verify-then-Decrypt: reject any unauthenticated envelope before touching secret KEM key.
    let signature = QryptonSignature::from_bytes(sig_slice)?;
    let transcript = kdf::sha3_512_lp(&[
        b"QRYPTON-ENVELOPE-AUTH-SIG-v1",
        hdr_bytes,
        &recipient_fp,
        sender_fp,
        kem_slice,
        aead_slice,
        aad,
    ]);
    sender_vk.verify(&transcript, b"qrypton-envelope-v1", &signature)?;

    // 2. Parse KEM and AEAD ciphertexts, decapsulate, and decrypt.
    let kem_ct = QryptonKemCiphertext::from_bytes(kem_slice)?;
    let aead_ct = QryptonCiphertext::from_bytes(aead_slice)?;

    let shared = kem::decapsulate_for_suite(CipherSuite::HybridSigncrypted, recipient_sk, &kem_ct)?;
    let aead_key = shared.into_aead_key(b"QRYPTON-ENVELOPE-AUTH-v1")?;

    let bound_aad = kdf::sha3_256_lp(&[
        b"QRYPTON-ENVELOPE-AUTH-AAD-v1",
        hdr_bytes,
        &recipient_fp,
        sender_fp,
        kem_slice,
        aad,
    ]);

    aead::decrypt_owned(&aead_key, aead_ct, &bound_aad)
}

/// Encrypt an arbitrarily large stream for `recipient` using Hybrid KEM (X25519 + ML-KEM-1024)
/// followed by forward-secure STREAM online key-committing AEAD (`CipherSuite::HybridStream`).
///
/// Returns total plaintext bytes encrypted.
///
/// # Errors
/// Propagates entropy, KEM, chunk-size, limit, or I/O errors.
pub fn seal_stream<R: Read, W: Write>(
    recipient: &QryptonPublicKey,
    aad: &[u8],
    chunk_size: u32,
    rng: &mut QryptonRng,
    reader: &mut R,
    writer: &mut W,
) -> Result<u64> {
    if !aead::chunk_size_in_range(chunk_size) {
        return Err(QryptonError::InvalidLength);
    }
    let (kem_ct, shared) = kem::encapsulate_for_suite(CipherSuite::HybridStream, recipient, rng)?;
    let stream_key = shared.into_aead_key(b"QRYPTON-STREAM-ENV-KEY-v1")?;
    let kem_ct_bytes = kem_ct.to_bytes();

    let mut preamble = Vec::with_capacity(STREAM_ENVELOPE_PREAMBLE_LEN);
    preamble.extend_from_slice(&stream_prefix(CipherSuite::HybridStream));
    preamble.extend_from_slice(&kem_ct_bytes);

    writer.write_all(&preamble)?;

    let recipient_fp = recipient.fingerprint();
    let stream_aad =
        kdf::sha3_256_lp(&[b"QRYPTON-STREAM-ENV-AAD-v1", &preamble, &recipient_fp, aad]);

    aead::encrypt_stream(&stream_key, &stream_aad, chunk_size, rng, reader, writer)
}

/// Encode the 7-byte streaming envelope prefix (`"QRYP" || version || suite`).
fn stream_prefix(suite: CipherSuite) -> [u8; STREAM_ENV_PREFIX_LEN] {
    let mut prefix = [0u8; STREAM_ENV_PREFIX_LEN];
    let (magic_dst, rest) = prefix.split_at_mut(4);
    magic_dst.copy_from_slice(&QRYPTON_MAGIC);
    let (ver_dst, suite_dst) = rest.split_at_mut(1);
    ver_dst.copy_from_slice(&[QRYPTON_VERSION]);
    suite_dst.copy_from_slice(&suite.id().to_be_bytes());
    prefix
}

/// Read a `len`-byte streaming envelope preamble from `reader`.
///
/// The 7-byte prefix is read and validated against `expected_suite` first, so input that is
/// not a Qrypton stream of the expected kind is rejected before anything else is consumed.
fn read_stream_preamble<R: Read>(
    reader: &mut R,
    len: usize,
    expected_suite: CipherSuite,
) -> Result<Vec<u8>> {
    let mut preamble = vec![0u8; len];
    let (prefix_dst, rest_dst) = preamble
        .split_at_mut_checked(STREAM_ENV_PREFIX_LEN)
        .ok_or(QryptonError::InvalidLength)?;
    aead::read_exact_or_truncated(reader, prefix_dst)?;
    parse_stream_prefix(prefix_dst, expected_suite)?;
    aead::read_exact_or_truncated(reader, rest_dst)?;
    Ok(preamble)
}

/// Validate the 7-byte streaming envelope prefix (`"QRYP" || version || suite`) and check `expected_suite`.
fn parse_stream_prefix(prefix: &[u8], expected_suite: CipherSuite) -> Result<()> {
    if prefix.len() != STREAM_ENV_PREFIX_LEN {
        return Err(QryptonError::InvalidLength);
    }
    let (magic, rest) = prefix.split_at(4);
    if magic != QRYPTON_MAGIC {
        return Err(QryptonError::InvalidEncoding);
    }
    let version = *rest.first().ok_or(QryptonError::InvalidLength)?;
    if version != QRYPTON_VERSION {
        return Err(QryptonError::UnsupportedVersion);
    }
    let suite_arr: [u8; 2] = rest
        .get(1..3)
        .ok_or(QryptonError::InvalidLength)?
        .try_into()
        .map_err(|_| QryptonError::InvalidLength)?;
    let suite = CipherSuite::from_id(u16::from_be_bytes(suite_arr))?;
    if suite != expected_suite {
        return Err(QryptonError::UnsupportedSuite);
    }
    Ok(())
}

/// Open and authenticate a streaming hybrid envelope produced by [`seal_stream`].
///
/// Rejects header/suite tampering, chunk reordering, stream truncation, and trailing bytes.
/// Returns total plaintext bytes written.
///
/// If this returns an error, `writer` may already hold an authenticated but incomplete prefix
/// of the plaintext; see [`aead::decrypt_stream`] ("Partial output on error").
///
/// # Errors
/// Propagates header, length, encoding, suite, authentication, or I/O errors.
pub fn open_stream<R: Read, W: Write>(
    recipient_sk: &QryptonSecretKey,
    aad: &[u8],
    reader: &mut R,
    writer: &mut W,
) -> Result<u64> {
    let preamble = read_stream_preamble(
        reader,
        STREAM_ENVELOPE_PREAMBLE_LEN,
        CipherSuite::HybridStream,
    )?;
    let (_prefix, kem_slice) = preamble.split_at(STREAM_ENV_PREFIX_LEN);

    let kem_ct = QryptonKemCiphertext::from_bytes(kem_slice)?;
    let shared = kem::decapsulate_for_suite(CipherSuite::HybridStream, recipient_sk, &kem_ct)?;
    let stream_key = shared.into_aead_key(b"QRYPTON-STREAM-ENV-KEY-v1")?;

    let recipient_fp = recipient_sk.public_key().fingerprint();
    let stream_aad =
        kdf::sha3_256_lp(&[b"QRYPTON-STREAM-ENV-AAD-v1", &preamble, &recipient_fp, aad]);

    aead::decrypt_stream(&stream_key, &stream_aad, reader, writer)
}

/// Signcrypt an arbitrarily large stream from `sender_sk` to `recipient_pk` using
/// Hybrid KEM + Ed25519/ML-DSA-87 preamble authentication + forward-secure STREAM AEAD
/// (`CipherSuite::HybridStreamAuthenticated = 0x0005`).
///
/// The sender's hybrid signature signs the preamble (`prefix || kem_ct || recipient_fp || sender_fp || aad`)
/// before chunk 0, enabling [`open_stream_authenticated`] to perform **Verify-before-Decrypt**
/// in `O(chunk_size)` memory without buffering the entire stream.
///
/// # Errors
/// Propagates entropy, KEM, signing, chunk-size, limit, or I/O errors.
pub fn seal_stream_authenticated<R: Read, W: Write>(
    sender_sk: &QryptonSigningKey,
    recipient_pk: &QryptonPublicKey,
    aad: &[u8],
    chunk_size: u32,
    rng: &mut QryptonRng,
    reader: &mut R,
    writer: &mut W,
) -> Result<u64> {
    if !aead::chunk_size_in_range(chunk_size) {
        return Err(QryptonError::InvalidLength);
    }
    let (kem_ct, shared) =
        kem::encapsulate_for_suite(CipherSuite::HybridStreamAuthenticated, recipient_pk, rng)?;
    let stream_key = shared.into_aead_key(b"QRYPTON-STREAM-AUTH-KEY-v1")?;
    let kem_ct_bytes = kem_ct.to_bytes();

    let prefix = stream_prefix(CipherSuite::HybridStreamAuthenticated);

    let recipient_fp = recipient_pk.fingerprint();
    let sender_fp = sender_sk.verifying_key().fingerprint();
    let sig_transcript = kdf::sha3_512_lp(&[
        b"QRYPTON-STREAM-AUTH-SIG-v1",
        &prefix,
        &kem_ct_bytes,
        &recipient_fp,
        sender_fp,
        aad,
    ]);
    let signature = sender_sk.sign(&sig_transcript, b"qrypton-stream-auth-v1", rng)?;
    let sig_bytes = signature.to_bytes();

    let mut preamble = Vec::with_capacity(AUTH_STREAM_ENVELOPE_PREAMBLE_LEN);
    preamble.extend_from_slice(&prefix);
    preamble.extend_from_slice(&kem_ct_bytes);
    preamble.extend_from_slice(&sig_bytes);
    writer.write_all(&preamble)?;

    let stream_aad = kdf::sha3_256_lp(&[
        b"QRYPTON-STREAM-AUTH-AAD-v1",
        &preamble,
        &recipient_fp,
        sender_fp,
        aad,
    ]);

    aead::encrypt_stream(&stream_key, &stream_aad, chunk_size, rng, reader, writer)
}

/// Verify-before-Decrypt an authenticated streaming hybrid envelope produced by
/// [`seal_stream_authenticated`].
///
/// Verifies `sender_vk`'s hybrid signature over the preamble *before* decapsulating
/// `recipient_sk` or decrypting any chunk, then validates every STREAM chunk in order.
///
/// If this returns an error, `writer` may already hold an authenticated but incomplete prefix
/// of the plaintext; see [`aead::decrypt_stream`] ("Partial output on error").
///
/// # Errors
/// Propagates header, length, encoding, suite, [`QryptonError::VerificationFailed`],
/// [`QryptonError::AuthenticationFailed`], or I/O errors.
pub fn open_stream_authenticated<R: Read, W: Write>(
    sender_vk: &QryptonVerifyingKey,
    recipient_sk: &QryptonSecretKey,
    aad: &[u8],
    reader: &mut R,
    writer: &mut W,
) -> Result<u64> {
    let preamble = read_stream_preamble(
        reader,
        AUTH_STREAM_ENVELOPE_PREAMBLE_LEN,
        CipherSuite::HybridStreamAuthenticated,
    )?;
    let (prefix, rest) = preamble.split_at(STREAM_ENV_PREFIX_LEN);
    let (kem_slice, sig_slice) = rest.split_at(KEM_CIPHERTEXT_LEN);

    let recipient_fp = recipient_sk.public_key().fingerprint();
    let sender_fp = sender_vk.fingerprint();

    // 1. Verify-before-Decrypt: validate sender's hybrid signature before touching `recipient_sk`.
    let signature = QryptonSignature::from_bytes(sig_slice)?;
    let sig_transcript = kdf::sha3_512_lp(&[
        b"QRYPTON-STREAM-AUTH-SIG-v1",
        prefix,
        kem_slice,
        &recipient_fp,
        sender_fp,
        aad,
    ]);
    sender_vk.verify(&sig_transcript, b"qrypton-stream-auth-v1", &signature)?;

    // 2. Decapsulate KEM and decrypt STREAM chunks.
    let kem_ct = QryptonKemCiphertext::from_bytes(kem_slice)?;
    let shared = kem::decapsulate_for_suite(
        CipherSuite::HybridStreamAuthenticated,
        recipient_sk,
        &kem_ct,
    )?;
    let stream_key = shared.into_aead_key(b"QRYPTON-STREAM-AUTH-KEY-v1")?;

    let stream_aad = kdf::sha3_256_lp(&[
        b"QRYPTON-STREAM-AUTH-AAD-v1",
        &preamble,
        &recipient_fp,
        sender_fp,
        aad,
    ]);

    aead::decrypt_stream(&stream_key, &stream_aad, reader, writer)
}
