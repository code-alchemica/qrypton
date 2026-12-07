//! Key-Committing Authenticated Encryption (**XChaCha20-Poly1305 + 256-bit SHA3-256 CMT-4**)
//! and **STREAM** online chunked authenticated encryption with forward-secure per-chunk re-keying.
//!
//! # Single-shot key commitment (CMT-4)
//! Standard Poly1305-based AEADs are not key-committing: a malicious sender can construct a
//! single ciphertext that decrypts validly under two distinct keys (*Invisible Salamanders*).
//! Qrypton eliminates this by deriving both a 256-bit commitment tag and an isolated per-nonce
//! subkey via SHA3-256:
//!
//! ```text
//! commit_tag = SHA3-256("QRYPTON-AEAD-COMMIT-v1" || LP(K) || LP(N) || LP(AAD))
//! subkey     = SHA3-256("QRYPTON-AEAD-SUBKEY-v1" || LP(K) || LP(N) || LP(commit_tag))
//! bound_aad  = SHA3-256("QRYPTON-AEAD-AAD-v1"    || LP(AAD) || LP(commit_tag))
//! body       = XChaCha20-Poly1305.Seal(subkey, N, plaintext, bound_aad)
//! wire       = N (24 B) || commit_tag (32 B) || body (|pt| + 16 B)
//! ```
//!
//! On decryption, `commit_tag` is compared in constant time and AEAD decryption always executes
//! before combining the two `Choice` bits, collapsing any failure to
//! [`QryptonError::AuthenticationFailed`] and zeroizing the working buffer.
//!
//! # Streaming encryption (STREAM)
//! Large payloads are processed incrementally with automatic per-chunk key ratcheting:
//! each chunk derives a fresh `(chunk_key, chunk_nonce, next_chain_key)` via HKDF-SHA3-512,
//! immediately wiping the old chain key. The monotonic chunk sequence number, `is_final` flag,
//! stream header, and external AAD are all bound into both the subkey derivation and chunk AAD,
//! defeating truncation, reordering, replay, and extension attacks.

use crate::error::{QryptonError, Result};
use crate::kdf;
use crate::rng::QryptonRng;
use crate::types::{
    AEAD_TAG_LEN, COMMIT_TAG_LEN, CipherSuite, MAX_ENVELOPE_PAYLOAD, MIN_CIPHERTEXT_LEN, NONCE_LEN,
    QRYPTON_MAGIC, QRYPTON_VERSION, QryptonAeadKey, QryptonCiphertext, QryptonNonce,
    QryptonPlaintext, SecretBytes,
};
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305};
use core::fmt;
use std::io::{Read, Write};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const COMMIT_DOMAIN: &[u8] = b"QRYPTON-AEAD-COMMIT-v1";
const SUBKEY_DOMAIN: &[u8] = b"QRYPTON-AEAD-SUBKEY-v1";
const AAD_DOMAIN: &[u8] = b"QRYPTON-AEAD-AAD-v1";

/// Compile-time guarantee that the expanded XChaCha20-Poly1305 key schedule wipes itself on drop.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<XChaCha20Poly1305>();
};

/// Exact wire byte length of a [`StreamHeader`] (`4 + 1 + 2 + 4 + 24 + 4 = 39` bytes).
pub const STREAM_HEADER_LEN: usize = 39;

/// Per-chunk wire frame prefix length (`1 B is_final + 4 B ct_len = 5` bytes).
pub const STREAM_CHUNK_PREFIX_LEN: usize = 5;

/// Default STREAM plaintext chunk size (64 KiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;

/// Minimum allowed STREAM chunk size (1 KiB).
pub const MIN_CHUNK_SIZE: u32 = 1024;

/// Maximum allowed STREAM chunk size (16 MiB).
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

/// Hard upper bound on chunks per stream (`2^48`) to prevent counter wrap-around.
pub const MAX_STREAM_CHUNKS: u64 = 1u64 << 48;

/// Derive the 256-bit CMT-4 key-commitment tag for `(key, nonce, aad)`.
fn derive_commit_tag(
    key: &QryptonAeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> [u8; COMMIT_TAG_LEN] {
    kdf::sha3_256_lp(&[COMMIT_DOMAIN, key.as_bytes(), nonce, aad])
}

/// Derive `(subkey, bound_aad)` bound to a specific `commit_tag`, wiping intermediate stack bytes.
fn derive_subkey_and_aad(
    key: &QryptonAeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    commit_tag: &[u8; COMMIT_TAG_LEN],
) -> (SecretBytes<32>, [u8; 32]) {
    let subkey = SecretBytes::from_array(kdf::sha3_256_lp(&[
        SUBKEY_DOMAIN,
        key.as_bytes(),
        nonce,
        commit_tag,
    ]));
    let bound_aad = kdf::sha3_256_lp(&[AAD_DOMAIN, aad, commit_tag]);
    (subkey, bound_aad)
}

/// Reject plaintexts whose ciphertext would exceed [`MAX_ENVELOPE_PAYLOAD`].
fn check_plaintext_len(len: usize) -> Result<()> {
    if len > MAX_ENVELOPE_PAYLOAD.saturating_sub(MIN_CIPHERTEXT_LEN) {
        return Err(QryptonError::LimitExceeded);
    }
    Ok(())
}

/// Encrypt `body` in place under the per-nonce subkey bound to `commit_tag` and return the
/// detached Poly1305 tag. If the primitive reports a failure, `body` is wiped first.
fn encrypt_body_in_place(
    key: &QryptonAeadKey,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    commit_tag: &[u8; COMMIT_TAG_LEN],
    body: &mut [u8],
) -> Result<Tag> {
    let (subkey, bound_aad) = derive_subkey_and_aad(key, nonce, aad, commit_tag);
    let cipher = XChaCha20Poly1305::new(subkey.expose().into());
    cipher
        .encrypt_inout_detached(&(*nonce).into(), &bound_aad, (&mut *body).into())
        .map_err(|_| {
            body.zeroize();
            QryptonError::CryptoFailure
        })
}

/// Encrypt and authenticate `plaintext` under `key`, consuming the single-use `nonce`.
///
/// Because `nonce` is taken by value and [`QryptonNonce`] is neither `Clone` nor `Copy`,
/// reusing a nonce is caught at compile time.
///
/// # Errors
/// * [`QryptonError::LimitExceeded`] if the output would exceed [`MAX_ENVELOPE_PAYLOAD`].
/// * [`QryptonError::CryptoFailure`] if the underlying AEAD primitive fails.
pub fn encrypt(
    key: &QryptonAeadKey,
    nonce: QryptonNonce,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<QryptonCiphertext> {
    check_plaintext_len(plaintext.len())?;

    let nonce_bytes = nonce.into_bytes();
    let commit_tag = derive_commit_tag(key, &nonce_bytes, aad);

    let mut body = Vec::with_capacity(plaintext.len().saturating_add(AEAD_TAG_LEN));
    body.extend_from_slice(plaintext);
    let tag = encrypt_body_in_place(key, &nonce_bytes, aad, &commit_tag, &mut body)?;
    body.extend_from_slice(tag.as_slice());

    Ok(QryptonCiphertext::from_parts(nonce_bytes, commit_tag, body))
}

/// [`encrypt`], but appending the canonical wire encoding (`nonce || commit_tag || body`)
/// straight onto `out` and encrypting in place there.
///
/// Every framed format in this crate ends in an AEAD ciphertext, so building the frame this way
/// needs exactly one copy of the plaintext instead of a ciphertext object, its serialization,
/// and the final frame. On error `out` is restored to its original length.
pub(crate) fn encrypt_into(
    key: &QryptonAeadKey,
    nonce: QryptonNonce,
    plaintext: &[u8],
    aad: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    check_plaintext_len(plaintext.len())?;

    let nonce_bytes = nonce.into_bytes();
    let commit_tag = derive_commit_tag(key, &nonce_bytes, aad);

    // Reserve up front so the tag is appended without reallocating a buffer that holds data.
    let start = out.len();
    out.reserve(plaintext.len().saturating_add(MIN_CIPHERTEXT_LEN));
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&commit_tag);
    let body_start = out.len();
    out.extend_from_slice(plaintext);

    let body = out
        .get_mut(body_start..)
        .ok_or(QryptonError::CryptoFailure)?;
    match encrypt_body_in_place(key, &nonce_bytes, aad, &commit_tag, body) {
        Ok(tag) => {
            out.extend_from_slice(tag.as_slice());
            Ok(())
        }
        Err(err) => {
            // The plaintext copy was already wiped by `encrypt_body_in_place`.
            out.truncate(start);
            Err(err)
        }
    }
}

/// Decrypt and authenticate `ciphertext` under `key` and `aad`.
///
/// Verifies both the 256-bit CMT-4 key-commitment tag (constant-time) and the Poly1305
/// authentication tag without short-circuiting. On any mismatch, the temporary buffer is
/// deterministically wiped and [`QryptonError::AuthenticationFailed`] is returned.
///
/// # Errors
/// Returns [`QryptonError::AuthenticationFailed`] if the key, nonce, AAD, commitment tag,
/// or ciphertext body was tampered with or mismatched.
pub fn decrypt(
    key: &QryptonAeadKey,
    ciphertext: &QryptonCiphertext,
    aad: &[u8],
) -> Result<QryptonPlaintext> {
    decrypt_body(
        key,
        ciphertext.nonce(),
        ciphertext.commit_tag(),
        Zeroizing::new(ciphertext.body().to_vec()),
        aad,
    )
}

/// [`decrypt`] for a ciphertext the caller no longer needs: the body is decrypted in place
/// and becomes the returned plaintext buffer, so no second copy of it is ever made.
pub(crate) fn decrypt_owned(
    key: &QryptonAeadKey,
    ciphertext: QryptonCiphertext,
    aad: &[u8],
) -> Result<QryptonPlaintext> {
    let (nonce, commit_tag, body) = ciphertext.into_parts();
    decrypt_body(key, &nonce, &commit_tag, Zeroizing::new(body), aad)
}

/// [`decrypt_owned`] that additionally requires the wire nonce to equal `expected_nonce`, for
/// formats whose nonce is derived deterministically by a ratchet rather than chosen by the
/// sender. Both checks always run, and either failing yields the same
/// [`QryptonError::AuthenticationFailed`].
pub(crate) fn decrypt_expecting_nonce(
    key: &QryptonAeadKey,
    ciphertext: QryptonCiphertext,
    expected_nonce: &QryptonNonce,
    aad: &[u8],
) -> Result<QryptonPlaintext> {
    let nonce_ok = ciphertext
        .nonce()
        .as_slice()
        .ct_eq(expected_nonce.as_bytes().as_slice());
    let dec_res = decrypt_owned(key, ciphertext, aad);
    match (bool::from(nonce_ok), dec_res) {
        (true, Ok(pt)) => Ok(pt),
        _ => Err(QryptonError::AuthenticationFailed),
    }
}

/// Shared decryption core: decrypts `buf` (`ciphertext || poly1305_tag`) in place.
fn decrypt_body(
    key: &QryptonAeadKey,
    nonce_bytes: &[u8; NONCE_LEN],
    wire_commit: &[u8; COMMIT_TAG_LEN],
    mut buf: Zeroizing<Vec<u8>>,
    aad: &[u8],
) -> Result<QryptonPlaintext> {
    if buf.len() < AEAD_TAG_LEN {
        return Err(QryptonError::AuthenticationFailed);
    }

    // 1. Constant-time 256-bit CMT-4 key-commitment verification.
    let expected_commit = derive_commit_tag(key, nonce_bytes, aad);
    let commit_ok = expected_commit.as_slice().ct_eq(wire_commit.as_slice());

    // 2. Bind the wire `commit_tag` into `subkey` and `bound_aad` so any tampered commitment tag
    //    also fails Poly1305 authentication identically (eliminating any ChaCha20 XOR timing
    //    difference between bad-commit-tag and bad-Poly1305-tag rejections while keeping the
    //    wire format 100% unchanged for valid ciphertexts).
    let (subkey, bound_aad) = derive_subkey_and_aad(key, nonce_bytes, aad, wire_commit);
    let cipher = XChaCha20Poly1305::new(subkey.expose().into());
    let dec_res = cipher.decrypt_in_place(&(*nonce_bytes).into(), &bound_aad, &mut *buf);
    let aead_ok = Choice::from(u8::from(dec_res.is_ok()));

    // 3. Require both checks to succeed.
    if bool::from(commit_ok & aead_ok) {
        Ok(QryptonPlaintext::new(buf))
    } else {
        buf.zeroize();
        Err(QryptonError::AuthenticationFailed)
    }
}

/// Misuse-resistant one-shot AEAD encryption: generates a fresh single-use 192-bit nonce
/// internally from `rng` and returns canonical wire bytes (`nonce || commit_tag || body`).
///
/// Prefer this over [`encrypt`] unless you hold a deterministically ratcheted [`QryptonNonce`].
///
/// # Errors
/// Propagates entropy, payload limit, or AEAD errors.
pub fn seal(
    key: &QryptonAeadKey,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut QryptonRng,
) -> Result<Vec<u8>> {
    let nonce = QryptonNonce::generate(rng)?;
    let mut wire = Vec::new();
    encrypt_into(key, nonce, plaintext, aad, &mut wire)?;
    Ok(wire)
}

/// Misuse-resistant one-shot AEAD decryption from canonical wire bytes produced by [`seal`].
///
/// Rejects malformed or truncated inputs, verifies the 256-bit CMT-4 key commitment and
/// Poly1305 tag in constant time, and returns a self-zeroizing [`QryptonPlaintext`].
///
/// # Errors
/// Propagates length, limit, or [`QryptonError::AuthenticationFailed`] errors.
pub fn open(key: &QryptonAeadKey, ciphertext_wire: &[u8], aad: &[u8]) -> Result<QryptonPlaintext> {
    let ct = QryptonCiphertext::from_bytes(ciphertext_wire)?;
    decrypt_owned(key, ct, aad)
}

// ---------------------------------------------------------------------------
// STREAM Online Authenticated Encryption (Chunked, Forward-Secure Re-keying)
// ---------------------------------------------------------------------------

/// Wire header for a Qrypton STREAM encrypted payload (`39` bytes).
///
/// ```text
/// [0..4]    Magic        = "QRYP" (0x51 0x52 0x59 0x50)
/// [4]       Version      = 0x01
/// [5..7]    Suite ID     = 0x0003 (HybridStream)
/// [7..11]   Chunk size   = u32 big-endian (1 KiB..16 MiB)
/// [11..35]  Stream salt  = 24-byte random salt
/// [35..39]  Reserved     = 0x00000000 (strictly enforced zero)
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamHeader {
    /// Protocol version (`0x01`).
    pub version: u8,
    /// Cipher suite (`CipherSuite::HybridStream`).
    pub suite: CipherSuite,
    /// Maximum plaintext bytes per chunk.
    pub chunk_size: u32,
    /// Unique per-stream 192-bit random salt.
    pub salt: [u8; NONCE_LEN],
}

impl StreamHeader {
    /// Encode to canonical 39-byte big-endian wire form.
    #[must_use]
    pub fn encode(&self) -> [u8; STREAM_HEADER_LEN] {
        let mut out = [0u8; STREAM_HEADER_LEN];
        let (magic_dst, rest) = out.split_at_mut(4);
        magic_dst.copy_from_slice(&QRYPTON_MAGIC);
        let (ver_dst, rest) = rest.split_at_mut(1);
        ver_dst.copy_from_slice(&[self.version]);
        let (suite_dst, rest) = rest.split_at_mut(2);
        suite_dst.copy_from_slice(&self.suite.id().to_be_bytes());
        let (chunk_dst, rest) = rest.split_at_mut(4);
        chunk_dst.copy_from_slice(&self.chunk_size.to_be_bytes());
        let (salt_dst, rsvd_dst) = rest.split_at_mut(NONCE_LEN);
        salt_dst.copy_from_slice(&self.salt);
        rsvd_dst.copy_from_slice(&[0u8; 4]);
        out
    }

    /// Strictly decode a 39-byte stream header.
    ///
    /// # Errors
    /// * [`QryptonError::InvalidLength`] if `bytes.len() != STREAM_HEADER_LEN`.
    /// * [`QryptonError::InvalidEncoding`] on bad magic, out-of-range chunk size, or non-zero reserved bytes.
    /// * [`QryptonError::UnsupportedVersion`] if version != `0x01`.
    /// * [`QryptonError::UnsupportedSuite`] if suite != [`CipherSuite::HybridStream`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let arr: &[u8; STREAM_HEADER_LEN] =
            bytes.try_into().map_err(|_| QryptonError::InvalidLength)?;
        let (magic, rest) = arr.split_at(4);
        if magic != QRYPTON_MAGIC {
            return Err(QryptonError::InvalidEncoding);
        }
        let (ver, rest) = rest.split_at(1);
        let version = *ver.first().ok_or(QryptonError::InvalidLength)?;
        if version != QRYPTON_VERSION {
            return Err(QryptonError::UnsupportedVersion);
        }
        let (suite_slice, rest) = rest.split_at(2);
        let suite_arr: [u8; 2] = suite_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let suite = CipherSuite::from_id(u16::from_be_bytes(suite_arr))?;
        if suite != CipherSuite::HybridStream {
            return Err(QryptonError::UnsupportedSuite);
        }
        let (chunk_slice, rest) = rest.split_at(4);
        let chunk_arr: [u8; 4] = chunk_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let chunk_size = u32::from_be_bytes(chunk_arr);
        if !chunk_size_in_range(chunk_size) {
            return Err(QryptonError::InvalidEncoding);
        }
        let (salt_slice, rsvd_slice) = rest.split_at(NONCE_LEN);
        if rsvd_slice != [0u8; 4] {
            return Err(QryptonError::InvalidEncoding);
        }
        let salt: [u8; NONCE_LEN] = salt_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        Ok(Self {
            version,
            suite,
            chunk_size,
            salt,
        })
    }
}

/// Derive the initial stream chain key bound to `(base_key, header_bytes, aad)`.
fn derive_initial_chain_key(
    base_key: &QryptonAeadKey,
    header_bytes: &[u8; STREAM_HEADER_LEN],
    salt: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Result<SecretBytes<32>> {
    let aad_hash = kdf::sha3_256_lp(&[b"QRYPTON-STREAM-AAD-v1", header_bytes, aad]);
    let mut chain = SecretBytes::<32>::zeroed();
    kdf::hkdf(
        salt,
        base_key.as_bytes(),
        &[b"QRYPTON-STREAM-INIT-v1", header_bytes, &aad_hash],
        chain.expose_mut(),
    )?;
    Ok(chain)
}

/// Advance the stream key chain by one chunk, returning `(chunk_key, chunk_nonce, chunk_aad)`
/// and immediately replacing + zeroizing the previous chain key.
fn advance_stream_chunk(
    chain_key: &mut SecretBytes<32>,
    header_bytes: &[u8; STREAM_HEADER_LEN],
    aad_hash: &[u8; 32],
    chunk_index: u64,
    is_final: bool,
) -> Result<(QryptonAeadKey, QryptonNonce, [u8; 32])> {
    if chunk_index >= MAX_STREAM_CHUNKS {
        return Err(QryptonError::LimitExceeded);
    }
    let final_byte = [u8::from(is_final)];
    let idx_be = chunk_index.to_be_bytes();

    // Expand 88 bytes: 32 B chunk_key || 24 B chunk_nonce || 32 B next_chain_key.
    let mut material = Zeroizing::new([0u8; 88]);
    kdf::hkdf(
        b"QRYPTON-STREAM-STEP-v1",
        chain_key.expose(),
        &[b"QRYPTON-STREAM-CHUNK-v1", &idx_be, &final_byte, aad_hash],
        material.as_mut_slice(),
    )?;

    let (key_slice, rest) = material.split_at(32);
    let (nonce_slice, next_chain_slice) = rest.split_at(NONCE_LEN);

    let chunk_key = QryptonAeadKey::try_from_slice(key_slice)?;
    let chunk_nonce = QryptonNonce::try_from_slice(nonce_slice)?;

    // Overwrite and zeroize old chain key (forward secrecy within the stream).
    let next_chain = SecretBytes::<32>::try_from_slice(next_chain_slice)?;
    chain_key.zeroize();
    *chain_key = next_chain;

    let chunk_aad = kdf::sha3_256_lp(&[
        b"QRYPTON-STREAM-CHUNK-AAD-v1",
        header_bytes,
        aad_hash,
        &idx_be,
        &final_byte,
    ]);

    Ok((chunk_key, chunk_nonce, chunk_aad))
}

/// Stateful incremental STREAM encryptor.
///
/// Calling [`StreamEncryptor::encrypt_last`] consumes `self` by value so no chunk can ever
/// be emitted after the authenticated final block.
pub struct StreamEncryptor {
    chain_key: SecretBytes<32>,
    header_bytes: [u8; STREAM_HEADER_LEN],
    aad_hash: [u8; 32],
    chunk_size: u32,
    chunk_index: u64,
}

impl StreamEncryptor {
    /// Initialize a new STREAM encryptor and return `(encryptor, encoded_header)`.
    ///
    /// # Errors
    /// * [`QryptonError::InvalidEncoding`] if `chunk_size` is outside `MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE`.
    /// * [`QryptonError::EntropyFailure`] if sampling the random stream salt fails.
    pub fn new(
        key: &QryptonAeadKey,
        aad: &[u8],
        chunk_size: u32,
        rng: &mut QryptonRng,
    ) -> Result<(Self, [u8; STREAM_HEADER_LEN])> {
        if !chunk_size_in_range(chunk_size) {
            return Err(QryptonError::InvalidEncoding);
        }
        let salt = *rng.bytes::<NONCE_LEN>()?;
        let header = StreamHeader {
            version: QRYPTON_VERSION,
            suite: CipherSuite::HybridStream,
            chunk_size,
            salt,
        };
        let header_bytes = header.encode();
        let aad_hash = kdf::sha3_256_lp(&[b"QRYPTON-STREAM-AAD-v1", &header_bytes, aad]);
        let chain_key = derive_initial_chain_key(key, &header_bytes, &salt, aad)?;

        Ok((
            Self {
                chain_key,
                header_bytes,
                aad_hash,
                chunk_size,
                chunk_index: 0,
            },
            header_bytes,
        ))
    }

    /// Configured maximum plaintext chunk size.
    #[must_use]
    pub const fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    /// Encrypt one non-final chunk and return its framed wire bytes.
    ///
    /// # Errors
    /// Returns [`QryptonError::LimitExceeded`] if `plaintext.len() > chunk_size` or the
    /// stream chunk limit is exceeded.
    pub fn encrypt_next(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_chunk(plaintext, false)
    }

    /// Encrypt the final chunk, consuming `self` and wiping all internal key state.
    ///
    /// # Errors
    /// Returns [`QryptonError::LimitExceeded`] if `plaintext.len() > chunk_size`.
    pub fn encrypt_last(mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let frame = self.encrypt_chunk(plaintext, true)?;
        self.chain_key.zeroize();
        Ok(frame)
    }

    fn encrypt_chunk(&mut self, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>> {
        if plaintext.len() > self.chunk_size as usize {
            return Err(QryptonError::LimitExceeded);
        }
        let ct_len = plaintext
            .len()
            .checked_add(MIN_CIPHERTEXT_LEN)
            .ok_or(QryptonError::LimitExceeded)?;
        let ct_len_be = u32::try_from(ct_len)
            .map_err(|_| QryptonError::LimitExceeded)?
            .to_be_bytes();

        let (chunk_key, chunk_nonce, chunk_aad) = advance_stream_chunk(
            &mut self.chain_key,
            &self.header_bytes,
            &self.aad_hash,
            self.chunk_index,
            is_final,
        )?;
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or(QryptonError::LimitExceeded)?;

        let mut frame = Vec::with_capacity(STREAM_CHUNK_PREFIX_LEN.saturating_add(ct_len));
        frame.push(u8::from(is_final));
        frame.extend_from_slice(&ct_len_be);
        encrypt_into(&chunk_key, chunk_nonce, plaintext, &chunk_aad, &mut frame)?;
        Ok(frame)
    }
}

impl fmt::Debug for StreamEncryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "StreamEncryptor(chunk_index={}, [REDACTED])",
            self.chunk_index
        )
    }
}

impl ZeroizeOnDrop for StreamEncryptor {}

/// Internal lifecycle state of a [`StreamDecryptor`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StreamState {
    Active,
    Completed,
    Poisoned,
}

/// Stateful incremental STREAM decryptor.
///
/// Enforces strict chunk ordering, rejects any chunk after the authenticated final block,
/// poisons permanently on any authentication failure, and requires [`StreamDecryptor::finish`]
/// to confirm the stream terminated cleanly with an authenticated final chunk.
pub struct StreamDecryptor {
    chain_key: SecretBytes<32>,
    header_bytes: [u8; STREAM_HEADER_LEN],
    aad_hash: [u8; 32],
    chunk_size: u32,
    chunk_index: u64,
    state: StreamState,
}

impl StreamDecryptor {
    /// Initialize a STREAM decryptor from the 39-byte wire header and external AAD.
    ///
    /// # Errors
    /// See [`StreamHeader::decode`].
    pub fn new(key: &QryptonAeadKey, header_bytes: &[u8], aad: &[u8]) -> Result<Self> {
        let header = StreamHeader::decode(header_bytes)?;
        let hdr_arr: [u8; STREAM_HEADER_LEN] = header_bytes
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let aad_hash = kdf::sha3_256_lp(&[b"QRYPTON-STREAM-AAD-v1", &hdr_arr, aad]);
        let chain_key = derive_initial_chain_key(key, &hdr_arr, &header.salt, aad)?;

        Ok(Self {
            chain_key,
            header_bytes: hdr_arr,
            aad_hash,
            chunk_size: header.chunk_size,
            chunk_index: 0,
            state: StreamState::Active,
        })
    }

    /// Configured maximum plaintext chunk size from the stream header.
    #[must_use]
    pub const fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    /// Maximum legal serialized ciphertext size for a single chunk in this stream.
    #[must_use]
    pub const fn max_chunk_ct_len(&self) -> usize {
        (self.chunk_size as usize).saturating_add(MIN_CIPHERTEXT_LEN)
    }

    /// Decrypt one complete wire chunk frame (`is_final || ct_len || ciphertext`).
    ///
    /// Returns `(plaintext, is_final)`. After an `is_final == true` chunk is authenticated,
    /// the internal chain key is immediately zeroized and subsequent calls return
    /// [`QryptonError::InvalidState`].
    ///
    /// # Errors
    /// * [`QryptonError::InvalidState`] if the stream already finished.
    /// * [`QryptonError::InvalidLength`] or [`QryptonError::InvalidEncoding`] on malformed frame.
    /// * [`QryptonError::AuthenticationFailed`] if authentication, ordering, or final-flag binding fails.
    pub fn decrypt_next(&mut self, frame: &[u8]) -> Result<(QryptonPlaintext, bool)> {
        if self.state != StreamState::Active {
            return Err(QryptonError::InvalidState);
        }
        if frame.len() < STREAM_CHUNK_PREFIX_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (prefix, ct_slice) = frame.split_at(STREAM_CHUNK_PREFIX_LEN);
        let flag = *prefix.first().ok_or(QryptonError::InvalidLength)?;
        let is_final = match flag {
            0x00 => false,
            0x01 => true,
            _ => return Err(QryptonError::InvalidEncoding),
        };
        let len_arr: [u8; 4] = prefix
            .get(1..5)
            .ok_or(QryptonError::InvalidLength)?
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let expected_ct_len = u32::from_be_bytes(len_arr) as usize;
        if expected_ct_len < MIN_CIPHERTEXT_LEN || expected_ct_len > self.max_chunk_ct_len() {
            return Err(QryptonError::InvalidLength);
        }
        if ct_slice.len() != expected_ct_len {
            return Err(QryptonError::InvalidLength);
        }

        let ct = QryptonCiphertext::from_bytes(ct_slice)?;

        // The chain key advances before the chunk is authenticated. That is deliberate: a
        // failed chunk poisons the decryptor and wipes the chain key below, so there is no
        // state worth rolling back to.
        let (chunk_key, expected_nonce, chunk_aad) = advance_stream_chunk(
            &mut self.chain_key,
            &self.header_bytes,
            &self.aad_hash,
            self.chunk_index,
            is_final,
        )?;

        // The wire nonce must equal the ratcheted chunk nonce (compared in constant time).
        match decrypt_expecting_nonce(&chunk_key, ct, &expected_nonce, &chunk_aad) {
            Ok(pt) => {
                if pt.len() > self.chunk_size as usize {
                    self.state = StreamState::Poisoned;
                    self.chain_key.zeroize();
                    return Err(QryptonError::AuthenticationFailed);
                }
                match self.chunk_index.checked_add(1) {
                    Some(next_idx) => self.chunk_index = next_idx,
                    None => {
                        self.state = StreamState::Poisoned;
                        self.chain_key.zeroize();
                        return Err(QryptonError::LimitExceeded);
                    }
                }
                if is_final {
                    self.state = StreamState::Completed;
                    self.chain_key.zeroize();
                }
                Ok((pt, is_final))
            }
            Err(_) => {
                // Permanently poison the stream on any authentication failure so neither
                // `decrypt_next` nor `finish` can ever succeed afterwards.
                self.state = StreamState::Poisoned;
                self.chain_key.zeroize();
                Err(QryptonError::AuthenticationFailed)
            }
        }
    }

    /// Verify that the stream terminated cleanly with an authenticated final chunk.
    ///
    /// # Errors
    /// * [`QryptonError::AuthenticationFailed`] if the stream was poisoned by a prior error.
    /// * [`QryptonError::InvalidState`] if the stream was truncated before its final chunk.
    pub fn finish(mut self) -> Result<()> {
        let state = self.state;
        self.chain_key.zeroize();
        match state {
            StreamState::Completed => Ok(()),
            StreamState::Poisoned => Err(QryptonError::AuthenticationFailed),
            StreamState::Active => Err(QryptonError::InvalidState),
        }
    }
}

impl fmt::Debug for StreamDecryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "StreamDecryptor(chunk_index={}, state={:?}, [REDACTED])",
            self.chunk_index, self.state
        )
    }
}

impl ZeroizeOnDrop for StreamDecryptor {}

/// Read all bytes from `reader`, encrypt them in authenticated STREAM chunks of `chunk_size`,
/// and write `StreamHeader || chunk_0 || ... || chunk_last` to `writer`.
///
/// Returns the total number of plaintext bytes encrypted.
///
/// # Errors
/// Propagates validation, entropy, limit, or I/O errors.
pub fn encrypt_stream<R: Read, W: Write>(
    key: &QryptonAeadKey,
    aad: &[u8],
    chunk_size: u32,
    rng: &mut QryptonRng,
    reader: &mut R,
    writer: &mut W,
) -> Result<u64> {
    let (mut enc, header_bytes) = StreamEncryptor::new(key, aad, chunk_size, rng)?;
    writer.write_all(&header_bytes)?;

    let cap = chunk_size as usize;
    let mut cur = Zeroizing::new(vec![0u8; cap]);
    let mut next = Zeroizing::new(vec![0u8; cap]);

    let mut cur_len = read_chunk_exact_or_eof(reader, cur.as_mut_slice())?;
    let mut total: u64 = cur_len as u64;

    loop {
        if cur_len < cap {
            // Reached EOF on the current buffer — emit it as the authenticated final chunk.
            let slice = cur.get(..cur_len).ok_or(QryptonError::InvalidState)?;
            let frame = enc.encrypt_last(slice)?;
            writer.write_all(&frame)?;
            return Ok(total);
        }

        // Peek next chunk to know whether `cur` is the final chunk.
        let next_len = read_chunk_exact_or_eof(reader, next.as_mut_slice())?;
        if next_len == 0 {
            let slice = cur.get(..cur_len).ok_or(QryptonError::InvalidState)?;
            let frame = enc.encrypt_last(slice)?;
            writer.write_all(&frame)?;
            return Ok(total);
        }

        let slice = cur.get(..cur_len).ok_or(QryptonError::InvalidState)?;
        let frame = enc.encrypt_next(slice)?;
        writer.write_all(&frame)?;

        core::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
        total = total
            .checked_add(next_len as u64)
            .ok_or(QryptonError::LimitExceeded)?;
    }
}

/// Read a STREAM ciphertext from `reader`, authenticate every chunk in order, and write
/// verified plaintext chunks to `writer`.
///
/// Rejects truncated streams (missing final chunk) AND streams with trailing bytes after
/// the final chunk. Returns total plaintext bytes written.
///
/// # Partial output on error
/// STREAM is an *online* scheme: each chunk is written to `writer` as soon as that chunk
/// authenticates, before the rest of the stream has been seen. If this function returns an
/// error, `writer` may therefore already hold a genuine but incomplete prefix of the
/// plaintext. Treat the output as valid only when `Ok` is returned, and discard it otherwise
/// (for example by writing to a temporary file that is renamed into place on success).
///
/// # Errors
/// Propagates header, length, authentication, state, or I/O errors.
pub fn decrypt_stream<R: Read, W: Write>(
    key: &QryptonAeadKey,
    aad: &[u8],
    reader: &mut R,
    writer: &mut W,
) -> Result<u64> {
    let mut hdr = [0u8; STREAM_HEADER_LEN];
    read_exact_or_truncated(reader, &mut hdr)?;
    let mut dec = StreamDecryptor::new(key, &hdr, aad)?;

    // One ciphertext frame buffer for the whole stream. It is only resized when a chunk's
    // length differs from the previous one, i.e. normally just for the final chunk.
    let mut frame: Vec<u8> = Vec::new();
    let mut total: u64 = 0;
    loop {
        let mut prefix = [0u8; STREAM_CHUNK_PREFIX_LEN];
        match read_chunk_exact_or_eof(reader, &mut prefix)? {
            0 => {
                // Unexpected EOF before seeing an authenticated final chunk -> truncation attack!
                return Err(QryptonError::AuthenticationFailed);
            }
            n if n < STREAM_CHUNK_PREFIX_LEN => {
                return Err(QryptonError::InvalidLength);
            }
            _ => {}
        }

        let len_arr: [u8; 4] = prefix
            .get(1..5)
            .ok_or(QryptonError::InvalidLength)?
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let ct_len = u32::from_be_bytes(len_arr) as usize;
        if ct_len < MIN_CIPHERTEXT_LEN || ct_len > dec.max_chunk_ct_len() {
            return Err(QryptonError::InvalidLength);
        }

        // Every byte of the frame is overwritten below, so stale contents never matter.
        frame.resize(STREAM_CHUNK_PREFIX_LEN.saturating_add(ct_len), 0);
        let (p_dst, ct_dst) = frame
            .split_at_mut_checked(STREAM_CHUNK_PREFIX_LEN)
            .ok_or(QryptonError::InvalidState)?;
        p_dst.copy_from_slice(&prefix);
        read_exact_or_truncated(reader, ct_dst)?;

        let (pt, is_final) = dec.decrypt_next(&frame)?;
        writer.write_all(pt.as_slice())?;
        total = total
            .checked_add(pt.len() as u64)
            .ok_or(QryptonError::LimitExceeded)?;

        if is_final {
            // Strictly forbid trailing bytes after the authenticated final chunk (`EINTR`-safe).
            let mut extra = [0u8; 1];
            let n = read_chunk_exact_or_eof(reader, &mut extra)?;
            if n != 0 {
                return Err(QryptonError::InvalidLength);
            }
            dec.finish()?;
            return Ok(total);
        }
    }
}

/// `true` if `chunk_size` lies within [`MIN_CHUNK_SIZE`]`..=`[`MAX_CHUNK_SIZE`].
pub(crate) fn chunk_size_in_range(chunk_size: u32) -> bool {
    (MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size)
}

/// Fill `buf` completely from `reader`, reporting input that ends early as
/// [`QryptonError::InvalidLength`] (truncated wire data) and every other failure as
/// [`QryptonError::Io`].
pub(crate) fn read_exact_or_truncated<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<()> {
    reader.read_exact(buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            QryptonError::InvalidLength
        } else {
            QryptonError::Io
        }
    })
}

/// Fill `buf` as much as possible until either `buf` is full or `reader` hits EOF.
fn read_chunk_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let dst = buf.get_mut(filled..).ok_or(QryptonError::InvalidState)?;
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => {
                filled = filled.saturating_add(n);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(QryptonError::Io),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn key_committing_aead_roundtrip_and_cross_key_rejection() -> Result<()> {
        let mut rng = QryptonRng::new()?;
        let key1 = QryptonAeadKey::generate(&mut rng)?;
        let key2 = QryptonAeadKey::generate(&mut rng)?;
        let nonce = QryptonNonce::generate(&mut rng)?;
        let aad = b"header-binding";
        let msg = b"zero-trust secret message";

        let ct = encrypt(&key1, nonce, msg, aad)?;
        let pt = decrypt(&key1, &ct, aad)?;
        assert_eq!(pt.as_slice(), msg);

        // Wrong key fails with AuthenticationFailed.
        assert_eq!(
            decrypt(&key2, &ct, aad).err(),
            Some(QryptonError::AuthenticationFailed)
        );
        // Wrong AAD fails with AuthenticationFailed.
        assert_eq!(
            decrypt(&key1, &ct, b"wrong-aad").err(),
            Some(QryptonError::AuthenticationFailed)
        );
        // Tampered commit tag fails with identical AuthenticationFailed.
        let mut wire = ct.to_bytes();
        if let Some(b) = wire.get_mut(NONCE_LEN + 3) {
            *b ^= 0x01;
        }
        let ct_bad_commit = QryptonCiphertext::from_bytes(&wire)?;
        assert_eq!(
            decrypt(&key1, &ct_bad_commit, aad).err(),
            Some(QryptonError::AuthenticationFailed)
        );
        Ok(())
    }

    #[test]
    fn stream_roundtrip_truncation_reordering_and_empty() -> Result<()> {
        let mut rng = QryptonRng::new()?;
        let key = QryptonAeadKey::generate(&mut rng)?;
        let aad = b"stream-aad";

        // 1. Multi-chunk payload spanning 3.5 chunks.
        let payload: Vec<u8> = (0..3600usize).map(|i| (i % 251) as u8).collect();
        let mut encrypted = Vec::new();
        let n_enc = encrypt_stream(
            &key,
            aad,
            MIN_CHUNK_SIZE,
            &mut rng,
            &mut Cursor::new(&payload),
            &mut encrypted,
        )?;
        assert_eq!(n_enc, payload.len() as u64);

        let mut decrypted = Vec::new();
        let n_dec = decrypt_stream(&key, aad, &mut Cursor::new(&encrypted), &mut decrypted)?;
        assert_eq!(n_dec, payload.len() as u64);
        assert_eq!(decrypted, payload);

        // 2. Empty stream works and is authenticated.
        let mut enc_empty = Vec::new();
        encrypt_stream(
            &key,
            aad,
            MIN_CHUNK_SIZE,
            &mut rng,
            &mut Cursor::new(b""),
            &mut enc_empty,
        )?;
        let mut dec_empty = Vec::new();
        decrypt_stream(&key, aad, &mut Cursor::new(&enc_empty), &mut dec_empty)?;
        assert!(dec_empty.is_empty());

        // 3. Truncation attack (drop last chunk) must fail!
        let (mut enc, hdr) = StreamEncryptor::new(&key, aad, MIN_CHUNK_SIZE, &mut rng)?;
        let c0 = enc.encrypt_next(&[1u8; 1024])?;
        let c1 = enc.encrypt_last(&[2u8; 512])?;

        let mut dec = StreamDecryptor::new(&key, &hdr, aad)?;
        let (p0, f0) = dec.decrypt_next(&c0)?;
        assert!(!f0);
        assert_eq!(p0.len(), 1024);
        // Finishing without c1 fails!
        assert_eq!(dec.finish(), Err(QryptonError::InvalidState));

        // 4. Reordering attack (feed c1 before c0) must fail!
        let mut dec_reord = StreamDecryptor::new(&key, &hdr, aad)?;
        assert_eq!(
            dec_reord.decrypt_next(&c1).err(),
            Some(QryptonError::AuthenticationFailed)
        );

        // 5. Trailing byte after final chunk fails!
        let mut with_trailing = encrypted;
        with_trailing.push(0x00);
        let mut out = Vec::new();
        assert_eq!(
            decrypt_stream(&key, aad, &mut Cursor::new(&with_trailing), &mut out),
            Err(QryptonError::InvalidLength)
        );
        Ok(())
    }
}
