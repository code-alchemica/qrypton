//! Strongly typed cryptographic primitives, wire framing headers, and canonical validators.
//!
//! # Type-safety & anti-leakage guarantees
//! * Every role has its own distinct newtype (`QryptonSharedSecret`, `QryptonAeadKey`,
//!   `QryptonNonce`, `QryptonCiphertext`, `QryptonPlaintext`, plus key types in [`crate::kem`]
//!   and [`crate::sig`]), making parameter swaps impossible at compile time.
//! * Secret-bearing types **never** implement `Clone`, `Copy`, `Display`, or unredacted `Debug`,
//!   and always implement deterministic memory zeroization via [`ZeroizeOnDrop`].
//! * [`QryptonNonce`] is single-use (non-`Clone`, non-`Copy`) and is consumed by value during
//!   encryption so accidental nonce reuse is caught by the borrow checker.

use crate::error::{QryptonError, Result};
use crate::rng::QryptonRng;
use core::fmt;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Four-byte wire magic header (`"QRYP"` = `0x51 0x52 0x59 0x50`).
pub const QRYPTON_MAGIC: [u8; 4] = [0x51, 0x52, 0x59, 0x50];

/// Current Qrypton envelope protocol version (`0x01`).
pub const QRYPTON_VERSION: u8 = 0x01;

/// Exact byte length of an encoded [`EnvelopeHeader`] (`4 + 1 + 2 + 8 = 15` bytes).
pub const ENVELOPE_HEADER_LEN: usize = 15;

/// Hard upper bound on a single-shot envelope payload (64 MiB).
/// Larger payloads must use chunked streaming AEAD ([`crate::aead::StreamEncryptor`]).
pub const MAX_ENVELOPE_PAYLOAD: usize = 64 * 1024 * 1024;

/// Size in bytes of an XChaCha20-Poly1305 extended nonce (192 bits).
pub const NONCE_LEN: usize = 24;

/// Size in bytes of the SHA3-256 key-commitment tag (256 bits).
pub const COMMIT_TAG_LEN: usize = 32;

/// Size in bytes of the Poly1305 authentication tag (128 bits).
pub const AEAD_TAG_LEN: usize = 16;

/// Minimum serialized size of a [`QryptonCiphertext`] (`nonce + commit_tag + poly1305_tag`).
pub const MIN_CIPHERTEXT_LEN: usize = NONCE_LEN + COMMIT_TAG_LEN + AEAD_TAG_LEN;

/// Size in bytes of symmetric keys and hybrid shared secrets (256 bits).
pub const KEY_LEN: usize = 32;

// ---------------------------------------------------------------------------
// Wire Protocol Suite Identifiers & Envelope Header
// ---------------------------------------------------------------------------

/// Explicit cipher-suite identifier carried in every Qrypton wire header and
/// cryptographically bound into both the KDF transcript and AEAD associated data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum CipherSuite {
    /// `0x0001`: X25519 + ML-KEM-1024 + HKDF-SHA3-512 + Key-Committing XChaCha20-Poly1305.
    HybridKemAead = 0x0001,
    /// `0x0002`: X25519 + ML-KEM-1024 + Ed25519 + ML-DSA-87 + HKDF-SHA3-512 + Key-Committing XChaCha20-Poly1305.
    HybridSigncrypted = 0x0002,
    /// `0x0003`: X25519 + ML-KEM-1024 + HKDF-SHA3-512 + STREAM Online Key-Committing XChaCha20-Poly1305.
    HybridStream = 0x0003,
    /// `0x0004`: X25519 + ML-KEM-1024 + HKDF-SHA3-512 + PQ Double Ratchet + Key-Committing XChaCha20-Poly1305.
    HybridRatchet = 0x0004,
    /// `0x0005`: X25519 + ML-KEM-1024 + Ed25519 + ML-DSA-87 + HKDF-SHA3-512 + STREAM Key-Committing XChaCha20-Poly1305.
    HybridStreamAuthenticated = 0x0005,
}

impl CipherSuite {
    /// Raw 16-bit big-endian suite identifier.
    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    /// Strictly parse a 16-bit suite identifier. Unknown values fail immediately
    /// to prevent downgrade or cross-suite confusion attacks.
    ///
    /// # Errors
    /// Returns [`QryptonError::UnsupportedSuite`] for any unrecognised identifier.
    pub const fn from_id(id: u16) -> Result<Self> {
        match id {
            0x0001 => Ok(Self::HybridKemAead),
            0x0002 => Ok(Self::HybridSigncrypted),
            0x0003 => Ok(Self::HybridStream),
            0x0004 => Ok(Self::HybridRatchet),
            0x0005 => Ok(Self::HybridStreamAuthenticated),
            _ => Err(QryptonError::UnsupportedSuite),
        }
    }
}

/// Deterministic, fixed-width 15-byte wire header for Qrypton messages:
///
/// ```text
/// Offset  Size  Field
/// 0..4    4     Magic bytes (`0x51 0x52 0x59 0x50` / "QRYP")
/// 4..5    1     Protocol version (`0x01`)
/// 5..7    2     Cipher Suite ID (big-endian u16)
/// 7..15   8     Payload length in bytes (big-endian u64)
/// ```
///
/// The entire 15-byte encoded header is always fed into the AEAD AAD and transcript
/// hash so tampering with the version, cipher suite, or framing length is detected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Protocol version (must equal [`QRYPTON_VERSION`]).
    pub version: u8,
    /// Cryptographic suite identifier.
    pub suite: CipherSuite,
    /// Exact byte length of the payload following this header.
    pub payload_len: u64,
}

impl EnvelopeHeader {
    /// Construct a v1 header for `suite` and `payload_len`.
    ///
    /// # Errors
    /// Returns [`QryptonError::LimitExceeded`] if `payload_len > MAX_ENVELOPE_PAYLOAD`.
    pub fn new(suite: CipherSuite, payload_len: usize) -> Result<Self> {
        if payload_len > MAX_ENVELOPE_PAYLOAD {
            return Err(QryptonError::LimitExceeded);
        }
        Ok(Self {
            version: QRYPTON_VERSION,
            suite,
            payload_len: payload_len as u64,
        })
    }

    /// Encode this header into its canonical 15-byte big-endian wire form.
    #[must_use]
    pub fn encode(&self) -> [u8; ENVELOPE_HEADER_LEN] {
        let mut out = [0u8; ENVELOPE_HEADER_LEN];
        let suite_be = self.suite.id().to_be_bytes();
        let len_be = self.payload_len.to_be_bytes();
        // Fixed-size array copy via slice splits — zero indexing/panics.
        let (magic_dst, rest) = out.split_at_mut(4);
        magic_dst.copy_from_slice(&QRYPTON_MAGIC);
        let (ver_dst, rest) = rest.split_at_mut(1);
        ver_dst.copy_from_slice(&[self.version]);
        let (suite_dst, len_dst) = rest.split_at_mut(2);
        suite_dst.copy_from_slice(&suite_be);
        len_dst.copy_from_slice(&len_be);
        out
    }

    /// Parse a standalone 15-byte header, rejecting bad magic, versions, suites, or limits.
    ///
    /// # Errors
    /// * [`QryptonError::InvalidLength`] if `bytes.len() != ENVELOPE_HEADER_LEN`.
    /// * [`QryptonError::InvalidEncoding`] if magic bytes do not equal `"QRYP"`.
    /// * [`QryptonError::UnsupportedVersion`] if version != `0x01`.
    /// * [`QryptonError::UnsupportedSuite`] if suite ID is unknown.
    /// * [`QryptonError::LimitExceeded`] if `payload_len > MAX_ENVELOPE_PAYLOAD`.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let arr: &[u8; ENVELOPE_HEADER_LEN] =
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
        let (suite_bytes, len_bytes) = rest.split_at(2);
        let suite_arr: [u8; 2] = suite_bytes
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let len_arr: [u8; 8] = len_bytes
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;

        let suite = CipherSuite::from_id(u16::from_be_bytes(suite_arr))?;
        let payload_len = u64::from_be_bytes(len_arr);
        if payload_len > MAX_ENVELOPE_PAYLOAD as u64 {
            return Err(QryptonError::LimitExceeded);
        }

        Ok(Self {
            version,
            suite,
            payload_len,
        })
    }

    /// Parse a complete wire frame (`header || payload`), enforcing that `payload` has the
    /// exact length advertised in `header` with zero trailing bytes.
    ///
    /// # Errors
    /// Same as [`EnvelopeHeader::decode`], plus [`QryptonError::InvalidLength`] on truncation
    /// or trailing bytes.
    pub fn split_frame(wire: &[u8]) -> Result<(Self, &[u8; ENVELOPE_HEADER_LEN], &[u8])> {
        if wire.len() < ENVELOPE_HEADER_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (hdr_slice, payload) = wire.split_at(ENVELOPE_HEADER_LEN);
        let header = Self::decode(hdr_slice)?;
        let expected_len =
            usize::try_from(header.payload_len).map_err(|_| QryptonError::LimitExceeded)?;
        if payload.len() != expected_len {
            return Err(QryptonError::InvalidLength);
        }
        let hdr_arr: &[u8; ENVELOPE_HEADER_LEN] = hdr_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        Ok((header, hdr_arr, payload))
    }
}

// ---------------------------------------------------------------------------
// Secret Bytes & Strongly Typed Cryptographic Newtypes
// ---------------------------------------------------------------------------

/// Fixed-size secret byte array that deterministically wipes memory on `Drop`,
/// redacts `Debug`, forbids `Clone`/`Copy`/`Display`, and exposes constant-time comparison.
pub(crate) struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    #[must_use]
    pub(crate) const fn zeroed() -> Self {
        Self([0u8; N])
    }

    #[must_use]
    pub(crate) fn from_array(mut bytes: [u8; N]) -> Self {
        let out = Self(bytes);
        bytes.zeroize();
        out
    }

    /// Copy an exact-length slice straight into a fresh self-wiping buffer.
    ///
    /// Returns [`QryptonError::InvalidLength`] instead of panicking if `slice.len() != N`.
    pub(crate) fn try_from_slice(slice: &[u8]) -> Result<Self> {
        let src: &[u8; N] = slice.try_into().map_err(|_| QryptonError::InvalidLength)?;
        let mut out = Self::zeroed();
        out.0.copy_from_slice(src);
        Ok(out)
    }

    #[must_use]
    pub(crate) const fn expose(&self) -> &[u8; N] {
        &self.0
    }

    #[must_use]
    pub(crate) fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> ConstantTimeEq for SecretBytes<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl<const N: usize> Zeroize for SecretBytes<N> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for SecretBytes<N> {}

/// 256-bit shared secret produced by Qrypton's hybrid KEM combiner
/// (`X25519 + ML-KEM-1024 -> HKDF-SHA3-512`).
///
/// Automatically zeroized on drop, never implements `Clone` or `Display`, and
/// redacts `Debug` output.
pub struct QryptonSharedSecret(pub(crate) SecretBytes<KEY_LEN>);

impl QryptonSharedSecret {
    /// Borrow the raw 32-byte shared secret.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.expose()
    }

    /// Constant-time equality comparison against another shared secret.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }

    /// Consume this shared secret and derive a domain-separated [`QryptonAeadKey`]
    /// using HKDF-SHA3-512.
    ///
    /// # Errors
    /// Returns [`QryptonError::ContextTooLong`] if `context.len() > 255`.
    pub fn into_aead_key(self, context: &[u8]) -> Result<QryptonAeadKey> {
        if context.len() > 255 {
            return Err(QryptonError::ContextTooLong);
        }
        let mut key = SecretBytes::<KEY_LEN>::zeroed();
        crate::kdf::hkdf(
            b"QRYPTON-AEAD-KEY-DERIVE-v1",
            self.as_bytes(),
            &[b"QRYPTON-AEAD-KEY-DERIVE-v1/key", context],
            key.expose_mut(),
        )?;
        Ok(QryptonAeadKey(key))
    }

    /// Derive arbitrary domain-separated key material into `out` via HKDF-SHA3-512.
    ///
    /// # Errors
    /// Returns [`QryptonError::CryptoFailure`] if `out` exceeds the HKDF-SHA3-512 limit
    /// (`255 * 64 = 16320` bytes).
    pub fn derive_subkey(&self, label: &[u8], out: &mut [u8]) -> Result<()> {
        crate::kdf::hkdf(
            b"QRYPTON-SUBKEY-v1",
            self.as_bytes(),
            &[b"QRYPTON-SUBKEY-v1/expand", label],
            out,
        )
    }
}

impl ConstantTimeEq for QryptonSharedSecret {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl fmt::Debug for QryptonSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QryptonSharedSecret([REDACTED])")
    }
}

impl Zeroize for QryptonSharedSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for QryptonSharedSecret {}

/// 256-bit symmetric key for Qrypton's key-committing AEAD and STREAM ciphers.
///
/// Automatically zeroized on drop, never implements `Clone` or `Display`, and
/// redacts `Debug` output.
pub struct QryptonAeadKey(pub(crate) SecretBytes<KEY_LEN>);

impl QryptonAeadKey {
    /// Generate a fresh 256-bit symmetric key from Qrypton's health-tested CSPRNG.
    ///
    /// # Errors
    /// Returns [`QryptonError::EntropyFailure`] if entropy generation fails.
    pub fn generate(rng: &mut QryptonRng) -> Result<Self> {
        let mut key = SecretBytes::<KEY_LEN>::zeroed();
        rng.fill(key.expose_mut())?;
        Ok(Self(key))
    }

    /// Construct from a 32-byte array, immediately wiping the local stack copy.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(SecretBytes::from_array(bytes))
    }

    /// Strictly construct from an exact 32-byte slice.
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidLength`] if `slice.len() != 32`.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self> {
        SecretBytes::try_from_slice(slice).map(Self)
    }

    /// Borrow the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.0.expose()
    }

    /// Constant-time equality comparison against another AEAD key.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }

    /// Derive arbitrary domain-separated subkey material into `out` via zeroizing HKDF-SHA3-512.
    ///
    /// # Errors
    /// Returns [`QryptonError::CryptoFailure`] (after wiping `out`) if `out.len() > 255 * 64`
    /// (`16,320` bytes).
    pub fn derive_subkey(&self, label: &[u8], out: &mut [u8]) -> Result<()> {
        crate::kdf::hkdf(
            b"QRYPTON-AEAD-SUBKEY-TREE-v1",
            self.as_bytes(),
            &[b"QRYPTON-AEAD-SUBKEY-TREE-v1/expand", label],
            out,
        )
    }
}

impl ConstantTimeEq for QryptonAeadKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl fmt::Debug for QryptonAeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QryptonAeadKey([REDACTED])")
    }
}

impl Zeroize for QryptonAeadKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for QryptonAeadKey {}

/// Single-use 192-bit (24-byte) extended nonce for XChaCha20-Poly1305.
///
/// Intentionally does **not** implement `Clone` or `Copy`: passing a `QryptonNonce`
/// into [`crate::aead::encrypt`] moves and consumes it so reusing a nonce with the
/// same key is prevented at compile time.
pub struct QryptonNonce([u8; NONCE_LEN]);

impl QryptonNonce {
    /// Generate a fresh random 192-bit nonce from Qrypton's health-tested CSPRNG.
    ///
    /// # Errors
    /// Returns [`QryptonError::EntropyFailure`] if entropy generation fails.
    pub fn generate(rng: &mut QryptonRng) -> Result<Self> {
        let mut bytes = [0u8; NONCE_LEN];
        rng.fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Wrap an explicit 24-byte nonce (e.g., deterministically derived by a ratchet
    /// or KDF for a single message).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; NONCE_LEN]) -> Self {
        Self(bytes)
    }

    /// Strictly construct from an exact 24-byte slice.
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidLength`] if `slice.len() != 24`.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self> {
        let arr: [u8; NONCE_LEN] = slice.try_into().map_err(|_| QryptonError::InvalidLength)?;
        Ok(Self(arr))
    }

    /// Borrow the 24 nonce bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; NONCE_LEN] {
        &self.0
    }

    /// Consume the nonce and return its raw 24-byte array (internal use).
    pub(crate) fn into_bytes(mut self) -> [u8; NONCE_LEN] {
        let out = self.0;
        self.0.zeroize();
        out
    }
}

impl fmt::Debug for QryptonNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QryptonNonce(24 bytes)")
    }
}

impl Drop for QryptonNonce {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for QryptonNonce {}

/// Self-zeroizing plaintext container returned by decryption APIs.
///
/// Wipes all decrypted bytes deterministically via volatile writes on `Drop`
/// (including across panic unwinds) and redacts `Debug`.
pub struct QryptonPlaintext(Zeroizing<Vec<u8>>);

impl QryptonPlaintext {
    /// Wrap a `Zeroizing<Vec<u8>>` into a `QryptonPlaintext`.
    #[must_use]
    pub(crate) const fn new(data: Zeroizing<Vec<u8>>) -> Self {
        Self(data)
    }

    /// Borrow the decrypted bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Borrow the decrypted bytes (alias for [`QryptonPlaintext::as_slice`]).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Length of the decrypted plaintext in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the plaintext is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Convert into the underlying `Zeroizing<Vec<u8>>` without copying.
    #[must_use]
    pub fn into_zeroizing_vec(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl AsRef<[u8]> for QryptonPlaintext {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for QryptonPlaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QryptonPlaintext([REDACTED, {} bytes])", self.0.len())
    }
}

impl Zeroize for QryptonPlaintext {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for QryptonPlaintext {}

impl ConstantTimeEq for QryptonPlaintext {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.as_slice().ct_eq(other.as_slice())
    }
}

/// Authenticated, key-committing AEAD ciphertext produced by [`crate::aead::encrypt`].
///
/// Wire layout (`to_bytes` / `from_bytes`):
/// ```text
/// [0..24]   nonce       (192-bit XChaCha20-Poly1305 nonce)
/// [24..56]  commit_tag  (256-bit SHA3-256 CMT-4 key+nonce+AAD commitment tag)
/// [56..]    body        (ciphertext || 16-byte Poly1305 authentication tag)
/// ```
#[derive(Clone, Eq)]
pub struct QryptonCiphertext {
    nonce: [u8; NONCE_LEN],
    commit_tag: [u8; COMMIT_TAG_LEN],
    body: Vec<u8>,
}

impl ConstantTimeEq for QryptonCiphertext {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.nonce.as_slice().ct_eq(other.nonce.as_slice())
            & self
                .commit_tag
                .as_slice()
                .ct_eq(other.commit_tag.as_slice())
            & self.body.as_slice().ct_eq(other.body.as_slice())
    }
}

impl PartialEq for QryptonCiphertext {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl QryptonCiphertext {
    pub(crate) const fn from_parts(
        nonce: [u8; NONCE_LEN],
        commit_tag: [u8; COMMIT_TAG_LEN],
        body: Vec<u8>,
    ) -> Self {
        Self {
            nonce,
            commit_tag,
            body,
        }
    }

    /// Take the ciphertext apart into `(nonce, commit_tag, body)` without copying the body,
    /// so it can be decrypted in place.
    pub(crate) fn into_parts(self) -> ([u8; NONCE_LEN], [u8; COMMIT_TAG_LEN], Vec<u8>) {
        (self.nonce, self.commit_tag, self.body)
    }

    /// The 24-byte public nonce bound to this ciphertext.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// The 32-byte key-commitment tag preventing multi-key / Invisible Salamanders attacks.
    #[must_use]
    pub const fn commit_tag(&self) -> &[u8; COMMIT_TAG_LEN] {
        &self.commit_tag
    }

    /// The encrypted payload followed by its 16-byte Poly1305 tag.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Exact serialized length in bytes.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        NONCE_LEN
            .saturating_add(COMMIT_TAG_LEN)
            .saturating_add(self.body.len())
    }

    /// Serialize to canonical wire bytes: `nonce || commit_tag || body`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.commit_tag);
        out.extend_from_slice(&self.body);
        out
    }

    /// Strictly deserialize from canonical wire bytes.
    ///
    /// # Errors
    /// * [`QryptonError::InvalidLength`] if `bytes.len() < MIN_CIPHERTEXT_LEN`.
    /// * [`QryptonError::LimitExceeded`] if `bytes.len() > MAX_ENVELOPE_PAYLOAD`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MIN_CIPHERTEXT_LEN {
            return Err(QryptonError::InvalidLength);
        }
        if bytes.len() > MAX_ENVELOPE_PAYLOAD {
            return Err(QryptonError::LimitExceeded);
        }
        let (nonce_slice, rest) = bytes.split_at(NONCE_LEN);
        let (commit_slice, body_slice) = rest.split_at(COMMIT_TAG_LEN);
        let nonce: [u8; NONCE_LEN] = nonce_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let commit_tag: [u8; COMMIT_TAG_LEN] = commit_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        Ok(Self {
            nonce,
            commit_tag,
            body: body_slice.to_vec(),
        })
    }
}

impl fmt::Debug for QryptonCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QryptonCiphertext({} bytes)", self.wire_len())
    }
}

// ---------------------------------------------------------------------------
// Constant-Time Canonical Validation for Curve25519 Coordinates
// ---------------------------------------------------------------------------

/// Curve25519 prime field modulus `p = 2^255 - 19` in little-endian bytes.
const CURVE25519_P: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// All five canonical low-order Curve25519 u-coordinates (`< p`), little-endian.
/// Any non-canonical low-order point (`>= p`) is already rejected by the `< p` check.
const CURVE25519_LOW_ORDER: [[u8; 32]; 5] = [
    // 0
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // 1
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // 325606250916557431795983626356110631294008115727848805560023387167927233504 (order 8)
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 39382357235489614581723060781553021112529911719440698176882885853963445705823 (order 8)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    // p - 1 (order 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Validate in constant time that a 32-byte X25519 public coordinate is strictly canonical
/// (`< 2^255 - 19`, top bit clear) and not one of the small-order Curve25519 points.
///
/// # Errors
/// Returns [`QryptonError::InvalidEncoding`] if the coordinate is non-canonical or small-order.
pub(crate) fn validate_x25519_public_bytes(bytes: &[u8; 32]) -> Result<()> {
    // 256-bit constant-time unsigned comparison `bytes < p`:
    // final borrow == 1 iff `bytes < CURVE25519_P`.
    let mut borrow: u16 = 0;
    for (&xi, &pi) in bytes.iter().zip(CURVE25519_P.iter()) {
        let diff = u16::from(xi)
            .wrapping_sub(u16::from(pi))
            .wrapping_sub(borrow);
        borrow = (diff >> 15) & 1;
    }
    let is_canonical = Choice::from((borrow & 1) as u8);

    let mut is_low_order = Choice::from(0u8);
    for low in &CURVE25519_LOW_ORDER {
        is_low_order |= bytes.as_slice().ct_eq(low.as_slice());
    }

    let valid = is_canonical & !is_low_order;
    if bool::from(valid) {
        Ok(())
    } else {
        Err(QryptonError::InvalidEncoding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_and_strict_rejection() -> Result<()> {
        let h = EnvelopeHeader::new(CipherSuite::HybridSigncrypted, 42)?;
        let enc = h.encode();
        assert_eq!(enc.get(0..4), Some(b"QRYP".as_slice()));
        let dec = EnvelopeHeader::decode(&enc)?;
        assert_eq!(dec, h);

        // Wrong version -> UnsupportedVersion
        let mut bad_ver = enc;
        if let Some(v) = bad_ver.get_mut(4) {
            *v = 0x02;
        }
        assert_eq!(
            EnvelopeHeader::decode(&bad_ver),
            Err(QryptonError::UnsupportedVersion)
        );

        // Unknown suite -> UnsupportedSuite
        let mut bad_suite = enc;
        if let Some(s) = bad_suite.get_mut(6) {
            *s = 0x99;
        }
        assert_eq!(
            EnvelopeHeader::decode(&bad_suite),
            Err(QryptonError::UnsupportedSuite)
        );

        // Trailing bytes rejected by split_frame
        let mut frame = enc.to_vec();
        frame.extend_from_slice(&[0u8; 43]);
        assert_eq!(
            EnvelopeHeader::split_frame(&frame),
            Err(QryptonError::InvalidLength)
        );
        Ok(())
    }

    #[test]
    fn x25519_canonical_and_low_order_checks() {
        // Every low-order point is rejected.
        for pt in &CURVE25519_LOW_ORDER {
            assert_eq!(
                validate_x25519_public_bytes(pt),
                Err(QryptonError::InvalidEncoding)
            );
        }
        // Non-canonical `p` and high-bit-set values are rejected.
        assert_eq!(
            validate_x25519_public_bytes(&CURVE25519_P),
            Err(QryptonError::InvalidEncoding)
        );
        let mut high_bit = [0x09u8; 32];
        if let Some(last) = high_bit.last_mut() {
            *last |= 0x80;
        }
        assert_eq!(
            validate_x25519_public_bytes(&high_bit),
            Err(QryptonError::InvalidEncoding)
        );
        // Curve25519 basepoint u = 9 is accepted.
        let mut base = [0u8; 32];
        if let Some(first) = base.first_mut() {
            *first = 9;
        }
        assert!(validate_x25519_public_bytes(&base).is_ok());
    }

    #[test]
    fn secrets_redact_debug_output() {
        let ss = QryptonSharedSecret(SecretBytes::from_array([0xAB; 32]));
        let key = QryptonAeadKey::from_bytes([0xCD; 32]);
        let pt = QryptonPlaintext::new(Zeroizing::new(b"top secret".to_vec()));
        assert_eq!(format!("{ss:?}"), "QryptonSharedSecret([REDACTED])");
        assert_eq!(format!("{key:?}"), "QryptonAeadKey([REDACTED])");
        assert_eq!(format!("{pt:?}"), "QryptonPlaintext([REDACTED, 10 bytes])");
    }
}
