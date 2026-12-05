//! Hybrid Post-Quantum Digital Signatures: **Ed25519 (RFC 8032) + ML-DSA-87 (FIPS 204)**,
//! plus an optional **SLH-DSA-SHAKE-256f / 256s (FIPS 205)** stateless hash-based Root of Trust
//! module (`feature = "slh-dsa"`).
//!
//! # Security properties
//! * **Strict AND verification (non-short-circuiting)**: both Ed25519 (`verify_strict`) and
//!   ML-DSA-87 (`verify_with_context`) are ALWAYS executed and combined via constant-time
//!   bitwise AND (`subtle::Choice`). Any failure collapses into the single opaque error
//!   [`QryptonError::VerificationFailed`], leaking neither which algorithm rejected the
//!   signature nor whether decoding or verification failed.
//! * **BUFF / Exclusive Ownership**: the SHA3-256 fingerprint of the full hybrid verifying
//!   key is bound into both component digests, preventing key-substitution and re-signing
//!   attacks.
//! * **Hedged ML-DSA-87 signing**: default signing supplies 32 bytes of fresh CSPRNG
//!   randomness per signature to harden ML-DSA against fault and side-channel attacks.
//! * **Canonical encodings**: weak/small-order Ed25519 public keys are rejected on parse;
//!   Ed25519 `verify_strict` enforces canonical `S < L` and non-torsion `R`; ML-DSA-87
//!   enforces canonical hint and infinity-norm bounds.

use crate::error::{QryptonError, Result};
use crate::kdf;
use crate::rng::QryptonRng;
use core::fmt;
use ed25519_dalek::Signer as EdSigner;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair as MlKeypair, MlDsa87, Seed as MlSeed,
    Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Raw Ed25519 verifying key size (bytes).
pub const ED25519_VK_LEN: usize = 32;

/// Raw ML-DSA-87 verifying key size per FIPS 204 (bytes).
pub const ML_DSA_87_VK_LEN: usize = 2592;

/// Exact serialized size of a [`QryptonVerifyingKey`] (`32 + 2592 = 2624` bytes).
pub const VERIFYING_KEY_LEN: usize = ED25519_VK_LEN + ML_DSA_87_VK_LEN;

/// Raw Ed25519 signature size (bytes).
pub const ED25519_SIG_LEN: usize = 64;

/// Raw ML-DSA-87 signature size per FIPS 204 (bytes).
pub const ML_DSA_87_SIG_LEN: usize = 4627;

/// Exact serialized size of a [`QryptonSignature`] (`64 + 4627 = 4691` bytes).
pub const SIGNATURE_LEN: usize = ED25519_SIG_LEN + ML_DSA_87_SIG_LEN;

/// Exact byte length of a serialized [`QryptonSigningKey`] seed (`32 B Ed25519 + 32 B ML-DSA`).
pub const SIGNING_SEED_LEN: usize = 64;

/// Maximum allowed length of a caller-supplied domain/context string (bytes).
pub const MAX_CONTEXT_LEN: usize = 255;

/// Fixed FIPS 204 context label for Qrypton hybrid signatures.
const HYBRID_SIG_CTX: &[u8] = b"QRYPTON-HYBRID-SIG-v1";

/// Compile-time guarantee that underlying signing keys zeroize on drop.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();
    assert_zeroize_on_drop::<MlSigningKey<MlDsa87>>();
    assert_zeroize_on_drop::<ml_dsa::ExpandedSigningKey<MlDsa87>>();
};

/// Compute domain-separated BUFF-bound digests for Ed25519 and ML-DSA-87.
fn build_component_digests(
    vk_fingerprint: &[u8; 32],
    context: &[u8],
    message: &[u8],
) -> (Zeroizing<[u8; 64]>, Zeroizing<[u8; 64]>) {
    let ed_digest = Zeroizing::new(kdf::sha3_512_lp(&[
        b"QRYPTON-HYBRID-SIG-v1/ed25519",
        vk_fingerprint,
        context,
        message,
    ]));
    let ml_digest = Zeroizing::new(kdf::sha3_512_lp(&[
        b"QRYPTON-HYBRID-SIG-v1/mldsa87",
        vk_fingerprint,
        context,
        message,
    ]));
    (ed_digest, ml_digest)
}

/// Hybrid verifying (public) key: **Ed25519 || ML-DSA-87**.
#[derive(Clone)]
pub struct QryptonVerifyingKey {
    ed25519: ed25519_dalek::VerifyingKey,
    mldsa: Box<MlVerifyingKey<MlDsa87>>,
    fingerprint: [u8; 32],
}

impl ConstantTimeEq for QryptonVerifyingKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.ed25519
            .as_bytes()
            .as_slice()
            .ct_eq(other.ed25519.as_bytes().as_slice())
            & self
                .mldsa
                .encode()
                .as_slice()
                .ct_eq(other.mldsa.encode().as_slice())
    }
}

impl PartialEq for QryptonVerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for QryptonVerifyingKey {}

impl QryptonVerifyingKey {
    fn from_components(
        ed25519: ed25519_dalek::VerifyingKey,
        mldsa: MlVerifyingKey<MlDsa87>,
    ) -> Self {
        let mut raw = Vec::with_capacity(VERIFYING_KEY_LEN);
        raw.extend_from_slice(ed25519.as_bytes());
        raw.extend_from_slice(mldsa.encode().as_slice());
        let fingerprint = kdf::sha3_256_lp(&[b"QRYPTON-SIG-VK-FP-v1", &raw]);
        Self {
            ed25519,
            mldsa: Box::new(mldsa),
            fingerprint,
        }
    }

    /// Serialize to canonical bytes: `ed25519_vk (32) || mldsa87_vk (2592)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VERIFYING_KEY_LEN);
        out.extend_from_slice(self.ed25519.as_bytes());
        out.extend_from_slice(self.mldsa.encode().as_slice());
        out
    }

    /// Strictly deserialize a hybrid verifying key from canonical bytes.
    ///
    /// Rejects wrong lengths (including trailing bytes), invalid or weak/small-order
    /// Ed25519 points, and non-canonical encodings.
    ///
    /// # Errors
    /// * [`QryptonError::InvalidLength`] if `bytes.len() != VERIFYING_KEY_LEN`.
    /// * [`QryptonError::InvalidEncoding`] if either key fails canonical/weak-key checks.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != VERIFYING_KEY_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (ed_slice, ml_slice) = bytes.split_at(ED25519_VK_LEN);
        let ed_arr: [u8; ED25519_VK_LEN] = ed_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(&ed_arr)
            .map_err(|_| QryptonError::InvalidEncoding)?;
        if ed25519.is_weak() || ed25519.to_bytes() != ed_arr {
            return Err(QryptonError::InvalidEncoding);
        }

        let ml_enc: &EncodedVerifyingKey<MlDsa87> = ml_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let mldsa = MlVerifyingKey::<MlDsa87>::decode(ml_enc);
        if mldsa.encode().as_slice() != ml_slice {
            return Err(QryptonError::InvalidEncoding);
        }

        Ok(Self::from_components(ed25519, mldsa))
    }

    /// Domain-separated SHA3-256 fingerprint of this hybrid verifying key.
    #[must_use]
    pub const fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }

    /// Strictly verify a hybrid signature over `message` under `context`.
    ///
    /// Both Ed25519 (`verify_strict`) and ML-DSA-87 (`verify_with_context`) are ALWAYS
    /// evaluated without short-circuiting, and combined with logical AND.
    ///
    /// # Errors
    /// * [`QryptonError::ContextTooLong`] if `context.len() > MAX_CONTEXT_LEN`.
    /// * [`QryptonError::VerificationFailed`] if either or both signatures are invalid.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &QryptonSignature,
    ) -> Result<()> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(QryptonError::ContextTooLong);
        }

        let (ed_digest, ml_digest) = build_component_digests(&self.fingerprint, context, message);

        // 1. Evaluate Ed25519 strict verification unconditionally.
        let ed_sig = ed25519_dalek::Signature::from_bytes(&signature.ed25519);
        let ed_ok = Choice::from(u8::from(
            self.ed25519
                .verify_strict(ed_digest.as_slice(), &ed_sig)
                .is_ok(),
        ));

        // 2. Evaluate ML-DSA-87 decode + verification unconditionally (even if Ed25519 failed).
        let ml_ok = match <&EncodedSignature<MlDsa87>>::try_from(signature.mldsa.as_slice()) {
            Ok(enc) => match MlSignature::<MlDsa87>::decode(enc) {
                Some(ml_sig) => Choice::from(u8::from(self.mldsa.verify_with_context(
                    ml_digest.as_slice(),
                    HYBRID_SIG_CTX,
                    &ml_sig,
                ))),
                None => Choice::from(0u8),
            },
            Err(_) => Choice::from(0u8),
        };

        // 3. Strict AND policy without revealing which primitive failed.
        let both_valid = ed_ok & ml_ok;
        if bool::from(both_valid) {
            Ok(())
        } else {
            Err(QryptonError::VerificationFailed)
        }
    }
}

impl fmt::Debug for QryptonVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "QryptonVerifyingKey(fp={:02x}{:02x}{:02x}{:02x}..)",
            self.fingerprint.first().copied().unwrap_or(0),
            self.fingerprint.get(1).copied().unwrap_or(0),
            self.fingerprint.get(2).copied().unwrap_or(0),
            self.fingerprint.get(3).copied().unwrap_or(0),
        )
    }
}

/// Hybrid signing (secret) key: **Ed25519 + ML-DSA-87**.
///
/// * Deterministically zeroized on drop (`ZeroizeOnDrop`).
/// * Never implements `Clone`, `Copy`, `Display`, or unredacted `Debug`.
pub struct QryptonSigningKey {
    ed25519: ed25519_dalek::SigningKey,
    mldsa: Box<MlSigningKey<MlDsa87>>,
    verifying_key: QryptonVerifyingKey,
}

impl QryptonSigningKey {
    /// Generate a fresh hybrid signing keypair using Qrypton's health-tested CSPRNG.
    ///
    /// # Errors
    /// Returns [`QryptonError::EntropyFailure`] if entropy generation fails.
    pub fn generate(rng: &mut QryptonRng) -> Result<Self> {
        let seed = rng.bytes::<SIGNING_SEED_LEN>()?;
        Self::from_seed(&seed)
    }

    /// Deterministically construct from a 64-byte secret seed (`32 B Ed25519 || 32 B ML-DSA-87`).
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidEncoding`] if the derived Ed25519 verifying key is weak.
    pub fn from_seed(seed: &[u8; SIGNING_SEED_LEN]) -> Result<Self> {
        let (ed_slice, ml_slice) = seed.split_at(32);
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        ed_seed.copy_from_slice(ed_slice);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let ed_vk = ed25519.verifying_key();
        if ed_vk.is_weak() {
            return Err(QryptonError::InvalidEncoding);
        }

        let mut ml_seed = Zeroizing::new(MlSeed::default());
        ml_seed.as_mut_slice().copy_from_slice(ml_slice);
        let mldsa = Box::new(MlSigningKey::<MlDsa87>::from_seed(&ml_seed));
        let ml_vk = mldsa.verifying_key();

        let verifying_key = QryptonVerifyingKey::from_components(ed_vk, ml_vk);
        Ok(Self {
            ed25519,
            mldsa,
            verifying_key,
        })
    }

    /// Export the compact 64-byte secret seed inside a self-zeroizing buffer
    /// (for encrypted-at-rest keystore/HSM persistence only).
    #[must_use]
    pub fn export_seed(&self) -> Zeroizing<[u8; SIGNING_SEED_LEN]> {
        let mut out = Zeroizing::new([0u8; SIGNING_SEED_LEN]);
        let (ed_dst, ml_dst) = out.split_at_mut(32);
        let mut ed_raw = Zeroizing::new(self.ed25519.to_bytes());
        ed_dst.copy_from_slice(ed_raw.as_slice());
        ml_dst.copy_from_slice(self.mldsa.as_seed().as_slice());
        ed_raw.zeroize();
        out
    }

    /// Borrow the corresponding hybrid verifying key.
    #[must_use]
    pub const fn verifying_key(&self) -> &QryptonVerifyingKey {
        &self.verifying_key
    }

    /// Sign `message` under `context` with Ed25519 (deterministic RFC 8032) and
    /// ML-DSA-87 (hedged randomized FIPS 204 using `rng`).
    ///
    /// # Errors
    /// * [`QryptonError::ContextTooLong`] if `context.len() > MAX_CONTEXT_LEN`.
    /// * [`QryptonError::CryptoFailure`] or [`QryptonError::EntropyFailure`] on signing failure.
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
        rng: &mut QryptonRng,
    ) -> Result<QryptonSignature> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(QryptonError::ContextTooLong);
        }
        let (ed_digest, ml_digest) =
            build_component_digests(self.verifying_key.fingerprint(), context, message);

        let ed_sig = self.ed25519.sign(ed_digest.as_slice());
        let ml_sig = self
            .mldsa
            .expanded_key()
            .sign_randomized(ml_digest.as_slice(), HYBRID_SIG_CTX, rng)
            .map_err(|_| QryptonError::CryptoFailure)?;

        let mut ml_box = Box::new([0u8; ML_DSA_87_SIG_LEN]);
        ml_box.copy_from_slice(ml_sig.encode().as_slice());

        Ok(QryptonSignature {
            ed25519: ed_sig.to_bytes(),
            mldsa: ml_box,
        })
    }

    /// Deterministic variant of hybrid signing (no CSPRNG call; useful for reproducible
    /// test vectors or deterministic build signing). Prefer [`QryptonSigningKey::sign`]
    /// in production to harden ML-DSA-87 against fault injection.
    ///
    /// # Errors
    /// * [`QryptonError::ContextTooLong`] if `context.len() > MAX_CONTEXT_LEN`.
    /// * [`QryptonError::CryptoFailure`] on internal signing failure.
    pub fn sign_deterministic(&self, message: &[u8], context: &[u8]) -> Result<QryptonSignature> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(QryptonError::ContextTooLong);
        }
        let (ed_digest, ml_digest) =
            build_component_digests(self.verifying_key.fingerprint(), context, message);

        let ed_sig = self.ed25519.sign(ed_digest.as_slice());
        let ml_sig = self
            .mldsa
            .expanded_key()
            .sign_deterministic(ml_digest.as_slice(), HYBRID_SIG_CTX)
            .map_err(|_| QryptonError::CryptoFailure)?;

        let mut ml_box = Box::new([0u8; ML_DSA_87_SIG_LEN]);
        ml_box.copy_from_slice(ml_sig.encode().as_slice());

        Ok(QryptonSignature {
            ed25519: ed_sig.to_bytes(),
            mldsa: ml_box,
        })
    }
}

impl fmt::Debug for QryptonSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QryptonSigningKey([REDACTED])")
    }
}

impl Drop for QryptonSigningKey {
    fn drop(&mut self) {
        // `ed25519_dalek::SigningKey` and `ml_dsa::SigningKey` both wipe all secret
        // material deterministically on drop (`zeroize` feature enabled).
    }
}

impl ZeroizeOnDrop for QryptonSigningKey {}

/// Hybrid signature: `ed25519_sig (64 B) || mldsa87_sig (4627 B)`.
///
/// Component canonical decoding is intentionally deferred to
/// [`QryptonVerifyingKey::verify`] so that malformed Ed25519 and malformed ML-DSA-87
/// signatures both go through the unified non-short-circuiting AND path and return
/// the identical opaque [`QryptonError::VerificationFailed`].
#[derive(Clone, Eq)]
pub struct QryptonSignature {
    ed25519: [u8; ED25519_SIG_LEN],
    mldsa: Box<[u8; ML_DSA_87_SIG_LEN]>,
}

impl ConstantTimeEq for QryptonSignature {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.ed25519.as_slice().ct_eq(other.ed25519.as_slice())
            & self.mldsa.as_slice().ct_eq(other.mldsa.as_slice())
    }
}

impl PartialEq for QryptonSignature {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl QryptonSignature {
    /// Serialize to exact canonical bytes (`4691` bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(self.mldsa.as_slice());
        out
    }

    /// Strictly deserialize from exact-length bytes (rejects short input and trailing bytes).
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidLength`] if `bytes.len() != SIGNATURE_LEN`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (ed_slice, ml_slice) = bytes.split_at(ED25519_SIG_LEN);
        let ed25519: [u8; ED25519_SIG_LEN] = ed_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let mut mldsa = Box::new([0u8; ML_DSA_87_SIG_LEN]);
        mldsa.copy_from_slice(ml_slice);
        Ok(Self { ed25519, mldsa })
    }
}

impl fmt::Debug for QryptonSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QryptonSignature({SIGNATURE_LEN} bytes)")
    }
}

/// Generate a fresh hybrid signing `(QryptonSigningKey, QryptonVerifyingKey)` pair.
///
/// # Errors
/// Returns [`QryptonError::EntropyFailure`] if CSPRNG generation fails.
pub fn generate_keypair(rng: &mut QryptonRng) -> Result<(QryptonSigningKey, QryptonVerifyingKey)> {
    let sk = QryptonSigningKey::generate(rng)?;
    let vk = sk.verifying_key().clone();
    Ok((sk, vk))
}

/// Sign `message` under `context` using hybrid Ed25519 + ML-DSA-87.
///
/// # Errors
/// See [`QryptonSigningKey::sign`].
pub fn sign(
    sk: &QryptonSigningKey,
    message: &[u8],
    context: &[u8],
    rng: &mut QryptonRng,
) -> Result<QryptonSignature> {
    sk.sign(message, context, rng)
}

/// Strictly verify a hybrid Ed25519 + ML-DSA-87 signature under `context`.
///
/// # Errors
/// See [`QryptonVerifyingKey::verify`].
pub fn verify(
    vk: &QryptonVerifyingKey,
    message: &[u8],
    context: &[u8],
    sig: &QryptonSignature,
) -> Result<()> {
    vk.verify(message, context, sig)
}

// ---------------------------------------------------------------------------
// Optional Long-Term Root of Trust: FIPS 205 SLH-DSA-SHAKE-256f / 256s
// ---------------------------------------------------------------------------

/// Stateless hash-based post-quantum signatures (**FIPS 205 SLH-DSA / SPHINCS+**)
/// for firmware signing, root certificates, and long-term Key-Signing Keys (KSK).
///
/// Security rests exclusively on the collision/second-preimage resistance of SHAKE256,
/// with zero algebraic lattice or elliptic-curve assumptions.
#[cfg(feature = "slh-dsa")]
pub mod root {
    use super::MAX_CONTEXT_LEN;
    use crate::error::{QryptonError, Result};
    use crate::kdf;
    use crate::rng::QryptonRng;
    use core::fmt;
    use ml_kem::array::typenum::Unsigned;
    use slh_dsa::{
        ParameterSet, Shake256f, Shake256s, Signature as SlhSig, SigningKey as SlhSk,
        SigningKeyLen, VerifyingKey as SlhVk, VerifyingKeyLen,
    };
    use zeroize::{ZeroizeOnDrop, Zeroizing};

    /// Fixed FIPS 205 context prefix for Qrypton root-of-trust signatures.
    const ROOT_CTX: &[u8] = b"QRYPTON-SLH-DSA-ROOT-v1";

    const _: fn() = || {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SlhSk<Shake256f>>();
        assert_zeroize_on_drop::<SlhSk<Shake256s>>();
    };

    /// SLH-DSA-SHAKE-256f (fast signing, 49,856-byte signatures) signing key.
    pub type SlhDsa256fSigningKey = RootSigningKey<Shake256f>;
    /// SLH-DSA-SHAKE-256f verifying key (64 bytes).
    pub type SlhDsa256fVerifyingKey = RootVerifyingKey<Shake256f>;
    /// SLH-DSA-SHAKE-256f signature (49,856 bytes).
    pub type SlhDsa256fSignature = RootSignature<Shake256f>;

    /// SLH-DSA-SHAKE-256s (small signatures, 29,792-byte signatures) signing key.
    pub type SlhDsa256sSigningKey = RootSigningKey<Shake256s>;
    /// SLH-DSA-SHAKE-256s verifying key (64 bytes).
    pub type SlhDsa256sVerifyingKey = RootVerifyingKey<Shake256s>;
    /// SLH-DSA-SHAKE-256s signature (29,792 bytes).
    pub type SlhDsa256sSignature = RootSignature<Shake256s>;

    /// Generic FIPS 205 SLH-DSA verifying key wrapper.
    #[derive(Clone, PartialEq, Eq)]
    pub struct RootVerifyingKey<P: ParameterSet + VerifyingKeyLen> {
        inner: SlhVk<P>,
        fingerprint: [u8; 32],
    }

    impl<P: ParameterSet + VerifyingKeyLen> RootVerifyingKey<P> {
        fn from_inner(inner: SlhVk<P>) -> Self {
            let raw = inner.to_bytes();
            let fingerprint = kdf::sha3_256_lp(&[b"QRYPTON-SLH-VK-FP-v1", raw.as_slice()]);
            Self { inner, fingerprint }
        }

        /// Serialize to canonical FIPS 205 verifying key bytes (64 bytes for 256f/256s).
        #[must_use]
        pub fn to_bytes(&self) -> Vec<u8> {
            self.inner.to_vec()
        }

        /// Strictly parse a verifying key from exact-length canonical bytes.
        ///
        /// # Errors
        /// Returns [`QryptonError::InvalidLength`] if the byte slice has the wrong length.
        pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
            let inner = SlhVk::<P>::try_from(bytes).map_err(|_| QryptonError::InvalidLength)?;
            Ok(Self::from_inner(inner))
        }

        /// Domain-separated SHA3-256 fingerprint of this root verifying key.
        #[must_use]
        pub const fn fingerprint(&self) -> &[u8; 32] {
            &self.fingerprint
        }

        /// Verify an SLH-DSA root signature over `message` under `context`.
        ///
        /// # Errors
        /// * [`QryptonError::ContextTooLong`] if `context.len() > MAX_CONTEXT_LEN`.
        /// * [`QryptonError::VerificationFailed`] if verification fails.
        pub fn verify(&self, message: &[u8], context: &[u8], sig: &RootSignature<P>) -> Result<()> {
            if context.len() > MAX_CONTEXT_LEN {
                return Err(QryptonError::ContextTooLong);
            }
            let bound_msg = kdf::sha3_512_lp(&[
                b"QRYPTON-SLH-DSA-MSG-v1",
                &self.fingerprint,
                context,
                message,
            ]);
            self.inner
                .try_verify_with_context(&bound_msg, ROOT_CTX, &sig.inner)
                .map_err(|_| QryptonError::VerificationFailed)
        }
    }

    impl<P: ParameterSet + VerifyingKeyLen> fmt::Debug for RootVerifyingKey<P> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "RootVerifyingKey(fp={:02x}{:02x}{:02x}{:02x}..)",
                self.fingerprint.first().copied().unwrap_or(0),
                self.fingerprint.get(1).copied().unwrap_or(0),
                self.fingerprint.get(2).copied().unwrap_or(0),
                self.fingerprint.get(3).copied().unwrap_or(0),
            )
        }
    }

    /// Generic FIPS 205 SLH-DSA signing key wrapper (`ZeroizeOnDrop`, redacted `Debug`, no `Clone`).
    pub struct RootSigningKey<P: ParameterSet + SigningKeyLen> {
        inner: SlhSk<P>,
        verifying_key: RootVerifyingKey<P>,
    }

    impl<P: ParameterSet + SigningKeyLen> RootSigningKey<P> {
        /// Generate a fresh SLH-DSA-SHAKE-256* signing key from [`QryptonRng`].
        ///
        /// # Errors
        /// Returns [`QryptonError::EntropyFailure`] if CSPRNG generation fails.
        pub fn generate(rng: &mut QryptonRng) -> Result<Self> {
            // In FIPS 205, every verifying key is `PK.seed (n) || PK.root (n)`, so `n = VkLen / 2`.
            let n = P::VkLen::USIZE / 2;
            let mut seed_buf = Zeroizing::new(vec![0u8; n.saturating_mul(3)]);
            rng.fill(seed_buf.as_mut_slice())?;
            let (sk_seed, rest) = seed_buf.split_at(n);
            let (sk_prf, pk_seed) = rest.split_at(n);
            let inner = SlhSk::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
            let vk = RootVerifyingKey::from_inner(inner.as_ref().clone());
            Ok(Self {
                inner,
                verifying_key: vk,
            })
        }

        /// Restore from serialized FIPS 205 secret key bytes (128 bytes for 256f/256s).
        ///
        /// # Errors
        /// Returns [`QryptonError::InvalidLength`] if the byte slice has the wrong length.
        pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
            let inner = SlhSk::<P>::try_from(bytes).map_err(|_| QryptonError::InvalidLength)?;
            let vk = RootVerifyingKey::from_inner(inner.as_ref().clone());
            Ok(Self {
                inner,
                verifying_key: vk,
            })
        }

        /// Export serialized secret key bytes inside a self-zeroizing vector.
        #[must_use]
        pub fn export_bytes(&self) -> Zeroizing<Vec<u8>> {
            Zeroizing::new(self.inner.to_vec())
        }

        /// Borrow the corresponding verifying key.
        #[must_use]
        pub const fn verifying_key(&self) -> &RootVerifyingKey<P> {
            &self.verifying_key
        }

        /// Sign `message` under `context` with hedged randomness from `rng`.
        ///
        /// # Errors
        /// * [`QryptonError::ContextTooLong`] if `context.len() > MAX_CONTEXT_LEN`.
        /// * [`QryptonError::EntropyFailure`] or [`QryptonError::CryptoFailure`].
        pub fn sign(
            &self,
            message: &[u8],
            context: &[u8],
            rng: &mut QryptonRng,
        ) -> Result<RootSignature<P>> {
            if context.len() > MAX_CONTEXT_LEN {
                return Err(QryptonError::ContextTooLong);
            }
            let bound_msg = Zeroizing::new(kdf::sha3_512_lp(&[
                b"QRYPTON-SLH-DSA-MSG-v1",
                self.verifying_key.fingerprint(),
                context,
                message,
            ]));
            let n = P::VkLen::USIZE / 2;
            let mut opt_rand = Zeroizing::new(vec![0u8; n]);
            rng.fill(opt_rand.as_mut_slice())?;
            let inner = self
                .inner
                .try_sign_with_context(bound_msg.as_slice(), ROOT_CTX, Some(opt_rand.as_slice()))
                .map_err(|_| QryptonError::CryptoFailure)?;
            Ok(RootSignature { inner })
        }
    }

    impl<P: ParameterSet + SigningKeyLen> fmt::Debug for RootSigningKey<P> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("RootSigningKey([REDACTED])")
        }
    }

    impl<P: ParameterSet + SigningKeyLen> Drop for RootSigningKey<P> {
        fn drop(&mut self) {
            // `slh_dsa::SigningKey` zeroizes `sk_seed` and `sk_prf` on drop.
        }
    }

    impl<P: ParameterSet + SigningKeyLen> ZeroizeOnDrop for RootSigningKey<P> {}

    /// Generic FIPS 205 SLH-DSA signature wrapper.
    #[derive(Clone, PartialEq, Eq)]
    pub struct RootSignature<P: ParameterSet> {
        inner: SlhSig<P>,
    }

    impl<P: ParameterSet> RootSignature<P> {
        /// Serialize to canonical FIPS 205 signature bytes.
        #[must_use]
        pub fn to_bytes(&self) -> Vec<u8> {
            self.inner.to_vec()
        }

        /// Strictly parse from exact-length canonical bytes.
        ///
        /// # Errors
        /// Returns [`QryptonError::InvalidLength`] if the byte slice has the wrong length.
        pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
            let inner = SlhSig::<P>::try_from(bytes).map_err(|_| QryptonError::InvalidLength)?;
            Ok(Self { inner })
        }
    }

    impl<P: ParameterSet> fmt::Debug for RootSignature<P> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "RootSignature({} bytes)", P::SigLen::USIZE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_signature_roundtrip_and_strict_and_policy() -> Result<()> {
        let mut rng = QryptonRng::new()?;
        let (sk, vk) = generate_keypair(&mut rng)?;
        let msg = b"zero-trust firmware manifest v1";
        let ctx = b"manifest-sign";

        let sig = sign(&sk, msg, ctx, &mut rng)?;
        verify(&vk, msg, ctx, &sig)?;

        // Flip 1 bit in Ed25519 component -> VerificationFailed.
        let mut bad_ed = sig.to_bytes();
        if let Some(b) = bad_ed.get_mut(5) {
            *b ^= 0x01;
        }
        let sig_bad_ed = QryptonSignature::from_bytes(&bad_ed)?;
        assert_eq!(
            verify(&vk, msg, ctx, &sig_bad_ed),
            Err(QryptonError::VerificationFailed)
        );

        // Flip 1 bit in ML-DSA-87 component -> identical VerificationFailed.
        let mut bad_ml = sig.to_bytes();
        if let Some(b) = bad_ml.get_mut(ED25519_SIG_LEN + 20) {
            *b ^= 0x01;
        }
        let sig_bad_ml = QryptonSignature::from_bytes(&bad_ml)?;
        assert_eq!(
            verify(&vk, msg, ctx, &sig_bad_ml),
            Err(QryptonError::VerificationFailed)
        );

        // Wrong context -> VerificationFailed.
        assert_eq!(
            verify(&vk, msg, b"other-ctx", &sig),
            Err(QryptonError::VerificationFailed)
        );

        // Seed roundtrip works and verifies against original VK.
        let seed = sk.export_seed();
        let sk2 = QryptonSigningKey::from_seed(&seed)?;
        assert_eq!(sk2.verifying_key(), &vk);
        let sig2 = sk2.sign_deterministic(msg, ctx)?;
        verify(&vk, msg, ctx, &sig2)?;
        Ok(())
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn slh_dsa_256f_root_of_trust_roundtrip() -> Result<()> {
        let mut rng = QryptonRng::new()?;
        let sk = root::SlhDsa256fSigningKey::generate(&mut rng)?;
        let vk = sk.verifying_key().clone();
        let msg = b"root-ca-certificate-payload";
        let sig = sk.sign(msg, b"root-ca", &mut rng)?;
        vk.verify(msg, b"root-ca", &sig)?;

        let mut tampered = sig.to_bytes();
        if let Some(b) = tampered.get_mut(12) {
            *b ^= 0x80;
        }
        let bad_sig = root::SlhDsa256fSignature::from_bytes(&tampered)?;
        assert_eq!(
            vk.verify(msg, b"root-ca", &bad_sig),
            Err(QryptonError::VerificationFailed)
        );
        Ok(())
    }
}
