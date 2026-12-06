//! Hybrid Post-Quantum Key Encapsulation Mechanism: **X25519 + ML-KEM-1024 (FIPS 203)**.
//!
//! # Security properties
//! * **Hybrid IND-CCA2**: combines classical Curve25519 ECDH with NIST Level-5 ML-KEM-1024
//!   via Qrypton's dual-PRF combiner (`HKDF-SHA3-512`, label `"QRYPTON-HYBRID-KEM-v1"`) over
//!   both shared secrets, both public keys, both ciphertexts, and the explicit [`CipherSuite`].
//! * **Implicit rejection**: decapsulation delegates to FIPS 203 `ML-KEM.Decaps`, which
//!   returns a deterministic pseudorandom key in constant time whenever the ML-KEM ciphertext
//!   is malformed rather than exposing a decryption oracle.
//! * **Canonical encoding & contributory DH**: public keys and ephemeral X25519 points are
//!   validated in constant time to be strictly `< 2^255 - 19` and outside the small-order
//!   subgroup; ML-KEM encapsulation keys are checked for canonical mod-3329 coefficients.
//! * **Single-use ephemeral keys**: [`QryptonEphemeralSecret`] does not implement `Clone` or
//!   `Copy` and is consumed by value in [`QryptonEphemeralSecret::encapsulate_to`].

use crate::error::{QryptonError, Result};
use crate::kdf;
use crate::rng::QryptonRng;
use crate::types::{CipherSuite, QryptonSharedSecret, SecretBytes, validate_x25519_public_bytes};
use core::fmt;
use ml_kem::{
    B32, Decapsulate, DecapsulationKey1024, EncapsulationKey1024, KeyExport, MlKem1024, Seed,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Raw X25519 public key length (bytes).
pub const X25519_PK_LEN: usize = 32;

/// Raw ML-KEM-1024 encapsulation key length per FIPS 203 (bytes).
pub const ML_KEM_1024_EK_LEN: usize = 1568;

/// Exact serialized byte length of a [`QryptonPublicKey`] (`32 + 1568 = 1600` bytes).
pub const PUBLIC_KEY_LEN: usize = X25519_PK_LEN + ML_KEM_1024_EK_LEN;

/// Raw X25519 ephemeral ciphertext length (bytes).
pub const X25519_CT_LEN: usize = 32;

/// Raw ML-KEM-1024 ciphertext length per FIPS 203 (bytes).
pub const ML_KEM_1024_CT_LEN: usize = 1568;

/// Exact serialized byte length of a [`QryptonKemCiphertext`] (`32 + 1568 = 1600` bytes).
pub const KEM_CIPHERTEXT_LEN: usize = X25519_CT_LEN + ML_KEM_1024_CT_LEN;

/// Exact byte length of a serialized [`QryptonSecretKey`] seed (`32 B X25519 + 64 B ML-KEM`).
pub const SECRET_SEED_LEN: usize = 96;

/// Compile-time guarantee that both underlying secret KEM keys zeroize on drop.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<x25519_dalek::StaticSecret>();
    assert_zeroize_on_drop::<x25519_dalek::SharedSecret>();
    assert_zeroize_on_drop::<DecapsulationKey1024>();
};

/// Hybrid KEM encapsulation (public) key: **X25519 || ML-KEM-1024**.
#[derive(Clone, Eq)]
pub struct QryptonPublicKey {
    x25519: x25519_dalek::PublicKey,
    mlkem: EncapsulationKey1024,
}

impl ConstantTimeEq for QryptonPublicKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.x25519
            .as_bytes()
            .as_slice()
            .ct_eq(other.x25519.as_bytes().as_slice())
            & self
                .mlkem
                .to_bytes()
                .as_slice()
                .ct_eq(other.mlkem.to_bytes().as_slice())
    }
}

impl PartialEq for QryptonPublicKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl QryptonPublicKey {
    /// Serialize to canonical fixed-width bytes: `x25519_pk (32) || mlkem1024_ek (1568)`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        let (x_dst, ml_dst) = out.split_at_mut(X25519_PK_LEN);
        x_dst.copy_from_slice(self.x25519.as_bytes());
        let ml_enc = self.mlkem.to_bytes();
        ml_dst.copy_from_slice(ml_enc.as_slice());
        out
    }

    /// Strictly parse a hybrid public key from canonical bytes.
    ///
    /// Rejects non-exact lengths (including trailing bytes), non-canonical or small-order
    /// X25519 coordinates, and non-canonical ML-KEM-1024 polynomial encodings (any 12-bit
    /// coefficient `>= 3329` per FIPS 203 §7.2).
    ///
    /// # Errors
    /// * [`QryptonError::InvalidLength`] if `bytes.len() != PUBLIC_KEY_LEN`.
    /// * [`QryptonError::InvalidEncoding`] if either component is non-canonical or weak.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (x_slice, ml_slice) = bytes.split_at(X25519_PK_LEN);
        let x_arr: [u8; X25519_PK_LEN] = x_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        validate_x25519_public_bytes(&x_arr)?;
        let x25519 = x25519_dalek::PublicKey::from(x_arr);

        let ml_arr: &ml_kem::Key<EncapsulationKey1024> = ml_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let mlkem = EncapsulationKey1024::new(ml_arr).map_err(|_| QryptonError::InvalidEncoding)?;

        // Belt-and-suspenders canonicality check: re-encoding must match input byte-for-byte.
        if mlkem.to_bytes().as_slice() != ml_slice {
            return Err(QryptonError::InvalidEncoding);
        }

        Ok(Self { x25519, mlkem })
    }

    /// Domain-separated SHA3-256 fingerprint of this hybrid public key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        let raw = self.to_bytes();
        kdf::sha3_256_lp(&[b"QRYPTON-KEM-PK-FP-v1", &raw])
    }

    pub(crate) const fn x25519(&self) -> &x25519_dalek::PublicKey {
        &self.x25519
    }

    pub(crate) const fn mlkem(&self) -> &EncapsulationKey1024 {
        &self.mlkem
    }
}

impl fmt::Debug for QryptonPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fp = self.fingerprint();
        write!(
            f,
            "QryptonPublicKey(fp={:02x}{:02x}{:02x}{:02x}..)",
            fp.first().copied().unwrap_or(0),
            fp.get(1).copied().unwrap_or(0),
            fp.get(2).copied().unwrap_or(0),
            fp.get(3).copied().unwrap_or(0),
        )
    }
}

/// Hybrid KEM decapsulation (secret) key: **X25519 + ML-KEM-1024**.
///
/// * Deterministically zeroized on drop (`ZeroizeOnDrop`).
/// * Never implements `Clone`, `Copy`, `Display`, or unredacted `Debug`.
pub struct QryptonSecretKey {
    x25519: x25519_dalek::StaticSecret,
    mlkem: DecapsulationKey1024,
    public_key: QryptonPublicKey,
}

impl QryptonSecretKey {
    /// Generate a fresh hybrid KEM keypair using Qrypton's health-tested CSPRNG.
    ///
    /// # Errors
    /// Returns [`QryptonError::EntropyFailure`] if CSPRNG generation fails.
    pub fn generate(rng: &mut QryptonRng) -> Result<Self> {
        let seed = rng.bytes::<SECRET_SEED_LEN>()?;
        Self::from_seed(&seed)
    }

    /// Deterministically derive a hybrid KEM keypair from a 96-byte secret seed
    /// (`32 B X25519 secret || 64 B ML-KEM-1024 (d || z) seed`).
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidEncoding`] if the derived X25519 public key is degenerate.
    pub fn from_seed(seed: &[u8; SECRET_SEED_LEN]) -> Result<Self> {
        let (x_slice, ml_slice) = seed.split_at(32);
        let mut x_bytes = Zeroizing::new([0u8; 32]);
        x_bytes.copy_from_slice(x_slice);
        let x25519 = x25519_dalek::StaticSecret::from(*x_bytes);
        let x_pub = x25519_dalek::PublicKey::from(&x25519);
        validate_x25519_public_bytes(x_pub.as_bytes())?;

        let mut ml_seed = Zeroizing::new(Seed::default());
        ml_seed.as_mut_slice().copy_from_slice(ml_slice);
        let mlkem = DecapsulationKey1024::from_seed(*ml_seed);
        let ml_pub = mlkem.encapsulation_key().clone();

        let public_key = QryptonPublicKey {
            x25519: x_pub,
            mlkem: ml_pub,
        };

        Ok(Self {
            x25519,
            mlkem,
            public_key,
        })
    }

    /// Export the compact 96-byte secret seed inside a self-zeroizing buffer
    /// (intended solely for encrypted-at-rest keystore/HSM wrapping).
    ///
    /// # Errors
    /// Returns [`QryptonError::CryptoFailure`] if the underlying ML-KEM seed is unavailable.
    pub fn export_seed(&self) -> Result<Zeroizing<[u8; SECRET_SEED_LEN]>> {
        let mut out = Zeroizing::new([0u8; SECRET_SEED_LEN]);
        let x_raw = Zeroizing::new(self.x25519.to_bytes());
        let ml_seed = Zeroizing::new(self.mlkem.to_seed().ok_or(QryptonError::CryptoFailure)?);
        let (x_dst, ml_dst) = out.split_at_mut(32);
        x_dst.copy_from_slice(x_raw.as_slice());
        ml_dst.copy_from_slice(ml_seed.as_slice());
        Ok(out)
    }

    /// Borrow the corresponding hybrid public key.
    #[must_use]
    pub const fn public_key(&self) -> &QryptonPublicKey {
        &self.public_key
    }
}

impl fmt::Debug for QryptonSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QryptonSecretKey([REDACTED])")
    }
}

impl Drop for QryptonSecretKey {
    fn drop(&mut self) {
        // Intentionally empty: `x25519_dalek::StaticSecret` and `ml_kem::DecapsulationKey1024`
        // wipe themselves in their own `Drop` (asserted at compile time at the top of this
        // module). This impl adds no wiping of its own; its only effect is that the secret
        // fields can never be moved out of the wrapper.
    }
}

impl ZeroizeOnDrop for QryptonSecretKey {}

/// Single-use ephemeral secret for one hybrid KEM encapsulation.
///
/// Does **not** implement `Clone` or `Copy`: calling [`QryptonEphemeralSecret::encapsulate_to`]
/// moves and consumes `self`, preventing accidental ephemeral key reuse at compile time.
pub struct QryptonEphemeralSecret {
    x25519: x25519_dalek::StaticSecret,
    mlkem_coin: SecretBytes<32>,
}

impl QryptonEphemeralSecret {
    /// Sample fresh single-use ephemeral randomness from [`QryptonRng`].
    ///
    /// # Errors
    /// Returns [`QryptonError::EntropyFailure`] if CSPRNG generation fails.
    pub fn generate(rng: &mut QryptonRng) -> Result<Self> {
        let x_bytes = rng.bytes::<32>()?;
        let x25519 = x25519_dalek::StaticSecret::from(*x_bytes);
        let x_pub = x25519_dalek::PublicKey::from(&x25519);
        validate_x25519_public_bytes(x_pub.as_bytes())?;

        // Fill `mlkem_coin` directly in-place to avoid any intermediate stack `[u8; 32]` copy.
        let mut mlkem_coin = SecretBytes::<32>::zeroed();
        rng.fill(mlkem_coin.expose_mut())?;
        Ok(Self { x25519, mlkem_coin })
    }

    /// Consume this ephemeral secret to encapsulate a shared secret for `recipient`
    /// bound to [`CipherSuite::HybridKemAead`].
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidKeyAgreement`] if DH is non-contributory.
    pub fn encapsulate_to(
        self,
        recipient: &QryptonPublicKey,
    ) -> Result<(QryptonKemCiphertext, QryptonSharedSecret)> {
        self.encapsulate_for_suite(CipherSuite::HybridKemAead, recipient)
    }

    /// Consume this ephemeral secret to encapsulate a shared secret bound to `suite`.
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidKeyAgreement`] if DH is non-contributory.
    pub fn encapsulate_for_suite(
        self,
        suite: CipherSuite,
        recipient: &QryptonPublicKey,
    ) -> Result<(QryptonKemCiphertext, QryptonSharedSecret)> {
        // 1. Classical X25519 ephemeral-static Diffie-Hellman.
        let eph_pub = x25519_dalek::PublicKey::from(&self.x25519);
        let x_ct_bytes = eph_pub.to_bytes();
        validate_x25519_public_bytes(&x_ct_bytes)?;

        let x_ss = self.x25519.diffie_hellman(recipient.x25519());
        if !x_ss.was_contributory() {
            return Err(QryptonError::InvalidKeyAgreement);
        }

        // 2. Post-quantum ML-KEM-1024 encapsulation using Qrypton's health-tested randomness.
        let mut coin_arr = Zeroizing::new(B32::default());
        coin_arr
            .as_mut_slice()
            .copy_from_slice(self.mlkem_coin.expose());
        let (ml_ct, mut ml_ss) = recipient.mlkem().encapsulate_deterministic(&coin_arr);
        let mut ml_ss_arr = Zeroizing::new([0u8; 32]);
        ml_ss_arr.copy_from_slice(ml_ss.as_slice());
        ml_ss.zeroize();

        // 3. Domain-separated Dual-PRF combiner bound to both public keys, both ciphertexts, and suite.
        let ek_ml_bytes = recipient.mlkem().to_bytes();
        let transcript = kdf::kem_transcript(
            suite.id(),
            recipient.x25519().as_bytes(),
            ek_ml_bytes.as_slice(),
            &x_ct_bytes,
            ml_ct.as_slice(),
        );
        let shared = kdf::combine(suite.id(), x_ss.as_bytes(), &ml_ss_arr, &transcript)?;

        let mut ml_ct_box = Box::new([0u8; ML_KEM_1024_CT_LEN]);
        ml_ct_box.copy_from_slice(ml_ct.as_slice());

        let ct = QryptonKemCiphertext {
            x25519_ephemeral_pk: x_ct_bytes,
            mlkem_ct: ml_ct_box,
        };

        // `self` is dropped here, zeroizing `x25519` and `mlkem_coin`.
        Ok((ct, shared))
    }
}

impl fmt::Debug for QryptonEphemeralSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QryptonEphemeralSecret([REDACTED])")
    }
}

impl ZeroizeOnDrop for QryptonEphemeralSecret {}

/// Encapsulated hybrid KEM ciphertext: `ephemeral_x25519_pk (32 B) || mlkem1024_ct (1568 B)`.
#[derive(Clone, Eq)]
pub struct QryptonKemCiphertext {
    x25519_ephemeral_pk: [u8; X25519_CT_LEN],
    mlkem_ct: Box<[u8; ML_KEM_1024_CT_LEN]>,
}

impl ConstantTimeEq for QryptonKemCiphertext {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.x25519_ephemeral_pk
            .as_slice()
            .ct_eq(other.x25519_ephemeral_pk.as_slice())
            & self.mlkem_ct.as_slice().ct_eq(other.mlkem_ct.as_slice())
    }
}

impl PartialEq for QryptonKemCiphertext {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl QryptonKemCiphertext {
    /// Serialize to exact canonical bytes (`1600` bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KEM_CIPHERTEXT_LEN);
        out.extend_from_slice(&self.x25519_ephemeral_pk);
        out.extend_from_slice(self.mlkem_ct.as_slice());
        out
    }

    /// Strictly deserialize from canonical bytes, rejecting wrong lengths, trailing bytes,
    /// and non-canonical or small-order X25519 ephemeral points.
    ///
    /// # Errors
    /// * [`QryptonError::InvalidLength`] if `bytes.len() != KEM_CIPHERTEXT_LEN`.
    /// * [`QryptonError::InvalidEncoding`] if the X25519 point is non-canonical or small-order.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEM_CIPHERTEXT_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (x_slice, ml_slice) = bytes.split_at(X25519_CT_LEN);
        let x_arr: [u8; X25519_CT_LEN] = x_slice
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        validate_x25519_public_bytes(&x_arr)?;

        let mut ml_box = Box::new([0u8; ML_KEM_1024_CT_LEN]);
        ml_box.copy_from_slice(ml_slice);

        Ok(Self {
            x25519_ephemeral_pk: x_arr,
            mlkem_ct: ml_box,
        })
    }

    /// Borrow the 32-byte ephemeral X25519 public component.
    #[must_use]
    pub const fn x25519_bytes(&self) -> &[u8; X25519_CT_LEN] {
        &self.x25519_ephemeral_pk
    }

    /// Borrow the 1568-byte ML-KEM-1024 ciphertext component.
    #[must_use]
    pub fn mlkem_bytes(&self) -> &[u8; ML_KEM_1024_CT_LEN] {
        &self.mlkem_ct
    }
}

impl fmt::Debug for QryptonKemCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QryptonKemCiphertext({KEM_CIPHERTEXT_LEN} bytes)")
    }
}

/// Generate a fresh hybrid KEM `(QryptonSecretKey, QryptonPublicKey)` pair.
///
/// # Errors
/// Returns [`QryptonError::EntropyFailure`] if the CSPRNG fails.
pub fn generate_keypair(rng: &mut QryptonRng) -> Result<(QryptonSecretKey, QryptonPublicKey)> {
    let sk = QryptonSecretKey::generate(rng)?;
    let pk = sk.public_key().clone();
    Ok((sk, pk))
}

/// Encapsulate a fresh 256-bit hybrid shared secret for `recipient` under
/// [`CipherSuite::HybridKemAead`].
///
/// # Errors
/// Returns [`QryptonError::EntropyFailure`] or [`QryptonError::InvalidKeyAgreement`].
pub fn encapsulate(
    recipient: &QryptonPublicKey,
    rng: &mut QryptonRng,
) -> Result<(QryptonKemCiphertext, QryptonSharedSecret)> {
    encapsulate_for_suite(CipherSuite::HybridKemAead, recipient, rng)
}

/// Encapsulate a fresh 256-bit hybrid shared secret for `recipient`, cryptographically
/// binding `suite` into the KDF transcript and key derivation.
///
/// # Errors
/// Returns [`QryptonError::EntropyFailure`] or [`QryptonError::InvalidKeyAgreement`].
pub fn encapsulate_for_suite(
    suite: CipherSuite,
    recipient: &QryptonPublicKey,
    rng: &mut QryptonRng,
) -> Result<(QryptonKemCiphertext, QryptonSharedSecret)> {
    let eph = QryptonEphemeralSecret::generate(rng)?;
    eph.encapsulate_for_suite(suite, recipient)
}

/// Decapsulate a hybrid KEM ciphertext under [`CipherSuite::HybridKemAead`].
///
/// # IND-CCA2 Implicit Rejection
/// For any syntactically valid ciphertext whose ML-KEM component has been modified,
/// decapsulation does **not** return an error; FIPS 203 implicit rejection returns a
/// deterministic pseudorandom shared secret derived from the secret rejection seed `z`
/// and the ciphertext, preventing chosen-ciphertext and timing oracles.
///
/// # Errors
/// Returns [`QryptonError::InvalidEncoding`] or [`QryptonError::InvalidKeyAgreement`] only
/// on degenerate X25519 coordinates (publicly checkable independent of the secret key).
pub fn decapsulate(
    secret_key: &QryptonSecretKey,
    ciphertext: &QryptonKemCiphertext,
) -> Result<QryptonSharedSecret> {
    decapsulate_for_suite(CipherSuite::HybridKemAead, secret_key, ciphertext)
}

/// Decapsulate a hybrid KEM ciphertext bound to a specific [`CipherSuite`].
///
/// # Errors
/// See [`decapsulate`].
pub fn decapsulate_for_suite(
    suite: CipherSuite,
    secret_key: &QryptonSecretKey,
    ciphertext: &QryptonKemCiphertext,
) -> Result<QryptonSharedSecret> {
    // 1. Validate ephemeral X25519 point and compute classical DH.
    validate_x25519_public_bytes(&ciphertext.x25519_ephemeral_pk)?;
    let eph_pub = x25519_dalek::PublicKey::from(ciphertext.x25519_ephemeral_pk);
    let x_ss = secret_key.x25519.diffie_hellman(&eph_pub);
    if !x_ss.was_contributory() {
        return Err(QryptonError::InvalidKeyAgreement);
    }

    // 2. ML-KEM-1024 decapsulation with constant-time FIPS 203 implicit rejection.
    let ml_ct: &ml_kem::Ciphertext<MlKem1024> = ciphertext
        .mlkem_ct
        .as_slice()
        .try_into()
        .map_err(|_| QryptonError::InvalidLength)?;
    let mut ml_ss = secret_key.mlkem.decapsulate(ml_ct);
    let mut ml_ss_arr = Zeroizing::new([0u8; 32]);
    ml_ss_arr.copy_from_slice(ml_ss.as_slice());
    ml_ss.zeroize();

    // 3. Recompute transcript and combine both shared secrets.
    let ek_ml_bytes = secret_key.public_key.mlkem().to_bytes();
    let transcript = kdf::kem_transcript(
        suite.id(),
        secret_key.public_key.x25519().as_bytes(),
        ek_ml_bytes.as_slice(),
        &ciphertext.x25519_ephemeral_pk,
        ciphertext.mlkem_ct.as_slice(),
    );
    kdf::combine(suite.id(), x_ss.as_bytes(), &ml_ss_arr, &transcript)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_kem_roundtrip_and_seed_recovery() -> Result<()> {
        let mut rng = QryptonRng::new()?;
        let (sk, pk) = generate_keypair(&mut rng)?;
        let pk_bytes = pk.to_bytes();
        let pk2 = QryptonPublicKey::from_bytes(&pk_bytes)?;
        assert_eq!(pk, pk2);

        let (ct, ss_send) = encapsulate(&pk2, &mut rng)?;
        let ct_bytes = ct.to_bytes();
        let ct2 = QryptonKemCiphertext::from_bytes(&ct_bytes)?;
        let ss_recv = decapsulate(&sk, &ct2)?;
        assert!(bool::from(ss_send.ct_eq(&ss_recv)));

        // Seed roundtrip reproduces identical keypair.
        let seed = sk.export_seed()?;
        let sk_restored = QryptonSecretKey::from_seed(&seed)?;
        let ss_recv2 = decapsulate(&sk_restored, &ct2)?;
        assert!(bool::from(ss_send.ct_eq(&ss_recv2)));
        Ok(())
    }

    #[test]
    fn implicit_rejection_on_corrupted_mlkem_ct() -> Result<()> {
        let mut rng = QryptonRng::new()?;
        let (sk, pk) = generate_keypair(&mut rng)?;
        let (ct, ss_good) = encapsulate(&pk, &mut rng)?;

        let mut ct_bytes = ct.to_bytes();
        // Flip 1 bit inside the ML-KEM-1024 portion of the ciphertext.
        if let Some(b) = ct_bytes.get_mut(X25519_CT_LEN + 10) {
            *b ^= 0x01;
        }
        let ct_bad = QryptonKemCiphertext::from_bytes(&ct_bytes)?;

        // Must NOT return an error (IND-CCA2 implicit rejection), must differ from ss_good,
        // and must be deterministic across repeated decapsulations.
        let ss_bad_1 = decapsulate(&sk, &ct_bad)?;
        let ss_bad_2 = decapsulate(&sk, &ct_bad)?;
        assert!(!bool::from(ss_good.ct_eq(&ss_bad_1)));
        assert!(bool::from(ss_bad_1.ct_eq(&ss_bad_2)));
        Ok(())
    }

    #[test]
    fn rejects_trailing_bytes_and_suite_mismatch() -> Result<()> {
        let mut rng = QryptonRng::new()?;
        let (sk, pk) = generate_keypair(&mut rng)?;
        let mut pk_extra = pk.to_bytes().to_vec();
        pk_extra.push(0x00);
        assert_eq!(
            QryptonPublicKey::from_bytes(&pk_extra),
            Err(QryptonError::InvalidLength)
        );

        let (ct, ss_a) = encapsulate_for_suite(CipherSuite::HybridKemAead, &pk, &mut rng)?;
        let ss_b = decapsulate_for_suite(CipherSuite::HybridSigncrypted, &sk, &ct)?;
        assert!(!bool::from(ss_a.ct_eq(&ss_b)));
        Ok(())
    }
}
