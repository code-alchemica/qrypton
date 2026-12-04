//! Key derivation: the hybrid KEM combiner and Qrypton's labelled HKDF-SHA3-512 helpers.
//!
//! # Hybrid KEM combiner (`QRYPTON-HYBRID-KEM-v1`)
//!
//! ```text
//! LP(x)    = u64_be(|x|) || x                        (injective length-prefixing)
//! TH       = SHA3-512( "QRYPTON-HYBRID-KEM-v1/transcript" || u16_be(suite)
//!                      || LP(pk_X25519) || LP(ek_ML-KEM) || LP(ct_X25519) || LP(ct_ML-KEM) )
//! PRK      = HKDF-Extract_{SHA3-512}( salt = "QRYPTON-HYBRID-KEM-v1",
//!                                     IKM  = LP(ss_ML-KEM) || LP(ss_X25519) || LP(TH) )
//! SS       = HKDF-Expand_{SHA3-512}( PRK, "QRYPTON-HYBRID-KEM-v1/shared-secret" || u16_be(suite), 32 )
//! ```
//!
//! HMAC-SHA3-512 in the extract step is used as a *dual-PRF*: `SS` stays pseudorandom as long
//! as either `ss_X25519` or `ss_ML-KEM` is (Bindel et al. PQCrypto'19; Backendal et al. CRYPTO'23).
//! Binding both ciphertexts and both public keys into `TH` keeps IND-CCA2 security for the
//! combined KEM (Giacon–Heuer–Poettering PKC'18), and it stops key/ciphertext substitution.
//! The explicit label and suite identifier provide domain separation against cross-protocol use.

use crate::error::{QryptonError, Result};
use crate::types::{QryptonSharedSecret, SecretBytes};
use hkdf::SimpleHkdf;
use sha3::{Digest, Sha3_256, Sha3_512};
use zeroize::Zeroizing;

/// Domain-separation label of the hybrid KEM combiner.
pub const HYBRID_KEM_LABEL: &[u8] = b"QRYPTON-HYBRID-KEM-v1";

pub(crate) type Kdf = SimpleHkdf<Sha3_512>;

/// Feed `LP(data)` into a running SHA3 hash.
pub(crate) fn lp_update<D: Digest>(h: &mut D, data: &[u8]) {
    h.update((data.len() as u64).to_be_bytes());
    h.update(data);
}

/// SHA3-256 over length-prefixed parts.
pub(crate) fn sha3_256_lp(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        lp_update(&mut h, p);
    }
    h.finalize().into()
}

/// SHA3-512 over length-prefixed parts.
pub(crate) fn sha3_512_lp(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    for p in parts {
        lp_update(&mut h, p);
    }
    h.finalize().into()
}

/// HKDF-SHA3-512 extract+expand with multi-part info, writing into `out`.
pub(crate) fn hkdf(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let hk = Kdf::new(Some(salt), ikm);
    hk.expand_multi_info(info, out)
        .map_err(|_| QryptonError::CryptoFailure)
}

/// Transcript hash of one hybrid encapsulation.
pub(crate) fn kem_transcript(
    suite: u16,
    pk_x25519: &[u8],
    ek_mlkem: &[u8],
    ct_x25519: &[u8],
    ct_mlkem: &[u8],
) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(HYBRID_KEM_LABEL);
    h.update(b"/transcript");
    h.update(suite.to_be_bytes());
    lp_update(&mut h, pk_x25519);
    lp_update(&mut h, ek_mlkem);
    lp_update(&mut h, ct_x25519);
    lp_update(&mut h, ct_mlkem);
    h.finalize().into()
}

/// Dual-PRF combiner: `(ss_X25519, ss_ML-KEM, TH) -> SS`.
pub(crate) fn combine(
    suite: u16,
    ss_classic: &[u8; 32],
    ss_pqc: &[u8; 32],
    transcript: &[u8; 64],
) -> Result<QryptonSharedSecret> {
    // IKM = LP(ss_pqc) || LP(ss_classic) || LP(TH); fixed layout, 8+32+8+32+8+64 = 152 bytes.
    let mut ikm = Zeroizing::new([0u8; 152]);
    {
        let mut w = Writer::new(ikm.as_mut_slice());
        w.lp(ss_pqc)?;
        w.lp(ss_classic)?;
        w.lp(transcript)?;
        w.done()?;
    }
    let mut ss = SecretBytes::<32>::zeroed();
    hkdf(
        HYBRID_KEM_LABEL,
        ikm.as_slice(),
        &[HYBRID_KEM_LABEL, b"/shared-secret", &suite.to_be_bytes()],
        ss.expose_mut(),
    )?;
    Ok(QryptonSharedSecret(ss))
}

/// Tiny bounds-checked writer used to build fixed-layout secret buffers without indexing.
struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn put(&mut self, data: &[u8]) -> Result<()> {
        let end = self
            .pos
            .checked_add(data.len())
            .ok_or(QryptonError::CryptoFailure)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(QryptonError::CryptoFailure)?;
        dst.copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    fn lp(&mut self, data: &[u8]) -> Result<()> {
        self.put(&(data.len() as u64).to_be_bytes())?;
        self.put(data)
    }

    fn done(self) -> Result<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(QryptonError::CryptoFailure)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combiner_depends_on_every_input() -> Result<()> {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let t = [3u8; 64];
        let base = combine(1, &a, &b, &t)?;
        let mut a2 = a;
        if let Some(x) = a2.first_mut() {
            *x ^= 1;
        }
        let mut b2 = b;
        if let Some(x) = b2.last_mut() {
            *x ^= 0x80;
        }
        let mut t2 = t;
        if let Some(x) = t2.get_mut(10) {
            *x ^= 4;
        }
        for other in [
            combine(1, &a2, &b, &t)?,
            combine(1, &a, &b2, &t)?,
            combine(1, &a, &b, &t2)?,
            combine(2, &a, &b, &t)?,
            combine(1, &b, &a, &t)?, // swapping classic/pqc must change the key
        ] {
            assert!(!bool::from(base.ct_eq(&other)));
        }
        assert!(bool::from(base.ct_eq(&combine(1, &a, &b, &t)?)));
        Ok(())
    }

    #[test]
    fn transcript_is_injective_over_boundaries() {
        let t1 = kem_transcript(1, b"ab", b"c", b"", b"");
        let t2 = kem_transcript(1, b"a", b"bc", b"", b"");
        assert_ne!(t1, t2);
    }
}
