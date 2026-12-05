//! Key derivation: the hybrid KEM combiner and Qrypton's zeroizing HKDF-SHA3-512 helpers.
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
//!
//! # Deterministic KDF Zeroization
//! Qrypton implements RFC 2104 HMAC-SHA3-512 and RFC 5869 HKDF-SHA3-512 directly on top of
//! [`sha3::Sha3_512`] (`ZeroizeOnDrop`), wrapping every key block, pad (`ipad`/`opad`), inner
//! digest, PRK, and chaining block in [`Zeroizing`] so zero secret material persists on the
//! stack or in an HMAC wrapper after return or panic unwind.

use crate::error::{QryptonError, Result};
use crate::types::{QryptonSharedSecret, SecretBytes};
use sha3::{Digest, Sha3_256, Sha3_512};
use zeroize::{Zeroize, Zeroizing};

/// Domain-separation label of the hybrid KEM combiner.
pub const HYBRID_KEM_LABEL: &[u8] = b"QRYPTON-HYBRID-KEM-v1";

/// SHA3-512 input block size (rate = 576 bits = 72 bytes).
const SHA3_512_BLOCK_LEN: usize = 72;

/// SHA3-512 digest output size (512 bits = 64 bytes).
const SHA3_512_DIGEST_LEN: usize = 64;

/// Maximum HKDF-SHA3-512 output length (`255 * 64 = 16,320` bytes per RFC 5869).
const HKDF_MAX_OKM_LEN: usize = 255 * SHA3_512_DIGEST_LEN;

/// Compile-time guarantee that `Sha3_512` state wipes itself on drop.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<Sha3_512>();
};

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

/// Zeroizing RFC 2104 HMAC-SHA3-512 over a slice of message fragments.
///
/// Every intermediate (`key_block`, `ipad`, `opad`, `inner_digest`, `Sha3_512` state)
/// is deterministically wiped on drop, including across panic unwinds.
fn hmac_sha3_512_parts(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; SHA3_512_DIGEST_LEN]> {
    let mut key_block = Zeroizing::new([0u8; SHA3_512_BLOCK_LEN]);
    if key.len() <= SHA3_512_BLOCK_LEN {
        if let Some(dst) = key_block.get_mut(..key.len()) {
            dst.copy_from_slice(key);
        }
    } else {
        let mut hk = Sha3_512::new();
        hk.update(key);
        let hashed = Zeroizing::new(<[u8; SHA3_512_DIGEST_LEN]>::from(hk.finalize()));
        if let Some(dst) = key_block.get_mut(..SHA3_512_DIGEST_LEN) {
            dst.copy_from_slice(hashed.as_slice());
        }
    }

    let mut ipad = Zeroizing::new([0x36u8; SHA3_512_BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5Cu8; SHA3_512_BLOCK_LEN]);
    for ((i_dst, o_dst), &k_byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *i_dst ^= k_byte;
        *o_dst ^= k_byte;
    }

    let mut inner = Sha3_512::new();
    inner.update(ipad.as_slice());
    for part in parts {
        inner.update(part);
    }
    let inner_digest = Zeroizing::new(<[u8; SHA3_512_DIGEST_LEN]>::from(inner.finalize()));

    let mut outer = Sha3_512::new();
    outer.update(opad.as_slice());
    outer.update(inner_digest.as_slice());
    Zeroizing::new(<[u8; SHA3_512_DIGEST_LEN]>::from(outer.finalize()))
}

/// RFC 5869 HKDF-Extract with SHA3-512 returning a zeroizing PRK.
pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; SHA3_512_DIGEST_LEN]> {
    hmac_sha3_512_parts(salt, &[ikm])
}

/// RFC 5869 HKDF-Expand with SHA3-512 over multi-part `info`, wiping all intermediate blocks.
pub(crate) fn hkdf_expand(
    prk: &[u8; SHA3_512_DIGEST_LEN],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<()> {
    if out.len() > HKDF_MAX_OKM_LEN {
        out.zeroize();
        return Err(QryptonError::CryptoFailure);
    }
    if out.is_empty() {
        return Ok(());
    }

    let mut prev = Zeroizing::new([0u8; SHA3_512_DIGEST_LEN]);
    for (block_idx, dst_chunk) in out.chunks_mut(SHA3_512_DIGEST_LEN).enumerate() {
        let counter_num = block_idx
            .checked_add(1)
            .and_then(|v| u8::try_from(v).ok())
            .ok_or(QryptonError::CryptoFailure)?;
        let counter = [counter_num];

        let mut key_block = Zeroizing::new([0u8; SHA3_512_BLOCK_LEN]);
        if let Some(dst) = key_block.get_mut(..SHA3_512_DIGEST_LEN) {
            dst.copy_from_slice(prk);
        }
        let mut ipad = Zeroizing::new([0x36u8; SHA3_512_BLOCK_LEN]);
        let mut opad = Zeroizing::new([0x5Cu8; SHA3_512_BLOCK_LEN]);
        for ((i_dst, o_dst), &k_byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter())
        {
            *i_dst ^= k_byte;
            *o_dst ^= k_byte;
        }

        let mut inner = Sha3_512::new();
        inner.update(ipad.as_slice());
        if block_idx > 0 {
            inner.update(prev.as_slice());
        }
        for info_part in info {
            inner.update(info_part);
        }
        inner.update(counter);
        let inner_digest = Zeroizing::new(<[u8; SHA3_512_DIGEST_LEN]>::from(inner.finalize()));

        let mut outer = Sha3_512::new();
        outer.update(opad.as_slice());
        outer.update(inner_digest.as_slice());
        let block_out = Zeroizing::new(<[u8; SHA3_512_DIGEST_LEN]>::from(outer.finalize()));

        let take = dst_chunk.len();
        let src_slice = block_out.get(..take).ok_or(QryptonError::CryptoFailure)?;
        dst_chunk.copy_from_slice(src_slice);
        prev.copy_from_slice(block_out.as_slice());
    }
    Ok(())
}

/// Zeroizing HKDF-SHA3-512 extract+expand with multi-part info, writing into `out`.
pub(crate) fn hkdf(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let prk = hkdf_extract(salt, ikm);
    hkdf_expand(&prk, info, out)
}

/// Public zeroizing RFC 5869 HKDF-SHA3-512 key derivation (`salt`, `ikm`, `info` -> `out`).
///
/// Every intermediate key block, HMAC pad (`ipad`/`opad`), PRK, and SHA3-512 sponge state
/// is deterministically wiped on drop (including across panic unwinds).
///
/// # Errors
/// Returns [`QryptonError::CryptoFailure`] if `out.len() > 255 * 64` (16,320 bytes).
pub fn hkdf_sha3_512(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    hkdf(salt, ikm, &[info], out)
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
    use ::hkdf::SimpleHkdf;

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

    #[test]
    fn hkdf_matches_reference_crate_across_salt_and_okm_lengths() -> Result<()> {
        for salt in [
            b"".as_slice(),
            b"short-salt",
            &[0xA5u8; 72],  // exact SHA3-512 block length
            &[0x5Au8; 100], // > SHA3-512 block length (triggers key hashing in HMAC)
        ] {
            let ikm = b"ikm-material-for-differential-kat-check";
            let info_parts: [&[u8]; 2] = [b"info-part-1-", b"info-part-2"];
            for out_len in [0usize, 1, 32, 64, 65, 128, 255] {
                let mut ours = vec![0u8; out_len];
                hkdf(salt, ikm, &info_parts, &mut ours)?;

                let mut reference = vec![0u8; out_len];
                let ref_kdf = SimpleHkdf::<Sha3_512>::new(Some(salt), ikm);
                ref_kdf
                    .expand_multi_info(&info_parts, &mut reference)
                    .map_err(|_| QryptonError::CryptoFailure)?;
                assert_eq!(
                    ours,
                    reference,
                    "mismatch for salt_len={}, out_len={out_len}",
                    salt.len()
                );
            }
        }

        // Rejects output > 255 * 64 bytes per RFC 5869.
        let mut too_long = vec![0u8; HKDF_MAX_OKM_LEN + 1];
        assert_eq!(
            hkdf(b"salt", b"ikm", &[b"info"], &mut too_long),
            Err(QryptonError::CryptoFailure)
        );
        Ok(())
    }
}
