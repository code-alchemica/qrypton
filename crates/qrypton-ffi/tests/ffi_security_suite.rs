//! Adversarial Security & Memory-Safety Test Suite for `libqrypton_ffi` (all 72 C ABI symbols).
//!
//! Directly attacks the FFI trust boundary:
//! 1. NULL pointers, `(NULL, non-zero len)` slices, `isize::MAX + 1` length overflows, and
//!    idempotent NULL/double-free lifecycle safety across all handle types and buffers.
//! 2. Uninitialized `0xDEAD_BEEF`-poisoned `QryptonBuffer` and handle out-params reset
//!    deterministically on error, plus upfront zeroization of caller fixed secret buffers.
//! 3. `is_secret` tagging across all decrypt/open/encrypt/sign APIs, spare-capacity wiping,
//!    corrupted `len > cap` guard in `qrypton_buffer_free`, and `qrypton_secure_zero`.
//! 4. Filesystem streaming attacks on `qrypton_aead_{encrypt,decrypt}_file`,
//!    `qrypton_{seal,open}_file`, and `qrypton_{seal,open}_file_authenticated`:
//!    in-place overwrite, Unix hardlink same-inode attack, symlink output attack, directory
//!    attack, Unix `0600` permissions enforcement, pre-existing output file preservation on
//!    final-chunk tamper, zero leftover `.qrypton-tmp-*` files, trailing-byte & truncation attacks.
//! 5. Single-use pending session enforcement (both standard and mutually authenticated), UKS,
//!    role-swap, wrong context, context > 255 B, replay, out-of-order, and atomic rollback.
//! 6. FIPS 205 `SLH-DSA-SHAKE-256f` & `256s` cross-parameter confusion, context bounds, and
//!    bit-flip rejection across the C ABI.
//! 7. RFC 5869 `HKDF-SHA3-512` FFI byte-for-byte cross-check against Rust core & overflow wiping.
//! 8. Cross-suite confusion, wrong key, wrong AAD, truncation, and trailing-byte attacks across
//!    all 4 envelope/stream memory APIs.

use core::ffi::CStr;
use core::ptr;
use qrypton::aead::MIN_CHUNK_SIZE;
use qrypton::kdf;
use qrypton::kem::{KEM_CIPHERTEXT_LEN, PUBLIC_KEY_LEN, SECRET_SEED_LEN};
use qrypton::ratchet::{
    AUTH_HANDSHAKE_INIT_LEN, AUTH_HANDSHAKE_RESPONSE_LEN, HANDSHAKE_INIT_LEN,
    HANDSHAKE_RESPONSE_LEN,
};
use qrypton::sig::{SIGNATURE_LEN, SIGNING_SEED_LEN, VERIFYING_KEY_LEN};
use qrypton::types::KEY_LEN;
use qrypton_ffi::*;
use std::ffi::CString;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SLH_VK_LEN: usize = 64;
const SLH_SK_LEN: usize = 128;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory guard that deletes the test directory on drop.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("qrypton-ffi-sec-{tag}-{pid}-{seq}"));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn c_path(p: &Path) -> Result<CString, Box<dyn std::error::Error>> {
    let s = p.to_str().ok_or("non-UTF-8 test path")?;
    Ok(CString::new(s)?)
}

fn poisoned_buffer() -> QryptonBuffer {
    QryptonBuffer {
        data: ptr::without_provenance_mut(0xDEAD_BEEFusize),
        len: 12_345,
        cap: 67_890,
        is_secret: 1,
    }
}

fn assert_empty_buffer(buf: &QryptonBuffer) {
    assert!(buf.data.is_null(), "expected buffer data to be NULL");
    assert_eq!(buf.len, 0, "expected buffer len == 0");
    assert_eq!(buf.cap, 0, "expected buffer cap == 0");
    assert_eq!(buf.is_secret, 0, "expected buffer is_secret == 0");
}

fn buf_as_slice(buf: &QryptonBuffer) -> &[u8] {
    if buf.len == 0 || buf.data.is_null() {
        &[]
    } else {
        // SAFETY: `buf` was populated by Qrypton and remains live until `qrypton_buffer_free`.
        unsafe { core::slice::from_raw_parts(buf.data, buf.len) }
    }
}

fn assert_no_leftover_temps(dir: &Path) -> TestResult {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(s) = name.to_str() {
            assert!(
                !s.starts_with(".qrypton-tmp-"),
                "found leaked temp file in {}: {s}",
                dir.display()
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. NULL Pointer, Overflow Length & Idempotent Lifecycle Sweep
// ---------------------------------------------------------------------------

#[test]
fn ffi_null_pointer_and_length_overflow_fuzz_all_surfaces() -> TestResult {
    // Version & status messages (including unknown status codes).
    let ver = unsafe { CStr::from_ptr(qrypton_version()) }.to_str()?;
    assert_eq!(
        ver,
        env!("CARGO_PKG_VERSION"),
        "qrypton_version() must match CARGO_PKG_VERSION"
    );
    for code in [
        QRYPTON_OK,
        QRYPTON_ERR_INVALID_LENGTH,
        QRYPTON_ERR_INVALID_ENCODING,
        QRYPTON_ERR_UNSUPPORTED_VERSION,
        QRYPTON_ERR_UNSUPPORTED_SUITE,
        QRYPTON_ERR_AUTHENTICATION_FAILED,
        QRYPTON_ERR_VERIFICATION_FAILED,
        QRYPTON_ERR_INVALID_KEY_AGREEMENT,
        QRYPTON_ERR_ENTROPY_FAILURE,
        QRYPTON_ERR_CONTEXT_TOO_LONG,
        QRYPTON_ERR_LIMIT_EXCEEDED,
        QRYPTON_ERR_INVALID_STATE,
        QRYPTON_ERR_CRYPTO_FAILURE,
        QRYPTON_ERR_HARDENING_UNAVAILABLE,
        QRYPTON_ERR_IO,
        QRYPTON_ERR_NULL_POINTER,
        QRYPTON_ERR_INTERNAL,
        -1,
        9999,
    ] {
        let msg = unsafe { CStr::from_ptr(qrypton_status_message(code)) }.to_str()?;
        assert!(msg.starts_with("qrypton:"));
    }

    // Idempotent NULL frees across ALL opaque handle types & buffers.
    unsafe {
        qrypton_buffer_free(ptr::null_mut());
        qrypton_secure_zero(ptr::null_mut(), 0);
        qrypton_secure_zero(ptr::null_mut(), 64);
        qrypton_rng_free(ptr::null_mut());
        qrypton_kem_secret_free(ptr::null_mut());
        qrypton_sig_secret_free(ptr::null_mut());
        qrypton_slh_dsa_256f_secret_free(ptr::null_mut());
        qrypton_slh_dsa_256s_secret_free(ptr::null_mut());
        qrypton_aead_key_free(ptr::null_mut());
        qrypton_session_pending_free(ptr::null_mut());
        qrypton_session_pending_auth_free(ptr::null_mut());
        qrypton_session_free(ptr::null_mut());
    }

    // NULL out-pointers across every generator / constructor / crypto entry point.
    let mut rng: *mut QryptonRngHandle = ptr::null_mut();
    assert_eq!(
        unsafe { qrypton_rng_new(ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(unsafe { qrypton_rng_new(&mut rng) }, QRYPTON_OK);

    let mut dummy = [0u8; 32];
    let overflow_len = (isize::MAX as usize).saturating_add(1);
    assert_eq!(
        unsafe { qrypton_rng_fill(ptr::null_mut(), dummy.as_mut_ptr(), 32) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_rng_fill(rng, ptr::null_mut(), 32) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_rng_fill(rng, dummy.as_mut_ptr(), overflow_len) },
        QRYPTON_ERR_INVALID_LENGTH
    );
    // Zero-length fill with NULL buffer is explicitly allowed (empty slice).
    assert_eq!(
        unsafe { qrypton_rng_fill(rng, ptr::null_mut(), 0) },
        QRYPTON_OK
    );

    assert_eq!(
        unsafe { qrypton_kem_keypair_generate(rng, ptr::null_mut(), dummy.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_kem_secret_from_seed(ptr::null(), ptr::null_mut(), ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_kem_secret_export_seed(ptr::null(), ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_kem_public_key_export(ptr::null(), ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_kem_public_key_fingerprint(ptr::null(), dummy.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_kem_encapsulate(ptr::null(), rng, ptr::null_mut(), ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_kem_decapsulate(ptr::null(), ptr::null(), ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );

    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, ptr::null_mut(), ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_sig_verifying_key_fingerprint(ptr::null(), dummy.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_sig_sign(
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                0,
                rng,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_sig_verify(ptr::null(), ptr::null(), 0, ptr::null(), 0, ptr::null()) },
        QRYPTON_ERR_NULL_POINTER
    );

    assert_eq!(
        unsafe { qrypton_slh_dsa_256f_keypair_generate(rng, ptr::null_mut(), ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_slh_dsa_256s_keypair_generate(rng, ptr::null_mut(), ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256f_verify(ptr::null(), ptr::null(), 0, ptr::null(), 0, ptr::null(), 0)
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256s_verify(ptr::null(), ptr::null(), 0, ptr::null(), 0, ptr::null(), 0)
        },
        QRYPTON_ERR_NULL_POINTER
    );

    // HKDF overflow length and NULL non-zero slice checks.
    assert_eq!(
        unsafe {
            qrypton_hkdf_sha3_512(
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                0,
                dummy.as_mut_ptr(),
                overflow_len,
            )
        },
        QRYPTON_ERR_INVALID_LENGTH
    );
    assert_eq!(
        unsafe {
            qrypton_hkdf_sha3_512(
                ptr::null(),
                1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                dummy.as_mut_ptr(),
                32,
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );

    // AEAD, Envelopes, Streams, File Streams, Ratchet NULL checks.
    assert_eq!(
        unsafe { qrypton_aead_key_generate(rng, ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_aead_key_from_bytes(ptr::null(), ptr::null_mut()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_aead_encrypt(
                ptr::null(),
                rng,
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_aead_decrypt(ptr::null(), ptr::null(), 0, ptr::null(), 0, ptr::null_mut())
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_aead_encrypt_file(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                MIN_CHUNK_SIZE,
                rng,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_aead_decrypt_file(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_seal(
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                0,
                rng,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_open(ptr::null(), ptr::null(), 0, ptr::null(), 0, ptr::null_mut(),) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_seal_authenticated(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                0,
                rng,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_open_authenticated(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_seal_stream(
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                0,
                MIN_CHUNK_SIZE,
                rng,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_open_stream(ptr::null(), ptr::null(), 0, ptr::null(), 0, ptr::null_mut())
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_seal_file(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                MIN_CHUNK_SIZE,
                rng,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_open_file(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_seal_file_authenticated(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                MIN_CHUNK_SIZE,
                rng,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_open_file_authenticated(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_session_initiate(
                ptr::null(),
                ptr::null(),
                0,
                rng,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe {
            qrypton_session_respond(
                ptr::null(),
                ptr::null(),
                ptr::null(),
                0,
                rng,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(
        unsafe { qrypton_session_id(ptr::null(), dummy.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    let mut epoch: u64 = 999;
    assert_eq!(
        unsafe { qrypton_session_epoch(ptr::null(), &mut epoch) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert_eq!(epoch, 0, "out_epoch must be reset to 0 on error");

    unsafe { qrypton_rng_free(rng) };
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Poisoned Out-Params & Secret Buffer Wiping on Error
// ---------------------------------------------------------------------------

#[test]
fn ffi_uninitialized_out_params_and_secret_buffers_are_fail_safe() -> TestResult {
    let mut rng: *mut QryptonRngHandle = ptr::null_mut();
    assert_eq!(unsafe { qrypton_rng_new(&mut rng) }, QRYPTON_OK);

    // Poison handle slots with sentinel pointer before failing calls -> MUST be reset to NULL!
    let mut kem_sk: *mut QryptonKemSecretKeyHandle = ptr::without_provenance_mut(0xDEAD_BEEFusize);
    let mut pk = [0u8; PUBLIC_KEY_LEN];
    assert_eq!(
        unsafe { qrypton_kem_keypair_generate(ptr::null_mut(), &mut kem_sk, pk.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert!(kem_sk.is_null());
    unsafe { qrypton_kem_secret_free(kem_sk) };

    let mut sig_sk: *mut QryptonSigningKeyHandle = ptr::without_provenance_mut(0xDEAD_BEEFusize);
    let mut vk = [0u8; VERIFYING_KEY_LEN];
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(ptr::null_mut(), &mut sig_sk, vk.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert!(sig_sk.is_null());
    unsafe { qrypton_sig_secret_free(sig_sk) };

    let mut slh_f: *mut QryptonSlhDsa256fKeyHandle = ptr::without_provenance_mut(0xDEAD_BEEFusize);
    let mut slh_vk = [0u8; SLH_VK_LEN];
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256f_keypair_generate(ptr::null_mut(), &mut slh_f, slh_vk.as_mut_ptr())
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert!(slh_f.is_null());
    unsafe { qrypton_slh_dsa_256f_secret_free(slh_f) };

    let mut aead_key: *mut QryptonAeadKeyHandle = ptr::without_provenance_mut(0xDEAD_BEEFusize);
    assert_eq!(
        unsafe { qrypton_aead_key_generate(ptr::null_mut(), &mut aead_key) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert!(aead_key.is_null());
    unsafe { qrypton_aead_key_free(aead_key) };

    // Poison QryptonBuffer structs before failing calls -> MUST be reset to empty, safe to free!
    assert_eq!(
        unsafe { qrypton_aead_key_generate(rng, &mut aead_key) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_kem_keypair_generate(rng, &mut kem_sk, pk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, &mut sig_sk, vk.as_mut_ptr()) },
        QRYPTON_OK
    );

    let garbage = [0x42u8; 16];

    let mut b1 = poisoned_buffer();
    assert_ne!(
        unsafe {
            qrypton_aead_decrypt(
                aead_key,
                garbage.as_ptr(),
                garbage.len(),
                ptr::null(),
                0,
                &mut b1,
            )
        },
        QRYPTON_OK
    );
    assert_empty_buffer(&b1);
    unsafe { qrypton_buffer_free(&mut b1) };

    let mut b2 = poisoned_buffer();
    assert_ne!(
        unsafe {
            qrypton_open(
                kem_sk,
                garbage.as_ptr(),
                garbage.len(),
                ptr::null(),
                0,
                &mut b2,
            )
        },
        QRYPTON_OK
    );
    assert_empty_buffer(&b2);
    unsafe { qrypton_buffer_free(&mut b2) };

    let mut b3 = poisoned_buffer();
    assert_ne!(
        unsafe {
            qrypton_open_authenticated(
                vk.as_ptr(),
                kem_sk,
                garbage.as_ptr(),
                garbage.len(),
                ptr::null(),
                0,
                &mut b3,
            )
        },
        QRYPTON_OK
    );
    assert_empty_buffer(&b3);
    unsafe { qrypton_buffer_free(&mut b3) };

    let mut b4 = poisoned_buffer();
    assert_ne!(
        unsafe {
            qrypton_open_stream(
                kem_sk,
                garbage.as_ptr(),
                garbage.len(),
                ptr::null(),
                0,
                &mut b4,
            )
        },
        QRYPTON_OK
    );
    assert_empty_buffer(&b4);
    unsafe { qrypton_buffer_free(&mut b4) };

    let mut b5 = poisoned_buffer();
    assert_ne!(
        unsafe {
            qrypton_open_stream_authenticated(
                vk.as_ptr(),
                kem_sk,
                garbage.as_ptr(),
                garbage.len(),
                ptr::null(),
                0,
                &mut b5,
            )
        },
        QRYPTON_OK
    );
    assert_empty_buffer(&b5);
    unsafe { qrypton_buffer_free(&mut b5) };

    // Poisoned fixed secret output buffers MUST be wiped to 0x00 on error!
    let mut ss = [0xAAu8; KEY_LEN];
    let mut ct = [0u8; KEM_CIPHERTEXT_LEN];
    let bad_pk = [0u8; PUBLIC_KEY_LEN]; // All-zero X25519 key -> invalid encoding
    assert_eq!(
        unsafe { qrypton_kem_encapsulate(bad_pk.as_ptr(), rng, ct.as_mut_ptr(), ss.as_mut_ptr()) },
        QRYPTON_ERR_INVALID_ENCODING
    );
    assert!(
        ss.iter().all(|&b| b == 0),
        "out_shared_secret must be zeroed on error"
    );

    ss.fill(0xAA);
    assert_eq!(
        unsafe { qrypton_kem_decapsulate(ptr::null(), ct.as_ptr(), ss.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert!(
        ss.iter().all(|&b| b == 0),
        "decapsulate out_shared_secret must be zeroed on error"
    );

    let mut kem_seed = [0xAAu8; SECRET_SEED_LEN];
    assert_eq!(
        unsafe { qrypton_kem_secret_export_seed(ptr::null(), kem_seed.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert!(kem_seed.iter().all(|&b| b == 0));

    let mut sig_seed = [0xAAu8; SIGNING_SEED_LEN];
    assert_eq!(
        unsafe { qrypton_sig_secret_export_seed(ptr::null(), sig_seed.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert!(sig_seed.iter().all(|&b| b == 0));

    let mut slh_sk_buf = [0xAAu8; SLH_SK_LEN];
    assert_eq!(
        unsafe { qrypton_slh_dsa_256f_secret_export_bytes(ptr::null(), slh_sk_buf.as_mut_ptr()) },
        QRYPTON_ERR_NULL_POINTER
    );
    assert!(slh_sk_buf.iter().all(|&b| b == 0));

    // Hybrid signature context > 255 B -> QRYPTON_ERR_CONTEXT_TOO_LONG.
    let over_ctx = [0x66u8; 256];
    let mut sig_buf = [0u8; SIGNATURE_LEN];
    assert_eq!(
        unsafe {
            qrypton_sig_sign(
                sig_sk,
                garbage.as_ptr(),
                garbage.len(),
                over_ctx.as_ptr(),
                over_ctx.len(),
                rng,
                sig_buf.as_mut_ptr(),
            )
        },
        QRYPTON_ERR_CONTEXT_TOO_LONG
    );

    let mut hkdf_out = [0xAAu8; 64];
    assert_eq!(
        unsafe {
            qrypton_hkdf_sha3_512(
                ptr::null(),
                5, // NULL salt with non-zero length -> error
                ptr::null(),
                0,
                ptr::null(),
                0,
                hkdf_out.as_mut_ptr(),
                hkdf_out.len(),
            )
        },
        QRYPTON_ERR_NULL_POINTER
    );
    assert!(
        hkdf_out.iter().all(|&b| b == 0),
        "HKDF out_key must be zeroed on input error"
    );

    unsafe {
        qrypton_aead_key_free(aead_key);
        qrypton_sig_secret_free(sig_sk);
        qrypton_kem_secret_free(kem_sk);
        qrypton_rng_free(rng);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Buffer Secret Tagging, Double-Free Idempotency & Secure Zero
// ---------------------------------------------------------------------------

#[test]
fn ffi_buffer_secret_flag_double_free_and_secure_zero() -> TestResult {
    // Verify qrypton_secure_zero wipes live stack memory deterministically.
    let mut secret_arr = [0x5Au8; 64];
    unsafe { qrypton_secure_zero(secret_arr.as_mut_ptr(), secret_arr.len()) };
    for i in 0..secret_arr.len() {
        // SAFETY: Reading within live stack array via volatile load.
        let b = unsafe { ptr::read_volatile(secret_arr.as_ptr().add(i)) };
        assert_eq!(b, 0x00, "qrypton_secure_zero failed to wipe byte {i}");
    }

    // Corrupted buffer (len > cap) must be ignored safely without UB/crash and reset to empty.
    let mut bad_buf = QryptonBuffer {
        data: ptr::without_provenance_mut(0x1000usize),
        len: 500,
        cap: 100,
        is_secret: 1,
    };
    unsafe { qrypton_buffer_free(&mut bad_buf) };
    assert_empty_buffer(&bad_buf);

    let mut rng: *mut QryptonRngHandle = ptr::null_mut();
    let mut kem_sk: *mut QryptonKemSecretKeyHandle = ptr::null_mut();
    let mut sig_sk: *mut QryptonSigningKeyHandle = ptr::null_mut();
    let mut aead_key: *mut QryptonAeadKeyHandle = ptr::null_mut();
    let mut pk = [0u8; PUBLIC_KEY_LEN];
    let mut vk = [0u8; VERIFYING_KEY_LEN];
    assert_eq!(unsafe { qrypton_rng_new(&mut rng) }, QRYPTON_OK);
    assert_eq!(
        unsafe { qrypton_kem_keypair_generate(rng, &mut kem_sk, pk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, &mut sig_sk, vk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_aead_key_generate(rng, &mut aead_key) },
        QRYPTON_OK
    );

    let msg = b"secret-flag-verification-payload";
    let aad = b"aad";

    // AEAD encrypt (is_secret == 0) -> decrypt (is_secret == 1) + double free.
    let mut ct = poisoned_buffer();
    let mut pt = poisoned_buffer();
    assert_eq!(
        unsafe {
            qrypton_aead_encrypt(
                aead_key,
                rng,
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                &mut ct,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(ct.is_secret, 0);
    assert_eq!(
        unsafe {
            qrypton_aead_decrypt(aead_key, ct.data, ct.len, aad.as_ptr(), aad.len(), &mut pt)
        },
        QRYPTON_OK
    );
    assert_eq!(pt.is_secret, 1);
    assert_eq!(buf_as_slice(&pt), msg);
    unsafe {
        qrypton_buffer_free(&mut ct);
        qrypton_buffer_free(&mut ct); // Double-free idempotent
        qrypton_buffer_free(&mut pt);
        qrypton_buffer_free(&mut pt); // Double-free idempotent
    }
    assert_empty_buffer(&ct);
    assert_empty_buffer(&pt);

    // Seal / Open anonymous + authenticated + streams.
    let mut env = poisoned_buffer();
    assert_eq!(
        unsafe {
            qrypton_seal(
                pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                rng,
                &mut env,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(env.is_secret, 0);
    assert_eq!(
        unsafe { qrypton_open(kem_sk, env.data, env.len, aad.as_ptr(), aad.len(), &mut pt) },
        QRYPTON_OK
    );
    assert_eq!(pt.is_secret, 1);
    assert_eq!(buf_as_slice(&pt), msg);
    unsafe {
        qrypton_buffer_free(&mut env);
        qrypton_buffer_free(&mut pt);
    }

    assert_eq!(
        unsafe {
            qrypton_seal_stream(
                pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut env,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(env.is_secret, 0);
    assert_eq!(
        unsafe { qrypton_open_stream(kem_sk, env.data, env.len, aad.as_ptr(), aad.len(), &mut pt) },
        QRYPTON_OK
    );
    assert_eq!(pt.is_secret, 1);
    assert_eq!(buf_as_slice(&pt), msg);
    unsafe {
        qrypton_buffer_free(&mut env);
        qrypton_buffer_free(&mut pt);
    }

    assert_eq!(
        unsafe {
            qrypton_seal_stream_authenticated(
                sig_sk,
                pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut env,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(env.is_secret, 0);
    assert_eq!(
        unsafe {
            qrypton_open_stream_authenticated(
                vk.as_ptr(),
                kem_sk,
                env.data,
                env.len,
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(pt.is_secret, 1);
    assert_eq!(buf_as_slice(&pt), msg);
    unsafe {
        qrypton_buffer_free(&mut env);
        qrypton_buffer_free(&mut pt);
        qrypton_aead_key_free(aead_key);
        qrypton_sig_secret_free(sig_sk);
        qrypton_kem_secret_free(kem_sk);
        qrypton_rng_free(rng);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Hardened File-Streaming Attacks (Symlink, Hardlink, 0600, Tamper Preservation)
// ---------------------------------------------------------------------------

#[test]
fn ffi_file_stream_symlink_hardlink_permissions_and_tamper_preservation() -> TestResult {
    let dir = TempDirGuard::new("file-stream")?;

    let mut rng: *mut QryptonRngHandle = ptr::null_mut();
    let mut kem_sk: *mut QryptonKemSecretKeyHandle = ptr::null_mut();
    let mut sig_sk: *mut QryptonSigningKeyHandle = ptr::null_mut();
    let mut sig_sk_wrong: *mut QryptonSigningKeyHandle = ptr::null_mut();
    let mut aead_key: *mut QryptonAeadKeyHandle = ptr::null_mut();
    let mut pk = [0u8; PUBLIC_KEY_LEN];
    let mut vk = [0u8; VERIFYING_KEY_LEN];
    let mut vk_wrong = [0u8; VERIFYING_KEY_LEN];

    assert_eq!(unsafe { qrypton_rng_new(&mut rng) }, QRYPTON_OK);
    assert_eq!(
        unsafe { qrypton_kem_keypair_generate(rng, &mut kem_sk, pk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, &mut sig_sk, vk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, &mut sig_sk_wrong, vk_wrong.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_aead_key_generate(rng, &mut aead_key) },
        QRYPTON_OK
    );

    // Create a multi-chunk plaintext file (10 chunks of 1024 B + 77 B = 10,317 B).
    let payload: Vec<u8> = (0..10_317u32).map(|i| ((i * 31) & 0xFF) as u8).collect();
    let p_plain = dir.path().join("plain.bin");
    fs::write(&p_plain, &payload)?;
    let cp_plain = c_path(&p_plain)?;

    let aad = b"file-stream-aad";
    let p_aead_ct = dir.path().join("aead.ct");
    let p_anon_ct = dir.path().join("anon.qst");
    let p_auth_ct = dir.path().join("auth.qsa");
    let p_out = dir.path().join("out.bin");

    let cp_aead_ct = c_path(&p_aead_ct)?;
    let cp_anon_ct = c_path(&p_anon_ct)?;
    let cp_auth_ct = c_path(&p_auth_ct)?;
    let cp_out = c_path(&p_out)?;

    // 4a. Multi-chunk encrypt + decrypt roundtrips for all 3 file streaming families + 0600 check.
    let mut bytes_done: u64 = 0;
    assert_eq!(
        unsafe {
            qrypton_aead_encrypt_file(
                aead_key,
                cp_plain.as_ptr(),
                cp_aead_ct.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut bytes_done,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(bytes_done, payload.len() as u64);

    assert_eq!(
        unsafe {
            qrypton_aead_decrypt_file(
                aead_key,
                cp_aead_ct.as_ptr(),
                cp_out.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                &mut bytes_done,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(bytes_done, payload.len() as u64);
    assert_eq!(fs::read(&p_out)?, payload);

    #[cfg(unix)]
    {
        let mode = fs::metadata(&p_out)?.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "decrypted output file must have owner-only 0600 permissions, got {mode:04o}"
        );
    }

    assert_eq!(
        unsafe {
            qrypton_seal_file(
                pk.as_ptr(),
                cp_plain.as_ptr(),
                cp_anon_ct.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut bytes_done,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(bytes_done, payload.len() as u64);

    assert_eq!(
        unsafe {
            qrypton_open_file(
                kem_sk,
                cp_anon_ct.as_ptr(),
                cp_out.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                &mut bytes_done,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(bytes_done, payload.len() as u64);
    assert_eq!(fs::read(&p_out)?, payload);

    assert_eq!(
        unsafe {
            qrypton_seal_file_authenticated(
                sig_sk,
                pk.as_ptr(),
                cp_plain.as_ptr(),
                cp_auth_ct.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut bytes_done,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(bytes_done, payload.len() as u64);

    assert_eq!(
        unsafe {
            qrypton_open_file_authenticated(
                vk.as_ptr(),
                kem_sk,
                cp_auth_ct.as_ptr(),
                cp_out.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                &mut bytes_done,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(bytes_done, payload.len() as u64);
    assert_eq!(fs::read(&p_out)?, payload);

    // 4b. In-place same-path attack -> QRYPTON_ERR_INVALID_STATE, input untouched.
    assert_eq!(
        unsafe {
            qrypton_seal_file(
                pk.as_ptr(),
                cp_plain.as_ptr(),
                cp_plain.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut bytes_done,
            )
        },
        QRYPTON_ERR_INVALID_STATE
    );
    assert_eq!(bytes_done, 0);
    assert_eq!(fs::read(&p_plain)?, payload);

    // 4c. Hardlink same-inode attack (Unix) -> QRYPTON_ERR_INVALID_STATE, input untouched.
    #[cfg(unix)]
    {
        let p_hard = dir.path().join("plain_hardlink.bin");
        fs::hard_link(&p_plain, &p_hard)?;
        let cp_hard = c_path(&p_hard)?;
        assert_eq!(
            unsafe {
                qrypton_aead_encrypt_file(
                    aead_key,
                    cp_plain.as_ptr(),
                    cp_hard.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    MIN_CHUNK_SIZE,
                    rng,
                    &mut bytes_done,
                )
            },
            QRYPTON_ERR_INVALID_STATE
        );
        assert_eq!(fs::read(&p_plain)?, payload);
    }

    // 4d. Symlink output attack (Unix) -> QRYPTON_ERR_INVALID_STATE, victim untouched!
    #[cfg(unix)]
    {
        let p_victim = dir.path().join("victim.txt");
        fs::write(&p_victim, b"SENSITIVE_VICTIM_DATA")?;
        let p_symlink = dir.path().join("evil_link.bin");
        std::os::unix::fs::symlink(&p_victim, &p_symlink)?;
        let cp_symlink = c_path(&p_symlink)?;

        assert_eq!(
            unsafe {
                qrypton_open_file(
                    kem_sk,
                    cp_anon_ct.as_ptr(),
                    cp_symlink.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut bytes_done,
                )
            },
            QRYPTON_ERR_INVALID_STATE
        );
        assert_eq!(fs::read(&p_victim)?, b"SENSITIVE_VICTIM_DATA");
    }

    // 4e. Directory as input or output -> QRYPTON_ERR_IO.
    let cp_dir = c_path(dir.path())?;
    assert_eq!(
        unsafe {
            qrypton_seal_file(
                pk.as_ptr(),
                cp_dir.as_ptr(),
                cp_out.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut bytes_done,
            )
        },
        QRYPTON_ERR_IO
    );
    assert_eq!(
        unsafe {
            qrypton_seal_file(
                pk.as_ptr(),
                cp_plain.as_ptr(),
                cp_dir.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut bytes_done,
            )
        },
        QRYPTON_ERR_IO
    );

    // 4f. CRITICAL: Pre-existing output file MUST survive untouched when final chunk (chunk #10)
    //     is tampered, truncated, has trailing bytes, or has wrong sender VK!
    let sentinel = b"PREEXISTING_IMPORTANT_USER_FILE_DO_NOT_DESTROY";
    fs::write(&p_out, sentinel)?;

    // Tamper 1 bit in the LAST byte of each of the 3 encrypted multi-chunk files.
    for (name, src_path) in [
        ("aead", &p_aead_ct),
        ("anon", &p_anon_ct),
        ("auth", &p_auth_ct),
    ] {
        let mut tampered = fs::read(src_path)?;
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        let p_tampered = dir.path().join(format!("{name}_tampered.bin"));
        fs::write(&p_tampered, &tampered)?;
        let cp_tampered = c_path(&p_tampered)?;

        let mut trailing = fs::read(src_path)?;
        trailing.push(0x99);
        let p_trailing = dir.path().join(format!("{name}_trailing.bin"));
        fs::write(&p_trailing, &trailing)?;
        let cp_trailing = c_path(&p_trailing)?;

        bytes_done = 777;
        let st_tamper = match name {
            "aead" => unsafe {
                qrypton_aead_decrypt_file(
                    aead_key,
                    cp_tampered.as_ptr(),
                    cp_out.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut bytes_done,
                )
            },
            "anon" => unsafe {
                qrypton_open_file(
                    kem_sk,
                    cp_tampered.as_ptr(),
                    cp_out.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut bytes_done,
                )
            },
            _ => unsafe {
                qrypton_open_file_authenticated(
                    vk.as_ptr(),
                    kem_sk,
                    cp_tampered.as_ptr(),
                    cp_out.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut bytes_done,
                )
            },
        };
        assert_eq!(st_tamper, QRYPTON_ERR_AUTHENTICATION_FAILED);
        assert_eq!(bytes_done, 0);
        assert_eq!(
            fs::read(&p_out)?,
            sentinel,
            "pre-existing output file was corrupted or deleted on {name} tamper!"
        );

        let st_trail = match name {
            "aead" => unsafe {
                qrypton_aead_decrypt_file(
                    aead_key,
                    cp_trailing.as_ptr(),
                    cp_out.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut bytes_done,
                )
            },
            "anon" => unsafe {
                qrypton_open_file(
                    kem_sk,
                    cp_trailing.as_ptr(),
                    cp_out.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut bytes_done,
                )
            },
            _ => unsafe {
                qrypton_open_file_authenticated(
                    vk.as_ptr(),
                    kem_sk,
                    cp_trailing.as_ptr(),
                    cp_out.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    &mut bytes_done,
                )
            },
        };
        assert_eq!(st_trail, QRYPTON_ERR_INVALID_LENGTH);
        assert_eq!(fs::read(&p_out)?, sentinel);
    }

    // Wrong sender VK on authenticated file -> QRYPTON_ERR_VERIFICATION_FAILED, sentinel intact.
    assert_eq!(
        unsafe {
            qrypton_open_file_authenticated(
                vk_wrong.as_ptr(),
                kem_sk,
                cp_auth_ct.as_ptr(),
                cp_out.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                &mut bytes_done,
            )
        },
        QRYPTON_ERR_VERIFICATION_FAILED
    );
    assert_eq!(fs::read(&p_out)?, sentinel);

    // Invalid chunk_size (512) -> QRYPTON_ERR_INVALID_LENGTH, sentinel intact.
    assert_eq!(
        unsafe {
            qrypton_seal_file(
                pk.as_ptr(),
                cp_plain.as_ptr(),
                cp_out.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                512,
                rng,
                &mut bytes_done,
            )
        },
        QRYPTON_ERR_INVALID_LENGTH
    );
    assert_eq!(fs::read(&p_out)?, sentinel);

    // Ensure ZERO `.qrypton-tmp-*` files leaked in the directory.
    assert_no_leftover_temps(dir.path())?;

    unsafe {
        qrypton_aead_key_free(aead_key);
        qrypton_sig_secret_free(sig_sk_wrong);
        qrypton_sig_secret_free(sig_sk);
        qrypton_kem_secret_free(kem_sk);
        qrypton_rng_free(rng);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Pending Session Single-Use & Mutually Authenticated Ratchet FFI Attacks
// ---------------------------------------------------------------------------

#[test]
fn ffi_pending_session_single_use_and_auth_ratchet_attacks() -> TestResult {
    let mut rng: *mut QryptonRngHandle = ptr::null_mut();
    let mut bob_kem_sk: *mut QryptonKemSecretKeyHandle = ptr::null_mut();
    let mut alice_sig_sk: *mut QryptonSigningKeyHandle = ptr::null_mut();
    let mut bob_sig_sk: *mut QryptonSigningKeyHandle = ptr::null_mut();
    let mut eve_sig_sk: *mut QryptonSigningKeyHandle = ptr::null_mut();
    let mut bob_pk = [0u8; PUBLIC_KEY_LEN];
    let mut alice_vk = [0u8; VERIFYING_KEY_LEN];
    let mut bob_vk = [0u8; VERIFYING_KEY_LEN];
    let mut eve_vk = [0u8; VERIFYING_KEY_LEN];

    assert_eq!(unsafe { qrypton_rng_new(&mut rng) }, QRYPTON_OK);
    assert_eq!(
        unsafe { qrypton_kem_keypair_generate(rng, &mut bob_kem_sk, bob_pk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, &mut alice_sig_sk, alice_vk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, &mut bob_sig_sk, bob_vk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, &mut eve_sig_sk, eve_vk.as_mut_ptr()) },
        QRYPTON_OK
    );

    // 5a. Standard PendingSession single-use enforcement.
    let mut pending: *mut QryptonPendingSessionHandle = ptr::null_mut();
    let mut init = [0u8; HANDSHAKE_INIT_LEN];
    let ctx = b"ffi-ratchet-sec";
    assert_eq!(
        unsafe {
            qrypton_session_initiate(
                bob_pk.as_ptr(),
                ctx.as_ptr(),
                ctx.len(),
                rng,
                &mut pending,
                init.as_mut_ptr(),
            )
        },
        QRYPTON_OK
    );
    let mut bob_sess: *mut QryptonSessionHandle = ptr::null_mut();
    let mut resp = [0u8; HANDSHAKE_RESPONSE_LEN];
    assert_eq!(
        unsafe {
            qrypton_session_respond(
                bob_kem_sk,
                init.as_ptr(),
                ctx.as_ptr(),
                ctx.len(),
                rng,
                &mut bob_sess,
                resp.as_mut_ptr(),
            )
        },
        QRYPTON_OK
    );
    let mut alice_sess: *mut QryptonSessionHandle = ptr::null_mut();
    assert_eq!(
        unsafe { qrypton_session_pending_finish(&mut pending, resp.as_ptr(), &mut alice_sess) },
        QRYPTON_OK
    );
    assert!(
        pending.is_null(),
        "pending handle must be nulled on consumption"
    );

    // Reusing consumed pending handle MUST return QRYPTON_ERR_INVALID_STATE and keep out_session NULL!
    let mut dup_sess: *mut QryptonSessionHandle = ptr::without_provenance_mut(0xDEAD_BEEFusize);
    assert_eq!(
        unsafe { qrypton_session_pending_finish(&mut pending, resp.as_ptr(), &mut dup_sess) },
        QRYPTON_ERR_INVALID_STATE
    );
    assert!(dup_sess.is_null());
    unsafe {
        qrypton_session_free(alice_sess);
        qrypton_session_free(bob_sess);
    }

    // 5b. Mutually authenticated ratchet attacks.
    let over_ctx = [0x42u8; 256];
    let mut auth_pending: *mut QryptonPendingAuthSessionHandle =
        ptr::without_provenance_mut(0xDEAD_BEEFusize);
    let mut auth_init = [0u8; AUTH_HANDSHAKE_INIT_LEN];
    assert_eq!(
        unsafe {
            qrypton_session_initiate_authenticated(
                alice_sig_sk,
                bob_vk.as_ptr(),
                bob_pk.as_ptr(),
                over_ctx.as_ptr(),
                over_ctx.len(),
                rng,
                &mut auth_pending,
                auth_init.as_mut_ptr(),
            )
        },
        QRYPTON_ERR_CONTEXT_TOO_LONG
    );
    assert!(auth_pending.is_null());

    // Valid initiate_authenticated.
    assert_eq!(
        unsafe {
            qrypton_session_initiate_authenticated(
                alice_sig_sk,
                bob_vk.as_ptr(),
                bob_pk.as_ptr(),
                ctx.as_ptr(),
                ctx.len(),
                rng,
                &mut auth_pending,
                auth_init.as_mut_ptr(),
            )
        },
        QRYPTON_OK
    );

    // Wrong initiator VK -> QRYPTON_ERR_VERIFICATION_FAILED.
    let mut auth_bob: *mut QryptonSessionHandle = ptr::without_provenance_mut(0xDEAD_BEEFusize);
    let mut auth_resp = [0u8; AUTH_HANDSHAKE_RESPONSE_LEN];
    assert_eq!(
        unsafe {
            qrypton_session_respond_authenticated(
                bob_sig_sk,
                bob_kem_sk,
                eve_vk.as_ptr(),
                auth_init.as_ptr(),
                ctx.as_ptr(),
                ctx.len(),
                rng,
                &mut auth_bob,
                auth_resp.as_mut_ptr(),
            )
        },
        QRYPTON_ERR_VERIFICATION_FAILED
    );
    assert!(auth_bob.is_null());

    // Wrong context -> QRYPTON_ERR_VERIFICATION_FAILED.
    assert_eq!(
        unsafe {
            qrypton_session_respond_authenticated(
                bob_sig_sk,
                bob_kem_sk,
                alice_vk.as_ptr(),
                auth_init.as_ptr(),
                b"wrong".as_ptr(),
                5,
                rng,
                &mut auth_bob,
                auth_resp.as_mut_ptr(),
            )
        },
        QRYPTON_ERR_VERIFICATION_FAILED
    );
    assert!(auth_bob.is_null());

    // Tamper 1 bit in KEM half, Ed25519 sig half, and ML-DSA sig half of auth_init.
    for offset in [
        40usize,
        HANDSHAKE_INIT_LEN + 10,
        AUTH_HANDSHAKE_INIT_LEN - 10,
    ] {
        let mut bad_init = auth_init;
        if let Some(b) = bad_init.get_mut(offset) {
            *b ^= 0x01;
        }
        assert_eq!(
            unsafe {
                qrypton_session_respond_authenticated(
                    bob_sig_sk,
                    bob_kem_sk,
                    alice_vk.as_ptr(),
                    bad_init.as_ptr(),
                    ctx.as_ptr(),
                    ctx.len(),
                    rng,
                    &mut auth_bob,
                    auth_resp.as_mut_ptr(),
                )
            },
            QRYPTON_ERR_VERIFICATION_FAILED
        );
        assert!(auth_bob.is_null());
    }

    // Valid respond_authenticated.
    assert_eq!(
        unsafe {
            qrypton_session_respond_authenticated(
                bob_sig_sk,
                bob_kem_sk,
                alice_vk.as_ptr(),
                auth_init.as_ptr(),
                ctx.as_ptr(),
                ctx.len(),
                rng,
                &mut auth_bob,
                auth_resp.as_mut_ptr(),
            )
        },
        QRYPTON_OK
    );

    // Tampered response consumes & nulls pending_auth handle on failure (strict single-use)!
    let mut bad_resp = auth_resp;
    if let Some(b) = bad_resp.last_mut() {
        *b ^= 0x01;
    }
    let mut auth_alice_fail: *mut QryptonSessionHandle =
        ptr::without_provenance_mut(0xDEAD_BEEFusize);
    assert_eq!(
        unsafe {
            qrypton_session_pending_auth_finish(
                &mut auth_pending,
                bad_resp.as_ptr(),
                &mut auth_alice_fail,
            )
        },
        QRYPTON_ERR_VERIFICATION_FAILED
    );
    assert!(
        auth_pending.is_null(),
        "pending_auth handle must be nulled even on failed finish"
    );
    assert!(auth_alice_fail.is_null());
    // Re-calling finish even with valid response now returns QRYPTON_ERR_INVALID_STATE!
    assert_eq!(
        unsafe {
            qrypton_session_pending_auth_finish(
                &mut auth_pending,
                auth_resp.as_ptr(),
                &mut auth_alice_fail,
            )
        },
        QRYPTON_ERR_INVALID_STATE
    );
    unsafe { qrypton_session_free(auth_bob) };

    // Fresh valid handshake -> test replay, out-of-order, and atomic rollback across FFI.
    assert_eq!(
        unsafe {
            qrypton_session_initiate_authenticated(
                alice_sig_sk,
                bob_vk.as_ptr(),
                bob_pk.as_ptr(),
                ctx.as_ptr(),
                ctx.len(),
                rng,
                &mut auth_pending,
                auth_init.as_mut_ptr(),
            )
        },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe {
            qrypton_session_respond_authenticated(
                bob_sig_sk,
                bob_kem_sk,
                alice_vk.as_ptr(),
                auth_init.as_ptr(),
                ctx.as_ptr(),
                ctx.len(),
                rng,
                &mut auth_bob,
                auth_resp.as_mut_ptr(),
            )
        },
        QRYPTON_OK
    );
    let mut auth_alice: *mut QryptonSessionHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            qrypton_session_pending_auth_finish(
                &mut auth_pending,
                auth_resp.as_ptr(),
                &mut auth_alice,
            )
        },
        QRYPTON_OK
    );

    let mut sid_a = [0u8; 32];
    let mut sid_b = [0u8; 32];
    assert_eq!(
        unsafe { qrypton_session_id(auth_alice, sid_a.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_session_id(auth_bob, sid_b.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(sid_a, sid_b);

    let mut w0 = poisoned_buffer();
    let mut w1 = poisoned_buffer();
    let mut pt = poisoned_buffer();
    assert_eq!(
        unsafe {
            qrypton_session_encrypt(auth_alice, b"m0".as_ptr(), 2, b"a0".as_ptr(), 2, &mut w0)
        },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe {
            qrypton_session_encrypt(auth_alice, b"m1".as_ptr(), 2, b"a1".as_ptr(), 2, &mut w1)
        },
        QRYPTON_OK
    );
    // Out-of-order w1 before w0 fails atomically.
    assert_eq!(
        unsafe { qrypton_session_decrypt(auth_bob, w1.data, w1.len, b"a1".as_ptr(), 2, &mut pt) },
        QRYPTON_ERR_AUTHENTICATION_FAILED
    );
    assert_empty_buffer(&pt);

    // Valid w0 succeeds, then replay of w0 fails, then w1 succeeds!
    assert_eq!(
        unsafe { qrypton_session_decrypt(auth_bob, w0.data, w0.len, b"a0".as_ptr(), 2, &mut pt) },
        QRYPTON_OK
    );
    assert_eq!(pt.is_secret, 1);
    assert_eq!(buf_as_slice(&pt), b"m0");
    unsafe { qrypton_buffer_free(&mut pt) };

    assert_eq!(
        unsafe { qrypton_session_decrypt(auth_bob, w0.data, w0.len, b"a0".as_ptr(), 2, &mut pt) },
        QRYPTON_ERR_AUTHENTICATION_FAILED
    );
    assert_eq!(
        unsafe { qrypton_session_decrypt(auth_bob, w1.data, w1.len, b"a1".as_ptr(), 2, &mut pt) },
        QRYPTON_OK
    );
    assert_eq!(buf_as_slice(&pt), b"m1");
    unsafe {
        qrypton_buffer_free(&mut pt);
        qrypton_buffer_free(&mut w0);
        qrypton_buffer_free(&mut w1);
    }

    // PQ KEM ratchet step with tampered frame -> epoch stays 0, valid frame advances to 1.
    let mut rat = poisoned_buffer();
    assert_eq!(
        unsafe {
            qrypton_session_ratchet_send(
                auth_alice,
                b"pcs-1".as_ptr(),
                5,
                b"k1".as_ptr(),
                2,
                rng,
                &mut rat,
            )
        },
        QRYPTON_OK
    );
    let mut bad_rat = buf_as_slice(&rat).to_vec();
    if let Some(last) = bad_rat.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        unsafe {
            qrypton_session_decrypt(
                auth_bob,
                bad_rat.as_ptr(),
                bad_rat.len(),
                b"k1".as_ptr(),
                2,
                &mut pt,
            )
        },
        QRYPTON_ERR_AUTHENTICATION_FAILED
    );
    let mut ep: u64 = 99;
    assert_eq!(
        unsafe { qrypton_session_epoch(auth_bob, &mut ep) },
        QRYPTON_OK
    );
    assert_eq!(ep, 0);

    assert_eq!(
        unsafe { qrypton_session_decrypt(auth_bob, rat.data, rat.len, b"k1".as_ptr(), 2, &mut pt) },
        QRYPTON_OK
    );
    assert_eq!(buf_as_slice(&pt), b"pcs-1");
    assert_eq!(
        unsafe { qrypton_session_epoch(auth_bob, &mut ep) },
        QRYPTON_OK
    );
    assert_eq!(ep, 1);

    unsafe {
        qrypton_buffer_free(&mut pt);
        qrypton_buffer_free(&mut rat);
        qrypton_session_free(auth_alice);
        qrypton_session_free(auth_bob);
        qrypton_sig_secret_free(eve_sig_sk);
        qrypton_sig_secret_free(bob_sig_sk);
        qrypton_sig_secret_free(alice_sig_sk);
        qrypton_kem_secret_free(bob_kem_sk);
        qrypton_rng_free(rng);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. FIPS 205 SLH-DSA-256f & 256s FFI Attacks
// ---------------------------------------------------------------------------

#[test]
fn ffi_slh_dsa_256f_and_256s_security_attacks() -> TestResult {
    let mut rng: *mut QryptonRngHandle = ptr::null_mut();
    assert_eq!(unsafe { qrypton_rng_new(&mut rng) }, QRYPTON_OK);

    let mut sk_f: *mut QryptonSlhDsa256fKeyHandle = ptr::null_mut();
    let mut vk_f = [0u8; SLH_VK_LEN];
    let mut sk_s: *mut QryptonSlhDsa256sKeyHandle = ptr::null_mut();
    let mut vk_s = [0u8; SLH_VK_LEN];
    assert_eq!(
        unsafe { qrypton_slh_dsa_256f_keypair_generate(rng, &mut sk_f, vk_f.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_slh_dsa_256s_keypair_generate(rng, &mut sk_s, vk_s.as_mut_ptr()) },
        QRYPTON_OK
    );

    // Export / restore + fingerprint checks.
    let mut raw_f = [0u8; SLH_SK_LEN];
    let mut vk_f2 = [0u8; SLH_VK_LEN];
    let mut sk_f2: *mut QryptonSlhDsa256fKeyHandle = ptr::null_mut();
    assert_eq!(
        unsafe { qrypton_slh_dsa_256f_secret_export_bytes(sk_f, raw_f.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256f_secret_from_bytes(raw_f.as_ptr(), &mut sk_f2, vk_f2.as_mut_ptr())
        },
        QRYPTON_OK
    );
    assert_eq!(vk_f, vk_f2);
    let mut fp_f = [0u8; 32];
    let mut fp_s = [0u8; 32];
    assert_eq!(
        unsafe { qrypton_slh_dsa_256f_verifying_key_fingerprint(vk_f.as_ptr(), fp_f.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_slh_dsa_256s_verifying_key_fingerprint(vk_s.as_ptr(), fp_s.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_ne!(fp_f, fp_s);

    // Context > 255 B -> QRYPTON_ERR_CONTEXT_TOO_LONG.
    let msg = b"ffi-root-manifest";
    let over_ctx = [0x33u8; 256];
    let mut sig_f = poisoned_buffer();
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256f_sign(
                sk_f,
                msg.as_ptr(),
                msg.len(),
                over_ctx.as_ptr(),
                over_ctx.len(),
                rng,
                &mut sig_f,
            )
        },
        QRYPTON_ERR_CONTEXT_TOO_LONG
    );
    assert_empty_buffer(&sig_f);

    // Valid sign on both 256f and 256s.
    let ctx = b"root-cert";
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256f_sign(
                sk_f2,
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                rng,
                &mut sig_f,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(sig_f.is_secret, 0);
    assert_eq!(sig_f.len, 49_856);
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256f_verify(
                vk_f.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                sig_f.data,
                sig_f.len,
            )
        },
        QRYPTON_OK
    );

    // Cross-parameter attack: 256f sig passed into 256s verify -> QRYPTON_ERR_INVALID_LENGTH.
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256s_verify(
                vk_s.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                sig_f.data,
                sig_f.len,
            )
        },
        QRYPTON_ERR_INVALID_LENGTH
    );

    // Wrong context and 1-bit flip -> QRYPTON_ERR_VERIFICATION_FAILED.
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256f_verify(
                vk_f.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                b"other".as_ptr(),
                5,
                sig_f.data,
                sig_f.len,
            )
        },
        QRYPTON_ERR_VERIFICATION_FAILED
    );
    let mut bad_sig = buf_as_slice(&sig_f).to_vec();
    if let Some(b) = bad_sig.get_mut(25_000) {
        *b ^= 0x01;
    }
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256f_verify(
                vk_f.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                bad_sig.as_ptr(),
                bad_sig.len(),
            )
        },
        QRYPTON_ERR_VERIFICATION_FAILED
    );

    let mut sig_s = poisoned_buffer();
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256s_sign(
                sk_s,
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                rng,
                &mut sig_s,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(sig_s.len, 29_792);
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256s_verify(
                vk_s.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                sig_s.data,
                sig_s.len,
            )
        },
        QRYPTON_OK
    );
    // Cross-parameter attack: 256s sig passed into 256f verify -> QRYPTON_ERR_INVALID_LENGTH.
    assert_eq!(
        unsafe {
            qrypton_slh_dsa_256f_verify(
                vk_f.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                sig_s.data,
                sig_s.len,
            )
        },
        QRYPTON_ERR_INVALID_LENGTH
    );

    unsafe {
        qrypton_buffer_free(&mut sig_f);
        qrypton_buffer_free(&mut sig_s);
        qrypton_slh_dsa_256f_secret_free(sk_f2);
        qrypton_slh_dsa_256f_secret_free(sk_f);
        qrypton_slh_dsa_256s_secret_free(sk_s);
        qrypton_rng_free(rng);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. HKDF-SHA3-512 FFI Cross-Check & Overflow Zeroization
// ---------------------------------------------------------------------------

#[test]
fn ffi_hkdf_sha3_512_cross_check_and_bounds() -> TestResult {
    let salt = b"ffi-salt";
    let ikm = b"ffi-input-keying-material";
    let info = b"ffi-info-label";

    let mut rust_out = [0u8; 128];
    kdf::hkdf_sha3_512(salt, ikm, info, &mut rust_out)?;

    let mut ffi_out = [0u8; 128];
    assert_eq!(
        unsafe {
            qrypton_hkdf_sha3_512(
                salt.as_ptr(),
                salt.len(),
                ikm.as_ptr(),
                ikm.len(),
                info.as_ptr(),
                info.len(),
                ffi_out.as_mut_ptr(),
                ffi_out.len(),
            )
        },
        QRYPTON_OK
    );
    assert_eq!(ffi_out, rust_out);

    // Exact max RFC 5869 length (16,320 B) succeeds; 16,321 B fails & wipes buffer.
    let mut max_buf = vec![0u8; 255 * 64];
    assert_eq!(
        unsafe {
            qrypton_hkdf_sha3_512(
                ptr::null(),
                0,
                ikm.as_ptr(),
                ikm.len(),
                ptr::null(),
                0,
                max_buf.as_mut_ptr(),
                max_buf.len(),
            )
        },
        QRYPTON_OK
    );
    let mut rust_max = vec![0u8; 255 * 64];
    kdf::hkdf_sha3_512(&[], ikm, &[], &mut rust_max)?;
    assert_eq!(max_buf, rust_max);

    let mut over_buf = vec![0xBBu8; 255 * 64 + 1];
    assert_eq!(
        unsafe {
            qrypton_hkdf_sha3_512(
                salt.as_ptr(),
                salt.len(),
                ikm.as_ptr(),
                ikm.len(),
                info.as_ptr(),
                info.len(),
                over_buf.as_mut_ptr(),
                over_buf.len(),
            )
        },
        QRYPTON_ERR_CRYPTO_FAILURE
    );
    assert!(over_buf.iter().all(|&b| b == 0));
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. Envelopes & In-Memory Streams: Cross-Suite, Tamper & Trailing-Byte Attacks
// ---------------------------------------------------------------------------

#[test]
fn ffi_envelopes_cross_suite_tamper_and_wrong_key_rejection() -> TestResult {
    let mut rng: *mut QryptonRngHandle = ptr::null_mut();
    let mut rec_sk: *mut QryptonKemSecretKeyHandle = ptr::null_mut();
    let mut wrong_sk: *mut QryptonKemSecretKeyHandle = ptr::null_mut();
    let mut snd_sk: *mut QryptonSigningKeyHandle = ptr::null_mut();
    let mut wrong_sig: *mut QryptonSigningKeyHandle = ptr::null_mut();
    let mut rec_pk = [0u8; PUBLIC_KEY_LEN];
    let mut wrong_pk = [0u8; PUBLIC_KEY_LEN];
    let mut snd_vk = [0u8; VERIFYING_KEY_LEN];
    let mut wrong_vk = [0u8; VERIFYING_KEY_LEN];

    assert_eq!(unsafe { qrypton_rng_new(&mut rng) }, QRYPTON_OK);
    assert_eq!(
        unsafe { qrypton_kem_keypair_generate(rng, &mut rec_sk, rec_pk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_kem_keypair_generate(rng, &mut wrong_sk, wrong_pk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, &mut snd_sk, snd_vk.as_mut_ptr()) },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe { qrypton_sig_keypair_generate(rng, &mut wrong_sig, wrong_vk.as_mut_ptr()) },
        QRYPTON_OK
    );

    let msg = b"envelope-boundary-secret";
    let aad = b"aad-v1";
    let mut anon = poisoned_buffer();
    let mut auth = poisoned_buffer();
    let mut st_anon = poisoned_buffer();
    let mut st_auth = poisoned_buffer();

    assert_eq!(
        unsafe {
            qrypton_seal(
                rec_pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                rng,
                &mut anon,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe {
            qrypton_seal_authenticated(
                snd_sk,
                rec_pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                rng,
                &mut auth,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe {
            qrypton_seal_stream(
                rec_pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut st_anon,
            )
        },
        QRYPTON_OK
    );
    assert_eq!(
        unsafe {
            qrypton_seal_stream_authenticated(
                snd_sk,
                rec_pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
                MIN_CHUNK_SIZE,
                rng,
                &mut st_auth,
            )
        },
        QRYPTON_OK
    );

    // Cross-suite mismatches across all 4 FFI openers.
    let mut pt = poisoned_buffer();
    assert_eq!(
        unsafe {
            qrypton_open(
                rec_sk,
                auth.data,
                auth.len,
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_ERR_UNSUPPORTED_SUITE
    );
    assert_eq!(
        unsafe {
            qrypton_open_authenticated(
                snd_vk.as_ptr(),
                rec_sk,
                anon.data,
                anon.len,
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_ERR_UNSUPPORTED_SUITE
    );
    assert_eq!(
        unsafe {
            qrypton_open_stream(
                rec_sk,
                st_auth.data,
                st_auth.len,
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_ERR_UNSUPPORTED_SUITE
    );
    assert_eq!(
        unsafe {
            qrypton_open_stream_authenticated(
                snd_vk.as_ptr(),
                rec_sk,
                st_anon.data,
                st_anon.len,
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_ERR_UNSUPPORTED_SUITE
    );

    // Wrong keys & wrong AAD.
    assert_eq!(
        unsafe {
            qrypton_open(
                wrong_sk,
                anon.data,
                anon.len,
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_ERR_AUTHENTICATION_FAILED
    );
    assert_eq!(
        unsafe { qrypton_open(rec_sk, anon.data, anon.len, b"bad".as_ptr(), 3, &mut pt) },
        QRYPTON_ERR_AUTHENTICATION_FAILED
    );
    assert_eq!(
        unsafe {
            qrypton_open_authenticated(
                wrong_vk.as_ptr(),
                rec_sk,
                auth.data,
                auth.len,
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_ERR_VERIFICATION_FAILED
    );
    assert_eq!(
        unsafe {
            qrypton_open_authenticated(
                snd_vk.as_ptr(),
                wrong_sk,
                auth.data,
                auth.len,
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_ERR_VERIFICATION_FAILED
    );

    // Trailing byte appended to anonymous envelope & authenticated stream.
    let mut anon_trail = buf_as_slice(&anon).to_vec();
    anon_trail.push(0x00);
    assert_eq!(
        unsafe {
            qrypton_open(
                rec_sk,
                anon_trail.as_ptr(),
                anon_trail.len(),
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_ERR_INVALID_LENGTH
    );
    let mut st_auth_trail = buf_as_slice(&st_auth).to_vec();
    st_auth_trail.push(0x00);
    assert_eq!(
        unsafe {
            qrypton_open_stream_authenticated(
                snd_vk.as_ptr(),
                rec_sk,
                st_auth_trail.as_ptr(),
                st_auth_trail.len(),
                aad.as_ptr(),
                aad.len(),
                &mut pt,
            )
        },
        QRYPTON_ERR_INVALID_LENGTH
    );

    unsafe {
        qrypton_buffer_free(&mut anon);
        qrypton_buffer_free(&mut auth);
        qrypton_buffer_free(&mut st_anon);
        qrypton_buffer_free(&mut st_auth);
        qrypton_sig_secret_free(wrong_sig);
        qrypton_sig_secret_free(snd_sk);
        qrypton_kem_secret_free(wrong_sk);
        qrypton_kem_secret_free(rec_sk);
        qrypton_rng_free(rng);
    }
    Ok(())
}
