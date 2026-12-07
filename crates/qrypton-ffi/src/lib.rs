//! Hardened C11 ABI bindings for **Qrypton**.
//!
//! All `unsafe` FFI pointer conversions are strictly isolated inside this crate so the
//! core `qrypton` library remains `#![forbid(unsafe_code)]`. Every `extern "C"` entry
//! point runs inside [`std::panic::catch_unwind`], validates pointers and lengths strictly,
//! keeps secret material inside Rust-owned opaque handles with [`zeroize::ZeroizeOnDrop`],
//! and wipes returned plaintext buffers deterministically on [`qrypton_buffer_free`].

use core::ffi::{CStr, c_char};
use core::mem::ManuallyDrop;
use core::ptr;
use qrypton::aead;
use qrypton::kdf;
use qrypton::kem::{self, KEM_CIPHERTEXT_LEN, PUBLIC_KEY_LEN, SECRET_SEED_LEN};
use qrypton::ratchet::{
    AUTH_HANDSHAKE_INIT_LEN, AUTH_HANDSHAKE_RESPONSE_LEN, AuthenticatedHandshakeInit,
    AuthenticatedHandshakeResponse, HANDSHAKE_INIT_LEN, HANDSHAKE_RESPONSE_LEN, HandshakeInit,
    HandshakeResponse, PendingAuthenticatedSession, PendingSession, QryptonSession,
};
use qrypton::sig::root::{
    SlhDsa256fSignature, SlhDsa256fSigningKey, SlhDsa256fVerifyingKey, SlhDsa256sSignature,
    SlhDsa256sSigningKey, SlhDsa256sVerifyingKey,
};
use qrypton::sig::{self, SIGNATURE_LEN, SIGNING_SEED_LEN, VERIFYING_KEY_LEN};
use qrypton::types::{KEY_LEN, QryptonAeadKey};
use qrypton::{
    QryptonError, QryptonKemCiphertext, QryptonPlaintext, QryptonPublicKey, QryptonRng,
    QryptonSecretKey, QryptonSignature, QryptonSigningKey, QryptonVerifyingKey, harden_process,
    open, open_authenticated, open_stream, open_stream_authenticated, seal, seal_authenticated,
    seal_stream, seal_stream_authenticated,
};
use std::collections::hash_map::RandomState;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Cursor, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Streaming file I/O buffer size (64 KiB, deterministically zeroized on drop).
const STREAM_IO_BUF_LEN: usize = 64 * 1024;

/// Monotonic counter for race-free unique sibling temp file creation.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

const SLH_DSA_256F_VK_LEN: usize = 64;
const SLH_DSA_256F_SK_LEN: usize = 128;
const SLH_DSA_256S_VK_LEN: usize = 64;
const SLH_DSA_256S_SK_LEN: usize = 128;

/// C ABI status code (`0` = success).
pub type QryptonStatus = i32;

/// Operation succeeded.
pub const QRYPTON_OK: QryptonStatus = 0;
/// Input length invalid or trailing bytes present.
pub const QRYPTON_ERR_INVALID_LENGTH: QryptonStatus = 1;
/// Non-canonical encoding or bad magic bytes.
pub const QRYPTON_ERR_INVALID_ENCODING: QryptonStatus = 2;
/// Unsupported protocol version.
pub const QRYPTON_ERR_UNSUPPORTED_VERSION: QryptonStatus = 3;
/// Unsupported cipher suite identifier.
pub const QRYPTON_ERR_UNSUPPORTED_SUITE: QryptonStatus = 4;
/// Authentication, key-commitment, or transcript verification failed.
pub const QRYPTON_ERR_AUTHENTICATION_FAILED: QryptonStatus = 5;
/// Hybrid signature verification failed.
pub const QRYPTON_ERR_VERIFICATION_FAILED: QryptonStatus = 6;
/// Degenerate key-agreement input.
pub const QRYPTON_ERR_INVALID_KEY_AGREEMENT: QryptonStatus = 7;
/// Entropy source unavailable or failed SP 800-90B health tests.
pub const QRYPTON_ERR_ENTROPY_FAILURE: QryptonStatus = 8;
/// Context string exceeds 255 bytes.
pub const QRYPTON_ERR_CONTEXT_TOO_LONG: QryptonStatus = 9;
/// Hard protocol limit exceeded.
pub const QRYPTON_ERR_LIMIT_EXCEEDED: QryptonStatus = 10;
/// Invalid API state transition.
pub const QRYPTON_ERR_INVALID_STATE: QryptonStatus = 11;
/// Underlying cryptographic primitive error.
pub const QRYPTON_ERR_CRYPTO_FAILURE: QryptonStatus = 12;
/// Process or memory hardening unavailable.
pub const QRYPTON_ERR_HARDENING_UNAVAILABLE: QryptonStatus = 13;
/// I/O error.
pub const QRYPTON_ERR_IO: QryptonStatus = 14;
/// A required pointer argument was NULL.
pub const QRYPTON_ERR_NULL_POINTER: QryptonStatus = 15;
/// Unexpected internal panic caught at FFI boundary.
pub const QRYPTON_ERR_INTERNAL: QryptonStatus = 99;

/// Opaque handle to a Rust-owned [`QryptonRng`].
pub struct QryptonRngHandle(QryptonRng);
/// Opaque handle to a Rust-owned [`QryptonSecretKey`].
pub struct QryptonKemSecretKeyHandle(QryptonSecretKey);
/// Opaque handle to a Rust-owned [`QryptonSigningKey`].
pub struct QryptonSigningKeyHandle(QryptonSigningKey);
/// Opaque handle to a Rust-owned FIPS 205 [`SlhDsa256fSigningKey`].
pub struct QryptonSlhDsa256fKeyHandle(SlhDsa256fSigningKey);
/// Opaque handle to a Rust-owned FIPS 205 [`SlhDsa256sSigningKey`].
pub struct QryptonSlhDsa256sKeyHandle(SlhDsa256sSigningKey);
/// Opaque handle to a Rust-owned [`QryptonAeadKey`].
pub struct QryptonAeadKeyHandle(QryptonAeadKey);
/// Opaque handle to a Rust-owned [`PendingSession`].
pub struct QryptonPendingSessionHandle(PendingSession);
/// Opaque handle to a Rust-owned [`PendingAuthenticatedSession`].
pub struct QryptonPendingAuthSessionHandle(PendingAuthenticatedSession);
/// Opaque handle to a Rust-owned [`QryptonSession`].
pub struct QryptonSessionHandle(QryptonSession);

/// Rust-allocated byte buffer returned across FFI.
/// Must always be freed with [`qrypton_buffer_free`].
#[repr(C)]
pub struct QryptonBuffer {
    /// Pointer to buffer data (may be NULL if `len == 0 && cap == 0`).
    pub data: *mut u8,
    /// Number of valid initialized bytes.
    pub len: usize,
    /// Allocated capacity in bytes.
    pub cap: usize,
    /// Non-zero when the buffer contains secret material (zeroized before free).
    pub is_secret: u8,
}

impl QryptonBuffer {
    const fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
            cap: 0,
            is_secret: 0,
        }
    }

    fn from_vec(mut vec: Vec<u8>, is_secret: bool) -> Self {
        // Never shrink secret buffers: `Vec::shrink_to_fit` can reallocate and free the old
        // backing allocation without zeroizing residual plaintext bytes.
        if !is_secret {
            vec.shrink_to_fit();
        }
        let mut md = ManuallyDrop::new(vec);
        let data = if md.capacity() == 0 {
            ptr::null_mut()
        } else {
            md.as_mut_ptr()
        };
        Self {
            data,
            len: md.len(),
            cap: md.capacity(),
            is_secret: u8::from(is_secret),
        }
    }
}

fn map_err(err: QryptonError) -> QryptonStatus {
    match err {
        QryptonError::InvalidLength => QRYPTON_ERR_INVALID_LENGTH,
        QryptonError::InvalidEncoding => QRYPTON_ERR_INVALID_ENCODING,
        QryptonError::UnsupportedVersion => QRYPTON_ERR_UNSUPPORTED_VERSION,
        QryptonError::UnsupportedSuite => QRYPTON_ERR_UNSUPPORTED_SUITE,
        QryptonError::AuthenticationFailed => QRYPTON_ERR_AUTHENTICATION_FAILED,
        QryptonError::VerificationFailed => QRYPTON_ERR_VERIFICATION_FAILED,
        QryptonError::InvalidKeyAgreement => QRYPTON_ERR_INVALID_KEY_AGREEMENT,
        QryptonError::EntropyFailure => QRYPTON_ERR_ENTROPY_FAILURE,
        QryptonError::ContextTooLong => QRYPTON_ERR_CONTEXT_TOO_LONG,
        QryptonError::LimitExceeded => QRYPTON_ERR_LIMIT_EXCEEDED,
        QryptonError::InvalidState => QRYPTON_ERR_INVALID_STATE,
        QryptonError::CryptoFailure => QRYPTON_ERR_CRYPTO_FAILURE,
        QryptonError::HardeningUnavailable => QRYPTON_ERR_HARDENING_UNAVAILABLE,
        QryptonError::Io => QRYPTON_ERR_IO,
        _ => QRYPTON_ERR_INTERNAL,
    }
}

fn ffi_guard<F>(f: F) -> QryptonStatus
where
    F: FnOnce() -> Result<(), QryptonStatus>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => QRYPTON_OK,
        Ok(Err(code)) => code,
        Err(_) => QRYPTON_ERR_INTERNAL,
    }
}

unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], QryptonStatus> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(QRYPTON_ERR_NULL_POINTER);
    }
    if len > isize::MAX as usize {
        return Err(QRYPTON_ERR_INVALID_LENGTH);
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` initialized bytes for `'a`.
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

unsafe fn mut_slice_from_raw<'a>(ptr: *mut u8, len: usize) -> Result<&'a mut [u8], QryptonStatus> {
    if len == 0 {
        return Ok(&mut []);
    }
    if ptr.is_null() {
        return Err(QRYPTON_ERR_NULL_POINTER);
    }
    if len > isize::MAX as usize {
        return Err(QRYPTON_ERR_INVALID_LENGTH);
    }
    // SAFETY: Caller guarantees `ptr` is valid and uniquely writable for `len` bytes.
    Ok(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
}

unsafe fn ref_from_raw<'a, T>(ptr: *const T) -> Result<&'a T, QryptonStatus> {
    // SAFETY: Caller guarantees `ptr` is either NULL or points to a valid `T`.
    unsafe { ptr.as_ref() }.ok_or(QRYPTON_ERR_NULL_POINTER)
}

unsafe fn mut_from_raw<'a, T>(ptr: *mut T) -> Result<&'a mut T, QryptonStatus> {
    // SAFETY: Caller guarantees `ptr` is either NULL or uniquely points to a valid `T`.
    unsafe { ptr.as_mut() }.ok_or(QRYPTON_ERR_NULL_POINTER)
}

unsafe fn write_fixed<const N: usize>(dst: *mut u8, src: &[u8; N]) -> Result<(), QryptonStatus> {
    if dst.is_null() {
        return Err(QRYPTON_ERR_NULL_POINTER);
    }
    // SAFETY: Caller guarantees `dst` has at least `N` writable bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(dst, N) };
    out.copy_from_slice(src);
    Ok(())
}

/// Null-check and deterministically wipe a fixed-size caller secret output buffer upfront so
/// stale secret material never persists if a subsequent validation or crypto step fails.
unsafe fn zero_out_fixed<const N: usize>(dst: *mut u8) -> Result<(), QryptonStatus> {
    if dst.is_null() {
        return Err(QRYPTON_ERR_NULL_POINTER);
    }
    // SAFETY: Caller guarantees `dst` has at least `N` writable bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(dst, N) };
    out.zeroize();
    Ok(())
}

/// Null-check and reset a caller-provided [`QryptonBuffer`] slot to empty upfront so
/// calling [`qrypton_buffer_free`] in a C cleanup block is always safe even on early error.
unsafe fn init_out_buffer(dst: *mut QryptonBuffer) -> Result<(), QryptonStatus> {
    let slot = unsafe { mut_from_raw(dst)? };
    *slot = QryptonBuffer::empty();
    Ok(())
}

/// Null-check and reset a caller-provided opaque handle out-pointer to NULL upfront so
/// calling `qrypton_*_free` in a C cleanup block is always safe even on early error.
unsafe fn init_out_handle<T>(dst: *mut *mut T) -> Result<(), QryptonStatus> {
    let slot = unsafe { mut_from_raw(dst)? };
    *slot = ptr::null_mut();
    Ok(())
}

unsafe fn write_buffer(dst: *mut QryptonBuffer, buf: QryptonBuffer) -> Result<(), QryptonStatus> {
    let slot = unsafe { mut_from_raw(dst)? };
    *slot = buf;
    Ok(())
}

unsafe fn write_secret_plaintext(
    dst: *mut QryptonBuffer,
    pt: QryptonPlaintext,
) -> Result<(), QryptonStatus> {
    if dst.is_null() {
        return Err(QRYPTON_ERR_NULL_POINTER);
    }
    let mut zvec: Zeroizing<Vec<u8>> = pt.into_zeroizing_vec();
    let owned = core::mem::take(&mut *zvec);
    unsafe { write_buffer(dst, QryptonBuffer::from_vec(owned, true)) }
}

unsafe fn write_out_handle<T>(dst: *mut *mut T, val: T) -> Result<(), QryptonStatus> {
    let slot = unsafe { mut_from_raw(dst)? };
    *slot = Box::into_raw(Box::new(val));
    Ok(())
}

/// Write `value` through an optional `u64` out-parameter; a NULL `dst` is a no-op.
///
/// The file APIs call this with `0` before validating anything else so a caller never
/// reads a stale byte count after an early failure.
unsafe fn write_optional_u64(dst: *mut u64, value: u64) {
    // SAFETY: Caller guarantees `dst` is either NULL or uniquely points to a writable `u64`.
    if let Some(slot) = unsafe { dst.as_mut() } {
        *slot = value;
    }
}

/// Zeroize (via the handle's `Drop`) and free an opaque handle created by
/// [`write_out_handle`]. A NULL `handle` is a no-op, and a panicking destructor is
/// contained so it can never unwind across the C ABI.
unsafe fn free_handle<T>(handle: *mut T) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            // SAFETY: Caller guarantees a non-NULL `handle` came from `Box::into_raw`
            // and has not been freed or consumed already.
            drop(unsafe { Box::from_raw(handle) });
        }
    }));
}

unsafe fn cstr_to_path(ptr: *const c_char) -> Result<PathBuf, QryptonStatus> {
    if ptr.is_null() {
        return Err(QRYPTON_ERR_NULL_POINTER);
    }
    // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated C string.
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| QRYPTON_ERR_INVALID_ENCODING)?;
    if s.is_empty() {
        return Err(QRYPTON_ERR_INVALID_LENGTH);
    }
    Ok(PathBuf::from(s))
}

/// Buffered reader backed by a [`Zeroizing`] heap buffer so plaintext input chunks are
/// deterministically wiped on drop (including across error returns and panic unwinds).
struct ZeroizingBufReader<R: Read> {
    inner: R,
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    filled: usize,
}

impl<R: Read> ZeroizingBufReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: Zeroizing::new(vec![0u8; STREAM_IO_BUF_LEN]),
            pos: 0,
            filled: 0,
        }
    }
}

impl<R: Read> Read for ZeroizingBufReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.pos < self.filled {
            let avail = self.filled.saturating_sub(self.pos);
            let n = dst.len().min(avail);
            let end = self.pos.saturating_add(n);
            if let (Some(src_slice), Some(dst_slice)) =
                (self.buf.get(self.pos..end), dst.get_mut(..n))
            {
                dst_slice.copy_from_slice(src_slice);
                self.pos = end;
                return Ok(n);
            }
            return Err(io::Error::other("buffer bounds error"));
        }
        if dst.len() >= self.buf.len() {
            return self.inner.read(dst);
        }
        let n = self.inner.read(self.buf.as_mut_slice())?;
        self.pos = 0;
        self.filled = n;
        let to_copy = dst.len().min(n);
        if let (Some(src_slice), Some(dst_slice)) =
            (self.buf.get(..to_copy), dst.get_mut(..to_copy))
        {
            dst_slice.copy_from_slice(src_slice);
            self.pos = to_copy;
            Ok(to_copy)
        } else {
            Err(io::Error::other("buffer bounds error"))
        }
    }
}

/// Buffered writer backed by a [`Zeroizing`] heap buffer so decrypted plaintext chunks are
/// deterministically wiped on drop without flushing unauthenticated data on error.
struct ZeroizingBufWriter<W: Write> {
    inner: W,
    buf: Zeroizing<Vec<u8>>,
    filled: usize,
}

impl<W: Write> ZeroizingBufWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Zeroizing::new(vec![0u8; STREAM_IO_BUF_LEN]),
            filled: 0,
        }
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if self.filled == 0 {
            return Ok(());
        }
        let n = self.filled;
        self.filled = 0;
        let slice = self
            .buf
            .get(..n)
            .ok_or_else(|| io::Error::other("buffer bounds error"))?;
        self.inner.write_all(slice)
    }
}

impl<W: Write> Write for ZeroizingBufWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let free = self.buf.len().saturating_sub(self.filled);
        if data.len() > free {
            self.flush_buf()?;
        }
        if data.len() >= self.buf.len() {
            self.inner.write_all(data)?;
            return Ok(data.len());
        }
        let end = self.filled.saturating_add(data.len());
        let dst = self
            .buf
            .get_mut(self.filled..end)
            .ok_or_else(|| io::Error::other("buffer bounds error"))?;
        dst.copy_from_slice(data);
        self.filled = end;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf()?;
        self.inner.flush()
    }
}

/// RAII cleanup guard ensuring sibling temporary files are deleted on any error or panic.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Create an exclusive (`O_CREAT | O_EXCL`), owner-only (`0600` on Unix) sibling temp file
/// in `out_path`'s parent directory with an OS-CSPRNG-keyed unpredictable suffix so neither
/// unauthenticated plaintext leaks nor `/tmp` filename pre-squatting can occur.
fn create_secure_sibling_temp(out_path: &Path) -> Result<(PathBuf, File), QryptonStatus> {
    let parent = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let pid = std::process::id();
    for _ in 0..64u32 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u32(pid);
        hasher.write_u64(seq);
        hasher.write_u128(nanos);
        let rand_tag = hasher.finish();
        let candidate = parent.join(format!(".qrypton-tmp-{pid:x}-{seq:x}-{rand_tag:016x}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(QRYPTON_ERR_IO),
        }
    }
    Err(QRYPTON_ERR_IO)
}

/// Run a streaming file operation in O(chunk_size) RAM with hardened filesystem semantics:
/// * Rejects in-place same-path, symlink, hardlink (same-inode), and directory outputs.
/// * Uses zeroizing 64 KiB read/write buffers so plaintext chunks never linger on the heap.
/// * Writes exclusively into a `0600` (`O_CREAT | O_EXCL`) sibling temp file and atomically
///   renames it onto `output_path` **only** after full cryptographic authentication succeeds.
/// * On any error, deletes only the temp file so pre-existing `output_path` is never corrupted.
unsafe fn run_file_stream<F>(
    input_path: *const c_char,
    output_path: *const c_char,
    out_bytes_processed: *mut u64,
    op: F,
) -> Result<(), QryptonStatus>
where
    F: FnOnce(&mut ZeroizingBufReader<File>, &mut ZeroizingBufWriter<File>) -> qrypton::Result<u64>,
{
    unsafe { write_optional_u64(out_bytes_processed, 0) };

    let in_path = unsafe { cstr_to_path(input_path)? };
    let out_path = unsafe { cstr_to_path(output_path)? };
    if in_path == out_path {
        return Err(QRYPTON_ERR_INVALID_STATE);
    }

    // Refuse symlink or directory outputs before opening anything.
    let existing_out_meta = match std::fs::symlink_metadata(&out_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(QRYPTON_ERR_INVALID_STATE);
            }
            if meta.is_dir() {
                return Err(QRYPTON_ERR_IO);
            }
            Some(meta)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err(QRYPTON_ERR_IO),
    };

    let in_file = File::open(&in_path).map_err(|_| QRYPTON_ERR_IO)?;
    let in_meta = in_file.metadata().map_err(|_| QRYPTON_ERR_IO)?;
    if in_meta.is_dir() {
        return Err(QRYPTON_ERR_IO);
    }

    // Reject hardlink / alias same-inode overwrite on Unix.
    #[cfg(unix)]
    if let Some(ref out_meta) = existing_out_meta
        && in_meta.dev() == out_meta.dev()
        && in_meta.ino() == out_meta.ino()
    {
        return Err(QRYPTON_ERR_INVALID_STATE);
    }
    #[cfg(not(unix))]
    let _ = existing_out_meta;

    if let (Ok(ci), Ok(co)) = (
        std::fs::canonicalize(&in_path),
        std::fs::canonicalize(&out_path),
    ) && ci == co
    {
        return Err(QRYPTON_ERR_INVALID_STATE);
    }

    let (tmp_path, tmp_file) = create_secure_sibling_temp(&out_path)?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    let bytes = {
        let mut reader = ZeroizingBufReader::new(in_file);
        let mut writer = ZeroizingBufWriter::new(tmp_file);
        let n = op(&mut reader, &mut writer).map_err(map_err)?;
        writer.flush().map_err(|_| QRYPTON_ERR_IO)?;
        n
    };

    // Re-check symlink status immediately before atomic publish to narrow TOCTOU windows.
    if let Ok(meta) = std::fs::symlink_metadata(&out_path)
        && meta.file_type().is_symlink()
    {
        return Err(QRYPTON_ERR_INVALID_STATE);
    }

    std::fs::rename(&tmp_path, &out_path).map_err(|_| QRYPTON_ERR_IO)?;
    guard.disarm();

    unsafe { write_optional_u64(out_bytes_processed, bytes) };
    Ok(())
}

// ---------------------------------------------------------------------------
// Runtime, Hardening & Buffer Lifecycle
// ---------------------------------------------------------------------------

/// Return NUL-terminated static semantic version string.
#[unsafe(no_mangle)]
pub extern "C" fn qrypton_version() -> *const c_char {
    // Derived from `Cargo.toml` so a release bump cannot leave the ABI reporting a stale version.
    concat!(env!("CARGO_PKG_VERSION"), "\0")
        .as_ptr()
        .cast::<c_char>()
}

/// Return NUL-terminated static, log-safe message for a status code.
#[unsafe(no_mangle)]
pub extern "C" fn qrypton_status_message(status: QryptonStatus) -> *const c_char {
    let msg = match status {
        QRYPTON_OK => c"qrypton: ok",
        QRYPTON_ERR_INVALID_LENGTH => c"qrypton: invalid length",
        QRYPTON_ERR_INVALID_ENCODING => c"qrypton: invalid encoding",
        QRYPTON_ERR_UNSUPPORTED_VERSION => c"qrypton: unsupported protocol version",
        QRYPTON_ERR_UNSUPPORTED_SUITE => c"qrypton: unsupported cipher suite",
        QRYPTON_ERR_AUTHENTICATION_FAILED => c"qrypton: authentication failed",
        QRYPTON_ERR_VERIFICATION_FAILED => c"qrypton: signature verification failed",
        QRYPTON_ERR_INVALID_KEY_AGREEMENT => c"qrypton: invalid key agreement input",
        QRYPTON_ERR_ENTROPY_FAILURE => c"qrypton: entropy source failure",
        QRYPTON_ERR_CONTEXT_TOO_LONG => c"qrypton: context string too long",
        QRYPTON_ERR_LIMIT_EXCEEDED => c"qrypton: protocol limit exceeded",
        QRYPTON_ERR_INVALID_STATE => c"qrypton: invalid state",
        QRYPTON_ERR_CRYPTO_FAILURE => c"qrypton: cryptographic primitive failure",
        QRYPTON_ERR_HARDENING_UNAVAILABLE => c"qrypton: hardening unavailable",
        QRYPTON_ERR_IO => c"qrypton: i/o failure",
        QRYPTON_ERR_NULL_POINTER => c"qrypton: null pointer argument",
        _ => c"qrypton: internal error",
    };
    msg.as_ptr()
}

/// Apply process-level anti-dump hardening (`RLIMIT_CORE = 0`).
#[unsafe(no_mangle)]
pub extern "C" fn qrypton_harden_process() -> QryptonStatus {
    ffi_guard(|| {
        let _ = harden_process().map_err(map_err)?;
        Ok(())
    })
}

/// Deterministically zeroize `len` bytes at `ptr` using volatile writes.
///
/// # Safety
/// If `len > 0`, `ptr` must point to at least `len` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_secure_zero(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(slice) = unsafe { mut_slice_from_raw(ptr, len) } {
            slice.zeroize();
        }
    }));
}

/// Zeroize (when `is_secret != 0`) and free a [`QryptonBuffer`]. Safe on NULL/empty.
///
/// # Safety
/// `buf` must be NULL or point to a valid [`QryptonBuffer`] previously populated by Qrypton.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_buffer_free(buf: *mut QryptonBuffer) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(slot) = unsafe { mut_from_raw(buf) } {
            if !slot.data.is_null()
                && slot.cap > 0
                && slot.len <= slot.cap
                && slot.cap <= isize::MAX as usize
            {
                // SAFETY: `data`, `len`, `cap` originated from `QryptonBuffer::from_vec`.
                let mut vec = unsafe { Vec::from_raw_parts(slot.data, slot.len, slot.cap) };
                if slot.is_secret != 0 {
                    vec.zeroize();
                    for spare in vec.spare_capacity_mut() {
                        // SAFETY: Volatile zero write initializes and clears each spare byte.
                        unsafe { ptr::write_volatile(spare.as_mut_ptr(), 0u8) };
                    }
                    core::sync::atomic::compiler_fence(Ordering::SeqCst);
                }
                drop(vec);
            }
            *slot = QryptonBuffer::empty();
        }
    }));
}

// ---------------------------------------------------------------------------
// CSPRNG
// ---------------------------------------------------------------------------

/// Create a new SP 800-90B health-tested CSPRNG handle.
///
/// # Safety
/// `out_rng` must be a valid non-NULL pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_rng_new(out_rng: *mut *mut QryptonRngHandle) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_rng)? };
        let rng = QryptonRng::new().map_err(map_err)?;
        unsafe { write_out_handle(out_rng, QryptonRngHandle(rng)) }
    })
}

/// Fill `out_buf` with `len` cryptographically secure random bytes.
///
/// # Safety
/// `rng` must be a valid handle; `out_buf` must be writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_rng_fill(
    rng: *mut QryptonRngHandle,
    out_buf: *mut u8,
    len: usize,
) -> QryptonStatus {
    ffi_guard(|| {
        let handle = unsafe { mut_from_raw(rng)? };
        let dst = unsafe { mut_slice_from_raw(out_buf, len)? };
        handle.0.fill(dst).map_err(map_err)
    })
}

/// Free a CSPRNG handle, zeroizing internal health-tester state.
///
/// # Safety
/// `rng` must be NULL or a handle previously returned by [`qrypton_rng_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_rng_free(rng: *mut QryptonRngHandle) {
    // SAFETY: Forwarded caller contract (NULL or a live handle from this library).
    unsafe { free_handle(rng) };
}

// ---------------------------------------------------------------------------
// Hybrid KEM: X25519 + ML-KEM-1024
// ---------------------------------------------------------------------------

/// Generate a fresh X25519 + ML-KEM-1024 keypair.
///
/// # Safety
/// `rng`, `out_sk`, and `out_pk` (1600 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_kem_keypair_generate(
    rng: *mut QryptonRngHandle,
    out_sk: *mut *mut QryptonKemSecretKeyHandle,
    out_pk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_sk)? };
        if out_pk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let rng_h = unsafe { mut_from_raw(rng)? };
        let (sk, pk) = kem::generate_keypair(&mut rng_h.0).map_err(map_err)?;
        let pk_bytes = pk.to_bytes();
        unsafe { write_fixed::<PUBLIC_KEY_LEN>(out_pk, &pk_bytes)? };
        unsafe { write_out_handle(out_sk, QryptonKemSecretKeyHandle(sk)) }
    })
}

/// Restore a hybrid KEM keypair deterministically from a 96-byte secret seed.
///
/// # Safety
/// `seed` (96 bytes), `out_sk`, and `out_pk` (1600 bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_kem_secret_from_seed(
    seed: *const u8,
    out_sk: *mut *mut QryptonKemSecretKeyHandle,
    out_pk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_sk)? };
        if out_pk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let seed_slice = unsafe { slice_from_raw(seed, SECRET_SEED_LEN)? };
        let seed_arr: &[u8; SECRET_SEED_LEN] = seed_slice
            .try_into()
            .map_err(|_| QRYPTON_ERR_INVALID_LENGTH)?;
        let sk = QryptonSecretKey::from_seed(seed_arr).map_err(map_err)?;
        let pk_bytes = sk.public_key().to_bytes();
        unsafe { write_fixed::<PUBLIC_KEY_LEN>(out_pk, &pk_bytes)? };
        unsafe { write_out_handle(out_sk, QryptonKemSecretKeyHandle(sk)) }
    })
}

/// Export the 96-byte secret seed (for encrypted KMS/HSM storage only).
///
/// # Safety
/// `sk` and `out_seed` (96 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_kem_secret_export_seed(
    sk: *const QryptonKemSecretKeyHandle,
    out_seed: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { zero_out_fixed::<SECRET_SEED_LEN>(out_seed)? };
        let sk_h = unsafe { ref_from_raw(sk)? };
        let seed = sk_h.0.export_seed().map_err(map_err)?;
        unsafe { write_fixed::<SECRET_SEED_LEN>(out_seed, &seed) }
    })
}

/// Export the 1600-byte canonical hybrid public key from a secret key handle.
///
/// # Safety
/// `sk` and `out_pk` (1600 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_kem_public_key_export(
    sk: *const QryptonKemSecretKeyHandle,
    out_pk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        if out_pk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let sk_h = unsafe { ref_from_raw(sk)? };
        let pk_bytes = sk_h.0.public_key().to_bytes();
        unsafe { write_fixed::<PUBLIC_KEY_LEN>(out_pk, &pk_bytes) }
    })
}

/// Compute the 32-byte domain-separated SHA3-256 fingerprint of a canonical KEM public key.
///
/// # Safety
/// `pk` (1600 readable bytes) and `out_fp` (32 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_kem_public_key_fingerprint(
    pk: *const u8,
    out_fp: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        if out_fp.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let pk_slice = unsafe { slice_from_raw(pk, PUBLIC_KEY_LEN)? };
        let parsed = QryptonPublicKey::from_bytes(pk_slice).map_err(map_err)?;
        let fp = parsed.fingerprint();
        unsafe { write_fixed::<32>(out_fp, &fp) }
    })
}

/// Encapsulate a fresh 256-bit hybrid shared secret for `recipient_pk`.
///
/// # Safety
/// All pointers must be valid and sized per `qrypton.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_kem_encapsulate(
    recipient_pk: *const u8,
    rng: *mut QryptonRngHandle,
    out_ct: *mut u8,
    out_shared_secret: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { zero_out_fixed::<KEY_LEN>(out_shared_secret)? };
        if out_ct.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let pk_slice = unsafe { slice_from_raw(recipient_pk, PUBLIC_KEY_LEN)? };
        let pk = QryptonPublicKey::from_bytes(pk_slice).map_err(map_err)?;
        let rng_h = unsafe { mut_from_raw(rng)? };

        let (ct, ss) = kem::encapsulate(&pk, &mut rng_h.0).map_err(map_err)?;
        let ct_bytes = ct.to_bytes();
        let ct_dst = unsafe { mut_slice_from_raw(out_ct, KEM_CIPHERTEXT_LEN)? };
        ct_dst.copy_from_slice(&ct_bytes);
        unsafe { write_fixed::<KEY_LEN>(out_shared_secret, ss.as_bytes()) }
    })
}

/// Decapsulate a hybrid KEM ciphertext with FIPS 203 implicit rejection.
///
/// # Safety
/// All pointers must be valid and sized per `qrypton.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_kem_decapsulate(
    sk: *const QryptonKemSecretKeyHandle,
    ct: *const u8,
    out_shared_secret: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { zero_out_fixed::<KEY_LEN>(out_shared_secret)? };
        let sk_h = unsafe { ref_from_raw(sk)? };
        let ct_slice = unsafe { slice_from_raw(ct, KEM_CIPHERTEXT_LEN)? };
        let parsed_ct = QryptonKemCiphertext::from_bytes(ct_slice).map_err(map_err)?;
        let ss = kem::decapsulate(&sk_h.0, &parsed_ct).map_err(map_err)?;
        unsafe { write_fixed::<KEY_LEN>(out_shared_secret, ss.as_bytes()) }
    })
}

/// Zeroize and free a hybrid KEM secret key handle.
///
/// # Safety
/// `sk` must be NULL or a handle returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_kem_secret_free(sk: *mut QryptonKemSecretKeyHandle) {
    // SAFETY: Forwarded caller contract (NULL or a live handle from this library).
    unsafe { free_handle(sk) };
}

// ---------------------------------------------------------------------------
// Hybrid Digital Signatures: Ed25519 + ML-DSA-87
// ---------------------------------------------------------------------------

/// Generate a fresh Ed25519 + ML-DSA-87 signing keypair.
///
/// # Safety
/// `rng`, `out_sk`, and `out_vk` (2624 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_sig_keypair_generate(
    rng: *mut QryptonRngHandle,
    out_sk: *mut *mut QryptonSigningKeyHandle,
    out_vk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_sk)? };
        if out_vk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let rng_h = unsafe { mut_from_raw(rng)? };
        let (sk, vk) = sig::generate_keypair(&mut rng_h.0).map_err(map_err)?;
        let vk_bytes = vk.to_bytes();
        let vk_dst = unsafe { mut_slice_from_raw(out_vk, VERIFYING_KEY_LEN)? };
        vk_dst.copy_from_slice(&vk_bytes);
        unsafe { write_out_handle(out_sk, QryptonSigningKeyHandle(sk)) }
    })
}

/// Restore a hybrid signing keypair from its 64-byte secret seed.
///
/// # Safety
/// `seed` (64 bytes), `out_sk`, and `out_vk` (2624 bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_sig_secret_from_seed(
    seed: *const u8,
    out_sk: *mut *mut QryptonSigningKeyHandle,
    out_vk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_sk)? };
        if out_vk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let seed_slice = unsafe { slice_from_raw(seed, SIGNING_SEED_LEN)? };
        let seed_arr: &[u8; SIGNING_SEED_LEN] = seed_slice
            .try_into()
            .map_err(|_| QRYPTON_ERR_INVALID_LENGTH)?;
        let sk = QryptonSigningKey::from_seed(seed_arr).map_err(map_err)?;
        let vk_bytes = sk.verifying_key().to_bytes();
        let vk_dst = unsafe { mut_slice_from_raw(out_vk, VERIFYING_KEY_LEN)? };
        vk_dst.copy_from_slice(&vk_bytes);
        unsafe { write_out_handle(out_sk, QryptonSigningKeyHandle(sk)) }
    })
}

/// Export the 64-byte signing secret seed (for encrypted KMS/HSM storage only).
///
/// # Safety
/// `sk` and `out_seed` (64 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_sig_secret_export_seed(
    sk: *const QryptonSigningKeyHandle,
    out_seed: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { zero_out_fixed::<SIGNING_SEED_LEN>(out_seed)? };
        let sk_h = unsafe { ref_from_raw(sk)? };
        let seed = sk_h.0.export_seed();
        unsafe { write_fixed::<SIGNING_SEED_LEN>(out_seed, &seed) }
    })
}

/// Export the 2624-byte canonical hybrid verifying key.
///
/// # Safety
/// `sk` and `out_vk` (2624 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_sig_verifying_key_export(
    sk: *const QryptonSigningKeyHandle,
    out_vk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        if out_vk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let sk_h = unsafe { ref_from_raw(sk)? };
        let vk_bytes = sk_h.0.verifying_key().to_bytes();
        let vk_dst = unsafe { mut_slice_from_raw(out_vk, VERIFYING_KEY_LEN)? };
        vk_dst.copy_from_slice(&vk_bytes);
        Ok(())
    })
}

/// Compute the 32-byte domain-separated SHA3-256 fingerprint of a canonical hybrid verifying key.
///
/// # Safety
/// `vk` (2624 readable bytes) and `out_fp` (32 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_sig_verifying_key_fingerprint(
    vk: *const u8,
    out_fp: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        if out_fp.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let vk_slice = unsafe { slice_from_raw(vk, VERIFYING_KEY_LEN)? };
        let parsed = QryptonVerifyingKey::from_bytes(vk_slice).map_err(map_err)?;
        unsafe { write_fixed::<32>(out_fp, parsed.fingerprint()) }
    })
}

/// Produce a hybrid Ed25519 + ML-DSA-87 (hedged) signature (4691 bytes).
///
/// # Safety
/// All pointers must be valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_sig_sign(
    sk: *const QryptonSigningKeyHandle,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    rng: *mut QryptonRngHandle,
    out_sig: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        if out_sig.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let sk_h = unsafe { ref_from_raw(sk)? };
        let rng_h = unsafe { mut_from_raw(rng)? };
        let msg_slice = unsafe { slice_from_raw(msg, msg_len)? };
        let ctx_slice = unsafe { slice_from_raw(ctx, ctx_len)? };

        let sig = sk_h
            .0
            .sign(msg_slice, ctx_slice, &mut rng_h.0)
            .map_err(map_err)?;
        let sig_bytes = sig.to_bytes();
        let dst = unsafe { mut_slice_from_raw(out_sig, SIGNATURE_LEN)? };
        dst.copy_from_slice(&sig_bytes);
        Ok(())
    })
}

/// Strictly verify a hybrid Ed25519 + ML-DSA-87 signature (non-short-circuiting AND).
///
/// # Safety
/// All pointers must be valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_sig_verify(
    vk: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
) -> QryptonStatus {
    ffi_guard(|| {
        let vk_slice = unsafe { slice_from_raw(vk, VERIFYING_KEY_LEN)? };
        let sig_slice = unsafe { slice_from_raw(sig, SIGNATURE_LEN)? };
        let msg_slice = unsafe { slice_from_raw(msg, msg_len)? };
        let ctx_slice = unsafe { slice_from_raw(ctx, ctx_len)? };

        let parsed_vk = QryptonVerifyingKey::from_bytes(vk_slice).map_err(map_err)?;
        let parsed_sig = QryptonSignature::from_bytes(sig_slice).map_err(map_err)?;
        parsed_vk
            .verify(msg_slice, ctx_slice, &parsed_sig)
            .map_err(map_err)
    })
}

/// Zeroize and free a hybrid signing key handle.
///
/// # Safety
/// `sk` must be NULL or a handle returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_sig_secret_free(sk: *mut QryptonSigningKeyHandle) {
    // SAFETY: Forwarded caller contract (NULL or a live handle from this library).
    unsafe { free_handle(sk) };
}

// ---------------------------------------------------------------------------
// Stateless Hash-Based Root of Trust: FIPS 205 SLH-DSA-SHAKE-256f & 256s
// ---------------------------------------------------------------------------

/// Generate a fresh FIPS 205 `SLH-DSA-SHAKE-256f` signing keypair.
///
/// # Safety
/// `rng`, `out_sk`, and `out_vk` (64 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256f_keypair_generate(
    rng: *mut QryptonRngHandle,
    out_sk: *mut *mut QryptonSlhDsa256fKeyHandle,
    out_vk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_sk)? };
        if out_vk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let rng_h = unsafe { mut_from_raw(rng)? };
        let sk = SlhDsa256fSigningKey::generate(&mut rng_h.0).map_err(map_err)?;
        let vk_bytes = sk.verifying_key().to_bytes();
        if vk_bytes.len() != SLH_DSA_256F_VK_LEN {
            return Err(QRYPTON_ERR_CRYPTO_FAILURE);
        }
        let vk_dst = unsafe { mut_slice_from_raw(out_vk, SLH_DSA_256F_VK_LEN)? };
        vk_dst.copy_from_slice(&vk_bytes);
        unsafe { write_out_handle(out_sk, QryptonSlhDsa256fKeyHandle(sk)) }
    })
}

/// Restore a FIPS 205 `SLH-DSA-SHAKE-256f` signing key from its 128-byte serialized form.
///
/// # Safety
/// `sk_bytes` (128 bytes), `out_sk`, and `out_vk` (64 bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256f_secret_from_bytes(
    sk_bytes: *const u8,
    out_sk: *mut *mut QryptonSlhDsa256fKeyHandle,
    out_vk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_sk)? };
        if out_vk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let raw = unsafe { slice_from_raw(sk_bytes, SLH_DSA_256F_SK_LEN)? };
        let sk = SlhDsa256fSigningKey::from_bytes(raw).map_err(map_err)?;
        let vk_bytes = sk.verifying_key().to_bytes();
        if vk_bytes.len() != SLH_DSA_256F_VK_LEN {
            return Err(QRYPTON_ERR_CRYPTO_FAILURE);
        }
        let vk_dst = unsafe { mut_slice_from_raw(out_vk, SLH_DSA_256F_VK_LEN)? };
        vk_dst.copy_from_slice(&vk_bytes);
        unsafe { write_out_handle(out_sk, QryptonSlhDsa256fKeyHandle(sk)) }
    })
}

/// Export the 128-byte serialized FIPS 205 `SLH-DSA-SHAKE-256f` secret key (for KMS/HSM backup).
///
/// # Safety
/// `sk` and `out_sk_bytes` (128 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256f_secret_export_bytes(
    sk: *const QryptonSlhDsa256fKeyHandle,
    out_sk_bytes: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { zero_out_fixed::<SLH_DSA_256F_SK_LEN>(out_sk_bytes)? };
        let sk_h = unsafe { ref_from_raw(sk)? };
        let exported = sk_h.0.export_bytes();
        if exported.len() != SLH_DSA_256F_SK_LEN {
            return Err(QRYPTON_ERR_CRYPTO_FAILURE);
        }
        let dst = unsafe { mut_slice_from_raw(out_sk_bytes, SLH_DSA_256F_SK_LEN)? };
        dst.copy_from_slice(exported.as_slice());
        Ok(())
    })
}

/// Compute the 32-byte domain-separated SHA3-256 fingerprint of an `SLH-DSA-SHAKE-256f` verifying key.
///
/// # Safety
/// `vk` (64 readable bytes) and `out_fp` (32 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256f_verifying_key_fingerprint(
    vk: *const u8,
    out_fp: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        if out_fp.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let vk_slice = unsafe { slice_from_raw(vk, SLH_DSA_256F_VK_LEN)? };
        let parsed = SlhDsa256fVerifyingKey::from_bytes(vk_slice).map_err(map_err)?;
        unsafe { write_fixed::<32>(out_fp, parsed.fingerprint()) }
    })
}

/// Produce a FIPS 205 `SLH-DSA-SHAKE-256f` hedged signature (49,856 bytes) into `out_sig`.
///
/// # Safety
/// All pointers must be valid; `out_sig` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256f_sign(
    sk: *const QryptonSlhDsa256fKeyHandle,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    rng: *mut QryptonRngHandle,
    out_sig: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_sig)? };
        let sk_h = unsafe { ref_from_raw(sk)? };
        let rng_h = unsafe { mut_from_raw(rng)? };
        let msg_s = unsafe { slice_from_raw(msg, msg_len)? };
        let ctx_s = unsafe { slice_from_raw(ctx, ctx_len)? };
        let sig = sk_h.0.sign(msg_s, ctx_s, &mut rng_h.0).map_err(map_err)?;
        unsafe { write_buffer(out_sig, QryptonBuffer::from_vec(sig.to_bytes(), false)) }
    })
}

/// Strictly verify a FIPS 205 `SLH-DSA-SHAKE-256f` signature.
///
/// # Safety
/// All pointers must be valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256f_verify(
    vk: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> QryptonStatus {
    ffi_guard(|| {
        let vk_s = unsafe { slice_from_raw(vk, SLH_DSA_256F_VK_LEN)? };
        let msg_s = unsafe { slice_from_raw(msg, msg_len)? };
        let ctx_s = unsafe { slice_from_raw(ctx, ctx_len)? };
        let sig_s = unsafe { slice_from_raw(sig, sig_len)? };
        let parsed_vk = SlhDsa256fVerifyingKey::from_bytes(vk_s).map_err(map_err)?;
        let parsed_sig = SlhDsa256fSignature::from_bytes(sig_s).map_err(map_err)?;
        parsed_vk.verify(msg_s, ctx_s, &parsed_sig).map_err(map_err)
    })
}

/// Zeroize and free an `SLH-DSA-SHAKE-256f` signing key handle.
///
/// # Safety
/// `sk` must be NULL or a handle returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256f_secret_free(sk: *mut QryptonSlhDsa256fKeyHandle) {
    // SAFETY: Forwarded caller contract (NULL or a live handle from this library).
    unsafe { free_handle(sk) };
}

/// Generate a fresh FIPS 205 `SLH-DSA-SHAKE-256s` signing keypair.
///
/// # Safety
/// `rng`, `out_sk`, and `out_vk` (64 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256s_keypair_generate(
    rng: *mut QryptonRngHandle,
    out_sk: *mut *mut QryptonSlhDsa256sKeyHandle,
    out_vk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_sk)? };
        if out_vk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let rng_h = unsafe { mut_from_raw(rng)? };
        let sk = SlhDsa256sSigningKey::generate(&mut rng_h.0).map_err(map_err)?;
        let vk_bytes = sk.verifying_key().to_bytes();
        if vk_bytes.len() != SLH_DSA_256S_VK_LEN {
            return Err(QRYPTON_ERR_CRYPTO_FAILURE);
        }
        let vk_dst = unsafe { mut_slice_from_raw(out_vk, SLH_DSA_256S_VK_LEN)? };
        vk_dst.copy_from_slice(&vk_bytes);
        unsafe { write_out_handle(out_sk, QryptonSlhDsa256sKeyHandle(sk)) }
    })
}

/// Restore a FIPS 205 `SLH-DSA-SHAKE-256s` signing key from its 128-byte serialized form.
///
/// # Safety
/// `sk_bytes` (128 bytes), `out_sk`, and `out_vk` (64 bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256s_secret_from_bytes(
    sk_bytes: *const u8,
    out_sk: *mut *mut QryptonSlhDsa256sKeyHandle,
    out_vk: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_sk)? };
        if out_vk.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let raw = unsafe { slice_from_raw(sk_bytes, SLH_DSA_256S_SK_LEN)? };
        let sk = SlhDsa256sSigningKey::from_bytes(raw).map_err(map_err)?;
        let vk_bytes = sk.verifying_key().to_bytes();
        if vk_bytes.len() != SLH_DSA_256S_VK_LEN {
            return Err(QRYPTON_ERR_CRYPTO_FAILURE);
        }
        let vk_dst = unsafe { mut_slice_from_raw(out_vk, SLH_DSA_256S_VK_LEN)? };
        vk_dst.copy_from_slice(&vk_bytes);
        unsafe { write_out_handle(out_sk, QryptonSlhDsa256sKeyHandle(sk)) }
    })
}

/// Export the 128-byte serialized FIPS 205 `SLH-DSA-SHAKE-256s` secret key (for KMS/HSM backup).
///
/// # Safety
/// `sk` and `out_sk_bytes` (128 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256s_secret_export_bytes(
    sk: *const QryptonSlhDsa256sKeyHandle,
    out_sk_bytes: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { zero_out_fixed::<SLH_DSA_256S_SK_LEN>(out_sk_bytes)? };
        let sk_h = unsafe { ref_from_raw(sk)? };
        let exported = sk_h.0.export_bytes();
        if exported.len() != SLH_DSA_256S_SK_LEN {
            return Err(QRYPTON_ERR_CRYPTO_FAILURE);
        }
        let dst = unsafe { mut_slice_from_raw(out_sk_bytes, SLH_DSA_256S_SK_LEN)? };
        dst.copy_from_slice(exported.as_slice());
        Ok(())
    })
}

/// Compute the 32-byte domain-separated SHA3-256 fingerprint of an `SLH-DSA-SHAKE-256s` verifying key.
///
/// # Safety
/// `vk` (64 readable bytes) and `out_fp` (32 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256s_verifying_key_fingerprint(
    vk: *const u8,
    out_fp: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        if out_fp.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let vk_slice = unsafe { slice_from_raw(vk, SLH_DSA_256S_VK_LEN)? };
        let parsed = SlhDsa256sVerifyingKey::from_bytes(vk_slice).map_err(map_err)?;
        unsafe { write_fixed::<32>(out_fp, parsed.fingerprint()) }
    })
}

/// Produce a FIPS 205 `SLH-DSA-SHAKE-256s` hedged signature (29,792 bytes) into `out_sig`.
///
/// # Safety
/// All pointers must be valid; `out_sig` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256s_sign(
    sk: *const QryptonSlhDsa256sKeyHandle,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    rng: *mut QryptonRngHandle,
    out_sig: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_sig)? };
        let sk_h = unsafe { ref_from_raw(sk)? };
        let rng_h = unsafe { mut_from_raw(rng)? };
        let msg_s = unsafe { slice_from_raw(msg, msg_len)? };
        let ctx_s = unsafe { slice_from_raw(ctx, ctx_len)? };
        let sig = sk_h.0.sign(msg_s, ctx_s, &mut rng_h.0).map_err(map_err)?;
        unsafe { write_buffer(out_sig, QryptonBuffer::from_vec(sig.to_bytes(), false)) }
    })
}

/// Strictly verify a FIPS 205 `SLH-DSA-SHAKE-256s` signature.
///
/// # Safety
/// All pointers must be valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256s_verify(
    vk: *const u8,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> QryptonStatus {
    ffi_guard(|| {
        let vk_s = unsafe { slice_from_raw(vk, SLH_DSA_256S_VK_LEN)? };
        let msg_s = unsafe { slice_from_raw(msg, msg_len)? };
        let ctx_s = unsafe { slice_from_raw(ctx, ctx_len)? };
        let sig_s = unsafe { slice_from_raw(sig, sig_len)? };
        let parsed_vk = SlhDsa256sVerifyingKey::from_bytes(vk_s).map_err(map_err)?;
        let parsed_sig = SlhDsa256sSignature::from_bytes(sig_s).map_err(map_err)?;
        parsed_vk.verify(msg_s, ctx_s, &parsed_sig).map_err(map_err)
    })
}

/// Zeroize and free an `SLH-DSA-SHAKE-256s` signing key handle.
///
/// # Safety
/// `sk` must be NULL or a handle returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_slh_dsa_256s_secret_free(sk: *mut QryptonSlhDsa256sKeyHandle) {
    // SAFETY: Forwarded caller contract (NULL or a live handle from this library).
    unsafe { free_handle(sk) };
}

// ---------------------------------------------------------------------------
// Zeroizing Key Derivation: RFC 5869 HKDF-SHA3-512
// ---------------------------------------------------------------------------

/// Derive `out_key_len` bytes using zeroizing RFC 5869 HKDF-SHA3-512 (max 16,320 bytes).
///
/// # Safety
/// All non-empty slice pointers must be valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_hkdf_sha3_512(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    info: *const u8,
    info_len: usize,
    out_key: *mut u8,
    out_key_len: usize,
) -> QryptonStatus {
    ffi_guard(|| {
        let out_s = unsafe { mut_slice_from_raw(out_key, out_key_len)? };
        let (salt_s, ikm_s, info_s) = match (
            unsafe { slice_from_raw(salt, salt_len) },
            unsafe { slice_from_raw(ikm, ikm_len) },
            unsafe { slice_from_raw(info, info_len) },
        ) {
            (Ok(s), Ok(i), Ok(n)) => (s, i, n),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                out_s.zeroize();
                return Err(e);
            }
        };
        kdf::hkdf_sha3_512(salt_s, ikm_s, info_s, out_s).map_err(map_err)
    })
}

// ---------------------------------------------------------------------------
// Key-Committing AEAD: XChaCha20-Poly1305 + CMT-4
// ---------------------------------------------------------------------------

/// Generate a fresh 256-bit key-committing AEAD key handle.
///
/// # Safety
/// `rng` and `out_key` must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_aead_key_generate(
    rng: *mut QryptonRngHandle,
    out_key: *mut *mut QryptonAeadKeyHandle,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_key)? };
        let rng_h = unsafe { mut_from_raw(rng)? };
        let key = QryptonAeadKey::generate(&mut rng_h.0).map_err(map_err)?;
        unsafe { write_out_handle(out_key, QryptonAeadKeyHandle(key)) }
    })
}

/// Construct an AEAD key handle from 32 raw bytes.
///
/// # Safety
/// `key_bytes` (32 bytes) and `out_key` must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_aead_key_from_bytes(
    key_bytes: *const u8,
    out_key: *mut *mut QryptonAeadKeyHandle,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_key)? };
        let slice = unsafe { slice_from_raw(key_bytes, KEY_LEN)? };
        let key = QryptonAeadKey::try_from_slice(slice).map_err(map_err)?;
        unsafe { write_out_handle(out_key, QryptonAeadKeyHandle(key)) }
    })
}

/// Encrypt and key-commit `plaintext` with a fresh internal single-use 192-bit nonce.
///
/// # Safety
/// All pointers must be valid; `out_ciphertext` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_aead_encrypt(
    key: *const QryptonAeadKeyHandle,
    rng: *mut QryptonRngHandle,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out_ciphertext: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_ciphertext)? };
        let key_h = unsafe { ref_from_raw(key)? };
        let rng_h = unsafe { mut_from_raw(rng)? };
        let pt = unsafe { slice_from_raw(plaintext, plaintext_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };

        let wire = aead::seal(&key_h.0, pt, aad_s, &mut rng_h.0).map_err(map_err)?;
        unsafe { write_buffer(out_ciphertext, QryptonBuffer::from_vec(wire, false)) }
    })
}

/// Authenticate and decrypt a key-committing AEAD ciphertext into a zeroizing buffer.
///
/// # Safety
/// All pointers must be valid; `out_plaintext` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_aead_decrypt(
    key: *const QryptonAeadKeyHandle,
    ciphertext: *const u8,
    ciphertext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out_plaintext: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_plaintext)? };
        let key_h = unsafe { ref_from_raw(key)? };
        let ct_s = unsafe { slice_from_raw(ciphertext, ciphertext_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };

        let pt = aead::open(&key_h.0, ct_s, aad_s).map_err(map_err)?;
        unsafe { write_secret_plaintext(out_plaintext, pt) }
    })
}

/// Zeroize and free an AEAD key handle.
///
/// # Safety
/// `key` must be NULL or a handle returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_aead_key_free(key: *mut QryptonAeadKeyHandle) {
    // SAFETY: Forwarded caller contract (NULL or a live handle from this library).
    unsafe { free_handle(key) };
}

/// Encrypt a file in constant `O(chunk_size)` RAM using symmetric key-committing STREAM AEAD.
///
/// # Safety
/// `key`, `rng`, `input_path`, and `output_path` (UTF-8 NUL-terminated) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_aead_encrypt_file(
    key: *const QryptonAeadKeyHandle,
    input_path: *const c_char,
    output_path: *const c_char,
    aad: *const u8,
    aad_len: usize,
    chunk_size: u32,
    rng: *mut QryptonRngHandle,
    out_bytes_processed: *mut u64,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { write_optional_u64(out_bytes_processed, 0) };
        let key_h = unsafe { ref_from_raw(key)? };
        let rng_h = unsafe { mut_from_raw(rng)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        unsafe {
            run_file_stream(input_path, output_path, out_bytes_processed, |r, w| {
                aead::encrypt_stream(&key_h.0, aad_s, chunk_size, &mut rng_h.0, r, w)
            })
        }
    })
}

/// Decrypt a symmetric STREAM AEAD file in constant `O(chunk_size)` RAM.
/// Writes via an owner-only (`0600`) sibling temp file and atomically renames onto `output_path`
/// only after full authentication succeeds (preserving any pre-existing file on error).
///
/// # Safety
/// `key`, `input_path`, and `output_path` (UTF-8 NUL-terminated) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_aead_decrypt_file(
    key: *const QryptonAeadKeyHandle,
    input_path: *const c_char,
    output_path: *const c_char,
    aad: *const u8,
    aad_len: usize,
    out_bytes_processed: *mut u64,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { write_optional_u64(out_bytes_processed, 0) };
        let key_h = unsafe { ref_from_raw(key)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        unsafe {
            run_file_stream(input_path, output_path, out_bytes_processed, |r, w| {
                aead::decrypt_stream(&key_h.0, aad_s, r, w)
            })
        }
    })
}

// ---------------------------------------------------------------------------
// High-Level Qrypton Envelopes
// ---------------------------------------------------------------------------

/// Seal an anonymous hybrid Qrypton envelope (`CipherSuite::HybridKemAead = 0x0001`).
///
/// # Safety
/// All pointers must be valid; `out_envelope` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_seal(
    recipient_pk: *const u8,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    rng: *mut QryptonRngHandle,
    out_envelope: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_envelope)? };
        let pk_s = unsafe { slice_from_raw(recipient_pk, PUBLIC_KEY_LEN)? };
        let pk = QryptonPublicKey::from_bytes(pk_s).map_err(map_err)?;
        let pt = unsafe { slice_from_raw(plaintext, plaintext_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };

        let wire = seal(&pk, pt, aad_s, &mut rng_h.0).map_err(map_err)?;
        unsafe { write_buffer(out_envelope, QryptonBuffer::from_vec(wire, false)) }
    })
}

/// Open an anonymous hybrid Qrypton envelope into a zeroizing buffer.
///
/// # Safety
/// All pointers must be valid; `out_plaintext` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_open(
    recipient_sk: *const QryptonKemSecretKeyHandle,
    envelope: *const u8,
    envelope_len: usize,
    aad: *const u8,
    aad_len: usize,
    out_plaintext: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_plaintext)? };
        let sk_h = unsafe { ref_from_raw(recipient_sk)? };
        let env_s = unsafe { slice_from_raw(envelope, envelope_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };

        let pt = open(&sk_h.0, env_s, aad_s).map_err(map_err)?;
        unsafe { write_secret_plaintext(out_plaintext, pt) }
    })
}

/// Signcrypt an authenticated hybrid Qrypton envelope (`CipherSuite::HybridSigncrypted = 0x0002`).
///
/// # Safety
/// All pointers must be valid; `out_envelope` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_seal_authenticated(
    sender_sk: *const QryptonSigningKeyHandle,
    recipient_pk: *const u8,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    rng: *mut QryptonRngHandle,
    out_envelope: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_envelope)? };
        let sk_h = unsafe { ref_from_raw(sender_sk)? };
        let pk_s = unsafe { slice_from_raw(recipient_pk, PUBLIC_KEY_LEN)? };
        let pk = QryptonPublicKey::from_bytes(pk_s).map_err(map_err)?;
        let pt = unsafe { slice_from_raw(plaintext, plaintext_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };

        let wire = seal_authenticated(&sk_h.0, &pk, pt, aad_s, &mut rng_h.0).map_err(map_err)?;
        unsafe { write_buffer(out_envelope, QryptonBuffer::from_vec(wire, false)) }
    })
}

/// Verify-then-decrypt an authenticated hybrid Qrypton envelope into a zeroizing buffer.
///
/// # Safety
/// All pointers must be valid; `out_plaintext` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_open_authenticated(
    sender_vk: *const u8,
    recipient_sk: *const QryptonKemSecretKeyHandle,
    envelope: *const u8,
    envelope_len: usize,
    aad: *const u8,
    aad_len: usize,
    out_plaintext: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_plaintext)? };
        let vk_s = unsafe { slice_from_raw(sender_vk, VERIFYING_KEY_LEN)? };
        let vk = QryptonVerifyingKey::from_bytes(vk_s).map_err(map_err)?;
        let sk_h = unsafe { ref_from_raw(recipient_sk)? };
        let env_s = unsafe { slice_from_raw(envelope, envelope_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };

        let pt = open_authenticated(&vk, &sk_h.0, env_s, aad_s).map_err(map_err)?;
        unsafe { write_secret_plaintext(out_plaintext, pt) }
    })
}

/// Seal a chunked hybrid STREAM envelope (`CipherSuite::HybridStream = 0x0003`) in memory.
///
/// # Safety
/// All pointers must be valid; `out_stream` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_seal_stream(
    recipient_pk: *const u8,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    chunk_size: u32,
    rng: *mut QryptonRngHandle,
    out_stream: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_stream)? };
        let pk_s = unsafe { slice_from_raw(recipient_pk, PUBLIC_KEY_LEN)? };
        let pk = QryptonPublicKey::from_bytes(pk_s).map_err(map_err)?;
        let pt = unsafe { slice_from_raw(plaintext, plaintext_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };

        let mut wire = Vec::new();
        let _ = seal_stream(
            &pk,
            aad_s,
            chunk_size,
            &mut rng_h.0,
            &mut Cursor::new(pt),
            &mut wire,
        )
        .map_err(map_err)?;
        unsafe { write_buffer(out_stream, QryptonBuffer::from_vec(wire, false)) }
    })
}

/// Open a chunked hybrid STREAM envelope (`CipherSuite::HybridStream = 0x0003`) into a zeroizing buffer.
///
/// # Safety
/// All pointers must be valid; `out_plaintext` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_open_stream(
    recipient_sk: *const QryptonKemSecretKeyHandle,
    stream: *const u8,
    stream_len: usize,
    aad: *const u8,
    aad_len: usize,
    out_plaintext: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_plaintext)? };
        let sk_h = unsafe { ref_from_raw(recipient_sk)? };
        let st_s = unsafe { slice_from_raw(stream, stream_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };

        let mut plain = Zeroizing::new(Vec::new());
        let res = open_stream(&sk_h.0, aad_s, &mut Cursor::new(st_s), &mut *plain);
        if let Err(err) = res {
            return Err(map_err(err));
        }
        let owned = core::mem::take(&mut *plain);
        unsafe { write_buffer(out_plaintext, QryptonBuffer::from_vec(owned, true)) }
    })
}

/// Signcrypt a chunked hybrid STREAM envelope (`CipherSuite::HybridStreamAuthenticated = 0x0005`).
///
/// # Safety
/// All pointers must be valid; `out_stream` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_seal_stream_authenticated(
    sender_sk: *const QryptonSigningKeyHandle,
    recipient_pk: *const u8,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    chunk_size: u32,
    rng: *mut QryptonRngHandle,
    out_stream: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_stream)? };
        let sk_h = unsafe { ref_from_raw(sender_sk)? };
        let pk_s = unsafe { slice_from_raw(recipient_pk, PUBLIC_KEY_LEN)? };
        let pk = QryptonPublicKey::from_bytes(pk_s).map_err(map_err)?;
        let pt = unsafe { slice_from_raw(plaintext, plaintext_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };

        let mut wire = Vec::new();
        let _ = seal_stream_authenticated(
            &sk_h.0,
            &pk,
            aad_s,
            chunk_size,
            &mut rng_h.0,
            &mut Cursor::new(pt),
            &mut wire,
        )
        .map_err(map_err)?;
        unsafe { write_buffer(out_stream, QryptonBuffer::from_vec(wire, false)) }
    })
}

/// Verify-before-Decrypt an authenticated hybrid STREAM envelope into a zeroizing buffer.
///
/// # Safety
/// All pointers must be valid; `out_plaintext` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_open_stream_authenticated(
    sender_vk: *const u8,
    recipient_sk: *const QryptonKemSecretKeyHandle,
    stream: *const u8,
    stream_len: usize,
    aad: *const u8,
    aad_len: usize,
    out_plaintext: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_plaintext)? };
        let vk_s = unsafe { slice_from_raw(sender_vk, VERIFYING_KEY_LEN)? };
        let vk = QryptonVerifyingKey::from_bytes(vk_s).map_err(map_err)?;
        let sk_h = unsafe { ref_from_raw(recipient_sk)? };
        let st_s = unsafe { slice_from_raw(stream, stream_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };

        let mut plain = Zeroizing::new(Vec::new());
        let res =
            open_stream_authenticated(&vk, &sk_h.0, aad_s, &mut Cursor::new(st_s), &mut *plain);
        if let Err(err) = res {
            return Err(map_err(err));
        }
        let owned = core::mem::take(&mut *plain);
        unsafe { write_buffer(out_plaintext, QryptonBuffer::from_vec(owned, true)) }
    })
}

// ---------------------------------------------------------------------------
// Constant-RAM File Streaming (Suite 0x0003 & Suite 0x0005)
// ---------------------------------------------------------------------------

/// Seal an arbitrarily large file in constant `O(chunk_size)` RAM (`Suite 0x0003`).
///
/// # Safety
/// `recipient_pk` (1600 B), `input_path`, `output_path` (UTF-8 NUL-terminated), and `rng` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_seal_file(
    recipient_pk: *const u8,
    input_path: *const c_char,
    output_path: *const c_char,
    aad: *const u8,
    aad_len: usize,
    chunk_size: u32,
    rng: *mut QryptonRngHandle,
    out_bytes_processed: *mut u64,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { write_optional_u64(out_bytes_processed, 0) };
        let pk_s = unsafe { slice_from_raw(recipient_pk, PUBLIC_KEY_LEN)? };
        let pk = QryptonPublicKey::from_bytes(pk_s).map_err(map_err)?;
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };
        unsafe {
            run_file_stream(input_path, output_path, out_bytes_processed, |r, w| {
                seal_stream(&pk, aad_s, chunk_size, &mut rng_h.0, r, w)
            })
        }
    })
}

/// Open an anonymous streaming hybrid envelope file in constant `O(chunk_size)` RAM (`Suite 0x0003`).
/// Writes via an owner-only (`0600`) sibling temp file and atomically renames onto `output_path`
/// only after full authentication succeeds (preserving any pre-existing file on error).
///
/// # Safety
/// `recipient_sk`, `input_path`, and `output_path` (UTF-8 NUL-terminated) must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_open_file(
    recipient_sk: *const QryptonKemSecretKeyHandle,
    input_path: *const c_char,
    output_path: *const c_char,
    aad: *const u8,
    aad_len: usize,
    out_bytes_processed: *mut u64,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { write_optional_u64(out_bytes_processed, 0) };
        let sk_h = unsafe { ref_from_raw(recipient_sk)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        unsafe {
            run_file_stream(input_path, output_path, out_bytes_processed, |r, w| {
                open_stream(&sk_h.0, aad_s, r, w)
            })
        }
    })
}

/// Signcrypt an arbitrarily large file in constant `O(chunk_size)` RAM (`Suite 0x0005`).
///
/// # Safety
/// `sender_sk`, `recipient_pk` (1600 B), `input_path`, `output_path`, and `rng` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_seal_file_authenticated(
    sender_sk: *const QryptonSigningKeyHandle,
    recipient_pk: *const u8,
    input_path: *const c_char,
    output_path: *const c_char,
    aad: *const u8,
    aad_len: usize,
    chunk_size: u32,
    rng: *mut QryptonRngHandle,
    out_bytes_processed: *mut u64,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { write_optional_u64(out_bytes_processed, 0) };
        let sk_h = unsafe { ref_from_raw(sender_sk)? };
        let pk_s = unsafe { slice_from_raw(recipient_pk, PUBLIC_KEY_LEN)? };
        let pk = QryptonPublicKey::from_bytes(pk_s).map_err(map_err)?;
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };
        unsafe {
            run_file_stream(input_path, output_path, out_bytes_processed, |r, w| {
                seal_stream_authenticated(&sk_h.0, &pk, aad_s, chunk_size, &mut rng_h.0, r, w)
            })
        }
    })
}

/// Verify-before-Decrypt an authenticated streaming file in constant `O(chunk_size)` RAM (`Suite 0x0005`).
/// Writes via an owner-only (`0600`) sibling temp file and atomically renames onto `output_path`
/// only after full verification & authentication succeed (preserving any pre-existing file on error).
///
/// # Safety
/// `sender_vk` (2624 B), `recipient_sk`, `input_path`, and `output_path` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_open_file_authenticated(
    sender_vk: *const u8,
    recipient_sk: *const QryptonKemSecretKeyHandle,
    input_path: *const c_char,
    output_path: *const c_char,
    aad: *const u8,
    aad_len: usize,
    out_bytes_processed: *mut u64,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { write_optional_u64(out_bytes_processed, 0) };
        let vk_s = unsafe { slice_from_raw(sender_vk, VERIFYING_KEY_LEN)? };
        let vk = QryptonVerifyingKey::from_bytes(vk_s).map_err(map_err)?;
        let sk_h = unsafe { ref_from_raw(recipient_sk)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        unsafe {
            run_file_stream(input_path, output_path, out_bytes_processed, |r, w| {
                open_stream_authenticated(&vk, &sk_h.0, aad_s, r, w)
            })
        }
    })
}

// ---------------------------------------------------------------------------
// PQ Double Ratchet Session (PFS + PCS)
// ---------------------------------------------------------------------------

/// Initiate a hybrid PQ Double Ratchet session.
///
/// # Safety
/// All pointers must be valid; `out_init` must have 3200 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_initiate(
    responder_pk: *const u8,
    context: *const u8,
    context_len: usize,
    rng: *mut QryptonRngHandle,
    out_pending: *mut *mut QryptonPendingSessionHandle,
    out_init: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_pending)? };
        if out_init.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let pk_s = unsafe { slice_from_raw(responder_pk, PUBLIC_KEY_LEN)? };
        let pk = QryptonPublicKey::from_bytes(pk_s).map_err(map_err)?;
        let ctx_s = unsafe { slice_from_raw(context, context_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };

        let (pending, init) =
            QryptonSession::initiate(&pk, ctx_s, &mut rng_h.0).map_err(map_err)?;
        let init_bytes = init.to_bytes();
        let init_dst = unsafe { mut_slice_from_raw(out_init, HANDSHAKE_INIT_LEN)? };
        init_dst.copy_from_slice(&init_bytes);
        unsafe { write_out_handle(out_pending, QryptonPendingSessionHandle(pending)) }
    })
}

/// Respond to a hybrid PQ Double Ratchet `HandshakeInit`.
///
/// # Safety
/// All pointers must be valid; `init` and `out_response` must each have 3200 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_respond(
    responder_sk: *const QryptonKemSecretKeyHandle,
    init: *const u8,
    context: *const u8,
    context_len: usize,
    rng: *mut QryptonRngHandle,
    out_session: *mut *mut QryptonSessionHandle,
    out_response: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_session)? };
        if out_response.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let sk_h = unsafe { ref_from_raw(responder_sk)? };
        let init_s = unsafe { slice_from_raw(init, HANDSHAKE_INIT_LEN)? };
        let parsed_init = HandshakeInit::from_bytes(init_s).map_err(map_err)?;
        let ctx_s = unsafe { slice_from_raw(context, context_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };

        let (session, resp) =
            QryptonSession::respond(&sk_h.0, &parsed_init, ctx_s, &mut rng_h.0).map_err(map_err)?;
        let resp_bytes = resp.to_bytes();
        let resp_dst = unsafe { mut_slice_from_raw(out_response, HANDSHAKE_RESPONSE_LEN)? };
        resp_dst.copy_from_slice(&resp_bytes);
        unsafe { write_out_handle(out_session, QryptonSessionHandle(session)) }
    })
}

/// Consume `*pending_ptr` (nulling it out immediately to enforce single-use) and finish handshake.
///
/// # Safety
/// `pending_ptr`, `*pending_ptr`, `response` (3200 bytes), and `out_session` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_pending_finish(
    pending_ptr: *mut *mut QryptonPendingSessionHandle,
    response: *const u8,
    out_session: *mut *mut QryptonSessionHandle,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_session)? };
        let slot = unsafe { mut_from_raw(pending_ptr)? };
        let raw_pending = *slot;
        if raw_pending.is_null() {
            return Err(QRYPTON_ERR_INVALID_STATE);
        }
        // Null out caller's handle immediately so reuse is impossible even on error.
        *slot = ptr::null_mut();
        let pending = unsafe { Box::from_raw(raw_pending) };

        let resp_s = unsafe { slice_from_raw(response, HANDSHAKE_RESPONSE_LEN)? };
        let parsed_resp = HandshakeResponse::from_bytes(resp_s).map_err(map_err)?;
        let session = pending.0.finish(&parsed_resp).map_err(map_err)?;
        unsafe { write_out_handle(out_session, QryptonSessionHandle(session)) }
    })
}

/// Zeroize and free an unconsumed pending session handle.
///
/// # Safety
/// `pending` must be NULL or a handle returned by [`qrypton_session_initiate`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_pending_free(pending: *mut QryptonPendingSessionHandle) {
    // SAFETY: Forwarded caller contract (NULL or a live handle from this library).
    unsafe { free_handle(pending) };
}

/// Initiate a mutually authenticated hybrid PQ Double Ratchet session (Ed25519 + ML-DSA-87).
///
/// # Safety
/// All pointers must be valid; `out_init` must have 7891 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_initiate_authenticated(
    initiator_sig_sk: *const QryptonSigningKeyHandle,
    responder_vk: *const u8,
    responder_pk: *const u8,
    context: *const u8,
    context_len: usize,
    rng: *mut QryptonRngHandle,
    out_pending: *mut *mut QryptonPendingAuthSessionHandle,
    out_init: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_pending)? };
        if out_init.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let sig_sk_h = unsafe { ref_from_raw(initiator_sig_sk)? };
        let rvk_s = unsafe { slice_from_raw(responder_vk, VERIFYING_KEY_LEN)? };
        let rvk = QryptonVerifyingKey::from_bytes(rvk_s).map_err(map_err)?;
        let rpk_s = unsafe { slice_from_raw(responder_pk, PUBLIC_KEY_LEN)? };
        let rpk = QryptonPublicKey::from_bytes(rpk_s).map_err(map_err)?;
        let ctx_s = unsafe { slice_from_raw(context, context_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };

        let (pending, auth_init) =
            QryptonSession::initiate_authenticated(&sig_sk_h.0, &rvk, &rpk, ctx_s, &mut rng_h.0)
                .map_err(map_err)?;
        let init_bytes = auth_init.to_bytes();
        let init_dst = unsafe { mut_slice_from_raw(out_init, AUTH_HANDSHAKE_INIT_LEN)? };
        init_dst.copy_from_slice(&init_bytes);
        unsafe { write_out_handle(out_pending, QryptonPendingAuthSessionHandle(pending)) }
    })
}

/// Respond to a mutually authenticated `AuthenticatedHandshakeInit` (7891 bytes),
/// verifying Initiator's hybrid signature before touching `responder_sk`.
///
/// # Safety
/// All pointers must be valid; `init` and `out_response` must each have 7891 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_respond_authenticated(
    responder_sig_sk: *const QryptonSigningKeyHandle,
    responder_sk: *const QryptonKemSecretKeyHandle,
    initiator_vk: *const u8,
    init: *const u8,
    context: *const u8,
    context_len: usize,
    rng: *mut QryptonRngHandle,
    out_session: *mut *mut QryptonSessionHandle,
    out_response: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_session)? };
        if out_response.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let rsig_h = unsafe { ref_from_raw(responder_sig_sk)? };
        let rsk_h = unsafe { ref_from_raw(responder_sk)? };
        let ivk_s = unsafe { slice_from_raw(initiator_vk, VERIFYING_KEY_LEN)? };
        let ivk = QryptonVerifyingKey::from_bytes(ivk_s).map_err(map_err)?;
        let init_s = unsafe { slice_from_raw(init, AUTH_HANDSHAKE_INIT_LEN)? };
        let parsed_init = AuthenticatedHandshakeInit::from_bytes(init_s).map_err(map_err)?;
        let ctx_s = unsafe { slice_from_raw(context, context_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };

        let (session, resp) = QryptonSession::respond_authenticated(
            &rsig_h.0,
            &rsk_h.0,
            &ivk,
            &parsed_init,
            ctx_s,
            &mut rng_h.0,
        )
        .map_err(map_err)?;
        let resp_bytes = resp.to_bytes();
        let resp_dst = unsafe { mut_slice_from_raw(out_response, AUTH_HANDSHAKE_RESPONSE_LEN)? };
        resp_dst.copy_from_slice(&resp_bytes);
        unsafe { write_out_handle(out_session, QryptonSessionHandle(session)) }
    })
}

/// Consume `*pending_ptr` (nulling it out immediately to enforce single-use),
/// verify Responder's hybrid signature over the handshake transcript, and establish the session.
///
/// # Safety
/// `pending_ptr`, `*pending_ptr`, `response` (7891 bytes), and `out_session` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_pending_auth_finish(
    pending_ptr: *mut *mut QryptonPendingAuthSessionHandle,
    response: *const u8,
    out_session: *mut *mut QryptonSessionHandle,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_handle(out_session)? };
        let slot = unsafe { mut_from_raw(pending_ptr)? };
        let raw_pending = *slot;
        if raw_pending.is_null() {
            return Err(QRYPTON_ERR_INVALID_STATE);
        }
        // Null out caller's handle immediately so reuse is impossible even on error.
        *slot = ptr::null_mut();
        let pending = unsafe { Box::from_raw(raw_pending) };

        let resp_s = unsafe { slice_from_raw(response, AUTH_HANDSHAKE_RESPONSE_LEN)? };
        let parsed_resp = AuthenticatedHandshakeResponse::from_bytes(resp_s).map_err(map_err)?;
        let session = pending.0.finish(&parsed_resp).map_err(map_err)?;
        unsafe { write_out_handle(out_session, QryptonSessionHandle(session)) }
    })
}

/// Zeroize and free an unconsumed mutually authenticated pending session handle.
///
/// # Safety
/// `pending` must be NULL or a handle returned by [`qrypton_session_initiate_authenticated`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_pending_auth_free(
    pending: *mut QryptonPendingAuthSessionHandle,
) {
    // SAFETY: Forwarded caller contract (NULL or a live handle from this library).
    unsafe { free_handle(pending) };
}

/// Export the 32-byte transcript-bound session identifier.
///
/// # Safety
/// `session` and `out_session_id` (32 writable bytes) must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_id(
    session: *const QryptonSessionHandle,
    out_session_id: *mut u8,
) -> QryptonStatus {
    ffi_guard(|| {
        if out_session_id.is_null() {
            return Err(QRYPTON_ERR_NULL_POINTER);
        }
        let s = unsafe { ref_from_raw(session)? };
        unsafe { write_fixed::<32>(out_session_id, s.0.session_id()) }
    })
}

/// Read the current PQ KEM ratchet epoch number.
///
/// The epoch grows by one per KEM ratchet step sent or received. It can move back on the
/// Responder when its own unacknowledged steps are superseded by a crossing Initiator step.
///
/// # Safety
/// `session` and `out_epoch` must be valid non-NULL pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_epoch(
    session: *const QryptonSessionHandle,
    out_epoch: *mut u64,
) -> QryptonStatus {
    ffi_guard(|| {
        let slot = unsafe { mut_from_raw(out_epoch)? };
        *slot = 0;
        let s = unsafe { ref_from_raw(session)? };
        *slot = s.0.epoch();
        Ok(())
    })
}

/// Encrypt one message with the per-message symmetric ratchet (PFS).
///
/// # Safety
/// All pointers must be valid; `out_wire` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_encrypt(
    session: *mut QryptonSessionHandle,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out_wire: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_wire)? };
        let s = unsafe { mut_from_raw(session)? };
        let pt = unsafe { slice_from_raw(plaintext, plaintext_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        let wire = s.0.encrypt_message(pt, aad_s).map_err(map_err)?;
        unsafe { write_buffer(out_wire, QryptonBuffer::from_vec(wire, false)) }
    })
}

/// Perform a full X25519 + ML-KEM-1024 KEM ratchet step (PCS) and encrypt `plaintext`.
///
/// Either peer may call this at any time. If both step from the same epoch, the Initiator's
/// step wins and the Responder adopts it when the frames are decrypted; no frame is lost.
///
/// Returns [`QRYPTON_ERR_LIMIT_EXCEEDED`], changing nothing, while 16 earlier steps of this
/// peer are still unacknowledged: use [`qrypton_session_encrypt`] until a frame the peer sent
/// after processing one of them has been decrypted.
///
/// # Safety
/// All pointers must be valid; `out_wire` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_ratchet_send(
    session: *mut QryptonSessionHandle,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    rng: *mut QryptonRngHandle,
    out_wire: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_wire)? };
        let s = unsafe { mut_from_raw(session)? };
        let pt = unsafe { slice_from_raw(plaintext, plaintext_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        let rng_h = unsafe { mut_from_raw(rng)? };
        let wire = s.0.ratchet_send(pt, aad_s, &mut rng_h.0).map_err(map_err)?;
        unsafe { write_buffer(out_wire, QryptonBuffer::from_vec(wire, false)) }
    })
}

/// Decrypt either a symmetric-ratchet or PQ KEM-ratchet frame atomically into a zeroizing buffer.
///
/// Frames must be passed in the order the peer produced them. A replayed frame, or one that
/// arrives ahead of an earlier frame, returns [`QRYPTON_ERR_AUTHENTICATION_FAILED`] and leaves
/// the session unchanged.
///
/// # Safety
/// All pointers must be valid; `out_plaintext` must be freed via [`qrypton_buffer_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_decrypt(
    session: *mut QryptonSessionHandle,
    wire: *const u8,
    wire_len: usize,
    aad: *const u8,
    aad_len: usize,
    out_plaintext: *mut QryptonBuffer,
) -> QryptonStatus {
    ffi_guard(|| {
        unsafe { init_out_buffer(out_plaintext)? };
        let s = unsafe { mut_from_raw(session)? };
        let wire_s = unsafe { slice_from_raw(wire, wire_len)? };
        let aad_s = unsafe { slice_from_raw(aad, aad_len)? };
        let pt = s.0.decrypt_message(wire_s, aad_s).map_err(map_err)?;
        unsafe { write_secret_plaintext(out_plaintext, pt) }
    })
}

/// Zeroize and free an established session handle.
///
/// # Safety
/// `session` must be NULL or a handle returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qrypton_session_free(session: *mut QryptonSessionHandle) {
    // SAFETY: Forwarded caller contract (NULL or a live handle from this library).
    unsafe { free_handle(session) };
}
