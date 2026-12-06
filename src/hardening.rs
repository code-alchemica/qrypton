//! Process-level and memory-level anti-dump hardening.
//!
//! Two optional, zero-`unsafe` protections are provided:
//! * **Core dump suppression** (`feature = "rlimit"`): sets `RLIMIT_CORE` soft and hard
//!   limits to `0` so crashes cannot write process memory containing secret keys to disk.
//! * **Page-locked secret buffers** (`feature = "region"`): allocates a fixed-address heap
//!   buffer and pins its virtual memory pages into physical RAM (`mlock` / `VirtualLock`)
//!   to prevent secret material from being paged out to swap/hibernation files. On `Drop`
//!   (including during panic unwinding), the buffer is deterministically zeroized *before*
//!   the OS page lock is released.

use crate::error::{QryptonError, Result};
#[cfg(feature = "region")]
use core::fmt;
#[cfg(feature = "region")]
use subtle::{Choice, ConstantTimeEq};
#[cfg(feature = "region")]
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Summary of process-level protections applied by [`harden_process`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardeningReport {
    /// `true` if `RLIMIT_CORE` was successfully set to `(0, 0)`.
    pub core_dumps_disabled: bool,
}

/// Disable OS core dumps for the current process (`RLIMIT_CORE = 0`).
///
/// Requires the `rlimit` Cargo feature on a Unix target (`setrlimit(2)` does not exist
/// elsewhere). In any other configuration, returns [`QryptonError::HardeningUnavailable`].
///
/// # Errors
/// Returns [`QryptonError::HardeningUnavailable`] if the feature is disabled, the target is
/// not Unix, or the operating system rejects the `setrlimit` call.
#[cfg(all(feature = "rlimit", unix))]
pub fn disable_core_dumps() -> Result<()> {
    rlimit::setrlimit(rlimit::Resource::CORE, 0, 0).map_err(|_| QryptonError::HardeningUnavailable)
}

/// Disable OS core dumps for the current process (`RLIMIT_CORE = 0`).
///
/// Compile with `--features rlimit` (or `--features hardening`) for a Unix target to enable
/// this call.
///
/// # Errors
/// Always returns [`QryptonError::HardeningUnavailable`] when the `rlimit` feature is not
/// enabled or the target is not Unix.
#[cfg(not(all(feature = "rlimit", unix)))]
pub fn disable_core_dumps() -> Result<()> {
    Err(QryptonError::HardeningUnavailable)
}

/// Apply all enabled process-level anti-dump hardening measures.
///
/// Intended to be invoked once near `main()` startup before generating or loading
/// any Qrypton cryptographic keys.
///
/// # Errors
/// Returns [`QryptonError::HardeningUnavailable`] if an enabled hardening primitive fails
/// at the OS level.
pub fn harden_process() -> Result<HardeningReport> {
    #[cfg(all(feature = "rlimit", unix))]
    {
        disable_core_dumps()?;
        Ok(HardeningReport {
            core_dumps_disabled: true,
        })
    }
    #[cfg(not(all(feature = "rlimit", unix)))]
    {
        Ok(HardeningReport {
            core_dumps_disabled: false,
        })
    }
}

/// A fixed-size secret buffer backed by heap memory pinned into RAM (`mlock` / `VirtualLock`).
///
/// * Heap-boxed so moving `LockedSecret` never invalidates the locked address range.
/// * Zeroized via volatile writes *before* the OS page lock is released on `Drop`.
/// * Never implements `Clone`, `Copy`, `Display`, or unredacted `Debug`.
#[cfg(feature = "region")]
pub struct LockedSecret<const N: usize> {
    // Field order is load-bearing. `Drop::drop` wipes `data` first; the fields are then
    // dropped in declaration order, so the page lock is released while the allocation is
    // still alive and only afterwards is the buffer freed (wipe -> unlock -> free). The
    // reverse order would call `munlock` on memory that has already been returned to the
    // allocator, and possibly unmapped or handed to another thread.
    _lock: Option<region::LockGuard>,
    data: Box<[u8; N]>,
}

#[cfg(feature = "region")]
impl<const N: usize> LockedSecret<N> {
    /// Allocate a zero-initialized, page-locked secret buffer.
    ///
    /// # Errors
    /// Returns [`QryptonError::HardeningUnavailable`] if the OS refuses to lock the page
    /// (for instance, due to `RLIMIT_MEMLOCK` quota exhaustion).
    pub fn zeroed() -> Result<Self> {
        let data = Box::new([0u8; N]);
        let lock = if N == 0 {
            None
        } else {
            let guard =
                region::lock(data.as_ptr(), N).map_err(|_| QryptonError::HardeningUnavailable)?;
            Some(guard)
        };
        Ok(Self { _lock: lock, data })
    }

    /// Move an existing array into a page-locked buffer, wiping the caller's stack copy.
    ///
    /// # Errors
    /// Returns [`QryptonError::HardeningUnavailable`] if page locking fails; the caller's
    /// input buffer is still wiped before returning the error.
    pub fn from_array(mut bytes: [u8; N]) -> Result<Self> {
        let res = Self::zeroed();
        match res {
            Ok(mut locked) => {
                locked.data.copy_from_slice(&bytes);
                bytes.zeroize();
                Ok(locked)
            }
            Err(e) => {
                bytes.zeroize();
                Err(e)
            }
        }
    }

    /// Borrow the locked bytes for a cryptographic operation.
    #[must_use]
    pub fn expose(&self) -> &[u8; N] {
        &self.data
    }

    /// Mutably borrow the locked bytes (e.g., to fill directly from `QryptonRng`).
    #[must_use]
    pub fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.data
    }

    /// Construct a page-locked secret from an exact-length byte slice.
    ///
    /// # Errors
    /// * [`QryptonError::InvalidLength`] if `slice.len() != N`.
    /// * [`QryptonError::HardeningUnavailable`] if OS page locking fails.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self> {
        let arr: &[u8; N] = slice.try_into().map_err(|_| QryptonError::InvalidLength)?;
        let mut locked = Self::zeroed()?;
        locked.data.copy_from_slice(arr);
        Ok(locked)
    }

    /// Borrow the locked bytes as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.data.as_slice()
    }

    /// Length of this locked buffer in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` when `N == 0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }
}

#[cfg(feature = "region")]
impl<const N: usize> ConstantTimeEq for LockedSecret<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.data.as_slice().ct_eq(other.data.as_slice())
    }
}

#[cfg(feature = "region")]
impl<const N: usize> fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockedSecret([REDACTED])")
    }
}

#[cfg(feature = "region")]
impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        // Wipe while `_lock` is still active so swapped-out plaintext is impossible.
        self.data.zeroize();
    }
}

#[cfg(feature = "region")]
impl<const N: usize> ZeroizeOnDrop for LockedSecret<N> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_runs_cleanly() {
        let report = harden_process();
        assert!(report.is_ok());
    }

    #[cfg(feature = "region")]
    #[test]
    fn locked_secret_redacts_and_compares_ct() -> Result<()> {
        let a = LockedSecret::from_array([0x42u8; 32])?;
        let b = LockedSecret::from_array([0x42u8; 32])?;
        let c = LockedSecret::from_array([0x43u8; 32])?;
        assert_eq!(format!("{a:?}"), "LockedSecret([REDACTED])");
        assert!(bool::from(a.ct_eq(&b)));
        assert!(!bool::from(a.ct_eq(&c)));
        Ok(())
    }

    /// A multi-page buffer is large enough for allocators to give it a mapping of its own,
    /// which is unmapped again as soon as the buffer is freed. Dropping it must therefore
    /// release the page lock before the memory goes away.
    #[cfg(feature = "region")]
    #[test]
    fn locked_secret_large_buffer_roundtrips_and_drops_cleanly() {
        const LEN: usize = 256 * 1024;
        for _ in 0..8 {
            // Locking this much can legitimately exceed `RLIMIT_MEMLOCK`; that is not a failure.
            let Ok(mut secret) = LockedSecret::<LEN>::zeroed() else {
                return;
            };
            secret.expose_mut().fill(0xA5);
            assert_eq!(secret.len(), LEN);
            assert!(secret.as_slice().iter().all(|&b| b == 0xA5));
            drop(secret);
        }
    }
}
