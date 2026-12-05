//! Qrypton CSPRNG: kernel entropy, SP 800-90B health tests, and SHAKE256 extraction.
//!
//! Construction for every `fill(out)` request:
//!
//! ```text
//! E_os  <- getrandom(64)                         // kernel CSPRNG via syscall only
//! HT(E_os)                                        // continuous RCT + APT (NIST SP 800-90B 4.4)
//! E_hw  <- RDSEED(64)  if feature "hw-rng" && CPU supports it, else empty
//! out   <- SHAKE256("QRYPTON-ENTROPY-v1" || ctr || |out| || E_os || |E_hw| || E_hw)[0..|out|]
//! ```
//!
//! * The language's standard PRNG and time-based seeds are never used.
//! * Hardware entropy is *mixed in* and never trusted alone. A backdoored RDSEED
//!   cannot lower the min-entropy below that of the kernel source.
//! * The health tests run in constant time with respect to the sampled bytes (no
//!   data-dependent branches). Only the aggregated pass/fail bit is branched on.
//! * Once a health test fails, the generator latches into a failed state and
//!   refuses all further requests with [`QryptonError::EntropyFailure`].

use crate::error::{QryptonError, Result};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const DOMAIN: &[u8] = b"QRYPTON-ENTROPY-v1";

/// Bytes of kernel entropy drawn per request (512 bits).
const OS_DRAW: usize = 64;
/// Bytes of kernel entropy consumed by the SP 800-90B start-up health test.
pub const STARTUP_SAMPLES: usize = 1024;

/// Conservative assessed min-entropy per 8-bit sample used to size the cutoffs.
/// Kernel output is conditioned and should be ~8 bits/byte; we claim only 6.
pub const ASSESSED_MIN_ENTROPY_BITS: u32 = 6;
/// Repetition Count Test cutoff: `C = 1 + ceil(-log2(alpha) / H)` with alpha = 2^-40, H = 6.
pub const RCT_CUTOFF: u32 = 8;
/// Adaptive Proportion Test window for non-binary sources (SP 800-90B 4.4.2).
pub const APT_WINDOW: u32 = 512;
/// Adaptive Proportion Test cutoff: `1 + CRITBINOM(W-1, 2^-H, 1-alpha)` + 1 (for the first
/// sample) with W = 512, H = 6, alpha = 2^-40, computed exactly with rational arithmetic.
pub const APT_CUTOFF: u32 = 36;

/// Compile-time guarantee that the SHAKE256 sponge state wipes itself on drop.
const _: fn() = || {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<Shake256>();
};

/// Constant-time continuous health tester (Repetition Count + Adaptive Proportion).
#[derive(Default)]
struct HealthTester {
    started: bool,
    rct_last: u8,
    rct_count: u32,
    apt_first: u8,
    apt_count: u32,
    apt_index: u32,
    failed: bool,
}

impl HealthTester {
    /// Feed samples. Branch-free in the sample *values*; loops and `apt_index`
    /// depend only on public lengths.
    fn feed(&mut self, samples: &[u8]) -> Result<()> {
        if self.failed {
            return Err(QryptonError::EntropyFailure);
        }
        let mut fail = Choice::from(0u8);
        for &b in samples {
            // --- Repetition Count Test ---------------------------------------------
            if self.started {
                let same = b.ct_eq(&self.rct_last);
                let incremented = self.rct_count.saturating_add(1);
                self.rct_count = u32::conditional_select(&1u32, &incremented, same);
            } else {
                self.started = true;
                self.rct_count = 1;
            }
            self.rct_last = b;
            fail |= self.rct_count.ct_gt(&(RCT_CUTOFF - 1));

            // --- Adaptive Proportion Test ------------------------------------------
            if self.apt_index == 0 {
                self.apt_first = b;
                self.apt_count = 1;
            } else {
                let same = b.ct_eq(&self.apt_first);
                self.apt_count = self.apt_count.saturating_add(u32::from(same.unwrap_u8()));
            }
            fail |= self.apt_count.ct_gt(&(APT_CUTOFF - 1));
            self.apt_index = self.apt_index.saturating_add(1);
            if self.apt_index >= APT_WINDOW {
                self.apt_index = 0;
            }
        }
        if bool::from(fail) {
            self.failed = true;
            return Err(QryptonError::EntropyFailure);
        }
        Ok(())
    }
}

impl Drop for HealthTester {
    fn drop(&mut self) {
        self.rct_last.zeroize();
        self.rct_count.zeroize();
        self.apt_first.zeroize();
        self.apt_count.zeroize();
        self.apt_index.zeroize();
    }
}

impl ZeroizeOnDrop for HealthTester {}

/// Qrypton's health-tested cryptographically secure RNG.
///
/// It is deliberately not `Clone` or `Copy`, so two handles can never share a state.
pub struct QryptonRng {
    health: HealthTester,
    counter: u64,
}

impl Drop for QryptonRng {
    fn drop(&mut self) {
        self.counter.zeroize();
    }
}

impl ZeroizeOnDrop for QryptonRng {}

impl core::fmt::Debug for QryptonRng {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("QryptonRng([REDACTED])")
    }
}

impl QryptonRng {
    /// Instantiate the generator. Runs the SP 800-90B start-up health test over
    /// [`STARTUP_SAMPLES`] bytes of kernel entropy, which are then discarded.
    ///
    /// # Errors
    /// [`QryptonError::EntropyFailure`] if the kernel source is unavailable or the
    /// start-up test fails.
    pub fn new() -> Result<Self> {
        let mut rng = Self {
            health: HealthTester::default(),
            counter: 0,
        };
        let mut startup = Zeroizing::new([0u8; STARTUP_SAMPLES]);
        getrandom::fill(startup.as_mut_slice()).map_err(|_| QryptonError::EntropyFailure)?;
        rng.health.feed(startup.as_slice())?;
        Ok(rng)
    }

    /// Fill `out` with extractor output.
    ///
    /// # Errors
    /// [`QryptonError::EntropyFailure`] if the kernel source fails or a health test
    /// trips. In that case `out` is zeroed.
    pub fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        let res = self.fill_inner(out);
        if res.is_err() {
            out.zeroize();
        }
        res
    }

    fn fill_inner(&mut self, out: &mut [u8]) -> Result<()> {
        let mut os = Zeroizing::new([0u8; OS_DRAW]);
        getrandom::fill(os.as_mut_slice()).map_err(|_| QryptonError::EntropyFailure)?;
        self.health.feed(os.as_slice())?;

        let mut hw = Zeroizing::new([0u8; OS_DRAW]);
        let hw_len: u64 = if hw::fill(hw.as_mut_slice()) {
            OS_DRAW as u64
        } else {
            0
        };

        let mut xof = Shake256::default();
        xof.update(DOMAIN);
        xof.update(&self.counter.to_be_bytes());
        xof.update(&(out.len() as u64).to_be_bytes());
        xof.update(os.as_slice());
        xof.update(&hw_len.to_be_bytes());
        if hw_len != 0 {
            xof.update(hw.as_slice());
        }
        let next_counter = self
            .counter
            .checked_add(1)
            .ok_or(QryptonError::LimitExceeded)?;
        let mut reader = xof.finalize_xof();
        reader.read(out);
        self.counter = next_counter;
        Ok(())
    }

    /// Return `N` fresh random bytes in a self-wiping container.
    ///
    /// # Errors
    /// See [`QryptonRng::fill`].
    pub fn bytes<const N: usize>(&mut self) -> Result<Zeroizing<[u8; N]>> {
        let mut buf = Zeroizing::new([0u8; N]);
        self.fill(buf.as_mut_slice())?;
        Ok(buf)
    }
}

impl rand_core::TryRng for QryptonRng {
    type Error = QryptonError;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let b = self.bytes::<4>()?;
        Ok(u32::from_le_bytes(*b))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let b = self.bytes::<8>()?;
        Ok(u64::from_le_bytes(*b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        self.fill(dst)
    }
}

impl rand_core::TryCryptoRng for QryptonRng {}

// ---------------------------------------------------------------------------------
// Optional hardware entropy (x86_64 RDSEED). This is the only `unsafe` code in the
// crate. It is feature-gated, runtime-detected, and its output is only ever mixed
// into SHAKE256 next to kernel entropy.
// ---------------------------------------------------------------------------------
#[cfg(all(feature = "hw-rng", target_arch = "x86_64"))]
mod hw {
    use zeroize::Zeroize;

    #[allow(unsafe_code)]
    #[target_feature(enable = "rdseed")]
    unsafe fn rdseed64() -> Option<u64> {
        let mut v = 0u64;
        for _ in 0..128 {
            // SAFETY: only reachable after `is_x86_feature_detected!("rdseed")` returned true.
            #[allow(unused_unsafe)]
            let ok = unsafe { core::arch::x86_64::_rdseed64_step(&mut v) };
            if ok == 1 {
                let out = v;
                v.zeroize();
                return Some(out);
            }
            core::hint::spin_loop();
        }
        v.zeroize();
        None
    }

    #[allow(unsafe_code)]
    pub(super) fn fill(out: &mut [u8]) -> bool {
        if !std::is_x86_feature_detected!("rdseed") {
            return false;
        }
        for chunk in out.chunks_mut(8) {
            // SAFETY: the CPU feature was detected at runtime just above.
            let Some(mut word) = (unsafe { rdseed64() }) else {
                out.zeroize();
                return false;
            };
            let mut bytes = word.to_le_bytes();
            word.zeroize();
            for (dst, src) in chunk.iter_mut().zip(bytes.iter()) {
                *dst = *src;
            }
            bytes.zeroize();
        }
        true
    }
}

#[cfg(not(all(feature = "hw-rng", target_arch = "x86_64")))]
mod hw {
    /// No hardware entropy on this target / configuration.
    pub(super) fn fill(_out: &mut [u8]) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_and_fill() -> Result<()> {
        let mut rng = QryptonRng::new()?;
        let a = rng.bytes::<32>()?;
        let b = rng.bytes::<32>()?;
        assert_ne!(*a, *b);
        assert_ne!(*a, [0u8; 32]);
        Ok(())
    }

    #[test]
    fn rct_detects_stuck_source() {
        let mut ht = HealthTester::default();
        assert_eq!(
            ht.feed(&[0xAA; RCT_CUTOFF as usize]),
            Err(QryptonError::EntropyFailure)
        );
        // Latched failure.
        assert_eq!(ht.feed(&[1, 2, 3]), Err(QryptonError::EntropyFailure));
    }

    #[test]
    fn rct_accepts_short_runs() {
        let mut ht = HealthTester::default();
        let mut data = vec![];
        for i in 0..200u8 {
            data.extend_from_slice(&[i; (RCT_CUTOFF - 1) as usize]);
        }
        // APT would trip on this pattern only if one value dominated a window;
        // with 7-long runs a window of 512 holds at most 7..14 of the first value.
        assert!(ht.feed(&data).is_ok());
    }

    #[test]
    fn apt_detects_biased_source() {
        let mut ht = HealthTester::default();
        // Alternate 0x00 / x so RCT never trips, but 0x00 dominates the window.
        let mut data = vec![];
        for i in 0..APT_WINDOW {
            data.push(if i % 2 == 0 { 0 } else { (i % 251) as u8 + 1 });
        }
        assert_eq!(ht.feed(&data), Err(QryptonError::EntropyFailure));
    }

    #[test]
    fn implements_try_crypto_rng() -> Result<()> {
        use rand_core::TryRng;
        let mut rng = QryptonRng::new()?;
        let x = rng.try_next_u64()?;
        let y = rng.try_next_u64()?;
        assert_ne!(x, y);
        Ok(())
    }
}
