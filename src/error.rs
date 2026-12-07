//! Qrypton error type.
//!
//! Design rules:
//! * Errors never carry secret-dependent data, byte offsets, or the identity of the
//!   sub-primitive that failed. A forged hybrid signature yields exactly
//!   [`QryptonError::VerificationFailed`], whether Ed25519, ML-DSA-87, or both rejected it.
//! * AEAD tag failures, key-commitment mismatches and envelope transcript mismatches
//!   all collapse into [`QryptonError::AuthenticationFailed`], so an attacker cannot
//!   use the error as a padding/format oracle.
//! * `Display` strings are static and generic, so they are safe to log.

use core::fmt;

/// Every fallible operation in Qrypton returns this error type.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum QryptonError {
    /// Input had the wrong length or trailing bytes.
    InvalidLength,
    /// Input was the right length but is not a canonical encoding (bad magic, kind tag,
    /// non-canonical field element, malformed point, reserved bits set, and so on).
    InvalidEncoding,
    /// The protocol version is not supported. No downgrade negotiation happens.
    UnsupportedVersion,
    /// The cipher suite identifier is not supported or does not match the expected one.
    UnsupportedSuite,
    /// Decryption, key commitment, or transcript authentication failed.
    AuthenticationFailed,
    /// A hybrid (or root) signature failed verification.
    VerificationFailed,
    /// A key-agreement input was degenerate (e.g. X25519 small-order point).
    InvalidKeyAgreement,
    /// The OS entropy source failed or did not pass the SP 800-90B health tests.
    EntropyFailure,
    /// An application context string was longer than 255 bytes.
    ContextTooLong,
    /// A hard protocol limit was hit (message counter, stream chunk count, maximum payload
    /// size, or the window of unacknowledged ratchet steps: see
    /// [`QryptonSession::ratchet_send`](crate::ratchet::QryptonSession::ratchet_send)).
    LimitExceeded,
    /// The API was used in the wrong order (e.g. stream data after the final chunk,
    /// or a stream that ended without its authenticated final chunk).
    InvalidState,
    /// An underlying cryptographic primitive reported an internal failure.
    CryptoFailure,
    /// Memory locking or process hardening could not be applied.
    HardeningUnavailable,
    /// An I/O operation in a streaming helper failed. Details are not kept.
    Io,
}

impl QryptonError {
    /// A short, static, log-safe description.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidLength => "qrypton: invalid length",
            Self::InvalidEncoding => "qrypton: invalid encoding",
            Self::UnsupportedVersion => "qrypton: unsupported protocol version",
            Self::UnsupportedSuite => "qrypton: unsupported cipher suite",
            Self::AuthenticationFailed => "qrypton: authentication failed",
            Self::VerificationFailed => "qrypton: signature verification failed",
            Self::InvalidKeyAgreement => "qrypton: invalid key agreement input",
            Self::EntropyFailure => "qrypton: entropy source failure",
            Self::ContextTooLong => "qrypton: context string too long",
            Self::LimitExceeded => "qrypton: protocol limit exceeded",
            Self::InvalidState => "qrypton: invalid state",
            Self::CryptoFailure => "qrypton: cryptographic primitive failure",
            Self::HardeningUnavailable => "qrypton: hardening unavailable",
            Self::Io => "qrypton: i/o failure",
        }
    }
}

impl fmt::Debug for QryptonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for QryptonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::error::Error for QryptonError {}

impl From<std::io::Error> for QryptonError {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

/// Convenience alias.
pub type Result<T> = core::result::Result<T, QryptonError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_static_and_generic() {
        let e = QryptonError::VerificationFailed;
        assert_eq!(format!("{e}"), "qrypton: signature verification failed");
        assert_eq!(format!("{e:?}"), format!("{e}"));
    }
}
