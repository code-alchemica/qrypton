//! Pull-request sign-offs backed by Qrypton hybrid signatures
//! (**Ed25519 + FIPS 204 ML-DSA-87**).
//!
//! A sign-off is a hybrid signature over a canonical, domain-separated statement that
//! names the repository, the pull request, its base branch and the exact head commit:
//!
//! ```text
//! qrypton-pr-signoff-v1
//! repo:<owner>/<name>
//! pr:<number>
//! base:<branch>
//! sha:<commit>
//! ```
//!
//! The maintainer signs that statement locally and posts the result as a pull-request
//! comment. The verifier rebuilds the statement from values it obtains itself (never from
//! the comment), looks up the public keys registered for the commenter in an
//! `authorized_keys` file, and accepts the sign-off only if one of those keys verifies.
//!
//! Every error message produced here is either static or built from values that already
//! passed validation, so it is safe to echo back into a pull-request comment.

use base64ct::{Base64, Encoding};
use core::fmt;
use qrypton::sig::SIGNING_SEED_LEN;
use qrypton::{QryptonError, QryptonRng, QryptonSignature, QryptonSigningKey, QryptonVerifyingKey};
use zeroize::Zeroizing;

/// Domain-separation context bound into every sign-off signature.
pub const CONTEXT: &[u8] = b"qrypton-pr-signoff-v1";

/// First line of a sign-off comment.
pub const TRIGGER: &str = "/qrypton-signoff";

/// Opening marker of the armored signature block.
pub const ARMOR_BEGIN: &str = "-----BEGIN QRYPTON SIGNOFF-----";

/// Closing marker of the armored signature block.
pub const ARMOR_END: &str = "-----END QRYPTON SIGNOFF-----";

/// Largest comment body the parser accepts (GitHub's own comment limit).
pub const MAX_COMMENT_LEN: usize = 65_536;

/// Largest `authorized_keys` file the parser accepts.
pub const MAX_AUTHORIZED_KEYS_LEN: usize = 1 << 20;

/// Largest number of keys an `authorized_keys` file may register.
pub const MAX_AUTHORIZED_KEYS: usize = 64;

/// Base64 characters per line inside the armored block.
const ARMOR_LINE_LEN: usize = 64;

/// Upper bound on Base64 characters inside the armored block (a 4691-byte signature
/// encodes to 6256 characters; anything longer cannot be a signature).
const MAX_ARMOR_LEN: usize = 8192;

/// Reasons a sign-off request, comment or key file is rejected.
#[derive(Debug)]
pub enum SignoffError {
    /// A request field (`repo`, `pr`, `base`, `sha`, `login`, seed) is malformed.
    InvalidField {
        /// Name of the offending field.
        field: &'static str,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The comment is not a well-formed sign-off comment.
    MalformedComment(&'static str),
    /// The `authorized_keys` file is malformed. The whole file is rejected (fail closed).
    MalformedKeys {
        /// 1-based line number (`0` when the problem is not tied to one line).
        line: usize,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The comment states a different commit than the pull request's current head.
    StaleSignoff {
        /// Commit named by the comment.
        signed: String,
        /// Current head commit of the pull request.
        head: String,
    },
    /// No key is registered for the commenting account.
    UnknownSigner,
    /// The signature does not verify under any key registered for the commenter.
    BadSignature,
    /// The underlying cryptographic operation failed.
    Crypto(QryptonError),
}

impl fmt::Display for SignoffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::MalformedComment(reason) => write!(f, "malformed sign-off comment: {reason}"),
            Self::MalformedKeys { line: 0, reason } => {
                write!(f, "malformed authorized_keys: {reason}")
            }
            Self::MalformedKeys { line, reason } => {
                write!(f, "malformed authorized_keys (line {line}): {reason}")
            }
            Self::StaleSignoff { signed, head } => write!(
                f,
                "the sign-off is for commit {signed}, but the pull request head is now {head}; \
                 review the new head and sign again"
            ),
            Self::UnknownSigner => {
                f.write_str("no sign-off key is registered for this account in authorized_keys")
            }
            Self::BadSignature => f.write_str(
                "the signature does not verify for this pull request head under any key \
                 registered for this account",
            ),
            Self::Crypto(err) => write!(f, "{err}"),
        }
    }
}

impl core::error::Error for SignoffError {}

/// Convenience alias.
pub type Result<T> = core::result::Result<T, SignoffError>;

const fn invalid(field: &'static str, reason: &'static str) -> SignoffError {
    SignoffError::InvalidField { field, reason }
}

/// Validate and lowercase a GitHub account name.
///
/// # Errors
/// [`SignoffError::InvalidField`] unless `login` is 1–39 ASCII letters, digits, `-` or `_`
/// and neither starts nor ends with `-`.
pub fn normalize_login(login: &str) -> Result<String> {
    let ok = !login.is_empty()
        && login.len() <= 39
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !login.starts_with('-')
        && !login.ends_with('-');
    if ok {
        Ok(login.to_ascii_lowercase())
    } else {
        Err(invalid("login", "not a GitHub account name"))
    }
}

fn normalize_repo(repo: &str) -> Result<String> {
    let bad = || invalid("repo", "expected `<owner>/<name>`");
    let (owner, name) = repo.split_once('/').ok_or_else(bad)?;
    let owner = normalize_login(owner).map_err(|_| bad())?;
    let name_ok = !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !name_ok {
        return Err(bad());
    }
    Ok(format!("{owner}/{}", name.to_ascii_lowercase()))
}

fn parse_pr(pr: &str) -> Result<u64> {
    let bad = || invalid("pr", "expected a positive pull-request number");
    let canonical = !pr.is_empty()
        && pr.len() <= 19
        && pr.bytes().all(|b| b.is_ascii_digit())
        && !pr.starts_with('0');
    if !canonical {
        return Err(bad());
    }
    pr.parse::<u64>().map_err(|_| bad())
}

fn normalize_base(base: &str) -> Result<String> {
    let ok = !base.is_empty()
        && base.len() <= 255
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
        && !base.starts_with(['-', '/', '.'])
        && !base.ends_with(['/', '.'])
        && !base.contains("..")
        && !base.contains("//");
    if ok {
        Ok(base.to_owned())
    } else {
        Err(invalid("base", "not a plain branch name"))
    }
}

fn normalize_sha(sha: &str) -> Result<String> {
    let ok = (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit());
    if ok {
        Ok(sha.to_ascii_lowercase())
    } else {
        Err(invalid(
            "sha",
            "expected a full 40- or 64-character commit id",
        ))
    }
}

/// Lowercase hexadecimal encoding (for public fingerprints only).
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    out
}

/// Lowercase hexadecimal fingerprint of a hybrid verifying key.
#[must_use]
pub fn fingerprint_hex(key: &QryptonVerifyingKey) -> String {
    hex(key.fingerprint())
}

/// What a sign-off approves: one head commit of one pull request into one base branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    repo: String,
    pr: u64,
    base: String,
    sha: String,
}

impl Request {
    /// Validate and normalize the four fields of a sign-off request.
    ///
    /// Repository and commit id are lowercased; the pull-request number must be a
    /// canonical positive decimal; the base must be a plain branch name. None of the
    /// accepted values can contain a line break, so [`Request::message`] is unambiguous.
    ///
    /// # Errors
    /// [`SignoffError::InvalidField`] naming the first field that is malformed.
    pub fn new(repo: &str, pr: &str, base: &str, sha: &str) -> Result<Self> {
        Ok(Self {
            repo: normalize_repo(repo)?,
            pr: parse_pr(pr)?,
            base: normalize_base(base)?,
            sha: normalize_sha(sha)?,
        })
    }

    /// Normalized `<owner>/<name>`.
    #[must_use]
    pub fn repo(&self) -> &str {
        &self.repo
    }

    /// Pull-request number.
    #[must_use]
    pub const fn pr(&self) -> u64 {
        self.pr
    }

    /// Base branch.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Normalized head commit id.
    #[must_use]
    pub fn sha(&self) -> &str {
        &self.sha
    }

    /// The canonical statement that is signed.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        format!(
            "qrypton-pr-signoff-v1\nrepo:{}\npr:{}\nbase:{}\nsha:{}\n",
            self.repo, self.pr, self.base, self.sha
        )
        .into_bytes()
    }
}

/// Sign a request with a hybrid signing key (hedged ML-DSA-87 signing).
///
/// # Errors
/// [`SignoffError::Crypto`] if signing or entropy generation fails.
pub fn sign(
    request: &Request,
    key: &QryptonSigningKey,
    rng: &mut QryptonRng,
) -> Result<QryptonSignature> {
    key.sign(&request.message(), CONTEXT, rng)
        .map_err(SignoffError::Crypto)
}

/// Render the pull-request comment that carries a sign-off.
///
/// Only the armored signature is trusted by the verifier; the other lines are there for
/// humans (and to turn a stale sign-off into a clear error).
#[must_use]
pub fn render_comment(
    request: &Request,
    key: &QryptonVerifyingKey,
    signature: &QryptonSignature,
) -> String {
    let encoded = Base64::encode_string(&signature.to_bytes());
    let short_sha: String = request.sha.chars().take(12).collect();

    let mut out = String::with_capacity(encoded.len().saturating_add(1024));
    out.push_str(TRIGGER);
    out.push_str("\n\n<details>\n<summary>Qrypton hybrid sign-off (Ed25519 + ML-DSA-87) of <code>");
    out.push_str(&short_sha);
    out.push_str("</code></summary>\n\n```text\n");
    for (label, value) in [
        ("repo", request.repo.clone()),
        ("pr", request.pr.to_string()),
        ("base", request.base.clone()),
        ("sha", request.sha.clone()),
        ("key", fingerprint_hex(key)),
    ] {
        out.push_str(label);
        out.push_str(": ");
        out.push_str(&value);
        out.push('\n');
    }
    out.push_str(ARMOR_BEGIN);
    out.push('\n');
    let mut column = 0usize;
    for ch in encoded.chars() {
        if column == ARMOR_LINE_LEN {
            out.push('\n');
            column = 0;
        }
        out.push(ch);
        column = column.saturating_add(1);
    }
    out.push('\n');
    out.push_str(ARMOR_END);
    out.push_str("\n```\n\n</details>\n");
    out
}

/// A sign-off comment after parsing.
#[derive(Debug)]
pub struct ParsedComment {
    /// The decoded hybrid signature.
    pub signature: QryptonSignature,
    /// The commit the comment says it signed, if it says so. Informational only.
    pub claimed_sha: Option<String>,
}

/// Parse a sign-off comment.
///
/// # Errors
/// [`SignoffError::MalformedComment`] unless the body starts with [`TRIGGER`] and carries
/// exactly one armored block that decodes to a signature of the exact expected length.
pub fn parse_comment(body: &str) -> Result<ParsedComment> {
    enum State {
        Before,
        Inside,
        After,
    }

    if body.len() > MAX_COMMENT_LEN {
        return Err(SignoffError::MalformedComment("comment is too large"));
    }
    let mut lines = body.lines().map(str::trim);
    if lines.next() != Some(TRIGGER) {
        return Err(SignoffError::MalformedComment(
            "the first line must be `/qrypton-signoff`",
        ));
    }

    let mut state = State::Before;
    let mut encoded = String::new();
    let mut claimed_sha = None;
    for line in lines {
        match state {
            State::Before => {
                if line == ARMOR_BEGIN {
                    state = State::Inside;
                } else if line == ARMOR_END {
                    return Err(SignoffError::MalformedComment(
                        "end marker without a begin marker",
                    ));
                } else if let Some(value) = line.strip_prefix("sha:") {
                    if claimed_sha.is_some() {
                        return Err(SignoffError::MalformedComment("more than one `sha:` line"));
                    }
                    let sha = normalize_sha(value.trim()).map_err(|_| {
                        SignoffError::MalformedComment("the `sha:` line is not a full commit id")
                    })?;
                    claimed_sha = Some(sha);
                }
            }
            State::Inside => {
                if line == ARMOR_END {
                    state = State::After;
                } else if line == ARMOR_BEGIN {
                    return Err(SignoffError::MalformedComment(
                        "more than one signature block",
                    ));
                } else {
                    let base64_only = line
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
                    if !base64_only || encoded.len().saturating_add(line.len()) > MAX_ARMOR_LEN {
                        return Err(SignoffError::MalformedComment(
                            "the signature block is not Base64 of a hybrid signature",
                        ));
                    }
                    encoded.push_str(line);
                }
            }
            State::After => {
                if line == ARMOR_BEGIN || line == ARMOR_END {
                    return Err(SignoffError::MalformedComment(
                        "more than one signature block",
                    ));
                }
            }
        }
    }
    if !matches!(state, State::After) {
        return Err(SignoffError::MalformedComment(
            "no complete signature block found",
        ));
    }

    let bytes = Base64::decode_vec(&encoded).map_err(|_| {
        SignoffError::MalformedComment("the signature block is not Base64 of a hybrid signature")
    })?;
    let signature = QryptonSignature::from_bytes(&bytes)
        .map_err(|_| SignoffError::MalformedComment("the signature block has the wrong length"))?;
    Ok(ParsedComment {
        signature,
        claimed_sha,
    })
}

/// One registered sign-off key: a GitHub account and a hybrid verifying key.
#[derive(Clone)]
pub struct AuthorizedKey {
    login: String,
    key: QryptonVerifyingKey,
}

impl AuthorizedKey {
    /// Lowercased GitHub account the key belongs to.
    #[must_use]
    pub fn login(&self) -> &str {
        &self.login
    }

    /// The hybrid verifying key.
    #[must_use]
    pub const fn key(&self) -> &QryptonVerifyingKey {
        &self.key
    }
}

impl fmt::Debug for AuthorizedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AuthorizedKey({} {})",
            self.login,
            fingerprint_hex(&self.key)
        )
    }
}

/// Render the `authorized_keys` line that registers `key` for `login`.
///
/// # Errors
/// [`SignoffError::InvalidField`] if `login` is not a GitHub account name.
pub fn authorized_keys_line(login: &str, key: &QryptonVerifyingKey) -> Result<String> {
    let login = normalize_login(login)?;
    Ok(format!(
        "{login} {}",
        Base64::encode_string(&key.to_bytes())
    ))
}

/// Parse an `authorized_keys` file: one `<github-login> <base64-verifying-key>` per line,
/// with blank lines and `#` comments ignored.
///
/// Any malformed line rejects the whole file, so a damaged file can never silently drop
/// to a smaller (or different) set of signers.
///
/// # Errors
/// [`SignoffError::MalformedKeys`] naming the first offending line.
pub fn parse_authorized_keys(text: &str) -> Result<Vec<AuthorizedKey>> {
    if text.len() > MAX_AUTHORIZED_KEYS_LEN {
        return Err(SignoffError::MalformedKeys {
            line: 0,
            reason: "file is too large",
        });
    }
    let mut keys = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index.saturating_add(1);
        let entry = raw.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        let bad = |reason| SignoffError::MalformedKeys { line, reason };
        let mut fields = entry.split_ascii_whitespace();
        let (Some(login), Some(encoded), None) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(bad("expected `<github-login> <base64-verifying-key>`"));
        };
        let login = normalize_login(login).map_err(|_| bad("not a GitHub account name"))?;
        let bytes = Base64::decode_vec(encoded).map_err(|_| bad("the key is not valid Base64"))?;
        let key = QryptonVerifyingKey::from_bytes(&bytes)
            .map_err(|_| bad("the key is not a valid hybrid verifying key"))?;
        if keys.len() >= MAX_AUTHORIZED_KEYS {
            return Err(bad("too many keys"));
        }
        keys.push(AuthorizedKey { login, key });
    }
    Ok(keys)
}

/// A sign-off that verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// Lowercased GitHub account whose key verified.
    pub login: String,
    /// Lowercase hexadecimal fingerprint of the key that verified.
    pub fingerprint: String,
}

/// Verify the sign-off carried by `comment`, posted by `login`, for `request`.
///
/// `request` and `login` must come from a trusted source (the GitHub API), never from the
/// comment. Only keys registered for exactly this account are tried.
///
/// # Errors
/// * [`SignoffError::InvalidField`] if `login` is not a GitHub account name.
/// * [`SignoffError::UnknownSigner`] if no key is registered for `login`.
/// * [`SignoffError::MalformedComment`] if the comment cannot be parsed.
/// * [`SignoffError::StaleSignoff`] if the comment names a different commit.
/// * [`SignoffError::BadSignature`] if no registered key verifies the signature.
pub fn verify(
    request: &Request,
    login: &str,
    keys: &[AuthorizedKey],
    comment: &str,
) -> Result<Verified> {
    let login = normalize_login(login)?;
    let candidates: Vec<&AuthorizedKey> = keys.iter().filter(|k| k.login == login).collect();
    if candidates.is_empty() {
        return Err(SignoffError::UnknownSigner);
    }

    let parsed = parse_comment(comment)?;
    if let Some(signed) = parsed.claimed_sha {
        if signed != request.sha {
            return Err(SignoffError::StaleSignoff {
                signed,
                head: request.sha.clone(),
            });
        }
    }

    let message = request.message();
    for candidate in candidates {
        if candidate
            .key
            .verify(&message, CONTEXT, &parsed.signature)
            .is_ok()
        {
            return Ok(Verified {
                login,
                fingerprint: fingerprint_hex(&candidate.key),
            });
        }
    }
    Err(SignoffError::BadSignature)
}

/// Generate a fresh hybrid signing key from Qrypton's health-tested CSPRNG.
///
/// # Errors
/// [`SignoffError::Crypto`] if entropy generation fails.
pub fn generate_key(rng: &mut QryptonRng) -> Result<QryptonSigningKey> {
    QryptonSigningKey::generate(rng).map_err(SignoffError::Crypto)
}

/// Encode a signing key's 64-byte secret seed as Base64 inside a self-zeroizing buffer.
#[must_use]
pub fn encode_seed(key: &QryptonSigningKey) -> Zeroizing<String> {
    let seed = key.export_seed();
    Zeroizing::new(Base64::encode_string(seed.as_slice()))
}

/// Rebuild a signing key from the Base64 seed written by [`encode_seed`].
///
/// # Errors
/// [`SignoffError::InvalidField`] if `text` is not Base64 of exactly 64 bytes, or
/// [`SignoffError::Crypto`] if the seed is rejected.
pub fn decode_seed(text: &str) -> Result<QryptonSigningKey> {
    let bad = || invalid("seed file", "expected the Base64 seed written by `keygen`");
    // Three spare bytes so a seed that is too long is detected instead of truncated.
    let mut buffer = Zeroizing::new([0u8; SIGNING_SEED_LEN + 3]);
    let decoded = Base64::decode(text.trim(), buffer.as_mut_slice()).map_err(|_| bad())?;
    let mut seed = Zeroizing::new([0u8; SIGNING_SEED_LEN]);
    if decoded.len() != seed.len() {
        return Err(bad());
    }
    seed.copy_from_slice(decoded);
    QryptonSigningKey::from_seed(&seed).map_err(SignoffError::Crypto)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = core::result::Result<(), Box<dyn core::error::Error>>;

    const REPO: &str = "code-alchemica/qrypton";
    const SHA_A: &str = "a645986b3d59b352bc852d65c7e05b6ae668754a";
    const SHA_B: &str = "90f480f5c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6";

    struct Fixture {
        rng: QryptonRng,
        key: QryptonSigningKey,
        keys: Vec<AuthorizedKey>,
    }

    fn fixture() -> core::result::Result<Fixture, Box<dyn core::error::Error>> {
        let mut rng = QryptonRng::new()?;
        let key = generate_key(&mut rng)?;
        let line = authorized_keys_line("Alice", key.verifying_key())?;
        let keys = parse_authorized_keys(&line)?;
        Ok(Fixture { rng, key, keys })
    }

    fn signed_comment(fx: &mut Fixture, request: &Request) -> Result<String> {
        let signature = sign(request, &fx.key, &mut fx.rng)?;
        Ok(render_comment(request, fx.key.verifying_key(), &signature))
    }

    /// Drop the informational `sha:` line so the signature itself is what gets tested.
    fn without_sha_line(comment: &str) -> String {
        comment
            .lines()
            .filter(|line| !line.starts_with("sha:"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn message_format_is_pinned() -> TestResult {
        let request = Request::new("Code-Alchemica/Qrypton", "8", "main", &SHA_A.to_uppercase())?;
        assert_eq!(
            request.message(),
            format!("qrypton-pr-signoff-v1\nrepo:{REPO}\npr:8\nbase:main\nsha:{SHA_A}\n")
                .into_bytes()
        );
        Ok(())
    }

    #[test]
    fn roundtrip_verifies_and_reports_the_key() -> TestResult {
        let mut fx = fixture()?;
        let request = Request::new(REPO, "8", "main", SHA_A)?;
        let comment = signed_comment(&mut fx, &request)?;
        assert!(comment.starts_with(TRIGGER));

        // Login matching is case-insensitive, like GitHub's.
        let verified = verify(&request, "ALICE", &fx.keys, &comment)?;
        assert_eq!(verified.login, "alice");
        assert_eq!(
            verified.fingerprint,
            fingerprint_hex(fx.key.verifying_key())
        );
        assert_eq!(verified.fingerprint.len(), 64);

        // CRLF line endings (as a browser may submit them) do not break parsing.
        let crlf = comment.replace('\n', "\r\n");
        verify(&request, "alice", &fx.keys, &crlf)?;
        Ok(())
    }

    #[test]
    fn a_new_head_commit_invalidates_the_signoff() -> TestResult {
        let mut fx = fixture()?;
        let signed = Request::new(REPO, "8", "main", SHA_A)?;
        let moved = Request::new(REPO, "8", "main", SHA_B)?;
        let comment = signed_comment(&mut fx, &signed)?;

        assert!(matches!(
            verify(&moved, "alice", &fx.keys, &comment),
            Err(SignoffError::StaleSignoff { .. })
        ));
        // Without the informational line the signature itself must still fail.
        assert!(matches!(
            verify(&moved, "alice", &fx.keys, &without_sha_line(&comment)),
            Err(SignoffError::BadSignature)
        ));
        Ok(())
    }

    #[test]
    fn signoff_is_bound_to_repo_pr_and_base() -> TestResult {
        let mut fx = fixture()?;
        let signed = Request::new(REPO, "8", "main", SHA_A)?;
        let comment = signed_comment(&mut fx, &signed)?;

        for other in [
            Request::new("code-alchemica/other", "8", "main", SHA_A)?,
            Request::new("someone-else/qrypton", "8", "main", SHA_A)?,
            Request::new(REPO, "9", "main", SHA_A)?,
            Request::new(REPO, "8", "release", SHA_A)?,
        ] {
            assert!(matches!(
                verify(&other, "alice", &fx.keys, &comment),
                Err(SignoffError::BadSignature)
            ));
        }
        Ok(())
    }

    #[test]
    fn only_the_commenters_own_keys_are_tried() -> TestResult {
        let mut fx = fixture()?;
        let request = Request::new(REPO, "8", "main", SHA_A)?;
        let comment = signed_comment(&mut fx, &request)?;

        // Nobody registered under this account.
        assert!(matches!(
            verify(&request, "mallory", &fx.keys, &comment),
            Err(SignoffError::UnknownSigner)
        ));

        // Bob is registered with his own key and replays Alice's comment.
        let bob = generate_key(&mut fx.rng)?;
        let mut keys = fx.keys.clone();
        keys.extend(parse_authorized_keys(&authorized_keys_line(
            "bob",
            bob.verifying_key(),
        )?)?);
        assert!(matches!(
            verify(&request, "bob", &keys, &comment),
            Err(SignoffError::BadSignature)
        ));
        verify(&request, "alice", &keys, &comment)?;

        // An account may hold several keys (rotation); any one of them is enough.
        keys.extend(parse_authorized_keys(&authorized_keys_line(
            "bob",
            fx.key.verifying_key(),
        )?)?);
        verify(&request, "bob", &keys, &comment)?;
        Ok(())
    }

    #[test]
    fn tampered_signature_is_rejected() -> TestResult {
        let mut fx = fixture()?;
        let request = Request::new(REPO, "8", "main", SHA_A)?;
        let comment = signed_comment(&mut fx, &request)?;

        // Flip one Base64 character on the first armored line (Ed25519 half) and on a
        // late line (ML-DSA-87 half).
        let begin = comment
            .lines()
            .position(|line| line == ARMOR_BEGIN)
            .ok_or("missing armor")?;
        for offset in [1usize, 60] {
            let tampered: Vec<String> = comment
                .lines()
                .enumerate()
                .map(|(index, line)| {
                    if index == begin.saturating_add(offset) {
                        let replacement = if line.starts_with('A') { "B" } else { "A" };
                        let rest: String = line.chars().skip(1).collect();
                        format!("{replacement}{rest}")
                    } else {
                        line.to_owned()
                    }
                })
                .collect();
            assert!(matches!(
                verify(&request, "alice", &fx.keys, &tampered.join("\n")),
                Err(SignoffError::BadSignature)
            ));
        }
        Ok(())
    }

    #[test]
    fn malformed_comments_are_rejected() -> TestResult {
        let mut fx = fixture()?;
        let request = Request::new(REPO, "8", "main", SHA_A)?;
        let comment = signed_comment(&mut fx, &request)?;
        let block: String = comment
            .lines()
            .skip_while(|line| *line != ARMOR_BEGIN)
            .take_while(|line| *line != "```")
            .collect::<Vec<_>>()
            .join("\n");

        let cases = [
            String::new(),
            "looks good to me".to_owned(),
            format!("please {TRIGGER}\n{block}"),
            TRIGGER.to_owned(),
            format!("{TRIGGER}\n{ARMOR_BEGIN}\nAAAA"),
            format!("{TRIGGER}\n{ARMOR_END}"),
            format!("{TRIGGER}\n{ARMOR_BEGIN}\nAAAA\n{ARMOR_END}"),
            format!("{TRIGGER}\n{ARMOR_BEGIN}\nnot base64!\n{ARMOR_END}"),
            format!("{TRIGGER}\n{block}\n{block}"),
            format!("{TRIGGER}\nsha: abc\n{block}"),
            format!("{TRIGGER}\nsha: {SHA_A}\nsha: {SHA_A}\n{block}"),
            format!("{TRIGGER}\n{}", "A".repeat(MAX_COMMENT_LEN)),
        ];
        for case in &cases {
            assert!(
                matches!(parse_comment(case), Err(SignoffError::MalformedComment(_))),
                "accepted malformed comment: {case:.60}"
            );
        }

        // The bare trigger plus one block is the minimal accepted form.
        verify(&request, "alice", &fx.keys, &format!("{TRIGGER}\n{block}"))?;
        Ok(())
    }

    #[test]
    fn request_fields_are_strictly_validated() -> TestResult {
        Request::new(REPO, "8", "main", SHA_A)?;
        Request::new(REPO, "8", "release/v0.1", &"ab".repeat(32))?;

        let bad_repos = [
            "", "qrypton", "a/b/c", "/qrypton", "owner/", "owner/..", "o wner/x", "-o/x",
        ];
        for repo in bad_repos {
            assert!(
                Request::new(repo, "8", "main", SHA_A).is_err(),
                "repo {repo:?}"
            );
        }
        for pr in [
            "",
            "0",
            "08",
            "+8",
            "-8",
            "8 ",
            "eight",
            "99999999999999999999",
        ] {
            assert!(Request::new(REPO, pr, "main", SHA_A).is_err(), "pr {pr:?}");
        }
        let bad_bases = [
            "",
            "-main",
            "/main",
            "main/",
            "a..b",
            "a//b",
            "ma in",
            "main\nsha:x",
            ".hidden",
        ];
        for base in bad_bases {
            assert!(
                Request::new(REPO, "8", base, SHA_A).is_err(),
                "base {base:?}"
            );
        }
        let short = SHA_A.get(..39).ok_or("fixture too short")?;
        let bad_shas = ["", "a645986", short, &format!("{SHA_A}0"), &"g".repeat(40)];
        for sha in bad_shas {
            assert!(Request::new(REPO, "8", "main", sha).is_err(), "sha {sha:?}");
        }
        for login in [
            "",
            "-a",
            "a-",
            "a b",
            "github-actions[bot]",
            &"a".repeat(40),
        ] {
            assert!(normalize_login(login).is_err(), "login {login:?}");
        }
        Ok(())
    }

    #[test]
    fn authorized_keys_parsing_fails_closed() -> TestResult {
        let fx = fixture()?;
        let line = authorized_keys_line("alice", fx.key.verifying_key())?;

        let text = format!("# sign-off keys\n\n  {line}  \n# trailing comment\n");
        let keys = parse_authorized_keys(&text)?;
        assert_eq!(keys.len(), 1);
        assert_eq!(keys.first().map(AuthorizedKey::login), Some("alice"));
        assert!(parse_authorized_keys("# nothing registered yet\n")?.is_empty());

        let encoded = line.strip_prefix("alice ").ok_or("unexpected line shape")?;
        let truncated: String = encoded
            .chars()
            .take(encoded.len().saturating_sub(4))
            .collect();
        let bad_files = [
            format!("{line}\nalice\n"),
            format!("{line}\nalice {encoded} extra\n"),
            format!("{line}\nbad login! {encoded}\n"),
            format!("{line}\nalice not-base64\n"),
            format!("{line}\nalice {truncated}\n"),
            format!("{line}\nalice {}\n", Base64::encode_string(&[0u8; 2624])),
        ];
        for file in &bad_files {
            assert!(
                matches!(
                    parse_authorized_keys(file),
                    Err(SignoffError::MalformedKeys { line: 2, .. })
                ),
                "accepted malformed authorized_keys"
            );
        }

        let too_many = format!("{line}\n").repeat(MAX_AUTHORIZED_KEYS.saturating_add(1));
        assert!(parse_authorized_keys(&too_many).is_err());
        Ok(())
    }

    #[test]
    fn seed_roundtrip_restores_the_same_key() -> TestResult {
        let fx = fixture()?;
        let encoded = encode_seed(&fx.key);
        let restored = decode_seed(&format!("{}\n", encoded.as_str()))?;
        assert_eq!(
            fingerprint_hex(restored.verifying_key()),
            fingerprint_hex(fx.key.verifying_key())
        );

        let short = Base64::encode_string(&[7u8; SIGNING_SEED_LEN - 1]);
        let long = Base64::encode_string(&[7u8; SIGNING_SEED_LEN + 1]);
        for bad in ["", "not base64", short.as_str(), long.as_str()] {
            assert!(decode_seed(bad).is_err());
        }
        Ok(())
    }
}
