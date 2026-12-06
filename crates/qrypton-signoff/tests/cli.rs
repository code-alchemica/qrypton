//! End-to-end tests of the `qrypton-signoff` binary: the exact commands a maintainer and
//! the verification workflow run.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BIN: &str = env!("CARGO_BIN_EXE_qrypton-signoff");
const REPO: &str = "code-alchemica/qrypton";
const SHA_A: &str = "a645986b3d59b352bc852d65c7e05b6ae668754a";
const SHA_B: &str = "90f480f5c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6";

/// A scratch directory that is removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "qrypton-signoff-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], stdin: Option<&str>) -> Result<Output, Box<dyn std::error::Error>> {
    let mut child = Command::new(BIN)
        .args(args)
        // The tests must never touch a real signing key.
        .env_remove("QRYPTON_SIGNOFF_SEED_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut pipe) = child.stdin.take() {
        if let Some(text) = stdin {
            pipe.write_all(text.as_bytes())?;
        }
    }
    Ok(child.wait_with_output()?)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn path_str(path: &Path) -> Result<&str, Box<dyn std::error::Error>> {
    path.to_str().ok_or_else(|| "non-UTF-8 temp path".into())
}

fn keygen(login: &str, seed: &Path, keys: &Path) -> Result<Output, Box<dyn std::error::Error>> {
    run(
        &[
            "keygen",
            "--login",
            login,
            "--seed-file",
            path_str(seed)?,
            "--keys",
            path_str(keys)?,
        ],
        None,
    )
}

fn sign(seed: &Path, pr: &str, sha: &str) -> Result<Output, Box<dyn std::error::Error>> {
    run(
        &[
            "sign",
            "--repo",
            REPO,
            "--pr",
            pr,
            "--sha",
            sha,
            "--seed-file",
            path_str(seed)?,
        ],
        None,
    )
}

fn verify(
    keys: &Path,
    login: &str,
    pr: &str,
    sha: &str,
    comment: &str,
) -> Result<Output, Box<dyn std::error::Error>> {
    run(
        &[
            "verify",
            "--repo",
            REPO,
            "--pr",
            pr,
            "--sha",
            sha,
            "--login",
            login,
            "--keys",
            path_str(keys)?,
        ],
        Some(comment),
    )
}

#[test]
fn keygen_sign_verify_roundtrip() -> TestResult {
    let scratch = Scratch::new("roundtrip")?;
    let seed = scratch.path("keys/signoff.seed");
    let keys = scratch.path("authorized_keys");
    fs::write(&keys, "# Qrypton sign-off keys\n")?;

    let generated = keygen("Alice", &seed, &keys)?;
    assert!(generated.status.success(), "{}", text(&generated.stderr));
    // Nothing secret (or anything else) goes to stdout when --keys is given.
    assert!(generated.stdout.is_empty());

    let registered = fs::read_to_string(&keys)?;
    assert!(registered.starts_with("# Qrypton sign-off keys\nalice "));
    assert_eq!(registered.lines().count(), 2);

    let signed = sign(&seed, "8", SHA_A)?;
    assert!(signed.status.success(), "{}", text(&signed.stderr));
    let comment = text(&signed.stdout);
    assert!(comment.starts_with("/qrypton-signoff\n"));
    // The comment must fit GitHub's comment size limit with room to spare.
    assert!(comment.len() < 16_384);
    // The seed never appears in the comment.
    let seed_text = fs::read_to_string(&seed)?;
    assert!(!comment.contains(seed_text.trim()));

    let verified = verify(&keys, "alice", "8", SHA_A, &comment)?;
    assert!(verified.status.success(), "{}", text(&verified.stderr));
    let fingerprint = text(&verified.stdout);
    assert_eq!(fingerprint.trim().len(), 64);
    assert!(fingerprint.trim().bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(comment.contains(fingerprint.trim()));

    // `pubkey` reproduces exactly the registered line.
    let public = run(
        &[
            "pubkey",
            "--login",
            "alice",
            "--seed-file",
            path_str(&seed)?,
        ],
        None,
    )?;
    assert!(public.status.success());
    assert_eq!(
        registered.lines().nth(1),
        Some(text(&public.stdout).trim_end())
    );
    Ok(())
}

#[test]
fn verification_failures_exit_nonzero_without_output() -> TestResult {
    let scratch = Scratch::new("reject")?;
    let seed = scratch.path("alice.seed");
    let keys = scratch.path("authorized_keys");
    assert!(keygen("alice", &seed, &keys)?.status.success());
    let comment = text(&sign(&seed, "8", SHA_A)?.stdout);

    let cases: [(&str, &str, &str, &str); 5] = [
        // The head moved after the sign-off.
        ("alice", "8", SHA_B, comment.as_str()),
        // A different pull request.
        ("alice", "9", SHA_A, comment.as_str()),
        // An account with no registered key replays the comment.
        ("mallory", "8", SHA_A, comment.as_str()),
        // Not a sign-off at all.
        ("alice", "8", SHA_A, "/qrypton-signoff\nlooks good"),
        ("alice", "8", SHA_A, ""),
    ];
    for (login, pr, sha, body) in cases {
        let rejected = verify(&keys, login, pr, sha, body)?;
        assert_eq!(rejected.status.code(), Some(1), "{login} {pr} {sha}");
        assert!(rejected.stdout.is_empty());
        assert!(text(&rejected.stderr).starts_with("error: "));
    }

    // A second account with its own key cannot use Alice's sign-off either.
    let bob_seed = scratch.path("bob.seed");
    assert!(keygen("bob", &bob_seed, &keys)?.status.success());
    assert_eq!(
        verify(&keys, "bob", "8", SHA_A, &comment)?.status.code(),
        Some(1)
    );
    assert!(
        verify(&keys, "alice", "8", SHA_A, &comment)?
            .status
            .success()
    );

    // A damaged key file rejects everything, including otherwise valid sign-offs.
    fs::write(
        &keys,
        format!("{}garbage line\n", fs::read_to_string(&keys)?),
    )?;
    assert_eq!(
        verify(&keys, "alice", "8", SHA_A, &comment)?.status.code(),
        Some(1)
    );
    // So does a missing one.
    assert_eq!(
        verify(&scratch.path("missing"), "alice", "8", SHA_A, &comment)?
            .status
            .code(),
        Some(1)
    );
    Ok(())
}

#[test]
fn keygen_never_overwrites_and_protects_the_seed() -> TestResult {
    let scratch = Scratch::new("seed")?;
    let seed = scratch.path("signoff.seed");
    let keys = scratch.path("authorized_keys");
    assert!(keygen("alice", &seed, &keys)?.status.success());
    let original = fs::read(&seed)?;

    let again = keygen("alice", &seed, &keys)?;
    assert_eq!(again.status.code(), Some(1));
    assert!(text(&again.stderr).contains("will not be overwritten"));
    assert_eq!(fs::read(&seed)?, original);
    assert_eq!(fs::read_to_string(&keys)?.lines().count(), 1);

    // A malformed key file aborts keygen before any seed is written.
    let other_seed = scratch.path("other.seed");
    let broken_keys = scratch.path("broken_keys");
    fs::write(&broken_keys, "alice not-a-key\n")?;
    assert_eq!(
        keygen("alice", &other_seed, &broken_keys)?.status.code(),
        Some(1)
    );
    assert!(!other_seed.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&seed)?.permissions().mode() & 0o777, 0o600);

        // A seed readable by other users is refused, like an SSH private key.
        fs::set_permissions(&seed, fs::Permissions::from_mode(0o644))?;
        let refused = sign(&seed, "8", SHA_A)?;
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert!(text(&refused.stderr).contains("chmod 600"));
    }
    Ok(())
}

#[test]
fn usage_errors_exit_with_status_two() -> TestResult {
    let cases: [&[&str]; 6] = [
        &[],
        &["frobnicate"],
        &["sign", "--repo", REPO, "--pr", "8"],
        &["sign", "--repo", REPO, "--pr", "8", "--sha"],
        &["sign", "--repo", REPO, "--repo", REPO],
        &["verify", "--unknown", "x"],
    ];
    for args in cases {
        let output = run(args, None)?;
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
    }

    // Invalid field values are operation failures, reported before any key is read.
    let invalid = run(
        &[
            "sign",
            "--repo",
            REPO,
            "--pr",
            "0",
            "--sha",
            SHA_A,
            "--seed-file",
            "/nonexistent/qrypton-signoff.seed",
        ],
        None,
    )?;
    assert_eq!(invalid.status.code(), Some(1));
    assert!(text(&invalid.stderr).contains("invalid pr"));

    let help = run(&["--help"], None)?;
    assert!(help.status.success());
    assert!(text(&help.stdout).contains("USAGE:"));
    Ok(())
}
