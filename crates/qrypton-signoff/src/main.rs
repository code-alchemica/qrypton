//! `qrypton-signoff`: create, sign and verify pull-request sign-offs.
//!
//! ```text
//! qrypton-signoff keygen --login <github-login> [--seed-file <path>] [--keys <authorized_keys>]
//! qrypton-signoff pubkey --login <github-login> [--seed-file <path>]
//! qrypton-signoff sign   --repo <owner/name> --pr <number> --sha <commit>
//!                        [--base <branch>] [--seed-file <path>]
//! qrypton-signoff verify --repo <owner/name> --pr <number> --sha <commit> --login <github-login>
//!                        --keys <authorized_keys> [--base <branch>] [--comment-file <path>]
//! ```
//!
//! Exit status: `0` success, `1` the operation failed (including a sign-off that does not
//! verify), `2` usage error.

use qrypton::QryptonRng;
use qrypton_signoff::{
    AuthorizedKey, Request, SignoffError, authorized_keys_line, decode_seed, encode_seed,
    fingerprint_hex, generate_key, parse_authorized_keys, render_comment, sign, verify,
};
use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

const USAGE: &str = "\
qrypton-signoff: Qrypton hybrid (Ed25519 + ML-DSA-87) pull-request sign-offs

USAGE:
  qrypton-signoff keygen --login <github-login> [--seed-file <path>] [--keys <authorized_keys>]
      Create a signing key. The secret seed is written to a new owner-only file (an
      existing file is never overwritten). The public authorized_keys line is appended
      to --keys, or printed when --keys is not given.

  qrypton-signoff pubkey --login <github-login> [--seed-file <path>]
      Print the authorized_keys line for an existing signing key.

  qrypton-signoff sign --repo <owner/name> --pr <number> --sha <commit>
                       [--base <branch>] [--seed-file <path>]
      Sign one head commit of one pull request and print the comment to post.

  qrypton-signoff verify --repo <owner/name> --pr <number> --sha <commit>
                         --login <github-login> --keys <authorized_keys>
                         [--base <branch>] [--comment-file <path>]
      Verify a sign-off comment (read from --comment-file or standard input) posted by
      <github-login>. Prints the fingerprint of the key that verified.

--base defaults to `main`. The seed file defaults to $QRYPTON_SIGNOFF_SEED_FILE, else
$XDG_CONFIG_HOME/qrypton/signoff.seed, else ~/.config/qrypton/signoff.seed.";

/// Largest comment read from a file or standard input (one byte above the parser limit,
/// so an oversized comment is rejected by the parser instead of silently truncated).
const MAX_COMMENT_READ: u64 = 65_537;

/// Largest `authorized_keys` file read (one byte above the parser limit).
const MAX_KEYS_READ: u64 = (1 << 20) + 1;

enum CliError {
    Usage(String),
    Failed(String),
}

impl From<SignoffError> for CliError {
    fn from(err: SignoffError) -> Self {
        Self::Failed(err.to_string())
    }
}

fn failed(what: impl fmt::Display, err: impl fmt::Display) -> CliError {
    CliError::Failed(format!("{what}: {err}"))
}

struct Flags(BTreeMap<String, String>);

impl Flags {
    fn parse(args: impl Iterator<Item = String>, allowed: &[&str]) -> Result<Self, CliError> {
        let mut map = BTreeMap::new();
        let mut args = args;
        while let Some(arg) = args.next() {
            let Some(name) = arg.strip_prefix("--") else {
                return Err(CliError::Usage(format!("unexpected argument `{arg}`")));
            };
            if !allowed.contains(&name) {
                return Err(CliError::Usage(format!("unknown option `--{name}`")));
            }
            let Some(value) = args.next() else {
                return Err(CliError::Usage(format!("`--{name}` needs a value")));
            };
            if map.insert(name.to_owned(), value).is_some() {
                return Err(CliError::Usage(format!("`--{name}` given more than once")));
            }
        }
        Ok(Self(map))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    fn required(&self, name: &str) -> Result<&str, CliError> {
        self.get(name)
            .ok_or_else(|| CliError::Usage(format!("missing required option `--{name}`")))
    }

    fn request(&self) -> Result<Request, CliError> {
        Ok(Request::new(
            self.required("repo")?,
            self.required("pr")?,
            self.get("base").unwrap_or("main"),
            self.required("sha")?,
        )?)
    }

    fn seed_path(&self) -> Result<PathBuf, CliError> {
        if let Some(path) = self.get("seed-file") {
            return Ok(PathBuf::from(path));
        }
        let from_env = |name: &str| env::var_os(name).filter(|value| !value.is_empty());
        if let Some(path) = from_env("QRYPTON_SIGNOFF_SEED_FILE") {
            return Ok(PathBuf::from(path));
        }
        let config_dir = from_env("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| from_env("HOME").map(|home| PathBuf::from(home).join(".config")))
            .or_else(|| from_env("APPDATA").map(PathBuf::from));
        config_dir
            .map(|dir| dir.join("qrypton").join("signoff.seed"))
            .ok_or_else(|| {
                CliError::Usage("cannot locate a config directory; pass `--seed-file`".to_owned())
            })
    }
}

fn read_limited(mut reader: impl Read, limit: u64) -> io::Result<String> {
    let mut text = String::new();
    reader.by_ref().take(limit).read_to_string(&mut text)?;
    Ok(text)
}

fn read_keys(path: &Path) -> Result<Vec<AuthorizedKey>, CliError> {
    let file = fs::File::open(path).map_err(|err| failed(path.display(), err))?;
    let text = read_limited(file, MAX_KEYS_READ).map_err(|err| failed(path.display(), err))?;
    Ok(parse_authorized_keys(&text)?)
}

/// Create the seed file for exclusive owner access. Fails if the path already exists.
fn write_new_seed(path: &Path, seed: &str) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(seed.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
}

fn load_signing_key(path: &Path) -> Result<qrypton::QryptonSigningKey, CliError> {
    let file = fs::File::open(path).map_err(|err| failed(path.display(), err))?;
    let metadata = file.metadata().map_err(|err| failed(path.display(), err))?;
    if !metadata.is_file() {
        return Err(failed(path.display(), "not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(failed(
                path.display(),
                "the seed file is readable by other users; run `chmod 600` on it",
            ));
        }
    }
    let mut text = Zeroizing::new(String::new());
    file.take(1024)
        .read_to_string(&mut text)
        .map_err(|err| failed(path.display(), err))?;
    Ok(decode_seed(&text)?)
}

fn cmd_keygen(args: impl Iterator<Item = String>) -> Result<(), CliError> {
    let flags = Flags::parse(args, &["login", "seed-file", "keys"])?;
    let login = flags.required("login")?;
    let seed_path = flags.seed_path()?;
    let keys_path = flags.get("keys").map(PathBuf::from);

    // Validate everything that can be validated before any secret is written.
    let existing_keys = match &keys_path {
        Some(path) if path.exists() => read_keys(path)?,
        _ => Vec::new(),
    };

    let mut rng = QryptonRng::new().map_err(SignoffError::Crypto)?;
    let key = generate_key(&mut rng)?;
    let line = authorized_keys_line(login, key.verifying_key())?;

    write_new_seed(&seed_path, &encode_seed(&key)).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            failed(
                seed_path.display(),
                "a seed file already exists and will not be overwritten \
                 (use `pubkey` to print its public key)",
            )
        } else {
            failed(seed_path.display(), err)
        }
    })?;

    let fingerprint = fingerprint_hex(key.verifying_key());
    eprintln!(
        "signing seed written to {} (keep it private)",
        seed_path.display()
    );
    eprintln!("key fingerprint: {fingerprint}");
    match keys_path {
        Some(path) => {
            let needs_newline = fs::read(&path)
                .map(|bytes| bytes.last().is_some_and(|byte| *byte != b'\n'))
                .unwrap_or(false);
            let mut file = OpenOptions::new()
                .append(true)
                .create(true)
                .open(&path)
                .map_err(|err| failed(path.display(), err))?;
            let prefix = if needs_newline { "\n" } else { "" };
            file.write_all(format!("{prefix}{line}\n").as_bytes())
                .map_err(|err| failed(path.display(), err))?;
            eprintln!(
                "public key appended to {} ({} key(s) registered before)",
                path.display(),
                existing_keys.len()
            );
        }
        None => println!("{line}"),
    }
    Ok(())
}

fn cmd_pubkey(args: impl Iterator<Item = String>) -> Result<(), CliError> {
    let flags = Flags::parse(args, &["login", "seed-file"])?;
    let key = load_signing_key(&flags.seed_path()?)?;
    let line = authorized_keys_line(flags.required("login")?, key.verifying_key())?;
    eprintln!("key fingerprint: {}", fingerprint_hex(key.verifying_key()));
    println!("{line}");
    Ok(())
}

fn cmd_sign(args: impl Iterator<Item = String>) -> Result<(), CliError> {
    let flags = Flags::parse(args, &["repo", "pr", "sha", "base", "seed-file"])?;
    let request = flags.request()?;
    let key = load_signing_key(&flags.seed_path()?)?;
    let mut rng = QryptonRng::new().map_err(SignoffError::Crypto)?;
    let signature = sign(&request, &key, &mut rng)?;
    eprintln!(
        "signed {} #{} ({} <- {}) with key {}",
        request.repo(),
        request.pr(),
        request.base(),
        request.sha(),
        fingerprint_hex(key.verifying_key())
    );
    print!(
        "{}",
        render_comment(&request, key.verifying_key(), &signature)
    );
    Ok(())
}

fn cmd_verify(args: impl Iterator<Item = String>) -> Result<(), CliError> {
    let flags = Flags::parse(
        args,
        &["repo", "pr", "sha", "base", "login", "keys", "comment-file"],
    )?;
    let request = flags.request()?;
    let login = flags.required("login")?;
    let keys = read_keys(Path::new(flags.required("keys")?))?;
    let comment = match flags.get("comment-file") {
        Some(path) => {
            let file = fs::File::open(path).map_err(|err| failed(path, err))?;
            read_limited(file, MAX_COMMENT_READ).map_err(|err| failed(path, err))?
        }
        None => read_limited(io::stdin().lock(), MAX_COMMENT_READ)
            .map_err(|err| failed("standard input", err))?,
    };
    let verified = verify(&request, login, &keys, &comment)?;
    eprintln!(
        "sign-off by {} verified for {} #{} at {}",
        verified.login,
        request.repo(),
        request.pr(),
        request.sha()
    );
    println!("{}", verified.fingerprint);
    Ok(())
}

fn run() -> Result<(), CliError> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        return Err(CliError::Usage("missing command".to_owned()));
    };
    match command.as_str() {
        "keygen" => cmd_keygen(args),
        "pubkey" => cmd_pubkey(args),
        "sign" => cmd_sign(args),
        "verify" => cmd_verify(args),
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(CliError::Usage(format!("unknown command `{other}`"))),
    }
}

fn main() -> ExitCode {
    // Best effort: keep a crash from writing the signing seed into a core dump.
    let _ = qrypton::disable_core_dumps();

    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Failed(message)) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
        Err(CliError::Usage(message)) => {
            eprintln!("error: {message}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
