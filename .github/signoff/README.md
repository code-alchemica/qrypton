# Qrypton sign-off gate

Pull requests into `main` can be merged only after an authorized maintainer signs the
pull request's exact head commit with a **Qrypton hybrid signature (Ed25519 + FIPS 204
ML-DSA-87)**. The signature is produced locally with `qrypton-signoff`, posted as a
pull-request comment, and verified by a workflow that runs from `main`.

| Piece | Role |
| :--- | :--- |
| `crates/qrypton-signoff` | CLI that creates keys, signs and verifies sign-offs |
| `.github/signoff/authorized_keys` | Public keys that may sign off, one GitHub account per line |
| `.github/workflows/signoff-gate.yml` | Convenience only: sets `qrypton/signoff` to `pending` on every pull request head and posts the signing command |
| `.github/workflows/signoff-verify.yml` | Verifies `/qrypton-signoff` comments and sets `qrypton/signoff` to `success` |
| Repository ruleset on `main` | Requires the `qrypton/signoff` and `Rust core and FFI` checks, both reported by GitHub Actions |

## One-time setup: create your key

```bash
cargo run --locked -p qrypton-signoff -- keygen --login <your-github-login> --keys .github/signoff/authorized_keys
```

This writes the secret seed to `~/.config/qrypton/signoff.seed` (owner-only, never
overwritten) and appends your public key to `authorized_keys`. Commit that file through
a pull request: a key counts only once it is on `main`.

The seed file is not encrypted. Treat it like an SSH private key without a passphrase,
and keep a backup somewhere safe. Use `--seed-file <path>` or `QRYPTON_SIGNOFF_SEED_FILE`
to store it elsewhere, for example on an encrypted volume or removable medium.

## Signing off a pull request

Review the head commit, then sign that commit and post the comment. The gate's own
comment on each pull request contains this command with the values filled in:

```bash
cargo run --locked -p qrypton-signoff -- sign --repo code-alchemica/qrypton --pr <number> --sha <head-commit> \
  | gh pr comment <number> --repo code-alchemica/qrypton --body-file -
```

Within a minute or two the `Qrypton Sign-Off Verify` workflow reacts to the comment with
a thumbs-up and turns `qrypton/signoff` green, or replies with the reason it was not
accepted. Pushing another commit changes the head, so the pull request needs a new
sign-off.

## What is verified

The signed statement is domain-separated (`qrypton-pr-signoff-v1`) and names the
repository, pull-request number, base branch and head commit. The verifier:

1. runs from `main` and builds `qrypton-signoff` from `main`; pull-request code is never
   checked out or executed;
2. takes the repository, pull-request number, base branch, head commit and commenter from
   the GitHub API, never from the comment;
3. requires the commenter to have write access to the repository;
4. accepts the signature only under a key registered in `authorized_keys` on `main` for
   the account that posted the comment.

A comment that fails verification never changes the commit status, so it cannot revoke
an earlier valid sign-off.

## Rotating or revoking a key

Remove the line from `authorized_keys` (and add the new one) through a pull request. An
account may have several lines during a rotation. Sign-offs already recorded on commits
stay recorded; a removed key cannot produce new ones.

## Limits

* **The gate job is not the enforcement.** GitHub blocks `pull_request_target` on public
  repositories by default, so `signoff-gate.yml` runs on `pull_request`, from the pull
  request's own merge commit. It only posts the `pending` status and the instructions.
  What blocks a merge is the ruleset, and the only workflow that reports `success` is
  `signoff-verify.yml` on `main`. Pull requests from forks or Dependabot run that job
  with a read-only token, so they get no `pending` status or instructions; they stay
  blocked until signed off with the command above.
* **The status is per commit.** GitHub attaches statuses to commits, not pull requests,
  so a sign-off recorded for a commit also satisfies another pull request with the same
  head commit and base.
* **Write access can forge the status.** The ruleset accepts `qrypton/signoff` only from
  GitHub Actions, which stops forging it with a personal token, but a collaborator with
  write access could still add a workflow on their own branch that reports it. The gate
  guards against merging unsigned or changed commits and leaves a verifiable record; it
  is not a defence against a malicious collaborator. Closing that gap needs a verifier
  that runs outside the repository, such as a dedicated GitHub App.
* **Administrators can bypass.** The ruleset lets repository and organization admins
  merge a pull request without the required checks. Each bypass is recorded under
  *Settings → Rules → Insights*.
