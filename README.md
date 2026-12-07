<div align="center">

# Qrypton

**Zero-Trust Hybrid Post-Quantum Cryptography Library**

[![Release](https://img.shields.io/badge/release-v0.1.1-blue)](https://github.com/code-alchemica/qrypton/releases/tag/v0.1.1)
[![Rust](https://img.shields.io/badge/rust-edition%202024%20%7C%20forbid(unsafe__code)-orange)](src/lib.rs)
[![NIST PQC](https://img.shields.io/badge/NIST%20PQC-FIPS%20203%20%7C%20204%20%7C%20205-brightgreen)](README.md#1-threat-model--security-guarantees-matrix)
[![Languages](https://img.shields.io/badge/bindings-10%20languages-purple)](README.md#5-multi-language-compatibility-10-languages)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-lightgrey)](#license)

**Language:** **English** | [Bahasa Indonesia](README.id.md)  
**Docs & Resources:** [GitHub Wiki (How-To Guides)](https://github.com/code-alchemica/qrypton/wiki) · [Password Security Guide](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide) · [Benchmarks, Charts & Live Examples (`qrypton-demo`)](https://github.com/fabrianivan/qrypton-demo) · [Releases](https://github.com/code-alchemica/qrypton/releases/tag/v0.1.1)

</div>

---

**Qrypton** is an experimental, memory-safe **Hybrid Post-Quantum Cryptography** library written in Rust (`edition = "2024"`, with `unsafe` denied in the core crate). It combines classical primitives with final **NIST Post-Quantum Cryptography standards (FIPS 203, FIPS 204, FIPS 205)**, a **CMT-4 Key-Committing AEAD** (*XChaCha20-Poly1305* hardened against *Invisible Salamanders*), **forward-secure STREAM online encryption**, a **Post-Quantum Double Ratchet (`QryptonSession`)**, and a hardened **C11 ABI with bindings for 10 languages**.

> **Security notice:** Qrypton has not received an independent cryptographic audit. Do not use it to protect production, regulated, or high-value secrets until its protocol design and implementation have been independently reviewed. Hybrid KEM confidentiality is designed to retain a security contribution from either component; hybrid signature verification deliberately requires **both** the Ed25519 and ML-DSA-87 signatures to verify.

---

## Quick Start

### Rust (`Cargo.toml`)

```toml
[dependencies]
qrypton = { git = "https://github.com/code-alchemica/qrypton.git", tag = "v0.1.1", features = ["hardening"] }
# Pin the commit digest in production. "hardening" (page locking, core-dump suppression, and
# x86_64 RDSEED mixing) is what makes the fail-closed assert below hold: without it,
# `harden_process()` reports `core_dumps_disabled = false`. "slh-dsa" optionally adds the
# FIPS 205 root of trust.
```

```rust
use qrypton::{QryptonRng, Result, harden_process, kem, open_authenticated, seal_authenticated, sig};

fn main() -> Result<()> {
    let hardening = harden_process()?; // Disables core dumps (needs the `rlimit` / `hardening` feature)
    assert!(hardening.core_dumps_disabled); // Fail closed if your deployment requires it.
    let mut rng = QryptonRng::new()?; // Kernel CSPRNG + NIST SP 800-90B RCT/APT health tests

    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;       // X25519 + ML-KEM-1024
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;   // Ed25519 + ML-DSA-87

    let aad = b"tenant=prod;v1";
    let envelope = seal_authenticated(&alice_sk, &bob_pk, b"zero-trust secret", aad, &mut rng)?;
    let plaintext = open_authenticated(&alice_vk, &bob_sk, &envelope, aad)?; // Verify-then-Decrypt

    assert_eq!(plaintext.as_slice(), b"zero-trust secret");
    Ok(()) // `bob_sk`, `alice_sk`, and `plaintext` are deterministically zeroized on Drop
}
```

> For complete copy-paste guides in **Rust, C11, C++20, Python 3, Go, Node.js/TypeScript, Java, Swift 6, C#/.NET, and Ruby**, see the **[Qrypton GitHub Wiki](https://github.com/code-alchemica/qrypton/wiki)** or the **[`fabrianivan/qrypton-demo`](https://github.com/fabrianivan/qrypton-demo)** showcase repository (with live benchmarks, scatter charts, and 12-vector red-team simulations).

---

## 1. Threat Model & Security Guarantees Matrix

| Threat Vector | Adversary Model | Specific Mitigation in Qrypton | Module |
| :--- | :--- | :--- | :--- |
| **Quantum Adversary (Shor / Grover)** | Cryptographically Relevant Quantum Computer (CRQC) breaks Curve25519 ECDLP and achieves $\sqrt{2^n}$ symmetric search speedup. | **Hybrid Defense-in-Depth**: X25519 + **ML-KEM-1024** (FIPS 203, NIST Level 5), Ed25519 + **ML-DSA-87** (FIPS 204, NIST Level 5), optional **SLH-DSA-SHAKE-256f/256s** (FIPS 205, pure SHAKE256 hash-based), 256-bit symmetric keys & commitment tags ($\ge 128$-bit post-Grover security). | [`src/kem.rs`](src/kem.rs), [`src/sig.rs`](src/sig.rs), [`src/kdf.rs`](src/kdf.rs), [`src/aead.rs`](src/aead.rs) |
| **Harvest Now, Decrypt Later (HNDL)** | Adversary records encrypted traffic today to decrypt later via CRQC or long-term key compromise. | Single-use ephemeral encapsulation (`QryptonEphemeralSecret`, non-`Clone`, consumed by value) plus `QryptonSession` supporting both **Ephemeral-Ephemeral** (`initiate`/`respond`) and **Mutually Authenticated** (`initiate_authenticated`/`respond_authenticated` with Verify-before-Decapsulate) Hybrid Handshakes, **per-message symmetric ratcheting (PFS)**, and **PQ KEM ratcheting (PCS)** with immediate key zeroization. | [`src/kem.rs`](src/kem.rs), [`src/ratchet.rs`](src/ratchet.rs) |
| **Timing & Cache Side-Channel** | Branch timing, Flush+Reload / Prime+Probe cache attacks on NTT polynomials, MAC checks, or signature verification. | Uses constant-time comparisons where implemented by its dependencies; commitment checks and hybrid verification avoid short-circuiting, and Curve25519 canonical (`< 2^{255}-19` & low-order) validation and SP 800-90B tests use `subtle`. This is not a claim of whole-system side-channel resistance; validate the release binary on each target. | [`src/types.rs`](src/types.rs), [`src/sig.rs`](src/sig.rs), [`src/aead.rs`](src/aead.rs), [`src/rng.rs`](src/rng.rs) |
| **Nonce Reuse / Misuse** | Reusing a nonce under the same key breaks Poly1305 authenticity and stream confidentiality. | **192-bit extended nonces** (`QryptonNonce`, non-`Clone`, non-`Copy`) either sampled internally (`aead::seal`) or consumed *by value* on `aead::encrypt`, plus per-nonce SHA3-256 subkey derivation so the root key never directly touches Poly1305. | [`src/types.rs`](src/types.rs), [`src/aead.rs`](src/aead.rs) |
| **Invisible Salamanders (Multi-Key AEAD)** | Malicious sender crafts a single ciphertext that decrypts validly under two distinct keys ($K_1 \neq K_2$). | **CMT-4 Key-Committing AEAD**: 256-bit `commit_tag = SHA3-256("QRYPTON-AEAD-COMMIT-v1" \|\| LP(K) \|\| LP(N) \|\| LP(AAD))` verified in constant time and bound into both `subkey` and `bound_aad`. | [`src/aead.rs`](src/aead.rs), [`tests/security_suite.rs`](tests/security_suite.rs) |
| **Chosen-Ciphertext (IND-CCA2) & Oracles** | Attacker mutates ciphertexts to probe secret key bits via error or timing differences. | **FIPS 203 Implicit Rejection** in ML-KEM-1024 (deterministic pseudorandom key from seed `z` and `ct`), **Verify-then-Decrypt / Verify-before-Decapsulate** on authenticated envelopes (`0x0002`, `0x0005`) and handshakes, and opaque collapsed errors (`AuthenticationFailed` / `VerificationFailed`). | [`src/kem.rs`](src/kem.rs), [`src/lib.rs`](src/lib.rs), [`src/error.rs`](src/error.rs) |
| **Downgrade, Cross-Protocol & Forwarding** | Attacker downgrades protocol version/suite or forwards a signed envelope to a different recipient. | Fixed binary headers (`"QRYP" \|\| 0x01 \|\| suite_id`, supporting suites `0x0001..0x0005` with zero version negotiation), bound into the KDF combiner (`"QRYPTON-HYBRID-KEM-v1"`), AAD, and signature transcript alongside sender & recipient public key fingerprints (BUFF). | [`src/types.rs`](src/types.rs), [`src/kdf.rs`](src/kdf.rs), [`src/lib.rs`](src/lib.rs) |
| **Stream Truncation / Reordering / Replay** | Attacker truncates stream tail, swaps chunk order, or replays earlier blocks. | **STREAM** online AEAD (`0x0003` anonymous & `0x0005` Sign-then-Encrypt `seal_stream_authenticated`) with forward-secure per-chunk key ratcheting, monotonic `u64` chunk index, `is_final` flag bound into KDF & AAD, mandatory `StreamDecryptor::finish()` check, and strict trailing-byte rejection. | [`src/aead.rs`](src/aead.rs), [`src/lib.rs`](src/lib.rs) |
| **Memory Dump / Swap Leakage** | Secret extraction from core dumps, swap/pagefile, or leftover heap/stack frames after drop or panic. | Best-effort defense: `ZeroizeOnDrop`, redacted `Debug`, optional `LockedSecret<N>` (`mlock`/`VirtualLock`), `disable_core_dumps()`, and FFI cleanup. Core-dump suppression requires the `rlimit` or `hardening` feature and page locking may fail due to OS policy. Zeroization cannot erase compiler copies, swap content written before locking, or external process snapshots. | [`src/kdf.rs`](src/kdf.rs), [`src/types.rs`](src/types.rs), [`src/hardening.rs`](src/hardening.rs) |
| **Entropy Failure / Weak PRNG** | Kernel RNG fault, stuck entropy source, or compromised hardware RNG. | Exclusively OS kernel CSPRNG via `getrandom`, continuous **NIST SP 800-90B** RCT (`C = 8`) & APT (`C = 36 / 512`) health checks with fail-closed latch, **SHAKE256** extraction, and optional `RDSEED` mixing (`hw-rng`, never trusted standalone). | [`src/rng.rs`](src/rng.rs) |
| **Parsing Vulnerabilities / DoS Panics** | Malicious wire input triggers integer overflow, OOM allocation, or panic crash. | `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]`, `overflow-checks = true` in release profile, exact length checks rejecting trailing bytes, and `MAX_ENVELOPE_PAYLOAD = 64 MiB`. | [`Cargo.toml`](Cargo.toml), all `src/*.rs` |

---

## 2. Cryptographic Protocol & Key Schedule

### A. Hybrid KEM Key Generation & Dual-PRF Combiner (`QRYPTON-HYBRID-KEM-v1`)

$$\mathrm{LP}(x) = \mathrm{u64\_be}(|x|) \parallel x$$

```text
KeyGen(QryptonRng):
  seed_96        <- QryptonRng(96 B) = sk_x25519 (32 B) || seed_mlkem (64 B)
  pk_x           <- X25519_Base(sk_x25519)            // validated < 2^255-19, non-low-order
  (dk_ml, ek_ml) <- ML-KEM-1024.KeyGen(seed_mlkem)
  PK             = pk_x (32 B) || ek_ml (1568 B)      // 1600 B exact

Encaps(PK, suite, QryptonRng):
  (eph_x, coin)  <- QryptonEphemeralSecret::generate() // single-use; consumed by value
  ct_x           <- X25519_Base(eph_x)
  ss_x           <- X25519(eph_x, pk_x)               // assert contributory != 0
  (ct_ml, ss_ml) <- ML-KEM-1024.Encaps(ek_ml, coin)
  TH             <- SHA3-512("QRYPTON-HYBRID-KEM-v1/transcript" || u16_be(suite)
                             || LP(pk_x) || LP(ek_ml) || LP(ct_x) || LP(ct_ml))
  PRK            <- HKDF-Extract_SHA3-512(salt = "QRYPTON-HYBRID-KEM-v1",
                                          IKM  = LP(ss_ml) || LP(ss_x) || LP(TH))
  SS             <- HKDF-Expand_SHA3-512(PRK, "QRYPTON-HYBRID-KEM-v1/shared-secret" || u16_be(suite), 32)
  CT_KEM         = ct_x (32 B) || ct_ml (1568 B)      // 1600 B exact
```

### B. Key-Committing AEAD (`CMT-4`) & Authenticated Envelope (`0x0002`)

```text
EnvelopeHeader (15 B):
  [0..4]   0x51 0x52 0x59 0x50 ("QRYP")
  [4]      0x01                (Protocol Version)
  [5..7]   u16_be(SuiteID)     (0x0001 Anon | 0x0002 Signcrypted | 0x0003 Stream | 0x0004 Ratchet | 0x0005 AuthStream)
  [7..15]  u64_be(PayloadLen)  (Exact payload length, capped at 64 MiB)

AEAD.Seal(K, N [consumed], P, AAD):
  commit_tag <- SHA3-256("QRYPTON-AEAD-COMMIT-v1" || LP(K) || LP(N) || LP(AAD))
  subkey     <- SHA3-256("QRYPTON-AEAD-SUBKEY-v1" || LP(K) || LP(N) || LP(commit_tag))
  bound_aad  <- SHA3-256("QRYPTON-AEAD-AAD-v1"    || LP(AAD) || LP(commit_tag))
  body       <- XChaCha20-Poly1305.Seal(subkey, N, P, bound_aad)
  CT_AEAD    = N (24 B) || commit_tag (32 B) || body (|P| + 16 B)

Signcrypted Envelope (Verify-then-Decrypt):
  (ct_kem, SS) <- HybridKEM.Encaps(recipient_pk, 0x0002)
  K_aead       <- HKDF-SHA3-512(salt="QRYPTON-AEAD-KEY-DERIVE-v1", ikm=SS, info=".../key" || "QRYPTON-ENVELOPE-AUTH-v1")
  env_aad      <- SHA3-256("QRYPTON-ENVELOPE-AUTH-AAD-v1" || Header || fp(recipient_pk) || fp(sender_vk) || ct_kem || AAD)
  ct_aead      <- AEAD.Seal(K_aead, N, P, env_aad)
  transcript   <- SHA3-512("QRYPTON-ENVELOPE-AUTH-SIG-v1" || Header || fp(recipient_pk) || fp(sender_vk) || ct_kem || ct_aead || AAD)
  sig_hybrid   <- HybridSig.Sign(sender_sk, transcript, "qrypton-envelope-v1")
  Wire         = Header (15 B) || ct_kem (1600 B) || ct_aead (>=72 B) || sig_hybrid (4691 B)
```

### C. Hybrid Signature Verification (Strict Non-Short-Circuiting AND + BUFF)

```text
HybridSig.Verify(VK, M, ctx, Sig):
  d_ed  <- SHA3-512("QRYPTON-HYBRID-SIG-v1/ed25519" || LP(fp(VK)) || LP(ctx) || LP(M))
  d_ml  <- SHA3-512("QRYPTON-HYBRID-SIG-v1/mldsa87" || LP(fp(VK)) || LP(ctx) || LP(M))
  ok_ed <- Choice(Ed25519.VerifyStrict(VK.ed, d_ed, Sig.ed))
  ok_ml <- Choice(ML-DSA-87.Verify(VK.ml, d_ml, "QRYPTON-HYBRID-SIG-v1", Sig.ml))
  return if bool(ok_ed & ok_ml) { Ok(()) } else { Err(VerificationFailed) }
```

### D. PQ Double Ratchet Session (`0x0004`): KEM Steps, Simultaneous Ratchets & Delivery Order

```text
Symmetric frame:   Header (15 B) || 0x00 || u64_be(epoch)     || u64_be(counter) || ct_aead
KEM-ratchet frame: Header (15 B) || 0x01 || u64_be(new_epoch) || u64_be(0)
                   || ct_kem (1600 B) || new_ratchet_pk (1600 B) || ct_aead
```

A KEM ratchet step (`ratchet_send`) encapsulates to the peer's current ratchet key, advertises a fresh local one, and advances the single root key both peers share, resetting both chains. Either peer may step at any time:

- **Simultaneous steps are resolved deterministically.** If both peers step from the same epoch before seeing the other's frame, **the Initiator's step wins**. The Responder rolls back to its pre-step state and adopts the Initiator's step; the Initiator keeps a receive-only view of the Responder's superseded branch. Every frame sent on either branch, and every frame still in flight from the epoch before a step, decrypts.
- **Pre-step state is retained until acknowledged.** To make that possible, each step keeps the previous root key, decapsulation key and receive chain (in zeroizing storage) until a frame the peer sent after processing the step has been decrypted; they are wiped at that point or when the session is dropped. The previous sending chain is still wiped immediately.
- **Bounded window.** At most **16** of a peer's own steps may be unacknowledged. A further `ratchet_send` returns `LimitExceeded` (`QRYPTON_ERR_LIMIT_EXCEEDED`) and changes nothing; send with `encrypt_message` until the peer has acknowledged at least one of them.
- **A superseded step contributes no key material.** The Responder's post-compromise healing takes effect with its next `ratchet_send`, and its `epoch()` can move back to the Initiator's epoch.
- **Frames must be delivered in order and without loss in each direction.** There is no skipped-message window: a frame that arrives ahead of an earlier one from the same peer (or is replayed) fails with `AuthenticationFailed`, leaves the session unchanged, and can be retried once the missing frames have been delivered.

The frame layout, key schedule and API signatures are the same as in `0.1.1`. Resolving a crossing without loss needs both peers on a release that includes it; a `0.1.1` peer still desynchronizes when its own step crosses.

---

## 3. Repository Structure

```text
qrypton/
├── Cargo.toml                  # Exact-pinned dependencies, strict lints, release hardening
├── Cargo.lock                  # Deterministic lockfile
├── LICENSE-APACHE              # Apache License, Version 2.0
├── LICENSE-MIT                 # MIT License
├── README.md                   # English documentation (primary)
├── README.id.md                # Bahasa Indonesia documentation
├── include/
│   └── qrypton.h               # Hardened 72-symbol C11 ABI header (opaque handles + zeroizing buffers)
├── crates/
│   └── qrypton-ffi/            # Isolated C ABI crate (`cdylib` + `staticlib`, hardening + slh-dsa, panic firewall)
├── bindings/                   # Idiomatic zero-external-dep bindings for 9 foreign languages
│   ├── c/                      # C11 smoke & security tests
│   ├── cpp/                    # Header-only C++20 RAII wrapper (`qrypton.hpp`)
│   ├── python/                 # Python 3 stdlib `ctypes` package
│   ├── go/                     # Go `cgo` module
│   ├── node/                   # Node.js native N-API addon + TypeScript `.d.ts`
│   ├── java/                   # Java JNI bridge + `AutoCloseable` API
│   ├── swift/                  # SwiftPM package + `CQrypton` modulemap
│   ├── csharp/                 # C# / .NET 10 P/Invoke + `SafeHandle`
│   └── ruby/                   # Ruby stdlib `Fiddle` binding
├── scripts/
│   └── verify_all_bindings.sh  # Builds, tests all 10 languages, & runs live cross-lang interop
├── src/
│   ├── error.rs                # Opaque, zero-leakage `QryptonError`
│   ├── rng.rs                  # Kernel CSPRNG + SP 800-90B RCT/APT + SHAKE256 + optional RDSEED
│   ├── hardening.rs            # `LockedSecret<N>` (`mlock`) & `disable_core_dumps()` (`RLIMIT_CORE=0`)
│   ├── types.rs                # Strong newtypes, `EnvelopeHeader`, constant-time Curve25519 validator
│   ├── kdf.rs                  # Zeroizing RFC 2104/5869 HMAC/HKDF-SHA3-512 combiner (`"QRYPTON-HYBRID-KEM-v1"`)
│   ├── kem.rs                  # Hybrid KEM (X25519 + ML-KEM-1024, IND-CCA2 implicit rejection)
│   ├── sig.rs                  # Hybrid Signatures (Ed25519 + ML-DSA-87) + optional SLH-DSA-256f/s
│   ├── aead.rs                 # CMT-4 Key-Committing XChaCha20-Poly1305 (`seal`/`open`, STREAM)
│   ├── ratchet.rs              # Anon & Mutual-Auth Handshakes + Symmetric & PQ KEM Double Ratchet
│   └── lib.rs                  # High-level API (`seal`, `open`, `seal_stream`, `seal_stream_authenticated`, ...)
└── tests/
    ├── nist_kat.rs             # Official NIST ACVP (FIPS 203/204/205), RFC 7748/8032, & Hybrid KATs
    └── security_suite.rs       # E2E, 1-bit tamper, IND-CCA2, CMT-4, auth-stream & zeroization tests
```

---

## 4. Build & Verification

```bash
# Default build & test (zero unsafe code, enforced by #![forbid(unsafe_code)])
cargo test

# Full feature matrix (SLH-DSA Root of Trust, mlock, RLIMIT_CORE=0, x86_64 RDSEED)
cargo test --all-features

# Strict lint & documentation audit
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# Pull-request CI (`.github/workflows/verify.yml`) runs these checks on Rust 1.85:
cargo build --release -p qrypton-ffi
cc -std=c11 -Wall -Wextra -Werror -Iinclude bindings/c/test_qrypton.c \
  -Ltarget/release -lqrypton_ffi -Wl,-rpath,"$PWD/target/release" \
  -o target/test_c
./target/test_c

# Build C ABI & verify ALL 10 programming languages + live Python -> Node.js -> Ruby interop
./scripts/verify_all_bindings.sh
```

---

## 5. Multi-Language Compatibility (10 Languages)

All language bindings share the single Rust core through the isolated 72-symbol C11 ABI ([`crates/qrypton-ffi`](crates/qrypton-ffi/src/lib.rs) + [`include/qrypton.h`](include/qrypton.h)) with **full feature parity across all 10 languages**: Hybrid KEM (`X25519 + ML-KEM-1024`), Hybrid Signatures (`Ed25519 + ML-DSA-87`), FIPS 205 Root-of-Trust (`SLH-DSA-SHAKE-256f` & `256s`), zeroizing RFC 5869 `HKDF-SHA3-512`, CMT-4 Key-Committing AEAD, Envelopes (`0x0001` & `0x0002`), in-memory & constant-RAM **File Streaming** (symmetric AEAD, `0x0003` anonymous, `0x0005` Sign-then-Encrypt), and both ephemeral and **mutually authenticated** PQ Double Ratchet sessions (`0x0004`). Secret keys never enter foreign garbage-collected heaps as raw bytes, panics never unwind across FFI (`catch_unwind`), and the `"QRYP"` binary wire format is **100% interoperable** across every language:

| Language | FFI Mechanism | Binding Location | Memory & Resource Hardening |
| :--- | :--- | :--- | :--- |
| **Rust** | Native crate (`#![forbid(unsafe_code)]`) | [`src/`](src/) | `ZeroizeOnDrop`, move-only `QryptonNonce` & `QryptonEphemeralSecret` |
| **C11** | Direct C ABI (`libqrypton_ffi`) | [`include/qrypton.h`](include/qrypton.h), [`bindings/c/`](bindings/c/) | Opaque handles, `qrypton_buffer_free` (volatile wipe), `qrypton_secure_zero` |
| **C++20** | Header-only RAII (`std::span`) | [`bindings/cpp/qrypton.hpp`](bindings/cpp/qrypton.hpp) | Move-only RAII classes, `SecureBytes`, `SecretArray<N>` |
| **Python 3** | Stdlib `ctypes` (0 pip deps) | [`bindings/python/`](bindings/python/) | Context manager (`with`), `__del__`, `secure_zero(bytearray)` |
| **Go** | `cgo` (0 external deps) | [`bindings/go/`](bindings/go/) | `defer Close()`, `runtime.SetFinalizer`, `runtime.KeepAlive`, `SecureZero([]byte)` |
| **Node.js / TypeScript** | Native N-API C addon + `.d.ts` (0 npm deps) | [`bindings/node/`](bindings/node/) | `using` (`Symbol.dispose`), `close()`, GC finalizer, arg-count & `qrypton_secure_zero` cleanup |
| **Java (JDK 17+)** | Minimal JNI C bridge (0 Maven deps) | [`bindings/java/`](bindings/java/) | `AutoCloseable` (try-with-resources), `AtomicLong` idempotent free, JNI `qrypton_secure_zero` |
| **Swift 6** | SwiftPM + `CQrypton` modulemap | [`bindings/swift/`](bindings/swift/) | `final class` + deterministic `deinit`, typed `QryptonError` |
| **C# / .NET** | P/Invoke + `DllImportResolver` (0 NuGet deps) | [`bindings/csharp/`](bindings/csharp/) | `SafeHandleZeroOrMinusOneIsInvalid` + `SafeHandleLease` (`DangerousAddRef`/`Release`), `IDisposable` |
| **Ruby** | Stdlib `Fiddle` (0 gems) | [`bindings/ruby/`](bindings/ruby/) | Block-scoped `open { ... }`, `pin_bytes` GC-safe string pinning, `ObjectSpace` finalizer |

> Full copy-paste usage examples for all 10 languages are documented in the **[Wiki: How to Use in Other Languages](https://github.com/code-alchemica/qrypton/wiki/How-to-Use-in-Other-Languages)**, and live cross-language performance benchmarks with scatter-dot charts are published in **[`fabrianivan/qrypton-demo`](https://github.com/fabrianivan/qrypton-demo)**.

---

## 6. Deployment & Operational Hardening Checklist

1. **Compiler & Linker Flags:**
   - Release profile in [`Cargo.toml`](Cargo.toml) enforces `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `overflow-checks = true`, `strip = "symbols"`, and `incremental = false`.
   - On Linux (`x86_64` / `aarch64`), enable PIE, Full RELRO, and non-executable stack:
     ```bash
     RUSTFLAGS="-C relocation-model=pic -C link-arg=-Wl,-z,relro,-z,now -C link-arg=-Wl,-z,noexecstack" \
       cargo build --release --locked --features "hardening,slh-dsa"
     ```
   - **Keep `panic = "unwind"` (not `panic = "abort"`)**: Rust only runs `Drop` (including `ZeroizeOnDrop`) during stack unwinding. Combine `panic = "unwind"` with `disable_core_dumps()` and Linux `PR_SET_DUMPABLE = 0`.
2. **Process & OS Hardening:**
   - Call `qrypton::harden_process()?` at the very start of `main()` before loading or generating any keys, and check `HardeningReport::core_dumps_disabled` when core-dump suppression is a requirement. Without the `rlimit` feature, this function succeeds but reports `false`.
   - Store static key material inside `LockedSecret` (`--features region`), configure sufficient `LimitMEMLOCK` / `ulimit -l`, run with read-only rootfs, and disable swap (`swapoff -a` / `memorySwap: 0`).
3. **Production Key Lifecycle & Rotation:**
   - **Static KEM Keys (`QryptonSecretKey`)**: rotate every **30–90 days**; use `QryptonSession` (`initiate`/`initiate_authenticated` + periodic `ratchet_send`) for interactive sessions.
   - **Identity Signing Keys (`QryptonSigningKey`)**: separate from encryption keys; rotate every **90–180 days**, chained under an offline **SLH-DSA-SHAKE-256s** Root CA (`--features slh-dsa`).
   - **Encrypted Backup & Zero-Downtime Rotation**: only call `export_seed()` to immediately wrap seeds in an HSM/KMS; embed `fingerprint()` (SHA3-256) as `kid` to support two overlapping key generations during rotation.
4. **Continuous Supply-Chain & Cryptographic Audits:**
   - Enforce `cargo audit`, `cargo deny check`, and `cargo vet` in CI with `--locked`, plus official ACVP vectors in [`tests/nist_kat.rs`](tests/nist_kat.rs).
   - Run statistical constant-time verification (`dudect` / `ctgrind`) on release target binaries and `cargo-fuzz` against all wire parsers (`open`, `open_authenticated`, `open_stream`, `open_stream_authenticated`, `decrypt_message`, `from_bytes`).
   - Obtain an independent cryptographic review of `kdf.rs`, `aead.rs`, `ratchet.rs`, and `lib.rs` transcripts before any production or high-assurance deployment.

---

## License

**Qrypton** is **dual-licensed** under `Apache-2.0 OR MIT` — you may choose **either** license (you do **not** need to comply with both) when using, modifying, or distributing this library in open-source or commercial projects:

| License | Full Text | When to Choose |
| :--- | :---: | :--- |
| **Apache License, Version 2.0** (`Apache-2.0`) | [LICENSE-APACHE](LICENSE-APACHE) | Recommended for enterprise & commercial deployments needing an explicit **patent grant** and patent retaliation protection. |
| **MIT License** (`MIT`) | [LICENSE-MIT](LICENSE-MIT) | Recommended when you want the shortest, simplest permissive license with minimal notice requirements (e.g., GPLv2-compatible or lightweight embeds). |

**Permissions & Conditions:** Both licenses permit **commercial use, modification, distribution, and private use** with no royalties, provided you retain the copyright and license notice. The software is provided **"AS IS"**, without warranty of any kind.

### Contributions

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in **Qrypton** by you (as defined in the Apache-2.0 license) shall be dual-licensed under both **Apache-2.0** and **MIT**, without any additional terms or conditions.
