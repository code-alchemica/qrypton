<div align="center">

# Qrypton

**Library Kriptografi Hybrid Post-Quantum Zero-Trust**

[![Release](https://img.shields.io/badge/release-v0.1.1-blue)](https://github.com/code-alchemica/qrypton/releases/tag/v0.1.1)
[![Rust](https://img.shields.io/badge/rust-edition%202024%20%7C%20forbid(unsafe__code)-orange)](src/lib.rs)
[![NIST PQC](https://img.shields.io/badge/NIST%20PQC-FIPS%20203%20%7C%20204%20%7C%20205-brightgreen)](README.id.md#1-matriks-ancaman--jaminan-keamanan)
[![Languages](https://img.shields.io/badge/bindings-10%20bahasa-purple)](README.id.md#5-kompatibilitas-multi-bahasa-10-bahasa-pemrograman)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-lightgrey)](#lisensi)

**Bahasa:** [English](README.md) | **Bahasa Indonesia**  
**Dokumentasi & Demo:** [GitHub Wiki (Panduan Penggunaan)](https://github.com/code-alchemica/qrypton/wiki) · [Panduan Wiki Bahasa Indonesia](https://github.com/code-alchemica/qrypton/wiki/Panduan-Bahasa-Indonesia) · [Panduan Password](https://github.com/code-alchemica/qrypton/wiki/Password-Security-Guide) · [Benchmark, Grafik & Demo (`qrypton-demo`)](https://github.com/fabrianivan/qrypton-demo)

</div>

---

**Qrypton** adalah library kriptografi **Hybrid Post-Quantum** siap produksi berbasis Rust (`edition = "2024"`, `#![forbid(unsafe_code)]` pada build default) yang menggabungkan primitif klasik teruji dengan standar final **NIST PQC (FIPS 203, FIPS 204, FIPS 205)**, **CMT-4 Key-Committing AEAD** (*XChaCha20-Poly1305* tahan *Invisible Salamanders*), **STREAM online encryption forward-secure**, **Post-Quantum Double Ratchet (`QryptonSession`)**, serta binding ABI C11 terisolasi untuk **10 bahasa pemrograman**.

> **Prinsip Defense-in-Depth:** Qrypton tidak pernah bergantung pada satu asumsi matematis tunggal. Kerahasiaan dan keaslian data tetap utuh selama *salah satu* algoritma klasik *atau* algoritma NIST PQC tetap aman.

---

## Mulai Cepat (Quick Start)

### Rust (`Cargo.toml`)

```toml
[dependencies]
qrypton = { git = "https://github.com/code-alchemica/qrypton.git", tag = "v0.1.1" }
# Fitur opsional: "slh-dsa" (FIPS 205 Root of Trust), "hardening" (mlock + RLIMIT_CORE=0 + x86_64 RDSEED)
```

```rust
use qrypton::{QryptonRng, Result, harden_process, kem, open_authenticated, seal_authenticated, sig};

fn main() -> Result<()> {
    harden_process()?; // Menonaktifkan core dump saat dikompilasi dengan `--features rlimit` / `hardening`
    let mut rng = QryptonRng::new()?; // CSPRNG kernel + uji kesehatan NIST SP 800-90B RCT/APT

    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;       // X25519 + ML-KEM-1024
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;   // Ed25519 + ML-DSA-87

    let aad = b"tenant=prod;v1";
    let envelope = seal_authenticated(&alice_sk, &bob_pk, b"rahasia zero-trust", aad, &mut rng)?;
    let plaintext = open_authenticated(&alice_vk, &bob_sk, &envelope, aad)?; // Verify-then-Decrypt

    assert_eq!(plaintext.as_slice(), b"rahasia zero-trust");
    Ok(()) // `bob_sk`, `alice_sk`, dan `plaintext` dihapus memori deterministik saat Drop
}
```

> Untuk panduan penggunaan lengkap di **Rust, C11, C++20, Python 3, Go, Node.js/TypeScript, Java, Swift 6, C#/.NET, dan Ruby**, buka **[GitHub Wiki Qrypton](https://github.com/code-alchemica/qrypton/wiki/Panduan-Bahasa-Indonesia)** atau repositori demo **[`fabrianivan/qrypton-demo`](https://github.com/fabrianivan/qrypton-demo)** (berisi grafik benchmark, 16 tes otomatis, dan simulasi 12 serangan red-team).

---

## 1. Matriks Ancaman & Jaminan Keamanan

| Vektor Ancaman | Model Adversary | Mitigasi Spesifik di Qrypton | Modul |
| :--- | :--- | :--- | :--- |
| **Quantum Adversary (Shor / Grover)** | CRQC memecahkan ECDLP Curve25519 dan mempercepat pencarian kunci simetris secara kuadratik ($\sqrt{2^n}$). | **Hybrid Defense-in-Depth**: X25519 + **ML-KEM-1024** (FIPS 203, Level 5), Ed25519 + **ML-DSA-87** (FIPS 204, Level 5), opsi **SLH-DSA-SHAKE-256f/256s** (FIPS 205, murni hash SHAKE256), kunci simetris & komitmen 256-bit ($\ge 128$-bit pasca-Grover). | [`src/kem.rs`](src/kem.rs), [`src/sig.rs`](src/sig.rs), [`src/kdf.rs`](src/kdf.rs), [`src/aead.rs`](src/aead.rs) |
| **Harvest Now, Decrypt Later (HNDL)** | Perekaman ciphertext hari ini untuk didekripsi kelak via CRQC atau kebocoran *long-term key*. | Kunci ephemeral sekali pakai (`QryptonEphemeralSecret`, non-`Clone`) + `QryptonSession` dengan **Ephemeral-Ephemeral Handshake**, **per-message symmetric ratchet (PFS)**, dan **PQ KEM ratchet (PCS)**. | [`src/kem.rs`](src/kem.rs), [`src/ratchet.rs`](src/ratchet.rs) |
| **Timing & Cache Side-Channel** | Pengukuran latensi cabang, cache Flush+Reload / Prime+Probe pada NTT, MAC, atau verifikasi tanda tangan. | Primitif *constant-time* RustCrypto/dalek; validasi kanonis Curve25519 (`< 2^{255}-19` & titik *low-order*) dan uji SP 800-90B via `subtle`; verifikasi hibrida **AND non-short-circuiting** selalu menjalankan Ed25519 dan ML-DSA-87. | [`src/types.rs`](src/types.rs), [`src/sig.rs`](src/sig.rs), [`src/aead.rs`](src/aead.rs), [`src/rng.rs`](src/rng.rs) |
| **Nonce Reuse / Misuse** | Pemakaian ulang nonce menghancurkan keamanan Poly1305. | `QryptonNonce` **192-bit** non-`Clone`/non-`Copy` dibuat internal (`aead::seal`) atau dikonsumsi *by value* saat `aead::encrypt` + derivasi *per-nonce subkey* SHA3-256. | [`src/types.rs`](src/types.rs), [`src/aead.rs`](src/aead.rs) |
| **Invisible Salamanders (Multi-Key AEAD)** | Satu ciphertext valid didekripsi oleh dua kunci berbeda ($K_1 \neq K_2$). | **CMT-4 Key-Committing AEAD**: tag komitmen 256-bit `SHA3-256("QRYPTON-AEAD-COMMIT-v1" \|\| LP(K) \|\| LP(N) \|\| LP(AAD))` diverifikasi *constant-time* dan diikat ke `subkey` & `bound_aad`. | [`src/aead.rs`](src/aead.rs), [`tests/security_suite.rs`](tests/security_suite.rs) |
| **Chosen-Ciphertext (IND-CCA2) & Oracle** | Modifikasi ciphertext untuk mengekstrak kunci via perbedaan error/timing. | **FIPS 203 Implicit Rejection** pada ML-KEM-1024, urutan **Verify-then-Decrypt / Verify-before-Decapsulate** (`0x0002`, `0x0005`, authenticated handshake), serta error tunggal `AuthenticationFailed` / `VerificationFailed`. | [`src/kem.rs`](src/kem.rs), [`src/lib.rs`](src/lib.rs), [`src/error.rs`](src/error.rs) |
| **Downgrade, Cross-Protocol & Forwarding** | Penurunan versi/suite atau penerusan amplop ke penerima lain. | Header biner tetap (`"QRYP" \|\| 0x01 \|\| suite_id`, suite `0x0001..0x0005`) tanpa negosiasi versi, diikat ke KDF combiner (`"QRYPTON-HYBRID-KEM-v1"`), AAD, dan *signature transcript* beserta *fingerprint* kunci penerima & pengirim (BUFF). | [`src/types.rs`](src/types.rs), [`src/kdf.rs`](src/kdf.rs), [`src/lib.rs`](src/lib.rs) |
| **Stream Truncation / Reordering / Replay** | Pemotongan akhir stream, pengacakan blok, atau pemutaran ulang chunk. | **STREAM** online AEAD (`0x0003` anonim & `0x0005` Sign-then-Encrypt `seal_stream_authenticated`) dengan *per-chunk forward-secure re-keying*, nomor urut `u64`, `is_final`, `finish()` wajib, dan penolakan *trailing bytes*. | [`src/aead.rs`](src/aead.rs), [`src/lib.rs`](src/lib.rs) |
| **Memory Dump / Swap Leakage** | Ekstraksi kunci dari core dump, pagefile/swap, atau sisa RAM pasca drop/panic. | `ZeroizeOnDrop`, RFC 2104/5869 HMAC/HKDF-SHA3-512 zeroizing (`src/kdf.rs`, `poly1305`/`sha2` `zeroize`), redaksi `Debug` (`[REDACTED]`), `LockedSecret<N>` (`mlock`), `disable_core_dumps()`, serta pinning handle/pointer FFI. | [`src/kdf.rs`](src/kdf.rs), [`src/types.rs`](src/types.rs), [`src/hardening.rs`](src/hardening.rs) |
| **Entropy Failure / Weak PRNG** | Kegagalan RNG OS atau backdoor hardware RNG. | Eksklusif kernel CSPRNG via `getrandom`, uji kontinyu **NIST SP 800-90B** (RCT cutoff 8 & APT cutoff 36/512, *fail-closed latch*), ekstraktor **SHAKE256**, dan pencampuran opsional `RDSEED`. | [`src/rng.rs`](src/rng.rs) |

---

## 2. Alur Protokol & Key Schedule

Lihat spesifikasi diagram lengkap pada [README.md (English)](README.md#2-cryptographic-protocol--key-schedule) atau [Wiki: Wire Format & Security Model](https://github.com/code-alchemica/qrypton/wiki/Wire-Format-and-Security-Model).

- **Hybrid KEM (`QRYPTON-HYBRID-KEM-v1`)**: `X25519 (32 B) + ML-KEM-1024 (1568 B)` → Dual-PRF `HKDF-SHA3-512` zeroizing atas `(ss_pqc, ss_classic, transcript_hash)`.
- **Key-Committing AEAD (`CMT-4`)**: `XChaCha20-Poly1305` (nonce 24 B) + `commit_tag` 32 B SHA3-256 + `subkey` unik per nonce (`aead::seal`/`aead::open` & STREAM).
- **Hybrid Signatures & Auth**: `Ed25519 (64 B) + ML-DSA-87 (4627 B)` dengan verifikasi **AND non-short-circuiting**, BUFF key binding, `seal_stream_authenticated` (`0x0005`), dan mutually authenticated handshake (`initiate_authenticated`).
- **Wire Format (`"QRYP"`)**: Suite `0x0001..0x0005` (`0x0001 Anon`, `0x0002 Signcrypted`, `0x0003 Stream`, `0x0004 Ratchet`, `0x0005 AuthStream`).
- **PQ Double Ratchet (`0x0004`)**: kedua peer boleh memanggil `ratchet_send` kapan saja. Jika keduanya melakukan KEM ratchet dari epoch yang sama, langkah **Initiator** yang menang: Responder kembali ke state sebelum langkahnya lalu mengadopsi langkah Initiator, dan tidak ada frame yang hilang. Maksimal **16** langkah yang belum di-acknowledge peer (selebihnya `LimitExceeded` tanpa mengubah state), dan frame wajib diterima **berurutan per arah** (tidak ada *skipped-message window*). Format wire dan signature API tidak berubah; detail di [README.md §2.D](README.md#d-pq-double-ratchet-session-0x0004-kem-steps-simultaneous-ratchets--delivery-order).

---

## 3. Build & Pengujian

```bash
# Build & test default (zero unsafe code — dijamin oleh #![forbid(unsafe_code)])
cargo test

# Build & test seluruh fitur (SLH-DSA Root of Trust, mlock, RLIMIT_CORE=0, x86_64 RDSEED)
cargo test --all-features

# Audit lint, NIST ACVP KAT (`tests/nist_kat.rs`), & dokumentasi ketat
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# Verifikasi seluruh 10 bahasa + live cross-language interop (Python -> Node.js -> Ruby)
./scripts/verify_all_bindings.sh
```

---

## 4. Kompatibilitas Multi-Bahasa (10 Bahasa Pemrograman)

Seluruh binding berbagi satu inti Rust teraudit melalui ABI C11 terisolasi 72-simbol ([`crates/qrypton-ffi`](crates/qrypton-ffi/src/lib.rs) + [`include/qrypton.h`](include/qrypton.h)) dengan **paritas fitur penuh di semua 10 bahasa**: Hybrid KEM (`X25519 + ML-KEM-1024`), Hybrid Signatures (`Ed25519 + ML-DSA-87`), FIPS 205 Root-of-Trust (`SLH-DSA-SHAKE-256f` & `256s`), `HKDF-SHA3-512` zeroizing, CMT-4 Key-Committing AEAD, Amplop (`0x0001` & `0x0002`), **File Streaming RAM konstan** (AEAD simetris, `0x0003` anonim, `0x0005` Sign-then-Encrypt), serta sesi PQ Double Ratchet ephemeral maupun **mutually authenticated** (`0x0004`):

| Bahasa | Mekanisme FFI | Lokasi Binding | Proteksi Memori & Resource |
| :--- | :--- | :--- | :--- |
| **Rust** | Native crate (`#![forbid(unsafe_code)]`) | [`src/`](src/) | `ZeroizeOnDrop`, move-only `QryptonNonce` & `QryptonEphemeralSecret` |
| **C11** | C ABI langsung (`libqrypton_ffi`) | [`include/qrypton.h`](include/qrypton.h), [`bindings/c/`](bindings/c/) | Opaque handles, `qrypton_buffer_free` (volatile wipe), `qrypton_secure_zero` |
| **C++20** | Header-only RAII (`std::span`) | [`bindings/cpp/qrypton.hpp`](bindings/cpp/qrypton.hpp) | Move-only RAII classes, `SecureBytes`, `SecretArray<N>` |
| **Python 3** | Stdlib `ctypes` (0 dependensi pip) | [`bindings/python/`](bindings/python/) | Context manager (`with`), `__del__`, `secure_zero(bytearray)` |
| **Go** | `cgo` (0 dependensi eksternal) | [`bindings/go/`](bindings/go/) | `defer Close()`, `runtime.SetFinalizer`, `runtime.KeepAlive`, `SecureZero([]byte)` |
| **Node.js / TypeScript** | Native N-API C addon + `.d.ts` (0 npm) | [`bindings/node/`](bindings/node/) | `using` (`Symbol.dispose`), `close()`, GC finalizer, validasi arg & `qrypton_secure_zero` |
| **Java (JDK 17+)** | Minimal JNI C bridge (0 Maven) | [`bindings/java/`](bindings/java/) | `AutoCloseable` (try-with-resources), `AtomicLong` idempotent free, JNI `qrypton_secure_zero` |
| **Swift 6** | SwiftPM + `CQrypton` modulemap | [`bindings/swift/`](bindings/swift/) | `final class` + `deinit` deterministik, typed `QryptonError` |
| **C# / .NET** | P/Invoke + `DllImportResolver` (0 NuGet) | [`bindings/csharp/`](bindings/csharp/) | `SafeHandleZeroOrMinusOneIsInvalid` + `SafeHandleLease` (`DangerousAddRef`/`Release`), `IDisposable` |
| **Ruby** | Stdlib `Fiddle` (0 gems) | [`bindings/ruby/`](bindings/ruby/) | Block-scoped `open { ... }`, `pin_bytes` pin memori GC-safe, `ObjectSpace` finalizer |

---

## 5. Checklist Hardening Produksi

1. **Compiler & Linker Flags:** Gunakan profil release (`lto = "fat"`, `overflow-checks = true`, `strip = "symbols"`), aktifkan PIE + Full RELRO (`-Wl,-z,relro,-z,now,-z,noexecstack`) di Linux, dan pertahankan `panic = "unwind"` agar `ZeroizeOnDrop` berjalan saat panic unwind.
2. **Hardening Proses & OS:** Panggil `qrypton::harden_process()?` di awal `main()`, gunakan `LockedSecret` (`--features region`), set `PR_SET_DUMPABLE = 0`, dan nonaktifkan swap.
3. **Rotasi Kunci:** Rotasi static KEM key setiap **30–90 hari** (pakai `QryptonSession::initiate` / `initiate_authenticated` untuk sesi), pisahkan signing key (rotasi **90–180 hari**) di bawah Root CA offline **SLH-DSA-SHAKE-256s**, dan pakai `fingerprint()` sebagai `kid`.
4. **Audit Berkelanjutan:** Jalankan `cargo audit`, `cargo deny`, `cargo vet`, vektor ACVP `tests/nist_kat.rs`, *dudect*/*ctgrind*, dan `cargo-fuzz` pada seluruh parser wire sebelum rilis produksi.

---

## Lisensi

**Qrypton** menggunakan **dual-license (`Apache-2.0 OR MIT`)** — Anda bebas memilih **salah satu** lisensi berikut (tidak perlu memenuhi keduanya sekaligus) untuk penggunaan, modifikasi, maupun distribusi pada proyek *open-source* maupun komersial:

| Lisensi | Teks Lengkap | Kapan Memilih Ini |
| :--- | :---: | :--- |
| **Apache License, Version 2.0** (`Apache-2.0`) | [LICENSE-APACHE](LICENSE-APACHE) | Direkomendasikan untuk penggunaan *enterprise* & komersial yang membutuhkan **hibah paten eksplisit (*patent grant*)** dan perlindungan tuntutan paten. |
| **MIT License** (`MIT`) | [LICENSE-MIT](LICENSE-MIT) | Direkomendasikan jika menginginkan lisensi permisif yang paling singkat dan sederhana (misalnya kompatibilitas GPLv2 atau integrasi ringan). |

**Hak & Ketentuan:** Kedua lisensi mengizinkan **penggunaan komersial, modifikasi, distribusi, dan penggunaan pribadi** secara gratis, selama menyertakan pemberitahuan hak cipta (*copyright*) dan teks lisensi. Library disediakan **"APA ADANYA" (*AS IS*)** tanpa jaminan dalam bentuk apa pun.

### Kontribusi

Kecuali Anda menyatakan sebaliknya secara eksplisit, setiap kontribusi yang dikirimkan untuk dimasukkan ke dalam **Qrypton** (sesuai definisi pada lisensi Apache-2.0) akan otomatis berlisensi ganda (**Apache-2.0** dan **MIT**) tanpa syarat atau ketentuan tambahan.
