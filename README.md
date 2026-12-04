# Qrypton — Zero-Trust Post-Quantum Cryptography Library

**Qrypton** adalah library kriptografi **Hybrid Post-Quantum** siap produksi berbasis Rust (`edition = "2024"`, `#![forbid(unsafe_code)]` pada build default) yang menggabungkan primitif klasik teruji dengan standar final **NIST PQC (FIPS 203, FIPS 204, FIPS 205)** serta lapisan AEAD tahan *Invisible Salamanders* (*CMT-4 Key-Committing XChaCha20-Poly1305*) dan *Forward-Secure STREAM + PQ Double Ratchet*.

---

## 1. Qrypton Threat Model & Security Guarantees Matrix

| Vektor Ancaman | Model Adversary | Mitigasi Spesifik di Qrypton | Modul & Bukti Implementasi |
| :--- | :--- | :--- | :--- |
| **Quantum Adversary (Shor / Grover)** | Komputer kuantum skala kriptografis (CRQC) memecahkan ECDLP pada Curve25519 dan mempercepat pencarian kunci simetris ($\sqrt{2^n}$). | **Hybrid Defense-in-Depth**: X25519 + **ML-KEM-1024** (NIST Level 5, setara AES-256), Ed25519 + **ML-DSA-87** (NIST Level 5), opsi **SLH-DSA-SHAKE-256f/256s** (murni berbasis hash SHAKE256 tanpa asumsi lattice/EC), kunci simetris & komitmen **256-bit** (SHA3-256 / SHA3-512 / XChaCha20-Poly1305) memberi $\ge 128$-bit keamanan pasca-Grover. | `src/kem.rs`, `src/sig.rs`, `src/kdf.rs`, `src/aead.rs` |
| **Harvest Now, Decrypt Later (HNDL)** | Adversary merekam seluruh lalu lintas terenkripsi saat ini untuk didekripsi kelak saat CRQC tersedia atau *long-term private key* bocor. | Setiap enkapsulasi menggunakan kunci *ephemeral* sekali pakai (`QryptonEphemeralSecret`, non-`Clone`). Sesi jangka panjang (`QryptonSession`) menjalankan handshake *Ephemeral-Ephemeral* + **per-message symmetric ratchet** (PFS) + **PQ KEM ratchet** (PCS) yang menghapus kunci lama secara deterministik. | `src/kem.rs`, `src/ratchet.rs` |
| **Timing & Cache Side-Channel** | Pengukuran latensi cabang, cache Flush+Reload / Prime+Probe pada polinomial NTT, perbandingan MAC, atau verifikasi tanda tangan. | Primitif RustCrypto/dalek *constant-time*; perbandingan tag komitmen, pemilihan *implicit rejection*, validasi kanonis Curve25519 (`< 2^255-19` & titik *low-order*), uji kesehatan SP 800-90B memakai `subtle`; verifikasi hibrida **AND non-short-circuiting** selalu mengeksekusi Ed25519 dan ML-DSA-87 sebelum menggabungkan `Choice`. | `src/types.rs`, `src/sig.rs`, `src/aead.rs`, `src/rng.rs` |
| **Nonce Reuse / Nonce Misuse** | Penggunaan ulang nonce pada kunci yang sama (menghancurkan kerahasiaan/integritas Poly1305). | `QryptonNonce` berukuran **192-bit** (XChaCha20), **non-`Clone` & non-`Copy`**, dikonsumsi *by value* saat `aead::encrypt` (dicegah di waktu kompilasi oleh borrow checker), plus derivasi *per-nonce subkey* via SHA3-256 sehingga root key tidak pernah langsung menyentuh Poly1305. | `src/types.rs`, `src/aead.rs` |
| **Invisible Salamanders (Multi-Key AEAD)** | Pengirim jahat membentuk satu *ciphertext* yang didekripsi valid oleh dua kunci berbeda ($K_1 \neq K_2$). | Skema **CMT-4 Key-Committing AEAD**: `commit_tag = SHA3-256("QRYPTON-AEAD-COMMIT-v1" || LP(K) || LP(N) || LP(AAD))` (256-bit) diverifikasi *constant-time* sekaligus diikat ke `subkey` dan `bound_aad`. | `src/aead.rs`, `tests/security_suite.rs` |
| **Chosen-Ciphertext (IND-CCA2) & Oracle** | Penyerang memodifikasi *ciphertext* untuk mengekstrak bit kunci rahasia via perbedaan error/timing. | **FIPS 203 Implicit Rejection** pada ML-KEM-1024 (kunci pseudorandom deterministik dari seed `z` dan `ct`), **Verify-then-Decrypt** pada amplop terotentikasi, serta penggabungan seluruh kegagalan dekripsi/komitmen menjadi satu error generik `QryptonError::AuthenticationFailed`. | `src/kem.rs`, `src/lib.rs`, `src/error.rs` |
| **Downgrade & Cross-Protocol Attack** | Penyerang menurunkan versi protokol, mengganti Cipher Suite ID, atau meneruskan amplop ke penerima lain (*Surreptitious Forwarding*). | Header biner tetap 15-byte (`"QRYP" || 0x01 || suite_id || payload_len`) tanpa negosiasi versi, diikat eksplisit ke KDF combiner (`"QRYPTON-HYBRID-KEM-v1"`), AAD, dan *signature transcript* bersama *fingerprint* kunci publik penerima & pengirim (BUFF). | `src/types.rs`, `src/kdf.rs`, `src/lib.rs` |
| **Stream Truncation / Reordering / Replay** | Penyerang memotong akhir stream, menukar urutan blok, atau memutar ulang chunk lama. | Konstruksi **STREAM** dengan *per-chunk forward-secure re-keying*, nomor urut monoton `u64`, flag `is_final` terikat ke KDF & AAD, `StreamDecryptor::finish()` wajib melihat blok akhir terotentikasi, serta penolakan *trailing bytes*. | `src/aead.rs` |
| **Memory Dump / Cold Boot / Swap Leakage** | Ekstraksi kunci rahasia dari core dump, pagefile/swap, atau sisa heap/stack pasca *drop* / *panic*. | Seluruh tipe rahasia mengimplementasikan `ZeroizeOnDrop` (volatile write + memory fence, termasuk saat panic unwinding), sensor `Debug` (`[REDACTED]`), fitur opsional `LockedSecret<N>` (`mlock`/`VirtualLock`, hapus memori sebelum unlock), dan `disable_core_dumps()` (`RLIMIT_CORE = 0`). | `src/types.rs`, `src/hardening.rs`, `tests/security_suite.rs` |
| **Entropy Failure / Weak PRNG** | Kegagalan RNG OS, state RNG macet, atau backdoor hardware RNG. | Eksklusif kernel CSPRNG via `getrandom`, uji kesehatan kontinyu **NIST SP 800-90B** (RCT cutoff 8 & APT cutoff 36/512 *constant-time*, *fail-closed latch*), ekstraktor **SHAKE256**, dan pencampuran opsional `RDSEED` (`hw-rng`) yang tidak pernah dipercaya sendiri. | `src/rng.rs` |
| **Parsing / DoS / Panic Crashes** | Input jaringan berbahaya memicu integer overflow, OOM, atau panic crash. | `#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]`, `overflow-checks = true` di profil release, validasi panjang eksak tanpa *trailing bytes*, batas keras `MAX_ENVELOPE_PAYLOAD = 64 MiB`. | `Cargo.toml`, seluruh `src/*.rs` |

---

## 2. Cryptographic Protocol & Key Schedule

### A. Hybrid KEM Key Generation & Encapsulation (`QRYPTON-HYBRID-KEM-v1`)

```text
KeyGen(QryptonRng):
  seed_96 <- QryptonRng(96 B) = (sk_x25519: 32 B || seed_mlkem: 64 B)
  pk_x    <- X25519_Base(sk_x25519)            // validated < 2^255-19, non-low-order
  (dk_ml, ek_ml) <- ML-KEM-1024.KeyGen(seed_mlkem)
  PK = pk_x (32 B) || ek_ml (1568 B)           // 1600 B exact

Encaps(PK, suite, QryptonRng):
  (eph_x, coin_ml) <- QryptonEphemeralSecret::generate(QryptonRng)  // single-use (moved)
  ct_x    <- X25519_Base(eph_x)
  ss_x    <- X25519(eph_x, pk_x)               // assert contributory (non-zero)
  (ct_ml, ss_ml) <- ML-KEM-1024.Encaps(ek_ml, coin_ml)
  TH      <- SHA3-512("QRYPTON-HYBRID-KEM-v1/transcript" || u16_be(suite)
                      || LP(pk_x) || LP(ek_ml) || LP(ct_x) || LP(ct_ml))
  PRK     <- HKDF-Extract_SHA3-512(salt = "QRYPTON-HYBRID-KEM-v1",
                                   IKM  = LP(ss_ml) || LP(ss_x) || LP(TH))
  SS      <- HKDF-Expand_SHA3-512(PRK, "QRYPTON-HYBRID-KEM-v1/shared-secret" || u16_be(suite), 32)
  CT_KEM  = ct_x (32 B) || ct_ml (1568 B)      // 1600 B exact
```

### B. Key-Committing AEAD (`CMT-4`) & Authenticated Envelope (`0x0002`)

```text
Header (15 B):  "QRYP" (4 B) || 0x01 (1 B) || SuiteID (2 B BE) || PayloadLen (8 B BE)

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
  d_ed   <- SHA3-512("QRYPTON-HYBRID-SIG-v1/ed25519" || LP(fp(VK)) || LP(ctx) || LP(M))
  d_ml   <- SHA3-512("QRYPTON-HYBRID-SIG-v1/mldsa87" || LP(fp(VK)) || LP(ctx) || LP(M))
  ok_ed  <- Choice(Ed25519.VerifyStrict(VK.ed, d_ed, Sig.ed))
  ok_ml  <- Choice(ML-DSA-87.Verify(VK.ml, d_ml, "QRYPTON-HYBRID-SIG-v1", Sig.ml))
  if bool(ok_ed & ok_ml) == true -> Ok(()) else Err(VerificationFailed)
```

---

## 3. Struktur Proyek & Penggunaan

```text
qrypton/
├── Cargo.toml               # Dependensi exact-pinned, strict lints, release hardening
├── Cargo.lock               # Lockfile deterministik
├── README.md                # Arsitektur, Threat Model, & Hardening Checklist
├── src/
│   ├── error.rs             # QryptonError (zero-leakage opaque errors)
│   ├── rng.rs               # Kernel CSPRNG + SP 800-90B RCT/APT + SHAKE256 + opsional RDSEED
│   ├── hardening.rs         # LockedSecret (mlock) & disable_core_dumps (RLIMIT_CORE=0)
│   ├── types.rs             # Strong newtypes, EnvelopeHeader, validasi kanonis Curve25519
│   ├── kdf.rs               # Dual-PRF HKDF-SHA3-512 combiner ("QRYPTON-HYBRID-KEM-v1")
│   ├── kem.rs               # Hybrid KEM (X25519 + ML-KEM-1024, IND-CCA2 implicit rejection)
│   ├── sig.rs               # Hybrid Signatures (Ed25519 + ML-DSA-87) + optional SLH-DSA-256f/s
│   ├── aead.rs              # Key-Committing XChaCha20-Poly1305 + STREAM chunked encryption
│   ├── ratchet.rs           # Ephemeral-Ephemeral Handshake + Symmetric & PQ KEM Double Ratchet
│   └── lib.rs               # High-level misuse-resistant API (seal/open, signcrypt, stream)
└── tests/
    └── security_suite.rs    # E2E, 1-bit tamper, IND-CCA2, CMT-4, & memory zeroization tests
```

### Build & Verifikasi

```bash
# Build & test default (zero unsafe code, dijamin oleh #![forbid(unsafe_code)])
cargo test

# Build & test seluruh fitur (SLH-DSA Root of Trust, mlock, RLIMIT_CORE=0, x86_64 RDSEED)
cargo test --all-features

# Audit lint ketat
cargo clippy --all-targets --all-features -- -D warnings

# Verifikasi dokumentasi tanpa broken links
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

---

## 4. Multi-Language Compatibility (10 Bahasa Pemrograman)

Seluruh binding bahasa pemrograman berbagi satu inti Rust teraudit melalui ABI C11 terisolasi ([`crates/qrypton-ffi`](crates/qrypton-ffi/src/lib.rs) + [`include/qrypton.h`](include/qrypton.h)) sehingga core crate `qrypton` tetap `#![forbid(unsafe_code)]`, seluruh kunci rahasia disimpan sebagai *opaque handle* di memori Rust (`ZeroizeOnDrop`), panic tidak pernah melintasi batas FFI (`catch_unwind`), dan format biner `"QRYP"` 100% interoperabel antar bahasa:

| Bahasa | Mekanisme FFI | Lokasi Binding | Proteksi Memori & Resource |
| :--- | :--- | :--- | :--- |
| **Rust** | Native crate (`#![forbid(unsafe_code)]`) | `src/` | `ZeroizeOnDrop`, move-only `QryptonNonce` & `QryptonEphemeralSecret` |
| **C11** | C ABI langsung (`libqrypton_ffi`) | `include/qrypton.h`, `bindings/c/` | Opaque handles, `qrypton_buffer_free` (volatile wipe), `qrypton_secure_zero` |
| **C++20** | Header-only RAII (`std::span`) | `bindings/cpp/qrypton.hpp` | Move-only RAII classes, `SecureBytes`, `SecretArray<N>` |
| **Python 3** | Stdlib `ctypes` (0 dependensi pip) | `bindings/python/qrypton/` | Context manager (`with`), `__del__`, `secure_zero(bytearray)` |
| **Go** | `cgo` (0 dependensi eksternal) | `bindings/go/qrypton.go` | `defer Close()`, `runtime.SetFinalizer`, `SecureZero([]byte)` |
| **Node.js / TypeScript** | Native N-API C addon + `.d.ts` (0 npm) | `bindings/node/` | `using` (`Symbol.dispose`), `close()`, GC finalizer |
| **Java (JDK 17+)** | Minimal JNI C bridge (0 Maven) | `bindings/java/` | `AutoCloseable` (try-with-resources), `AtomicLong` idempotent free |
| **Swift 6** | SwiftPM + `CQrypton` modulemap | `bindings/swift/` | `final class` + `deinit` deterministik, typed `QryptonError` |
| **C# / .NET** | P/Invoke + `DllImportResolver` (0 NuGet) | `bindings/csharp/` | `SafeHandleZeroOrMinusOneIsInvalid` + `using` (`IDisposable`) |
| **Ruby** | Stdlib `Fiddle` (0 gems) | `bindings/ruby/lib/qrypton.rb` | Block-scoped `open { ... }` + `close` + `ObjectSpace` finalizer |

### Menjalankan Seluruh Pengujian 10 Bahasa + Cross-Language Interop

```bash
./scripts/verify_all_bindings.sh
```

---

## 5. Deployment & Operational Hardening Checklist

1. **Compiler & Linker Flags (Produksi):**
   - Gunakan profil release dengan `overflow-checks = true`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`, `incremental = false` (sudah aktif di `Cargo.toml`).
   - Pada Linux/x86_64 & aarch64, aktifkan PIE, Full RELRO, stack clash protection, dan panic abort/unwind sesuai kebijakan zeroization:
     ```bash
     RUSTFLAGS="-C relocation-model=pic -C link-arg=-Wl,-z,relro,-z,now -C link-arg=-Wl,-z,noexecstack" \
       cargo build --release --locked --features "hardening,slh-dsa"
     ```
   - **Penting terkait `panic = "abort"` vs `panic = "unwind"`:** Rust hanya menjalankan `Drop` (termasuk `ZeroizeOnDrop`) pada `panic = "unwind"`. Pertahankan `panic = "unwind"` di layanan server dan pasang `disable_core_dumps()` + `PR_SET_DUMPABLE=0` agar *crash* tetap men-zeroize stack frame tanpa menulis core dump.
   - Jangan aktifkan flag optimasi agresif yang mematahkan *constant-time* (seperti `-C target-cpu=native` tanpa pengujian ulang *dudect*/*valgrind-ct* pada target binary final).
2. **Hardening Level Proses & OS:**
   - Panggil `qrypton::harden_process()?` di baris pertama `main()` sebelum memuat/membuat kunci.
   - Simpan kunci statis di dalam `LockedSecret` (`--features region`) dan pastikan `ulimit -l` / `LimitMEMLOCK` pada systemd unit mencukupi.
   - Di Linux produksi, tambahkan `prctl(PR_SET_DUMPABLE, 0)` (memblokir `ptrace` non-root dan `/proc/pid/mem`), jalankan di container *read-only rootfs* dengan swap dinonaktifkan (`swapoff -a` / `memorySwap: 0`).
3. **Manajemen & Rotasi Kunci Produksi:**
   - **Static KEM Keys (`QryptonSecretKey`)**: rotasi minimal setiap **30–90 hari**; selalu gunakan `QryptonSession` (handshake ephemeral-ephemeral + PQ KEM ratchet setiap $N$ pesan atau interval waktu) agar kunci statis hanya dipakai untuk autentikasi sesi.
   - **Identity Signing Keys (`QryptonSigningKey`)**: pisahkan kunci signing dari kunci enkripsi; rotasi setiap **90–180 hari** dengan rantai kepercayaan ditandatangani oleh **SLH-DSA-SHAKE-256s** offline Root CA (`--features slh-dsa`).
   - **Encrypted-at-Rest Backup**: hanya ekspor seed (`export_seed()`) untuk langsung dibungkus oleh HSM / KMS (mis. envelope wrapping dengan KEK terisolasi); jangan pernah menulis seed mentah ke disk atau log.
   - **Zero-Downtime Key Rotation**: sertakan `fingerprint()` (SHA3-256) sebagai Key ID (`kid`) di metadata aplikasi sehingga verifikator/dekriptor dapat mendukung masa transisi (*overlap window*) 2 generasi kunci secara aman.
4. **Rekomendasi Audit Eksternal & Verifikasi Berkelanjutan:**
   - **Supply Chain**: jalankan `cargo audit`, `cargo deny check`, dan `cargo vet` di setiap CI pipeline dengan `--locked`.
   - **Constant-Time Verification**: jalankan uji statistik timing (*dudect* / *ctgrind* / *Timberwolf*) pada binary rilis target (x86_64 & ARM64) untuk memverifikasi LLVM tidak memperkenalkan cabang pada kode dekapsulasi, pembandingan tag, atau kombiner.
   - **Fuzzing**: jalankan `cargo-fuzz` (libFuzzer) pada seluruh parser wire (`open`, `open_authenticated`, `open_stream`, `QryptonPublicKey::from_bytes`, `QryptonVerifyingKey::from_bytes`, `QryptonSession::decrypt_message`) untuk mengonfirmasi 0 panic / 0 OOM.
   - **Audit Kriptografi Independen**: jadwalkan review formal terhadap spesifikasi protokol Qrypton (terutama `kdf.rs`, `aead.rs`, `ratchet.rs`, dan transkrip `lib.rs`) oleh firma audit kriptografi independen (Trail of Bits, NCC Group, Quarkslab, atau Cure53) sebelum pemakaian pada data klasifikasi tinggi.
