//! Comprehensive Offensive & Defensive Security Test Suite for **Qrypton**.
//!
//! Covers:
//! 1. End-to-end hybrid roundtrips (KEM, Signatures, Anonymous Envelope, Authenticated Envelope,
//!    STREAM chunked encryption, PQ Double Ratchet, and optional FIPS 205 SLH-DSA Root of Trust).
//! 2. Exhaustive 1-bit tamper / bit-flip resistance across headers, KEM ciphertexts, AEAD
//!    ciphertexts, public keys, and both halves of hybrid signatures.
//! 3. IND-CCA2 implicit rejection determinism and Curve25519 / Ed25519 canonicality checks.
//! 4. Cross-key & CMT-4 key-commitment (Invisible Salamanders) defense verification.
//! 5. Deterministic memory zeroization verification (both via `Drop::drop` on live storage,
//!    explicit `Zeroize`, panic unwinding, and compile-time `ZeroizeOnDrop` assertions).
//! 6. Anti-leakage `Debug` redaction and process/memory hardening verification.

use qrypton::aead::{
    self, MIN_CHUNK_SIZE, StreamDecryptor, StreamEncryptor, decrypt_stream, encrypt_stream,
};
use qrypton::kem::{self, KEM_CIPHERTEXT_LEN, PUBLIC_KEY_LEN, X25519_CT_LEN};
use qrypton::ratchet::{
    AUTH_HANDSHAKE_INIT_LEN, AUTH_HANDSHAKE_RESPONSE_LEN, AuthenticatedHandshakeInit,
    AuthenticatedHandshakeResponse, HandshakeInit, HandshakeResponse, PendingAuthenticatedSession,
    PendingSession, QryptonSession,
};
use qrypton::sig::{self, ED25519_SIG_LEN, SIGNATURE_LEN};
use qrypton::types::{
    CipherSuite, ENVELOPE_HEADER_LEN, EnvelopeHeader, NONCE_LEN, QRYPTON_MAGIC, QryptonAeadKey,
    QryptonCiphertext, QryptonNonce, QryptonPlaintext, QryptonSharedSecret,
};
use qrypton::{
    AUTH_STREAM_ENVELOPE_PREAMBLE_LEN, QryptonEphemeralSecret, QryptonError, QryptonKemCiphertext,
    QryptonPublicKey, QryptonRng, QryptonSecretKey, QryptonSignature, QryptonSigningKey,
    QryptonVerifyingKey, Result, harden_process, open, open_authenticated, open_stream,
    open_stream_authenticated, seal, seal_authenticated, seal_stream, seal_stream_authenticated,
};
use std::io::Cursor;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ---------------------------------------------------------------------------
// 1. End-to-End Hybrid Roundtrip Tests
// ---------------------------------------------------------------------------

#[test]
fn e2e_anonymous_and_authenticated_envelopes() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (recipient_sk, recipient_pk) = kem::generate_keypair(&mut rng)?;
    let (sender_sk, sender_vk) = sig::generate_keypair(&mut rng)?;

    let aad = b"tenant=prod;route=/v1/vault;epoch=42";
    for payload in [
        b"".as_slice(),
        b"x".as_slice(),
        b"Zero-Trust Post-Quantum payload protected by X25519+ML-KEM-1024+XChaCha20-Poly1305",
        &vec![0x5Au8; 65_537],
    ] {
        // Anonymous hybrid envelope (Suite 0x0001).
        let anon_wire = seal(&recipient_pk, payload, aad, &mut rng)?;
        assert_eq!(anon_wire.get(0..4), Some(QRYPTON_MAGIC.as_slice()));
        let anon_pt = open(&recipient_sk, &anon_wire, aad)?;
        assert_eq!(anon_pt.as_slice(), payload);

        // Authenticated / signcrypted hybrid envelope (Suite 0x0002).
        let auth_wire =
            seal_authenticated(&sender_sk, &recipient_pk, payload, aad, &mut rng)?;
        assert_eq!(auth_wire.get(0..4), Some(QRYPTON_MAGIC.as_slice()));
        let auth_pt = open_authenticated(&sender_vk, &recipient_sk, &auth_wire, aad)?;
        assert_eq!(auth_pt.as_slice(), payload);
    }
    Ok(())
}

#[test]
fn e2e_hybrid_streaming_envelope() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let aad = b"backup-archive-2026.tar.zst";

    // Multi-chunk stream across 5 chunks with odd tail.
    let original: Vec<u8> = (0..5_000usize).map(|i| ((i * 31) % 256) as u8).collect();
    let mut sealed = Vec::new();
    let written = seal_stream(
        &pk,
        aad,
        MIN_CHUNK_SIZE,
        &mut rng,
        &mut Cursor::new(&original),
        &mut sealed,
    )?;
    assert_eq!(written, original.len() as u64);

    let mut opened = Vec::new();
    let read = open_stream(&sk, aad, &mut Cursor::new(&sealed), &mut opened)?;
    assert_eq!(read, original.len() as u64);
    assert_eq!(opened, original);
    Ok(())
}

#[test]
fn e2e_pq_double_ratchet_forward_secrecy_and_pcs() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let ctx = b"mesh-control-plane-v1";

    let (pending, init) = QryptonSession::initiate(&bob_pk, ctx, &mut rng)?;
    let (mut bob, resp) = QryptonSession::respond(
        &bob_sk,
        &HandshakeInit::from_bytes(&init.to_bytes())?,
        ctx,
        &mut rng,
    )?;
    let mut alice = pending.finish(&HandshakeResponse::from_bytes(&resp.to_bytes())?)?;
    assert_eq!(alice.session_id(), bob.session_id());

    // Symmetric ratchet advances per message.
    for i in 0u32..5 {
        let msg = format!("message-{i}");
        let wire = alice.encrypt_message(msg.as_bytes(), b"ch0")?;
        let dec = bob.decrypt_message(&wire, b"ch0")?;
        assert_eq!(dec.as_slice(), msg.as_bytes());
        // Replaying the exact same wire frame MUST fail immediately.
        assert_eq!(
            bob.decrypt_message(&wire, b"ch0").err(),
            Some(QryptonError::AuthenticationFailed)
        );
    }

    // Alternating PQ KEM ratchets across 3 epochs.
    let e1 = alice.ratchet_send(b"epoch-1-from-alice", b"e1", &mut rng)?;
    assert_eq!(bob.decrypt_message(&e1, b"e1")?.as_slice(), b"epoch-1-from-alice");
    let e2 = bob.ratchet_send(b"epoch-2-from-bob", b"e2", &mut rng)?;
    assert_eq!(alice.decrypt_message(&e2, b"e2")?.as_slice(), b"epoch-2-from-bob");
    let e3 = alice.ratchet_send(b"epoch-3-from-alice", b"e3", &mut rng)?;
    assert_eq!(bob.decrypt_message(&e3, b"e3")?.as_slice(), b"epoch-3-from-alice");
    assert_eq!(alice.epoch(), 3);
    assert_eq!(bob.epoch(), 3);
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Bit-Flip / Tamper Resistance Tests (Every Wire Region)
// ---------------------------------------------------------------------------

#[test]
fn bit_flip_in_every_region_of_anonymous_envelope_fails() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let aad = b"strict-envelope-aad";
    let plaintext = b"tamper-evident secret payload for bit-flip audit";
    let wire = seal(&pk, plaintext, aad, &mut rng)?;

    let aead_start = ENVELOPE_HEADER_LEN + KEM_CIPHERTEXT_LEN;
    let probe_offsets: &[(&str, usize)] = &[
        ("magic[0]", 0),
        ("magic[3]", 3),
        ("version", 4),
        ("suite_hi", 5),
        ("suite_lo", 6),
        ("payload_len_lo", 14),
        ("kem_x25519[0]", ENVELOPE_HEADER_LEN),
        ("kem_x25519[15]", ENVELOPE_HEADER_LEN + 15),
        ("kem_mlkem[0]", ENVELOPE_HEADER_LEN + X25519_CT_LEN),
        ("kem_mlkem[500]", ENVELOPE_HEADER_LEN + X25519_CT_LEN + 500),
        ("aead_nonce[0]", aead_start),
        ("aead_commit_tag[0]", aead_start + NONCE_LEN),
        ("aead_commit_tag[31]", aead_start + NONCE_LEN + 31),
        ("aead_ciphertext[0]", aead_start + NONCE_LEN + 32),
        ("aead_poly1305_tag[last]", wire.len() - 1),
    ];

    for &(label, offset) in probe_offsets {
        let mut mutated = wire.clone();
        if let Some(byte) = mutated.get_mut(offset) {
            *byte ^= 0x01;
        }
        assert!(
            open(&sk, &mutated, aad).is_err(),
            "1-bit flip at {label} (offset {offset}) MUST fail open()"
        );
    }

    // Trailing byte must fail with InvalidLength.
    let mut extended = wire.clone();
    extended.push(0x00);
    assert_eq!(open(&sk, &extended, aad).err(), Some(QryptonError::InvalidLength));

    // Truncated envelope must fail with InvalidLength.
    let truncated = wire.get(..wire.len() - 1).ok_or(QryptonError::InvalidLength)?;
    assert_eq!(open(&sk, truncated, aad).err(), Some(QryptonError::InvalidLength));

    // Wrong AAD must fail with AuthenticationFailed.
    assert_eq!(
        open(&sk, &wire, b"tampered-aad").err(),
        Some(QryptonError::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn bit_flip_in_authenticated_envelope_signature_header_and_recipient_binding() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;
    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let (carol_sk, _carol_pk) = kem::generate_keypair(&mut rng)?;
    let aad = b"signcrypted-ctx";
    let wire = seal_authenticated(&alice_sk, &bob_pk, b"classified", aad, &mut rng)?;

    let sig_start = wire.len() - SIGNATURE_LEN;

    // 1. Flip 1 bit in Ed25519 signature half -> VerificationFailed.
    let mut bad_ed = wire.clone();
    if let Some(b) = bad_ed.get_mut(sig_start + 10) {
        *b ^= 0x01;
    }
    assert_eq!(
        open_authenticated(&alice_vk, &bob_sk, &bad_ed, aad).err(),
        Some(QryptonError::VerificationFailed)
    );

    // 2. Flip 1 bit in ML-DSA-87 signature half -> IDENTICAL VerificationFailed.
    let mut bad_ml = wire.clone();
    if let Some(b) = bad_ml.get_mut(sig_start + ED25519_SIG_LEN + 100) {
        *b ^= 0x01;
    }
    assert_eq!(
        open_authenticated(&alice_vk, &bob_sk, &bad_ml, aad).err(),
        Some(QryptonError::VerificationFailed)
    );

    // 3. Flip 1 bit in header version -> UnsupportedVersion (anti-downgrade).
    let mut bad_ver = wire.clone();
    if let Some(b) = bad_ver.get_mut(4) {
        *b ^= 0x01;
    }
    assert_eq!(
        open_authenticated(&alice_vk, &bob_sk, &bad_ver, aad).err(),
        Some(QryptonError::UnsupportedVersion)
    );

    // 4. Downgrade attempt: rewrite suite ID from 0x0002 to 0x0001 and feed into `open`.
    let mut downgraded = wire.clone();
    if let Some(b) = downgraded.get_mut(6) {
        *b = 0x01;
    }
    assert!(open(&bob_sk, &downgraded, aad).is_err());

    // 5. Surreptitious forwarding: Carol attempts to open an envelope addressed to Bob ->
    // fails at signature verification BEFORE decryption!
    assert_eq!(
        open_authenticated(&alice_vk, &carol_sk, &wire, aad).err(),
        Some(QryptonError::VerificationFailed)
    );

    // 6. Bit flip in recipient public key -> either fails canonical decoding or produces
    // an unopenable envelope.
    let mut mutated_pk_bytes = bob_pk.to_bytes();
    if let Some(b) = mutated_pk_bytes.get_mut(0) {
        *b ^= 0x01;
    }
    if let Ok(mutated_pk) = QryptonPublicKey::from_bytes(&mutated_pk_bytes) {
        let misaddressed = seal(&mutated_pk, b"secret", aad, &mut rng)?;
        assert_eq!(
            open(&bob_sk, &misaddressed, aad).err(),
            Some(QryptonError::AuthenticationFailed)
        );
    }
    Ok(())
}

#[test]
fn bit_flip_in_public_keys_and_canonical_rejection() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let (_, vk) = sig::generate_keypair(&mut rng)?;

    // 1. All-zero X25519 public key (small-order) MUST be rejected.
    let mut zero_x_pk = pk.to_bytes();
    if let Some(x_part) = zero_x_pk.get_mut(0..32) {
        x_part.fill(0x00);
    }
    assert_eq!(
        QryptonPublicKey::from_bytes(&zero_x_pk),
        Err(QryptonError::InvalidEncoding)
    );

    // 2. Non-canonical ML-KEM-1024 coefficient (>= 3329 = 0x0D01) MUST be rejected.
    let mut bad_ml_pk = pk.to_bytes();
    // Set the first 12-bit coefficient in ML-KEM-1024 t_hat to 0x0FFF (4095 >= 3329).
    if let Some(b0) = bad_ml_pk.get_mut(32) {
        *b0 = 0xFF;
    }
    if let Some(b1) = bad_ml_pk.get_mut(33) {
        *b1 |= 0x0F;
    }
    assert_eq!(
        QryptonPublicKey::from_bytes(&bad_ml_pk),
        Err(QryptonError::InvalidEncoding)
    );

    // 3. Trailing byte on verifying key and signature MUST fail with InvalidLength.
    let mut vk_extra = vk.to_bytes();
    vk_extra.push(0x42);
    assert_eq!(
        QryptonVerifyingKey::from_bytes(&vk_extra),
        Err(QryptonError::InvalidLength)
    );

    // 4. Bit flip in verifying key (Ed25519 half) causes signature verification failure.
    let (sig_sk, sig_vk) = sig::generate_keypair(&mut rng)?;
    let s = sig::sign(&sig_sk, b"msg", b"ctx", &mut rng)?;
    let mut sig_extra = s.to_bytes();
    sig_extra.push(0x00);
    assert_eq!(
        QryptonSignature::from_bytes(&sig_extra),
        Err(QryptonError::InvalidLength)
    );
    let mut mutated_vk_bytes = sig_vk.to_bytes();
    // Flip a bit in ML-DSA verifying key portion (always decodable, different key).
    if let Some(b) = mutated_vk_bytes.get_mut(40) {
        *b ^= 0x01;
    }
    let wrong_vk = QryptonVerifyingKey::from_bytes(&mutated_vk_bytes)?;
    assert_eq!(
        sig::verify(&wrong_vk, b"msg", b"ctx", &s),
        Err(QryptonError::VerificationFailed)
    );

    // 5. Verify original KEM key still decapsulates cleanly.
    let (ct, ss1) = kem::encapsulate(&pk, &mut rng)?;
    let ss2 = kem::decapsulate(&sk, &ct)?;
    assert!(bool::from(ss1.ct_eq(&ss2)));
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. IND-CCA2 Implicit Rejection Verification
// ---------------------------------------------------------------------------

#[test]
fn ind_cca2_implicit_rejection_is_deterministic_and_opaque() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, pk) = kem::generate_keypair(&mut rng)?;
    let (ct, ss_valid) = kem::encapsulate(&pk, &mut rng)?;

    let mut corrupted = ct.to_bytes();
    // Mutate ML-KEM-1024 ciphertext bytes.
    if let Some(b) = corrupted.get_mut(X25519_CT_LEN + 77) {
        *b ^= 0x80;
    }
    let ct_bad = QryptonKemCiphertext::from_bytes(&corrupted)?;

    // Must NOT return an error (no CCA2 decryption oracle).
    let ss_rej_1 = kem::decapsulate(&sk, &ct_bad)?;
    let ss_rej_2 = kem::decapsulate(&sk, &ct_bad)?;

    assert!(!bool::from(ss_valid.ct_eq(&ss_rej_1)));
    assert!(bool::from(ss_rej_1.ct_eq(&ss_rej_2)));
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Cross-Key & CMT-4 Key-Commitment (Invisible Salamanders Defense) Tests
// ---------------------------------------------------------------------------

#[test]
fn cross_key_and_key_commitment_prevent_multi_key_decryption() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let key_a = QryptonAeadKey::generate(&mut rng)?;
    let key_b = QryptonAeadKey::generate(&mut rng)?;
    let aad = b"commitment-aad";
    let msg = b"message committed to exactly one key, nonce, and aad";

    // Fixed nonce bytes used to compare commitment tags under two distinct keys.
    let nonce_raw = [0x11u8; NONCE_LEN];
    let ct_a = aead::encrypt(&key_a, QryptonNonce::from_bytes(nonce_raw), msg, aad)?;
    let ct_b = aead::encrypt(&key_b, QryptonNonce::from_bytes(nonce_raw), msg, aad)?;

    // 1. 256-bit key-commitment tags MUST differ under distinct keys even with identical
    //    nonce, plaintext, and AAD.
    assert_ne!(ct_a.commit_tag(), ct_b.commit_tag());

    // 2. Cross-key decryption MUST fail with AuthenticationFailed.
    assert_eq!(
        aead::decrypt(&key_b, &ct_a, aad).err(),
        Some(QryptonError::AuthenticationFailed)
    );
    assert_eq!(
        aead::decrypt(&key_a, &ct_b, aad).err(),
        Some(QryptonError::AuthenticationFailed)
    );

    // 3. Even if an attacker transplants key_b's commit_tag onto ct_a's body, decryption
    //    under both key_a AND key_b MUST fail (commit_tag is bound into both subkey and AAD).
    let mut spliced = ct_a.to_bytes();
    if let Some(dst) = spliced.get_mut(NONCE_LEN..NONCE_LEN + 32) {
        dst.copy_from_slice(ct_b.commit_tag());
    }
    let ct_spliced = QryptonCiphertext::from_bytes(&spliced)?;
    assert_eq!(
        aead::decrypt(&key_a, &ct_spliced, aad).err(),
        Some(QryptonError::AuthenticationFailed)
    );
    assert_eq!(
        aead::decrypt(&key_b, &ct_spliced, aad).err(),
        Some(QryptonError::AuthenticationFailed)
    );

    // 4. CMT-4 AAD commitment: distinct AAD produces distinct commit_tag under same (K, N).
    let ct_aad2 = aead::encrypt(&key_a, QryptonNonce::from_bytes(nonce_raw), msg, b"aad-2")?;
    assert_ne!(ct_a.commit_tag(), ct_aad2.commit_tag());
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. STREAM Anti-Truncation, Anti-Reordering, and Anti-Splicing Tests
// ---------------------------------------------------------------------------

#[test]
fn stream_rejects_truncation_reordering_duplication_and_header_tampering() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let key = QryptonAeadKey::generate(&mut rng)?;
    let aad = b"stream-integrity";

    let (mut enc, hdr) = StreamEncryptor::new(&key, aad, MIN_CHUNK_SIZE, &mut rng)?;
    let c0 = enc.encrypt_next(&[0xAA; 1024])?;
    let c1 = enc.encrypt_next(&[0xBB; 1024])?;
    let c2 = enc.encrypt_last(&[0xCC; 300])?;

    // Valid order succeeds.
    {
        let mut dec = StreamDecryptor::new(&key, &hdr, aad)?;
        let (p0, f0) = dec.decrypt_next(&c0)?;
        let (p1, f1) = dec.decrypt_next(&c1)?;
        let (p2, f2) = dec.decrypt_next(&c2)?;
        assert!(!f0 && !f1 && f2);
        assert_eq!(p0.as_slice(), &[0xAA; 1024]);
        assert_eq!(p1.as_slice(), &[0xBB; 1024]);
        assert_eq!(p2.as_slice(), &[0xCC; 300]);
        // Extra chunk after final chunk MUST fail with InvalidState.
        assert_eq!(
            dec.decrypt_next(&c2).err(),
            Some(QryptonError::InvalidState)
        );
        dec.finish()?;
    }

    // Reordering c1 before c0 fails.
    {
        let mut dec = StreamDecryptor::new(&key, &hdr, aad)?;
        assert_eq!(
            dec.decrypt_next(&c1).err(),
            Some(QryptonError::AuthenticationFailed)
        );
    }

    // Replaying c0 twice fails on second chunk.
    {
        let mut dec = StreamDecryptor::new(&key, &hdr, aad)?;
        let _ = dec.decrypt_next(&c0)?;
        assert_eq!(
            dec.decrypt_next(&c0).err(),
            Some(QryptonError::AuthenticationFailed)
        );
    }

    // Flipping `is_final` flag on c0 to falsely truncate the stream fails.
    {
        let mut fake_final = c0.clone();
        if let Some(flag) = fake_final.first_mut() {
            *flag = 0x01;
        }
        let mut dec = StreamDecryptor::new(&key, &hdr, aad)?;
        assert_eq!(
            dec.decrypt_next(&fake_final).err(),
            Some(QryptonError::AuthenticationFailed)
        );
    }

    // Truncated stream via `decrypt_stream` fails with AuthenticationFailed.
    {
        let mut truncated_wire = hdr.to_vec();
        truncated_wire.extend_from_slice(&c0);
        truncated_wire.extend_from_slice(&c1);
        let mut out = Vec::new();
        assert_eq!(
            decrypt_stream(&key, aad, &mut Cursor::new(&truncated_wire), &mut out),
            Err(QryptonError::AuthenticationFailed)
        );
    }

    // Header salt bit-flip fails decryption of chunk 0.
    {
        let mut full_wire = Vec::new();
        encrypt_stream(
            &key,
            aad,
            MIN_CHUNK_SIZE,
            &mut rng,
            &mut Cursor::new(b"hello stream"),
            &mut full_wire,
        )?;
        if let Some(salt_b) = full_wire.get_mut(15) {
            *salt_b ^= 0x01;
        }
        let mut out = Vec::new();
        assert_eq!(
            decrypt_stream(&key, aad, &mut Cursor::new(&full_wire), &mut out),
            Err(QryptonError::AuthenticationFailed)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Memory Zeroization & Anti-Leakage Verification Tests
// ---------------------------------------------------------------------------

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn all_secret_types_implement_zeroize_on_drop() {
    assert_zeroize_on_drop::<QryptonSecretKey>();
    assert_zeroize_on_drop::<QryptonEphemeralSecret>();
    assert_zeroize_on_drop::<QryptonSigningKey>();
    assert_zeroize_on_drop::<QryptonSharedSecret>();
    assert_zeroize_on_drop::<QryptonAeadKey>();
    assert_zeroize_on_drop::<QryptonNonce>();
    assert_zeroize_on_drop::<QryptonPlaintext>();
    assert_zeroize_on_drop::<QryptonRng>();
    assert_zeroize_on_drop::<QryptonSession>();
    assert_zeroize_on_drop::<PendingSession>();
    assert_zeroize_on_drop::<PendingAuthenticatedSession>();
    assert_zeroize_on_drop::<StreamEncryptor>();
    assert_zeroize_on_drop::<StreamDecryptor>();

    #[cfg(feature = "region")]
    assert_zeroize_on_drop::<qrypton::LockedSecret<32>>();

    #[cfg(feature = "slh-dsa")]
    {
        assert_zeroize_on_drop::<sig::root::SlhDsa256fSigningKey>();
        assert_zeroize_on_drop::<sig::root::SlhDsa256sSigningKey>();
    }
}

#[test]
#[allow(unsafe_code, clippy::panic)]
fn memory_is_deterministically_zeroed_on_drop_and_panic_unwind() -> Result<()> {
    // 1. Explicit `Zeroize` check on QryptonAeadKey & QryptonPlaintext.
    let mut key = QryptonAeadKey::from_bytes([0xA5; 32]);
    assert_eq!(key.as_bytes(), &[0xA5; 32]);
    key.zeroize();
    assert_eq!(key.as_bytes(), &[0x00; 32]);

    // 2. True `Drop::drop` verification on live stack storage (zero UB: slot remains allocated
    //    inside `MaybeUninit`, we run `drop_in_place` and read volatile bytes from the live slot).
    let mut key_slot = core::mem::MaybeUninit::new(QryptonAeadKey::from_bytes([0xDE; 32]));
    assert_eq!(core::mem::size_of::<QryptonAeadKey>(), 32);
    // SAFETY: `key_slot` is initialized, properly aligned, and stays live for the entire read.
    unsafe {
        core::ptr::drop_in_place(key_slot.as_mut_ptr());
        let ptr = key_slot.as_ptr().cast::<u8>();
        for i in 0..32 {
            let byte = core::ptr::read_volatile(ptr.add(i));
            assert_eq!(byte, 0x00, "QryptonAeadKey byte {i} was NOT zeroized on drop");
        }
    }

    let mut nonce_slot = core::mem::MaybeUninit::new(QryptonNonce::from_bytes([0xBE; NONCE_LEN]));
    assert_eq!(core::mem::size_of::<QryptonNonce>(), NONCE_LEN);
    // SAFETY: `nonce_slot` is initialized and remains allocated while reading volatile bytes.
    unsafe {
        core::ptr::drop_in_place(nonce_slot.as_mut_ptr());
        let ptr = nonce_slot.as_ptr().cast::<u8>();
        for i in 0..NONCE_LEN {
            let byte = core::ptr::read_volatile(ptr.add(i));
            assert_eq!(byte, 0x00, "QryptonNonce byte {i} was NOT zeroized on drop");
        }
    }

    // 3. Panic-unwind zeroization proof: verify `Drop` still zeroes a secret key when a
    //    panic unwinds through the scope holding it.
    let mut unwind_slot = core::mem::MaybeUninit::new(QryptonAeadKey::from_bytes([0xFE; 32]));
    struct UnwindDropper(*mut QryptonAeadKey);
    impl Drop for UnwindDropper {
        fn drop(&mut self) {
            // SAFETY: pointer points to initialized `unwind_slot` owned by the caller frame.
            unsafe {
                core::ptr::drop_in_place(self.0);
            }
        }
    }
    let ptr_for_unwind = unwind_slot.as_mut_ptr();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = UnwindDropper(ptr_for_unwind);
        panic!("simulated panic while holding secret key");
    }));
    assert!(res.is_err());
    // SAFETY: `unwind_slot` was dropped during unwind and remains live stack memory.
    unsafe {
        let ptr = unwind_slot.as_ptr().cast::<u8>();
        for i in 0..32 {
            let byte = core::ptr::read_volatile(ptr.add(i));
            assert_eq!(
                byte, 0x00,
                "QryptonAeadKey byte {i} was NOT zeroized during panic unwind"
            );
        }
    }

    // 4. Plaintext buffer zeroization.
    let mut rng = QryptonRng::new()?;
    let k = QryptonAeadKey::generate(&mut rng)?;
    let n = QryptonNonce::generate(&mut rng)?;
    let ct = aead::encrypt(&k, n, b"SENSITIVE_PLAINTEXT_CANARY_9999", b"aad")?;
    let mut pt = aead::decrypt(&k, &ct, b"aad")?;
    assert_eq!(pt.as_slice(), b"SENSITIVE_PLAINTEXT_CANARY_9999");
    pt.zeroize();
    assert!(pt.as_slice().iter().all(|&b| b == 0));
    Ok(())
}

#[test]
fn debug_output_never_leaks_secret_material() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (kem_sk, kem_pk) = kem::generate_keypair(&mut rng)?;
    let (sig_sk, _sig_vk) = sig::generate_keypair(&mut rng)?;
    let eph = QryptonEphemeralSecret::generate(&mut rng)?;
    let (_ct, ss) = kem::encapsulate(&kem_pk, &mut rng)?;
    let aead_key = QryptonAeadKey::generate(&mut rng)?;

    assert_eq!(format!("{kem_sk:?}"), "QryptonSecretKey([REDACTED])");
    assert_eq!(format!("{sig_sk:?}"), "QryptonSigningKey([REDACTED])");
    assert_eq!(format!("{eph:?}"), "QryptonEphemeralSecret([REDACTED])");
    assert_eq!(format!("{ss:?}"), "QryptonSharedSecret([REDACTED])");
    assert_eq!(format!("{aead_key:?}"), "QryptonAeadKey([REDACTED])");
    assert_eq!(format!("{rng:?}"), "QryptonRng([REDACTED])");

    // Verify wire sizes match exact specifications.
    assert_eq!(EnvelopeHeader::new(CipherSuite::HybridKemAead, 0)?.encode().len(), 15);
    assert_eq!(PUBLIC_KEY_LEN, 1600);
    assert_eq!(KEM_CIPHERTEXT_LEN, 1600);
    assert_eq!(SIGNATURE_LEN, 4691);

    let report = harden_process()?;
    #[cfg(feature = "rlimit")]
    assert!(report.core_dumps_disabled);
    #[cfg(not(feature = "rlimit"))]
    assert!(!report.core_dumps_disabled);
    Ok(())
}

#[cfg(feature = "slh-dsa")]
#[test]
fn slh_dsa_256f_and_256s_root_of_trust() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let firmware = b"qrypton-boot-rom-v1.0.0-sha3-512-image";

    // SLH-DSA-SHAKE-256f (fast signing).
    let sk_f = sig::root::SlhDsa256fSigningKey::generate(&mut rng)?;
    let vk_f = sig::root::SlhDsa256fVerifyingKey::from_bytes(&sk_f.verifying_key().to_bytes())?;
    let sig_f = sk_f.sign(firmware, b"firmware-root", &mut rng)?;
    let sig_f_rt = sig::root::SlhDsa256fSignature::from_bytes(&sig_f.to_bytes())?;
    vk_f.verify(firmware, b"firmware-root", &sig_f_rt)?;
    assert_eq!(
        vk_f.verify(b"tampered-firmware", b"firmware-root", &sig_f_rt),
        Err(QryptonError::VerificationFailed)
    );

    // SLH-DSA-SHAKE-256s (compact root-CA signatures).
    let sk_s = sig::root::SlhDsa256sSigningKey::generate(&mut rng)?;
    let vk_s = sig::root::SlhDsa256sVerifyingKey::from_bytes(&sk_s.verifying_key().to_bytes())?;
    let sig_s = sk_s.sign(firmware, b"root-ca", &mut rng)?;
    vk_s.verify(firmware, b"root-ca", &sig_s)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Extended Misuse-Resistance, Authenticated Stream & Handshake Tests
// ---------------------------------------------------------------------------

#[test]
fn aead_seal_and_open_roundtrip_and_tamper_rejection() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let key = QryptonAeadKey::generate(&mut rng)?;
    let pt = b"misuse-resistant internal-nonce payload";
    let aad = b"aead::seal aad";

    let wire1 = aead::seal(&key, pt, aad, &mut rng)?;
    let wire2 = aead::seal(&key, pt, aad, &mut rng)?;
    assert_ne!(
        wire1, wire2,
        "aead::seal must sample a fresh CSPRNG nonce internally"
    );

    let recovered = aead::open(&key, &wire1, aad)?;
    assert_eq!(recovered.as_slice(), pt);

    // Wrong AAD -> AuthenticationFailed.
    assert_eq!(
        aead::open(&key, &wire1, b"wrong-aad").err(),
        Some(QryptonError::AuthenticationFailed)
    );

    // 1-bit ciphertext tamper -> AuthenticationFailed.
    let mut tampered = wire1.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    assert_eq!(
        aead::open(&key, &tampered, aad).err(),
        Some(QryptonError::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn authenticated_stream_sign_then_encrypt_roundtrip_and_tamper_attacks() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (alice_sk, alice_vk) = sig::generate_keypair(&mut rng)?;
    let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
    let (_eve_sk, eve_vk) = sig::generate_keypair(&mut rng)?;
    let (mallory_sk, _mallory_pk) = kem::generate_keypair(&mut rng)?;

    let aad = b"auth-stream-aad";
    // > 2 chunks at MIN_CHUNK_SIZE to exercise multi-chunk STREAM framing.
    let payload: Vec<u8> = (0u8..=255)
        .cycle()
        .take((MIN_CHUNK_SIZE as usize) * 2 + 321)
        .collect();

    let mut wire = Vec::new();
    let written = seal_stream_authenticated(
        &alice_sk,
        &bob_pk,
        aad,
        MIN_CHUNK_SIZE,
        &mut rng,
        &mut Cursor::new(&payload),
        &mut wire,
    )?;
    assert_eq!(written, payload.len() as u64);

    // Confirm wire prefix carries "QRYP" || version(1) || CipherSuite::HybridStreamAuthenticated(0x0005).
    let prefix = wire.get(..7).ok_or(QryptonError::InvalidLength)?;
    assert_eq!(prefix.get(..4), Some(QRYPTON_MAGIC.as_slice()));
    assert_eq!(prefix.get(4), Some(&1u8));
    let suite_bytes: [u8; 2] = prefix
        .get(5..7)
        .ok_or(QryptonError::InvalidLength)?
        .try_into()
        .map_err(|_| QryptonError::InvalidLength)?;
    assert_eq!(
        CipherSuite::from_id(u16::from_be_bytes(suite_bytes))?,
        CipherSuite::HybridStreamAuthenticated
    );

    // Legitimate decryption succeeds.
    let mut decrypted = Vec::new();
    let read_back =
        open_stream_authenticated(&alice_vk, &bob_sk, aad, &mut Cursor::new(&wire), &mut decrypted)?;
    assert_eq!(read_back, payload.len() as u64);
    assert_eq!(decrypted, payload);

    // Verify-before-Decapsulate: tampering a byte inside KEM ciphertext (offset 7 + 10)
    // rejects immediately with VerificationFailed before touching recipient secret key.
    let mut tampered_kem = wire.clone();
    if let Some(b) = tampered_kem.get_mut(7 + 10) {
        *b ^= 0x80;
    }
    let mut out = Vec::new();
    assert_eq!(
        open_stream_authenticated(
            &alice_vk,
            &bob_sk,
            aad,
            &mut Cursor::new(&tampered_kem),
            &mut out
        ),
        Err(QryptonError::VerificationFailed)
    );

    // Tampering inside signature bytes -> VerificationFailed.
    let mut tampered_sig = wire.clone();
    if let Some(b) = tampered_sig.get_mut(7 + KEM_CIPHERTEXT_LEN + 10) {
        *b ^= 0x01;
    }
    out.clear();
    assert_eq!(
        open_stream_authenticated(
            &alice_vk,
            &bob_sk,
            aad,
            &mut Cursor::new(&tampered_sig),
            &mut out
        ),
        Err(QryptonError::VerificationFailed)
    );

    // Tampering STREAM header suite byte -> UnsupportedSuite.
    let mut tampered_stream_suite = wire.clone();
    if let Some(b) = tampered_stream_suite.get_mut(AUTH_STREAM_ENVELOPE_PREAMBLE_LEN + 5) {
        *b ^= 0x01;
    }
    out.clear();
    assert_eq!(
        open_stream_authenticated(
            &alice_vk,
            &bob_sk,
            aad,
            &mut Cursor::new(&tampered_stream_suite),
            &mut out
        ),
        Err(QryptonError::UnsupportedSuite)
    );

    // Tampering STREAM salt inside the STREAM header after the signed preamble -> AuthenticationFailed.
    let mut tampered_salt = wire.clone();
    if let Some(b) = tampered_salt.get_mut(AUTH_STREAM_ENVELOPE_PREAMBLE_LEN + 15) {
        *b ^= 0x01;
    }
    out.clear();
    assert_eq!(
        open_stream_authenticated(
            &alice_vk,
            &bob_sk,
            aad,
            &mut Cursor::new(&tampered_salt),
            &mut out
        ),
        Err(QryptonError::AuthenticationFailed)
    );

    // Wrong sender verifying key -> VerificationFailed.
    out.clear();
    assert_eq!(
        open_stream_authenticated(&eve_vk, &bob_sk, aad, &mut Cursor::new(&wire), &mut out),
        Err(QryptonError::VerificationFailed)
    );

    // Wrong AAD fails preamble verification -> VerificationFailed.
    out.clear();
    assert_eq!(
        open_stream_authenticated(
            &alice_vk,
            &bob_sk,
            b"wrong-aad",
            &mut Cursor::new(&wire),
            &mut out
        ),
        Err(QryptonError::VerificationFailed)
    );

    // Wrong recipient secret key -> VerificationFailed (recipient PK bound in signature before decapsulation).
    out.clear();
    assert_eq!(
        open_stream_authenticated(
            &alice_vk,
            &mallory_sk,
            aad,
            &mut Cursor::new(&wire),
            &mut out
        ),
        Err(QryptonError::VerificationFailed)
    );

    // Chunk body tamper -> AuthenticationFailed.
    let mut tampered_body = wire.clone();
    if let Some(last) = tampered_body.last_mut() {
        *last ^= 0x01;
    }
    out.clear();
    assert_eq!(
        open_stream_authenticated(
            &alice_vk,
            &bob_sk,
            aad,
            &mut Cursor::new(&tampered_body),
            &mut out
        ),
        Err(QryptonError::AuthenticationFailed)
    );

    // Truncated stream -> error.
    let truncated = wire
        .get(..wire.len().saturating_sub(10))
        .ok_or(QryptonError::InvalidLength)?;
    out.clear();
    assert!(
        open_stream_authenticated(&alice_vk, &bob_sk, aad, &mut Cursor::new(truncated), &mut out)
            .is_err()
    );
    Ok(())
}

#[test]
fn mutually_authenticated_ratchet_handshake_and_tamper_attacks() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (alice_sig_sk, alice_sig_vk) = sig::generate_keypair(&mut rng)?;
    let (bob_sig_sk, bob_sig_vk) = sig::generate_keypair(&mut rng)?;
    let (bob_kem_sk, bob_kem_pk) = kem::generate_keypair(&mut rng)?;
    let (_rogue_sk, rogue_vk) = sig::generate_keypair(&mut rng)?;
    let ctx = b"qrypton-mutual-auth-handshake";

    let (pending, init_msg) =
        QryptonSession::initiate_authenticated(&alice_sig_sk, &bob_sig_vk, &bob_kem_pk, ctx, &mut rng)?;
    let init_bytes = init_msg.to_bytes();
    assert_eq!(init_bytes.len(), AUTH_HANDSHAKE_INIT_LEN);
    let init_rt = AuthenticatedHandshakeInit::from_bytes(&init_bytes)?;

    // Wrong initiator identity rejected before KEM decapsulation (Verify-before-Decapsulate).
    assert_eq!(
        QryptonSession::respond_authenticated(
            &bob_sig_sk,
            &bob_kem_sk,
            &rogue_vk,
            &init_rt,
            ctx,
            &mut rng,
        )
        .err(),
        Some(QryptonError::VerificationFailed)
    );

    // 1-bit tamper on AuthenticatedHandshakeInit -> VerificationFailed.
    let mut bad_init = init_bytes.clone();
    if let Some(b) = bad_init.get_mut(10) {
        *b ^= 0x01;
    }
    let bad_init_msg = AuthenticatedHandshakeInit::from_bytes(&bad_init)?;
    assert_eq!(
        QryptonSession::respond_authenticated(
            &bob_sig_sk,
            &bob_kem_sk,
            &alice_sig_vk,
            &bad_init_msg,
            ctx,
            &mut rng,
        )
        .err(),
        Some(QryptonError::VerificationFailed)
    );

    // Valid responder transition.
    let (mut bob, resp_msg) = QryptonSession::respond_authenticated(
        &bob_sig_sk,
        &bob_kem_sk,
        &alice_sig_vk,
        &init_rt,
        ctx,
        &mut rng,
    )?;
    let resp_bytes = resp_msg.to_bytes();
    assert_eq!(resp_bytes.len(), AUTH_HANDSHAKE_RESPONSE_LEN);
    let resp_rt = AuthenticatedHandshakeResponse::from_bytes(&resp_bytes)?;

    // 1-bit tamper on AuthenticatedHandshakeResponse -> VerificationFailed without consuming pending cleanly via finish on clone/fresh.
    let (pending_for_tamper, init_2) =
        QryptonSession::initiate_authenticated(&alice_sig_sk, &bob_sig_vk, &bob_kem_pk, ctx, &mut rng)?;
    let (_bob_2, resp_2) = QryptonSession::respond_authenticated(
        &bob_sig_sk,
        &bob_kem_sk,
        &alice_sig_vk,
        &init_2,
        ctx,
        &mut rng,
    )?;
    let mut bad_resp = resp_2.to_bytes();
    if let Some(b) = bad_resp.get_mut(5) {
        *b ^= 0x01;
    }
    let bad_resp_msg = AuthenticatedHandshakeResponse::from_bytes(&bad_resp)?;
    assert_eq!(
        pending_for_tamper.finish(&bad_resp_msg).err(),
        Some(QryptonError::VerificationFailed)
    );

    // Complete first session and verify bidirectional Double Ratchet messaging.
    let mut alice = pending.finish(&resp_rt)?;
    assert_eq!(alice.session_id(), bob.session_id());

    let msg_a = b"authenticated PQC message #1";
    let wire_a = alice.encrypt_message(msg_a, b"h1")?;
    assert_eq!(bob.decrypt_message(&wire_a, b"h1")?.as_slice(), msg_a);

    let msg_b = b"authenticated PQC reply #1";
    let wire_b = bob.encrypt_message(msg_b, b"h2")?;
    assert_eq!(alice.decrypt_message(&wire_b, b"h2")?.as_slice(), msg_b);

    let wire_c = alice.ratchet_send(b"auth-kem-ratchet-1", b"h3", &mut rng)?;
    assert_eq!(
        bob.decrypt_message(&wire_c, b"h3")?.as_slice(),
        b"auth-kem-ratchet-1"
    );
    Ok(())
}

#[test]
#[allow(unsafe_code, clippy::panic)]
fn shared_secret_and_locked_secret_memory_zeroization() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (_sk, pk) = kem::generate_keypair(&mut rng)?;
    let (_ct, ss) = kem::encapsulate(&pk, &mut rng)?;

    assert_eq!(core::mem::size_of::<QryptonSharedSecret>(), 32);
    assert!(ss.as_bytes().iter().any(|&b| b != 0));

    // Drop via drop_in_place on live MaybeUninit slot and verify volatile zeroization.
    let mut ss_slot = core::mem::MaybeUninit::new(ss);
    // SAFETY: `ss_slot` is initialized and remains live for volatile byte inspection.
    unsafe {
        core::ptr::drop_in_place(ss_slot.as_mut_ptr());
        let ptr = ss_slot.as_ptr().cast::<u8>();
        for i in 0..32 {
            let byte = core::ptr::read_volatile(ptr.add(i));
            assert_eq!(
                byte, 0x00,
                "QryptonSharedSecret byte {i} was NOT zeroized on drop"
            );
        }
    }

    // Panic-unwind zeroization for QryptonSharedSecret.
    let (_ct2, ss2) = kem::encapsulate(&pk, &mut rng)?;
    let mut ss_unwind = core::mem::MaybeUninit::new(ss2);
    struct SharedSecretUnwind(*mut QryptonSharedSecret);
    impl Drop for SharedSecretUnwind {
        fn drop(&mut self) {
            // SAFETY: pointer refers to live `ss_unwind` owned by enclosing frame.
            unsafe {
                core::ptr::drop_in_place(self.0);
            }
        }
    }
    let ss_ptr = ss_unwind.as_mut_ptr();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = SharedSecretUnwind(ss_ptr);
        panic!("simulated panic holding QryptonSharedSecret");
    }));
    assert!(res.is_err());
    // SAFETY: `ss_unwind` was dropped during unwind and remains live stack storage.
    unsafe {
        let ptr = ss_unwind.as_ptr().cast::<u8>();
        for i in 0..32 {
            let byte = core::ptr::read_volatile(ptr.add(i));
            assert_eq!(
                byte, 0x00,
                "QryptonSharedSecret byte {i} was NOT zeroized during panic unwind"
            );
        }
    }

    #[cfg(feature = "region")]
    {
        let secret = qrypton::LockedSecret::<32>::try_from_slice(&[0x5A; 32])?;
        assert_eq!(secret.len(), 32);
        assert!(!secret.is_empty());
        assert_eq!(secret.as_slice(), &[0x5A; 32]);
        assert_eq!(
            qrypton::LockedSecret::<32>::try_from_slice(&[0x5A; 31]).err(),
            Some(QryptonError::InvalidLength)
        );
    }

    Ok(())
}
