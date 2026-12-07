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
    self, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, STREAM_HEADER_LEN, StreamDecryptor, StreamEncryptor,
    StreamHeader, decrypt_stream, encrypt_stream,
};
use qrypton::kdf;
use qrypton::kem::{self, KEM_CIPHERTEXT_LEN, PUBLIC_KEY_LEN, X25519_CT_LEN};
use qrypton::ratchet::{
    AUTH_HANDSHAKE_INIT_LEN, AUTH_HANDSHAKE_RESPONSE_LEN, AuthenticatedHandshakeInit,
    AuthenticatedHandshakeResponse, HandshakeInit, HandshakeResponse, PendingAuthenticatedSession,
    PendingSession, QryptonSession,
};
use qrypton::sig::{self, ED25519_SIG_LEN, SIGNATURE_LEN, VERIFYING_KEY_LEN};
use qrypton::types::{
    CipherSuite, ENVELOPE_HEADER_LEN, EnvelopeHeader, MAX_ENVELOPE_PAYLOAD, NONCE_LEN,
    QRYPTON_MAGIC, QRYPTON_VERSION, QryptonAeadKey, QryptonCiphertext, QryptonNonce,
    QryptonPlaintext, QryptonSharedSecret,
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
        let auth_wire = seal_authenticated(&sender_sk, &recipient_pk, payload, aad, &mut rng)?;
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
    assert_eq!(
        bob.decrypt_message(&e1, b"e1")?.as_slice(),
        b"epoch-1-from-alice"
    );
    let e2 = bob.ratchet_send(b"epoch-2-from-bob", b"e2", &mut rng)?;
    assert_eq!(
        alice.decrypt_message(&e2, b"e2")?.as_slice(),
        b"epoch-2-from-bob"
    );
    let e3 = alice.ratchet_send(b"epoch-3-from-alice", b"e3", &mut rng)?;
    assert_eq!(
        bob.decrypt_message(&e3, b"e3")?.as_slice(),
        b"epoch-3-from-alice"
    );
    assert_eq!(alice.epoch(), 3);
    assert_eq!(bob.epoch(), 3);
    Ok(())
}

/// Establish an anonymous-handshake session pair `(alice = initiator, bob = responder)`.
fn established_session_pair(
    ctx: &[u8],
    rng: &mut QryptonRng,
) -> Result<(QryptonSession, QryptonSession)> {
    let (bob_sk, bob_pk) = kem::generate_keypair(rng)?;
    let (pending, init) = QryptonSession::initiate(&bob_pk, ctx, rng)?;
    let (bob, resp) = QryptonSession::respond(&bob_sk, &init, ctx, rng)?;
    let alice = pending.finish(&resp)?;
    assert_eq!(alice.session_id(), bob.session_id());
    Ok((alice, bob))
}

/// Regression: both peers perform a PQ KEM ratchet step before either has processed the
/// other's ratchet frame. The session must survive: both crossing frames decrypt, and
/// ordinary traffic keeps flowing in both directions afterwards.
#[test]
fn simultaneous_kem_ratchet_does_not_desynchronize_session() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (mut alice, mut bob) = established_session_pair(b"simultaneous-ratchet", &mut rng)?;

    // Warm up both directions so the crossing happens mid-session, not at counter 0.
    let warm_a = alice.encrypt_message(b"warm-a", b"w")?;
    assert_eq!(bob.decrypt_message(&warm_a, b"w")?.as_slice(), b"warm-a");
    let warm_b = bob.encrypt_message(b"warm-b", b"w")?;
    assert_eq!(alice.decrypt_message(&warm_b, b"w")?.as_slice(), b"warm-b");

    // Both sides ratchet before seeing the other's frame; the frames cross on the wire.
    let from_alice = alice.ratchet_send(b"alice-crossing-ratchet", b"xa", &mut rng)?;
    let from_bob = bob.ratchet_send(b"bob-crossing-ratchet", b"xb", &mut rng)?;

    assert_eq!(
        bob.decrypt_message(&from_alice, b"xa")?.as_slice(),
        b"alice-crossing-ratchet"
    );
    assert_eq!(
        alice.decrypt_message(&from_bob, b"xb")?.as_slice(),
        b"bob-crossing-ratchet"
    );

    // Ordinary symmetric-ratchet traffic must keep working in both directions.
    for round in 0u32..3 {
        let a_msg = format!("alice-after-crossing-{round}");
        let wire = alice.encrypt_message(a_msg.as_bytes(), b"post")?;
        assert_eq!(
            bob.decrypt_message(&wire, b"post")?.as_slice(),
            a_msg.as_bytes()
        );
        let b_msg = format!("bob-after-crossing-{round}");
        let wire = bob.encrypt_message(b_msg.as_bytes(), b"post")?;
        assert_eq!(
            alice.decrypt_message(&wire, b"post")?.as_slice(),
            b_msg.as_bytes()
        );
    }

    // A later, uncontended KEM ratchet step must still work in each direction.
    let next_a = alice.ratchet_send(b"alice-next-ratchet", b"na", &mut rng)?;
    assert_eq!(
        bob.decrypt_message(&next_a, b"na")?.as_slice(),
        b"alice-next-ratchet"
    );
    let next_b = bob.ratchet_send(b"bob-next-ratchet", b"nb", &mut rng)?;
    assert_eq!(
        alice.decrypt_message(&next_b, b"nb")?.as_slice(),
        b"bob-next-ratchet"
    );
    assert_eq!(alice.epoch(), bob.epoch());
    Ok(())
}

/// Frames sent before, between and after crossing KEM ratchet steps all decrypt when each
/// direction is delivered in order: nothing in flight is lost on either side.
#[test]
fn crossing_kem_ratchets_deliver_every_in_flight_frame() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (mut alice, mut bob) = established_session_pair(b"crossing-in-flight", &mut rng)?;
    let aad = b"in-flight";

    // Alice (Initiator): old-epoch message, two KEM steps, messages after each.
    let to_bob: Vec<(Vec<u8>, &[u8])> = vec![
        (alice.encrypt_message(b"a-epoch0", aad)?, b"a-epoch0"),
        (alice.ratchet_send(b"a-step1", aad, &mut rng)?, b"a-step1"),
        (alice.encrypt_message(b"a-after1", aad)?, b"a-after1"),
        (alice.ratchet_send(b"a-step2", aad, &mut rng)?, b"a-step2"),
        (alice.encrypt_message(b"a-after2", aad)?, b"a-after2"),
    ];
    // Bob (Responder) does the same without having seen any of it: his steps are superseded.
    let to_alice: Vec<(Vec<u8>, &[u8])> = vec![
        (bob.encrypt_message(b"b-epoch0", aad)?, b"b-epoch0"),
        (bob.ratchet_send(b"b-step1", aad, &mut rng)?, b"b-step1"),
        (bob.encrypt_message(b"b-after1", aad)?, b"b-after1"),
        (bob.ratchet_send(b"b-step2", aad, &mut rng)?, b"b-step2"),
        (bob.encrypt_message(b"b-after2", aad)?, b"b-after2"),
    ];
    assert_eq!((alice.epoch(), bob.epoch()), (2, 2));

    for (wire, expected) in &to_alice {
        assert_eq!(alice.decrypt_message(wire, aad)?.as_slice(), *expected);
    }
    // Alice's own steps won, so following Bob's superseded branch left her epoch alone.
    assert_eq!(alice.epoch(), 2);
    for (wire, expected) in &to_bob {
        assert_eq!(bob.decrypt_message(wire, aad)?.as_slice(), *expected);
    }
    assert_eq!(bob.epoch(), 2);

    // Both peers are on the Initiator's key schedule again.
    let wire = bob.encrypt_message(b"b-converged", aad)?;
    assert_eq!(
        alice.decrypt_message(&wire, aad)?.as_slice(),
        b"b-converged"
    );
    let wire = alice.encrypt_message(b"a-converged", aad)?;
    assert_eq!(bob.decrypt_message(&wire, aad)?.as_slice(), b"a-converged");

    // Bob's next step is an ordinary one and is what restores his post-compromise healing.
    let wire = bob.ratchet_send(b"b-step3", aad, &mut rng)?;
    assert_eq!(alice.decrypt_message(&wire, aad)?.as_slice(), b"b-step3");
    assert_eq!((alice.epoch(), bob.epoch()), (3, 3));
    Ok(())
}

/// Crossing KEM ratchet frames stay fully authenticated: tampering, replay and reflection are
/// rejected without disturbing the session, and the genuine frames still resolve the crossing.
#[test]
fn crossing_kem_ratchet_frames_resist_tamper_replay_and_reflection() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (mut alice, mut bob) = established_session_pair(b"crossing-adversarial", &mut rng)?;

    let from_alice = alice.ratchet_send(b"alice-step", b"xa", &mut rng)?;
    let from_bob = bob.ratchet_send(b"bob-step", b"xb", &mut rng)?;
    let denied = Some(QryptonError::AuthenticationFailed);

    // A frame reflected to its own sender is not a valid step from any state it holds.
    assert_eq!(alice.decrypt_message(&from_alice, b"xa").err(), denied);
    assert_eq!(bob.decrypt_message(&from_bob, b"xb").err(), denied);

    // One flipped bit in the AEAD body, the KEM ciphertext, or the advertised public key, a
    // rewritten epoch, and a wrong AAD all fail on both the winning and the superseded side.
    let kem_ct_at = ENVELOPE_HEADER_LEN + 17;
    let new_pk_at = kem_ct_at + KEM_CIPHERTEXT_LEN;
    let epoch_low_byte = ENVELOPE_HEADER_LEN + 8;
    for (receiver, wire, aad) in [
        (&mut bob, &from_alice, b"xa"),
        (&mut alice, &from_bob, b"xb"),
    ] {
        for at in [wire.len() - 1, kem_ct_at, new_pk_at + 40, epoch_low_byte] {
            let mut bad = wire.clone();
            if let Some(byte) = bad.get_mut(at) {
                *byte ^= 0x01;
            }
            assert!(receiver.decrypt_message(&bad, aad).is_err());
        }
        assert_eq!(receiver.decrypt_message(wire, b"zz").err(), denied);
        assert_eq!(receiver.epoch(), 1);
    }

    // The untouched frames still resolve the crossing, exactly once each.
    assert_eq!(
        bob.decrypt_message(&from_alice, b"xa")?.as_slice(),
        b"alice-step"
    );
    assert_eq!(
        alice.decrypt_message(&from_bob, b"xb")?.as_slice(),
        b"bob-step"
    );
    assert_eq!(bob.decrypt_message(&from_alice, b"xa").err(), denied);
    assert_eq!(alice.decrypt_message(&from_bob, b"xb").err(), denied);

    // Replaying them after the peers have converged changes nothing either.
    let wire = bob.encrypt_message(b"bob-converged", b"c")?;
    assert_eq!(
        alice.decrypt_message(&wire, b"c")?.as_slice(),
        b"bob-converged"
    );
    assert_eq!(alice.decrypt_message(&from_bob, b"xb").err(), denied);
    assert_eq!(bob.decrypt_message(&from_alice, b"xa").err(), denied);
    let wire = alice.encrypt_message(b"alice-converged", b"c")?;
    assert_eq!(
        bob.decrypt_message(&wire, b"c")?.as_slice(),
        b"alice-converged"
    );
    assert_eq!((alice.epoch(), bob.epoch()), (1, 1));
    Ok(())
}

/// One peer may take up to 16 KEM ratchet steps without hearing from the other. The next one
/// fails closed with `LimitExceeded`, leaves the session usable, and steps are possible again
/// as soon as any frame from the peer has been decrypted. Holds for both handshake roles.
#[test]
fn unacknowledged_kem_ratchet_window_is_bounded_and_fails_closed() -> Result<()> {
    const WINDOW: u64 = 16;
    let mut rng = QryptonRng::new()?;

    for sender_is_initiator in [true, false] {
        let (alice, bob) = established_session_pair(b"ratchet-window", &mut rng)?;
        let (mut sender, mut receiver) = if sender_is_initiator {
            (alice, bob)
        } else {
            (bob, alice)
        };

        let mut in_flight = Vec::new();
        for step in 0..WINDOW {
            let msg = format!("unilateral-step-{step}");
            in_flight.push((sender.ratchet_send(msg.as_bytes(), b"w", &mut rng)?, msg));
        }
        assert_eq!(sender.epoch(), WINDOW);
        assert_eq!(
            sender.ratchet_send(b"one-too-many", b"w", &mut rng).err(),
            Some(QryptonError::LimitExceeded)
        );
        // Nothing moved: the epoch is unchanged and the symmetric ratchet carries on.
        assert_eq!(sender.epoch(), WINDOW);
        let msg = String::from("symmetric-after-refusal");
        in_flight.push((sender.encrypt_message(msg.as_bytes(), b"w")?, msg));

        for (wire, msg) in &in_flight {
            assert_eq!(
                receiver.decrypt_message(wire, b"w")?.as_slice(),
                msg.as_bytes()
            );
        }
        assert_eq!(receiver.epoch(), WINDOW);

        // Delivery alone is not an acknowledgement; a decrypted reply from the peer is.
        assert_eq!(
            sender.ratchet_send(b"still-too-many", b"w", &mut rng).err(),
            Some(QryptonError::LimitExceeded)
        );
        let reply = receiver.encrypt_message(b"ack", b"w")?;
        assert_eq!(sender.decrypt_message(&reply, b"w")?.as_slice(), b"ack");

        let wire = sender.ratchet_send(b"window-reopened", b"w", &mut rng)?;
        assert_eq!(
            receiver.decrypt_message(&wire, b"w")?.as_slice(),
            b"window-reopened"
        );
        assert_eq!((sender.epoch(), receiver.epoch()), (WINDOW + 1, WINDOW + 1));
    }
    Ok(())
}

/// Deterministic schedule generator for the interleaving test (SplitMix64; not cryptographic).
struct ScheduleRng(u64);

impl ScheduleRng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)).checked_rem(bound).unwrap_or(0)
    }
}

/// One direction of an in-order, lossless transport: `(wire, aad, expected plaintext)`.
type Link = std::collections::VecDeque<(Vec<u8>, Vec<u8>, Vec<u8>)>;

/// Send one uniquely labelled message, as a KEM ratchet step when `ratchet` is set. A step
/// refused because the unacknowledged window is full falls back to the symmetric ratchet.
fn send_on_link(
    sender: &mut QryptonSession,
    link: &mut Link,
    label: &str,
    ratchet: bool,
    rng: &mut QryptonRng,
) -> Result<()> {
    let plaintext = format!("{label}-payload").into_bytes();
    let aad = format!("{label}-aad").into_bytes();
    let wire = if ratchet {
        match sender.ratchet_send(&plaintext, &aad, rng) {
            Err(QryptonError::LimitExceeded) => sender.encrypt_message(&plaintext, &aad)?,
            other => other?,
        }
    } else {
        sender.encrypt_message(&plaintext, &aad)?
    };
    link.push_back((wire, aad, plaintext));
    Ok(())
}

/// Deliver the oldest frame on `link`, if any, and require it to decrypt to what was sent.
///
/// A copy with one schedule-chosen bit flipped is offered first and the frame is replayed
/// afterwards; both must be rejected, and neither may disturb the genuine delivery.
fn deliver_from_link(
    receiver: &mut QryptonSession,
    link: &mut Link,
    schedule: &mut ScheduleRng,
    seed: u64,
) -> Result<()> {
    if let Some((wire, aad, plaintext)) = link.pop_front() {
        let mut tampered = wire.clone();
        let at = usize::try_from(schedule.below(wire.len() as u64)).unwrap_or(0);
        if let Some(byte) = tampered.get_mut(at) {
            *byte ^= 1 << schedule.below(8);
        }
        assert!(
            receiver.decrypt_message(&tampered, &aad).is_err(),
            "seed {seed}: frame with a flipped bit at byte {at} was accepted"
        );

        let opened = receiver.decrypt_message(&wire, &aad);
        assert!(
            opened.is_ok(),
            "seed {seed}: frame failed to decrypt ({:?}), {} frames behind it",
            opened.err(),
            link.len()
        );
        assert_eq!(opened?.as_slice(), plaintext.as_slice(), "seed {seed}");
        assert_eq!(
            receiver.decrypt_message(&wire, &aad).err(),
            Some(QryptonError::AuthenticationFailed),
            "seed {seed}: replayed frame was accepted"
        );
    }
    Ok(())
}

/// Model check: under arbitrary interleavings of sends, KEM ratchet steps and in-order
/// deliveries by both peers (including repeated and nested crossings), every frame decrypts
/// to exactly what was sent, tampered and replayed frames are rejected without side effects,
/// and the peers always converge on one key schedule.
#[test]
fn arbitrary_ratchet_interleavings_never_desynchronize() -> Result<()> {
    let mut rng = QryptonRng::new()?;

    for seed in 0u64..24 {
        let mut schedule = ScheduleRng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) ^ 0x5EED);
        let (mut alice, mut bob) = established_session_pair(b"interleavings", &mut rng)?;
        let (mut to_bob, mut to_alice) = (Link::new(), Link::new());

        // Vary how chatty, how ratchet-happy and how laggy the transport is per seed, so that
        // some runs cross on almost every step and others pile up long in-flight queues.
        let ratchet_percent = 10 + schedule.below(45);
        let deliver_percent = 20 + schedule.below(50);

        for step in 0u32..90 {
            let act_on_alice = schedule.below(2) == 0;
            let deliver = schedule.below(100) < deliver_percent;
            let ratchet = schedule.below(100) < ratchet_percent;
            match (act_on_alice, deliver) {
                (true, true) => {
                    deliver_from_link(&mut alice, &mut to_alice, &mut schedule, seed)?;
                }
                (false, true) => {
                    deliver_from_link(&mut bob, &mut to_bob, &mut schedule, seed)?;
                }
                (true, false) => {
                    let label = format!("s{seed}-a{step}");
                    send_on_link(&mut alice, &mut to_bob, &label, ratchet, &mut rng)?;
                }
                (false, false) => {
                    let label = format!("s{seed}-b{step}");
                    send_on_link(&mut bob, &mut to_alice, &label, ratchet, &mut rng)?;
                }
            }
        }

        // Quiesce: flush both directions, alternating so neither side is favoured.
        while !to_alice.is_empty() || !to_bob.is_empty() {
            deliver_from_link(&mut bob, &mut to_bob, &mut schedule, seed)?;
            deliver_from_link(&mut alice, &mut to_alice, &mut schedule, seed)?;
        }
        assert_eq!(alice.epoch(), bob.epoch(), "seed {seed}");

        // The converged session still does everything: messages and steps, both directions.
        for (round, ratchet) in [(0u8, false), (1, true), (2, false)] {
            let label = format!("s{seed}-final-a{round}");
            send_on_link(&mut alice, &mut to_bob, &label, ratchet, &mut rng)?;
            deliver_from_link(&mut bob, &mut to_bob, &mut schedule, seed)?;
            let label = format!("s{seed}-final-b{round}");
            send_on_link(&mut bob, &mut to_alice, &label, ratchet, &mut rng)?;
            deliver_from_link(&mut alice, &mut to_alice, &mut schedule, seed)?;
        }
        assert_eq!(alice.epoch(), bob.epoch(), "seed {seed}");
    }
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
    assert_eq!(
        open(&sk, &extended, aad).err(),
        Some(QryptonError::InvalidLength)
    );

    // Truncated envelope must fail with InvalidLength.
    let truncated = wire
        .get(..wire.len() - 1)
        .ok_or(QryptonError::InvalidLength)?;
    assert_eq!(
        open(&sk, truncated, aad).err(),
        Some(QryptonError::InvalidLength)
    );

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
            assert_eq!(
                byte, 0x00,
                "QryptonAeadKey byte {i} was NOT zeroized on drop"
            );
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
    assert_eq!(
        EnvelopeHeader::new(CipherSuite::HybridKemAead, 0)?
            .encode()
            .len(),
        15
    );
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
    let read_back = open_stream_authenticated(
        &alice_vk,
        &bob_sk,
        aad,
        &mut Cursor::new(&wire),
        &mut decrypted,
    )?;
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
        open_stream_authenticated(
            &alice_vk,
            &bob_sk,
            aad,
            &mut Cursor::new(truncated),
            &mut out
        )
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

    let (pending, init_msg) = QryptonSession::initiate_authenticated(
        &alice_sig_sk,
        &bob_sig_vk,
        &bob_kem_pk,
        ctx,
        &mut rng,
    )?;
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
    let (pending_for_tamper, init_2) = QryptonSession::initiate_authenticated(
        &alice_sig_sk,
        &bob_sig_vk,
        &bob_kem_pk,
        ctx,
        &mut rng,
    )?;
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

// ---------------------------------------------------------------------------
// 7. Extended Trust-Boundary, Cross-Suite, Wire-Fuzz & State-Machine Attacks
// ---------------------------------------------------------------------------

#[test]
fn stream_decryptor_poisoned_finish_never_succeeds_and_fail_fast_chunk_size() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let key = QryptonAeadKey::generate(&mut rng)?;
    let aad = b"stream-state-machine";

    let (mut enc, hdr) = StreamEncryptor::new(&key, aad, MIN_CHUNK_SIZE, &mut rng)?;
    let c0 = enc.encrypt_next(b"chunk-zero-secret")?;
    let c1 = enc.encrypt_last(b"chunk-one-final")?;

    // 1. Poisoning attack: tamper chunk 0, verify `decrypt_next` fails AND `finish()` NEVER returns Ok.
    let mut bad_c0 = c0.clone();
    if let Some(b) = bad_c0.last_mut() {
        *b ^= 0x01;
    }
    let mut dec_poison = StreamDecryptor::new(&key, &hdr, aad)?;
    assert_eq!(
        dec_poison.decrypt_next(&bad_c0).err(),
        Some(QryptonError::AuthenticationFailed)
    );
    // Subsequent valid chunk must be rejected as InvalidState.
    assert_eq!(
        dec_poison.decrypt_next(&c1).err(),
        Some(QryptonError::InvalidState)
    );
    // CRITICAL REGRESSION: `finish()` on a poisoned decryptor MUST fail closed!
    assert_eq!(
        dec_poison.finish().err(),
        Some(QryptonError::AuthenticationFailed)
    );

    // 2. Truncation attack: valid non-final chunk followed immediately by `finish()` -> InvalidState.
    let mut dec_trunc = StreamDecryptor::new(&key, &hdr, aad)?;
    let (pt0, is_final0) = dec_trunc.decrypt_next(&c0)?;
    assert_eq!(pt0.as_slice(), b"chunk-zero-secret");
    assert!(!is_final0);
    assert_eq!(dec_trunc.finish().err(), Some(QryptonError::InvalidState));

    // 3. Fail-fast chunk_size validation in `seal_stream` & `seal_stream_authenticated`:
    //    must reject invalid chunk_size BEFORE writing any preamble bytes to `writer`.
    let (_kem_sk, kem_pk) = kem::generate_keypair(&mut rng)?;
    let (sig_sk, _sig_vk) = sig::generate_keypair(&mut rng)?;
    for bad_chunk in [0u32, 1, MIN_CHUNK_SIZE - 1, MAX_CHUNK_SIZE + 1, u32::MAX] {
        let mut out_anon = Vec::new();
        assert_eq!(
            seal_stream(
                &kem_pk,
                aad,
                bad_chunk,
                &mut rng,
                &mut Cursor::new(b"hello"),
                &mut out_anon,
            )
            .err(),
            Some(QryptonError::InvalidLength)
        );
        assert!(
            out_anon.is_empty(),
            "seal_stream must not emit partial preamble bytes on invalid chunk_size={bad_chunk}"
        );

        let mut out_auth = Vec::new();
        assert_eq!(
            seal_stream_authenticated(
                &sig_sk,
                &kem_pk,
                aad,
                bad_chunk,
                &mut rng,
                &mut Cursor::new(b"hello"),
                &mut out_auth,
            )
            .err(),
            Some(QryptonError::InvalidLength)
        );
        assert!(
            out_auth.is_empty(),
            "seal_stream_authenticated must not emit partial preamble bytes on invalid chunk_size={bad_chunk}"
        );
    }
    Ok(())
}

#[test]
fn cross_suite_confusion_matrix_rejects_every_mismatch() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (rec_sk, rec_pk) = kem::generate_keypair(&mut rng)?;
    let (snd_sk, snd_vk) = sig::generate_keypair(&mut rng)?;
    let aad = b"cross-suite-aad";
    let pt = b"cross-suite-payload";

    // Produce valid wire artifacts for all 5 cipher suites (0x0001..0x0005).
    let w_0001 = seal(&rec_pk, pt, aad, &mut rng)?;
    let w_0002 = seal_authenticated(&snd_sk, &rec_pk, pt, aad, &mut rng)?;

    let mut w_0003 = Vec::new();
    let _ = seal_stream(
        &rec_pk,
        aad,
        MIN_CHUNK_SIZE,
        &mut rng,
        &mut Cursor::new(pt),
        &mut w_0003,
    )?;

    let (pending, init) = QryptonSession::initiate(&rec_pk, b"suite-0004", &mut rng)?;
    let (mut bob, resp) = QryptonSession::respond(&rec_sk, &init, b"suite-0004", &mut rng)?;
    let mut alice = pending.finish(&resp)?;
    let w_0004 = alice.encrypt_message(pt, aad)?;

    let mut w_0005 = Vec::new();
    let _ = seal_stream_authenticated(
        &snd_sk,
        &rec_pk,
        aad,
        MIN_CHUNK_SIZE,
        &mut rng,
        &mut Cursor::new(pt),
        &mut w_0005,
    )?;

    let all: [(u16, &[u8]); 5] = [
        (0x0001, &w_0001),
        (0x0002, &w_0002),
        (0x0003, &w_0003),
        (0x0004, &w_0004),
        (0x0005, &w_0005),
    ];

    for (suite_id, wire) in all {
        if suite_id != 0x0001 {
            assert!(
                open(&rec_sk, wire, aad).is_err(),
                "open (0x0001) must reject wire from suite {suite_id:#06x}"
            );
        }
        if suite_id != 0x0002 {
            assert!(
                open_authenticated(&snd_vk, &rec_sk, wire, aad).is_err(),
                "open_authenticated (0x0002) must reject wire from suite {suite_id:#06x}"
            );
        }
        if suite_id != 0x0003 {
            let mut out = Vec::new();
            assert!(
                open_stream(&rec_sk, aad, &mut Cursor::new(wire), &mut out).is_err(),
                "open_stream (0x0003) must reject wire from suite {suite_id:#06x}"
            );
            assert!(out.is_empty());
        }
        if suite_id != 0x0004 {
            assert!(
                bob.decrypt_message(wire, aad).is_err(),
                "session.decrypt_message (0x0004) must reject wire from suite {suite_id:#06x}"
            );
        }
        if suite_id != 0x0005 {
            let mut out = Vec::new();
            assert!(
                open_stream_authenticated(&snd_vk, &rec_sk, aad, &mut Cursor::new(wire), &mut out)
                    .is_err(),
                "open_stream_authenticated (0x0005) must reject wire from suite {suite_id:#06x}"
            );
            assert!(out.is_empty());
        }
    }

    // Valid 0x0004 message must STILL decrypt cleanly on Bob (proving mismatched wires didn't corrupt state).
    assert_eq!(bob.decrypt_message(&w_0004, aad)?.as_slice(), pt);

    // Mutating suite ID in 0x0001 header to 0x0002 or invalid 0xFFFF must fail.
    let mut forged_suite = w_0001.clone();
    if let Some(dst) = forged_suite.get_mut(5..7) {
        dst.copy_from_slice(&0x0002u16.to_be_bytes());
    }
    assert_eq!(
        open(&rec_sk, &forged_suite, aad).err(),
        Some(QryptonError::UnsupportedSuite)
    );
    assert!(open_authenticated(&snd_vk, &rec_sk, &forged_suite, aad).is_err());

    if let Some(dst) = forged_suite.get_mut(5..7) {
        dst.copy_from_slice(&0xFFFFu16.to_be_bytes());
    }
    assert_eq!(
        open(&rec_sk, &forged_suite, aad).err(),
        Some(QryptonError::UnsupportedSuite)
    );
    Ok(())
}

#[test]
fn wire_header_and_stream_boundary_fuzz_resistance() -> Result<()> {
    // 1. EnvelopeHeader boundary & malformed inputs.
    assert_eq!(
        EnvelopeHeader::split_frame(&[]).err(),
        Some(QryptonError::InvalidLength)
    );
    assert_eq!(
        EnvelopeHeader::split_frame(&[0u8; ENVELOPE_HEADER_LEN - 1]).err(),
        Some(QryptonError::InvalidLength)
    );

    let mut hdr = [0u8; ENVELOPE_HEADER_LEN];
    if let Some(m) = hdr.get_mut(0..4) {
        m.copy_from_slice(&QRYPTON_MAGIC);
    }
    if let Some(v) = hdr.get_mut(4) {
        *v = QRYPTON_VERSION;
    }
    if let Some(s) = hdr.get_mut(5..7) {
        s.copy_from_slice(&CipherSuite::HybridKemAead.id().to_be_bytes());
    }

    // payload_len = u64::MAX -> LimitExceeded (no OOM or integer overflow!).
    let mut overflow_hdr = hdr;
    if let Some(p) = overflow_hdr.get_mut(7..15) {
        p.copy_from_slice(&u64::MAX.to_be_bytes());
    }
    assert_eq!(
        EnvelopeHeader::split_frame(&overflow_hdr).err(),
        Some(QryptonError::LimitExceeded)
    );

    // payload_len = MAX_ENVELOPE_PAYLOAD + 1 -> LimitExceeded.
    let mut over_cap = hdr;
    if let Some(p) = over_cap.get_mut(7..15) {
        p.copy_from_slice(&((MAX_ENVELOPE_PAYLOAD as u64) + 1).to_be_bytes());
    }
    assert_eq!(
        EnvelopeHeader::split_frame(&over_cap).err(),
        Some(QryptonError::LimitExceeded)
    );

    // Bad version (0x00 and 0x02) -> UnsupportedVersion.
    for bad_ver in [0x00u8, 0x02, 0xFF] {
        let mut v_hdr = hdr;
        if let Some(v) = v_hdr.get_mut(4) {
            *v = bad_ver;
        }
        assert_eq!(
            EnvelopeHeader::split_frame(&v_hdr).err(),
            Some(QryptonError::UnsupportedVersion)
        );
    }

    // Unknown suite IDs -> UnsupportedSuite.
    for bad_suite in [0x0000u16, 0x0006, 0x1234, 0xFFFF] {
        let mut s_hdr = hdr;
        if let Some(s) = s_hdr.get_mut(5..7) {
            s.copy_from_slice(&bad_suite.to_be_bytes());
        }
        assert_eq!(
            EnvelopeHeader::split_frame(&s_hdr).err(),
            Some(QryptonError::UnsupportedSuite)
        );
    }

    // 2. StreamHeader reserved bytes & chunk_size boundaries.
    let mut rng = QryptonRng::new()?;
    let key = QryptonAeadKey::generate(&mut rng)?;
    let (_enc, valid_shdr) = StreamEncryptor::new(&key, b"aad", MIN_CHUNK_SIZE, &mut rng)?;
    assert_eq!(valid_shdr.len(), STREAM_HEADER_LEN);
    assert!(StreamHeader::decode(&valid_shdr).is_ok());

    // Every reserved byte (indices 35..39, after 4 magic + 1 ver + 2 suite + 4 chunk + 24 salt)
    // must be strictly zero.
    for idx in 35..39 {
        let mut mutated = valid_shdr;
        if let Some(b) = mutated.get_mut(idx) {
            *b = 0x01;
        }
        assert_eq!(
            StreamHeader::decode(&mutated).err(),
            Some(QryptonError::InvalidEncoding)
        );
    }
    // Chunk size below minimum or above maximum must fail.
    for bad_cs in [0u32, MIN_CHUNK_SIZE - 1, MAX_CHUNK_SIZE + 1, u32::MAX] {
        let mut mutated = valid_shdr;
        if let Some(cs) = mutated.get_mut(7..11) {
            cs.copy_from_slice(&bad_cs.to_be_bytes());
        }
        assert_eq!(
            StreamHeader::decode(&mutated).err(),
            Some(QryptonError::InvalidEncoding)
        );
    }

    // 3. Trailing-byte & truncation resistance on Suite 0x0003 and Suite 0x0005 streams.
    let (rec_sk, rec_pk) = kem::generate_keypair(&mut rng)?;
    let (snd_sk, snd_vk) = sig::generate_keypair(&mut rng)?;
    let payload = vec![0x3Cu8; (MIN_CHUNK_SIZE as usize) * 2 + 13];

    let mut anon_stream = Vec::new();
    let _ = seal_stream(
        &rec_pk,
        b"aad",
        MIN_CHUNK_SIZE,
        &mut rng,
        &mut Cursor::new(&payload),
        &mut anon_stream,
    )?;
    let mut anon_trailing = anon_stream.clone();
    anon_trailing.push(0x00);
    let mut out = Vec::new();
    assert_eq!(
        open_stream(&rec_sk, b"aad", &mut Cursor::new(&anon_trailing), &mut out).err(),
        Some(QryptonError::InvalidLength)
    );
    let mut anon_trunc = anon_stream.clone();
    anon_trunc.pop();
    out.clear();
    assert!(open_stream(&rec_sk, b"aad", &mut Cursor::new(&anon_trunc), &mut out).is_err());

    let mut auth_stream = Vec::new();
    let _ = seal_stream_authenticated(
        &snd_sk,
        &rec_pk,
        b"aad",
        MIN_CHUNK_SIZE,
        &mut rng,
        &mut Cursor::new(&payload),
        &mut auth_stream,
    )?;
    let mut auth_trailing = auth_stream.clone();
    auth_trailing.push(0xFF);
    out.clear();
    assert_eq!(
        open_stream_authenticated(
            &snd_vk,
            &rec_sk,
            b"aad",
            &mut Cursor::new(&auth_trailing),
            &mut out,
        )
        .err(),
        Some(QryptonError::InvalidLength)
    );
    let mut auth_trunc = auth_stream;
    auth_trunc.pop();
    out.clear();
    assert!(
        open_stream_authenticated(
            &snd_vk,
            &rec_sk,
            b"aad",
            &mut Cursor::new(&auth_trunc),
            &mut out,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn mutually_authenticated_ratchet_uks_reflection_and_nonce_tamper() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (alice_sig_sk, alice_sig_vk) = sig::generate_keypair(&mut rng)?;
    let (bob_sig_sk, bob_sig_vk) = sig::generate_keypair(&mut rng)?;
    let (bob_kem_sk, bob_kem_pk) = kem::generate_keypair(&mut rng)?;
    let (charlie_sig_sk, charlie_sig_vk) = sig::generate_keypair(&mut rng)?;
    let (charlie_kem_sk, _charlie_kem_pk) = kem::generate_keypair(&mut rng)?;

    // 1. Context boundary enforcement (255 B ok, 256 B -> ContextTooLong).
    let max_ctx = [0x41u8; 255];
    let over_ctx = [0x41u8; 256];
    assert_eq!(
        QryptonSession::initiate(&bob_kem_pk, &over_ctx, &mut rng).err(),
        Some(QryptonError::ContextTooLong)
    );
    assert_eq!(
        QryptonSession::initiate_authenticated(
            &alice_sig_sk,
            &bob_sig_vk,
            &bob_kem_pk,
            &over_ctx,
            &mut rng,
        )
        .err(),
        Some(QryptonError::ContextTooLong)
    );

    let (pending, auth_init) = QryptonSession::initiate_authenticated(
        &alice_sig_sk,
        &bob_sig_vk,
        &bob_kem_pk,
        &max_ctx,
        &mut rng,
    )?;

    // 2. Context > 255 on responder -> ContextTooLong.
    assert_eq!(
        QryptonSession::respond_authenticated(
            &bob_sig_sk,
            &bob_kem_sk,
            &alice_sig_vk,
            &auth_init,
            &over_ctx,
            &mut rng,
        )
        .err(),
        Some(QryptonError::ContextTooLong)
    );

    // 3. Wrong context between initiator and responder -> VerificationFailed.
    assert_eq!(
        QryptonSession::respond_authenticated(
            &bob_sig_sk,
            &bob_kem_sk,
            &alice_sig_vk,
            &auth_init,
            b"wrong-ctx",
            &mut rng,
        )
        .err(),
        Some(QryptonError::VerificationFailed)
    );

    // 4. Unknown Key Share (UKS) attacks:
    //    4a. Relaying Alice->Bob init to Charlie (different responder identity & static KEM key).
    assert_eq!(
        QryptonSession::respond_authenticated(
            &charlie_sig_sk,
            &charlie_kem_sk,
            &alice_sig_vk,
            &auth_init,
            &max_ctx,
            &mut rng,
        )
        .err(),
        Some(QryptonError::VerificationFailed)
    );
    //    4b. Bob expecting Charlie's VK instead of Alice's VK.
    assert_eq!(
        QryptonSession::respond_authenticated(
            &bob_sig_sk,
            &bob_kem_sk,
            &charlie_sig_vk,
            &auth_init,
            &max_ctx,
            &mut rng,
        )
        .err(),
        Some(QryptonError::VerificationFailed)
    );

    // 5. Reflection / role-swap attack: feed Alice's own init bytes back as a response!
    let (pending_reflect, init_reflect) = QryptonSession::initiate_authenticated(
        &alice_sig_sk,
        &alice_sig_vk,
        &bob_kem_pk,
        b"reflect",
        &mut rng,
    )?;
    let init_as_resp = AuthenticatedHandshakeResponse::from_bytes(&init_reflect.to_bytes())?;
    assert_eq!(
        pending_reflect.finish(&init_as_resp).err(),
        Some(QryptonError::VerificationFailed)
    );

    // 6. Complete valid handshake and attack wire nonce + atomic rollback on symmetric & KEM frames.
    let (mut bob, auth_resp) = QryptonSession::respond_authenticated(
        &bob_sig_sk,
        &bob_kem_sk,
        &alice_sig_vk,
        &auth_init,
        &max_ctx,
        &mut rng,
    )?;
    let mut alice = pending.finish(&auth_resp)?;
    assert_eq!(alice.session_id(), bob.session_id());

    // Symmetric frame: flip 1 bit inside the wire nonce (offset 15 hdr + 17 meta = 32..56).
    let sym_wire = alice.encrypt_message(b"symmetric-msg-0", b"aad-s")?;
    let mut bad_nonce_sym = sym_wire.clone();
    if let Some(b) = bad_nonce_sym.get_mut(ENVELOPE_HEADER_LEN + 17 + 3) {
        *b ^= 0x80;
    }
    assert_eq!(
        bob.decrypt_message(&bad_nonce_sym, b"aad-s").err(),
        Some(QryptonError::AuthenticationFailed)
    );
    // Out-of-order (msg 1 before msg 0) must fail without advancing Bob's counter.
    let sym_wire_1 = alice.encrypt_message(b"symmetric-msg-1", b"aad-s1")?;
    assert_eq!(
        bob.decrypt_message(&sym_wire_1, b"aad-s1").err(),
        Some(QryptonError::AuthenticationFailed)
    );
    // Original msg 0 and msg 1 still succeed atomically in order!
    assert_eq!(
        bob.decrypt_message(&sym_wire, b"aad-s")?.as_slice(),
        b"symmetric-msg-0"
    );
    assert_eq!(
        bob.decrypt_message(&sym_wire_1, b"aad-s1")?.as_slice(),
        b"symmetric-msg-1"
    );

    // KEM-ratchet frame: flip 1 bit inside the wire nonce
    // (offset 15 hdr + 17 meta + 1600 kem_ct + 1600 new_pk = 3232).
    let kem_wire = alice.ratchet_send(b"pcs-msg-epoch-1", b"aad-k", &mut rng)?;
    let mut bad_nonce_kem = kem_wire.clone();
    if let Some(b) =
        bad_nonce_kem.get_mut(ENVELOPE_HEADER_LEN + 17 + KEM_CIPHERTEXT_LEN + PUBLIC_KEY_LEN + 5)
    {
        *b ^= 0x01;
    }
    assert_eq!(
        bob.decrypt_message(&bad_nonce_kem, b"aad-k").err(),
        Some(QryptonError::AuthenticationFailed)
    );
    assert_eq!(bob.epoch(), 0);
    // Original KEM-ratchet frame still succeeds and advances Bob to epoch 1!
    assert_eq!(
        bob.decrypt_message(&kem_wire, b"aad-k")?.as_slice(),
        b"pcs-msg-epoch-1"
    );
    assert_eq!(bob.epoch(), 1);
    Ok(())
}

#[test]
fn signature_weak_keys_malleability_context_bounds_and_buff() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let (sk, vk) = sig::generate_keypair(&mut rng)?;
    let (_sk2, vk2) = sig::generate_keypair(&mut rng)?;

    // 1. Small-order / identity Ed25519 verifying key injection must be rejected.
    let mut bad_vk_bytes = vk.to_bytes();
    // Ed25519 identity point (0, 1) compressed = [0x01, 0x00, ..., 0x00].
    if let Some(ed_slot) = bad_vk_bytes.get_mut(0..32) {
        ed_slot.fill(0x00);
        if let Some(first) = ed_slot.first_mut() {
            *first = 0x01;
        }
    }
    assert_eq!(
        QryptonVerifyingKey::from_bytes(&bad_vk_bytes).err(),
        Some(QryptonError::InvalidEncoding)
    );
    assert_eq!(bad_vk_bytes.len(), VERIFYING_KEY_LEN);

    // 2. Context length boundary: 255 B succeeds, 256 B returns ContextTooLong.
    let max_ctx = [0x7Au8; 255];
    let over_ctx = [0x7Au8; 256];
    let msg = b"context-boundary-payload";
    let sig_ok = sk.sign(msg, &max_ctx, &mut rng)?;
    vk.verify(msg, &max_ctx, &sig_ok)?;
    assert_eq!(
        sk.sign(msg, &over_ctx, &mut rng).err(),
        Some(QryptonError::ContextTooLong)
    );
    assert_eq!(
        vk.verify(msg, &over_ctx, &sig_ok).err(),
        Some(QryptonError::ContextTooLong)
    );

    // 3. Non-canonical / malleable Ed25519 signature (S >= L: set high bits in S[31]) must fail.
    let mut malleable_sig = sig_ok.to_bytes();
    if let Some(s_top) = malleable_sig.get_mut(ED25519_SIG_LEN - 1) {
        *s_top |= 0xF0;
    }
    let parsed_mal = QryptonSignature::from_bytes(&malleable_sig)?;
    assert_eq!(
        vk.verify(msg, &max_ctx, &parsed_mal).err(),
        Some(QryptonError::VerificationFailed)
    );

    // 4. BUFF key-substitution resistance: different verifying key strictly rejected.
    assert_eq!(
        vk2.verify(msg, &max_ctx, &sig_ok).err(),
        Some(QryptonError::VerificationFailed)
    );
    Ok(())
}

#[test]
fn hkdf_sha3_512_public_security_and_error_zeroization() -> Result<()> {
    // 1. Empty output succeeds.
    let mut empty = [];
    kdf::hkdf_sha3_512(b"salt", b"ikm", b"info", &mut empty)?;

    // 2. Exact RFC 5869 maximum output (255 * 64 = 16,320 bytes) succeeds and is deterministic.
    let mut max_a = vec![0u8; 255 * 64];
    let mut max_b = vec![0u8; 255 * 64];
    kdf::hkdf_sha3_512(b"salt", b"ikm", b"info", &mut max_a)?;
    kdf::hkdf_sha3_512(b"salt", b"ikm", b"info", &mut max_b)?;
    assert_eq!(max_a, max_b);
    assert!(max_a.iter().any(|&b| b != 0));

    // 3. Overflow (16,321 bytes) MUST fail with CryptoFailure AND wipe pre-filled buffer to 0x00!
    let mut overflow = vec![0xAAu8; 255 * 64 + 1];
    assert_eq!(
        kdf::hkdf_sha3_512(b"salt", b"ikm", b"info", &mut overflow).err(),
        Some(QryptonError::CryptoFailure)
    );
    assert!(
        overflow.iter().all(|&b| b == 0x00),
        "HKDF overflow error must zeroize caller output buffer"
    );

    // 4. 1-bit avalanche sensitivity across salt, ikm, and info.
    let mut base = [0u8; 64];
    let mut diff_salt = [0u8; 64];
    let mut diff_ikm = [0u8; 64];
    let mut diff_info = [0u8; 64];
    kdf::hkdf_sha3_512(b"salt", b"ikm", b"info", &mut base)?;
    kdf::hkdf_sha3_512(b"salu", b"ikm", b"info", &mut diff_salt)?;
    kdf::hkdf_sha3_512(b"salt", b"ikn", b"info", &mut diff_ikm)?;
    kdf::hkdf_sha3_512(b"salt", b"ikm", b"infp", &mut diff_info)?;
    assert_ne!(base, diff_salt);
    assert_ne!(base, diff_ikm);
    assert_ne!(base, diff_info);
    assert_ne!(diff_salt, diff_ikm);
    Ok(())
}

#[cfg(feature = "slh-dsa")]
#[test]
fn slh_dsa_256f_and_256s_adversarial_security() -> Result<()> {
    use qrypton::sig::root::{
        SlhDsa256fSignature, SlhDsa256fSigningKey, SlhDsa256fVerifyingKey, SlhDsa256sSignature,
        SlhDsa256sSigningKey, SlhDsa256sVerifyingKey,
    };

    let mut rng = QryptonRng::new()?;
    let sk_f = SlhDsa256fSigningKey::generate(&mut rng)?;
    let vk_f = sk_f.verifying_key();
    let sk_f2 = SlhDsa256fSigningKey::generate(&mut rng)?;
    let vk_f2 = sk_f2.verifying_key();

    let sk_s = SlhDsa256sSigningKey::generate(&mut rng)?;
    let vk_s = sk_s.verifying_key();

    let msg = b"firmware-root-image-v2";
    let max_ctx = [0x55u8; 255];
    let over_ctx = [0x55u8; 256];

    // Context > 255 B rejected on both 256f and 256s.
    assert_eq!(
        sk_f.sign(msg, &over_ctx, &mut rng).err(),
        Some(QryptonError::ContextTooLong)
    );
    assert_eq!(
        sk_s.sign(msg, &over_ctx, &mut rng).err(),
        Some(QryptonError::ContextTooLong)
    );

    let sig_f = sk_f.sign(msg, &max_ctx, &mut rng)?;
    vk_f.verify(msg, &max_ctx, &sig_f)?;
    assert_eq!(
        vk_f.verify(msg, &over_ctx, &sig_f).err(),
        Some(QryptonError::ContextTooLong)
    );
    assert_eq!(
        vk_f.verify(msg, b"wrong-ctx", &sig_f).err(),
        Some(QryptonError::VerificationFailed)
    );
    assert_eq!(
        vk_f2.verify(msg, &max_ctx, &sig_f).err(),
        Some(QryptonError::VerificationFailed)
    );

    // Cross-parameter rejection: 256f signature cannot parse as 256s signature.
    assert_eq!(
        SlhDsa256sSignature::from_bytes(&sig_f.to_bytes()).err(),
        Some(QryptonError::InvalidLength)
    );

    // 1-bit flip at start, middle, and end of 256f signature must fail verification.
    let raw_f = sig_f.to_bytes();
    for pos in [0usize, raw_f.len() / 2, raw_f.len() - 1] {
        let mut bad = raw_f.clone();
        if let Some(b) = bad.get_mut(pos) {
            *b ^= 0x01;
        }
        let bad_sig = SlhDsa256fSignature::from_bytes(&bad)?;
        assert_eq!(
            vk_f.verify(msg, &max_ctx, &bad_sig).err(),
            Some(QryptonError::VerificationFailed)
        );
    }

    // 256s sign/verify + cross-parameter rejection + export/restore roundtrip.
    let sig_s = sk_s.sign(msg, b"root-256s", &mut rng)?;
    vk_s.verify(msg, b"root-256s", &sig_s)?;
    assert_eq!(
        SlhDsa256fSignature::from_bytes(&sig_s.to_bytes()).err(),
        Some(QryptonError::InvalidLength)
    );
    let mut bad_s = sig_s.to_bytes();
    if let Some(b) = bad_s.last_mut() {
        *b ^= 0x80;
    }
    let bad_s_sig = SlhDsa256sSignature::from_bytes(&bad_s)?;
    assert_eq!(
        vk_s.verify(msg, b"root-256s", &bad_s_sig).err(),
        Some(QryptonError::VerificationFailed)
    );

    // Wrong key lengths rejected strictly.
    assert_eq!(
        SlhDsa256fVerifyingKey::from_bytes(&[0u8; 63]).err(),
        Some(QryptonError::InvalidLength)
    );
    assert_eq!(
        SlhDsa256sVerifyingKey::from_bytes(&[0u8; 65]).err(),
        Some(QryptonError::InvalidLength)
    );
    assert_eq!(
        SlhDsa256fSigningKey::from_bytes(&[0u8; 127]).err(),
        Some(QryptonError::InvalidLength)
    );
    assert_eq!(
        SlhDsa256sSigningKey::from_bytes(&[0u8; 129]).err(),
        Some(QryptonError::InvalidLength)
    );
    Ok(())
}

#[test]
fn cmt4_aead_commit_vs_poly1305_rejection_symmetry_and_subkey_kdf() -> Result<()> {
    let mut rng = QryptonRng::new()?;
    let key = QryptonAeadKey::generate(&mut rng)?;
    let aad = b"cmt4-constant-time-rejection";
    let payload = vec![0x3Cu8; 16_384];

    let ct = aead::encrypt(&key, QryptonNonce::generate(&mut rng)?, &payload, aad)?;
    let wire = ct.to_bytes();

    // Flip 1 bit in `commit_tag` (offset NONCE_LEN + 7) vs 1 bit in `Poly1305 tag` (last byte).
    let mut bad_commit_wire = wire.clone();
    if let Some(b) = bad_commit_wire.get_mut(NONCE_LEN + 7) {
        *b ^= 0x01;
    }
    let bad_commit_ct = QryptonCiphertext::from_bytes(&bad_commit_wire)?;

    let mut bad_poly_wire = wire;
    if let Some(b) = bad_poly_wire.last_mut() {
        *b ^= 0x01;
    }
    let bad_poly_ct = QryptonCiphertext::from_bytes(&bad_poly_wire)?;

    // Both must fail with the identical AuthenticationFailed error.
    assert_eq!(
        aead::decrypt(&key, &bad_commit_ct, aad).err(),
        Some(QryptonError::AuthenticationFailed)
    );
    assert_eq!(
        aead::decrypt(&key, &bad_poly_ct, aad).err(),
        Some(QryptonError::AuthenticationFailed)
    );

    // Interleaved A/B/B/A timing sanity over 16 KiB payload (where skipping ChaCha20 XOR
    // matches on both paths because wire `commit_tag` is bound into `subkey` and `bound_aad`).
    let mut commit_ns = Vec::with_capacity(200);
    let mut poly_ns = Vec::with_capacity(200);
    for step in 0..200usize {
        if step % 2 == 0 {
            let t0 = std::time::Instant::now();
            let _ = aead::decrypt(&key, &bad_commit_ct, aad);
            commit_ns.push(t0.elapsed().as_nanos());
            let t1 = std::time::Instant::now();
            let _ = aead::decrypt(&key, &bad_poly_ct, aad);
            poly_ns.push(t1.elapsed().as_nanos());
        } else {
            let t1 = std::time::Instant::now();
            let _ = aead::decrypt(&key, &bad_poly_ct, aad);
            poly_ns.push(t1.elapsed().as_nanos());
            let t0 = std::time::Instant::now();
            let _ = aead::decrypt(&key, &bad_commit_ct, aad);
            commit_ns.push(t0.elapsed().as_nanos());
        }
    }
    commit_ns.sort_unstable();
    poly_ns.sort_unstable();
    let med_c = commit_ns.get(100).copied().unwrap_or(1).max(1) as f64;
    let med_p = poly_ns.get(100).copied().unwrap_or(1).max(1) as f64;
    let ratio = med_c / med_p;
    assert!(
        (0.65..=1.50).contains(&ratio),
        "unexpected CMT-4 commit vs Poly1305 rejection timing ratio on 16 KiB: {ratio:.3}"
    );

    // QryptonAeadKey::derive_subkey domain separation, max OKM (16,320 B), and overflow wipe.
    let mut k_a = [0u8; 32];
    let mut k_b = [0u8; 32];
    key.derive_subkey(b"vault/enc", &mut k_a)?;
    key.derive_subkey(b"vault/mac", &mut k_b)?;
    assert_ne!(k_a, k_b);
    assert!(k_a.iter().any(|&b| b != 0));

    let mut max_sub = vec![0u8; 255 * 64];
    key.derive_subkey(b"max-okm", &mut max_sub)?;
    assert!(max_sub.iter().any(|&b| b != 0));

    let mut over_sub = vec![0xAAu8; 255 * 64 + 1];
    assert_eq!(
        key.derive_subkey(b"over-okm", &mut over_sub).err(),
        Some(QryptonError::CryptoFailure)
    );
    assert!(over_sub.iter().all(|&b| b == 0));
    Ok(())
}

#[test]
fn constant_time_equality_across_keys_ciphertexts_signatures_and_plaintexts() -> Result<()> {
    use subtle::ConstantTimeEq;

    let mut rng = QryptonRng::new()?;
    let (_kem_sk1, kem_pk1) = kem::generate_keypair(&mut rng)?;
    let (_kem_sk2, kem_pk2) = kem::generate_keypair(&mut rng)?;
    let (sig_sk1, sig_vk1) = sig::generate_keypair(&mut rng)?;
    let (_sig_sk2, sig_vk2) = sig::generate_keypair(&mut rng)?;

    assert!(bool::from(kem_pk1.ct_eq(&kem_pk1.clone())));
    assert!(!bool::from(kem_pk1.ct_eq(&kem_pk2)));
    assert_eq!(kem_pk1, kem_pk1.clone());
    assert_ne!(kem_pk1, kem_pk2);

    assert!(bool::from(sig_vk1.ct_eq(&sig_vk1.clone())));
    assert!(!bool::from(sig_vk1.ct_eq(&sig_vk2)));
    assert_eq!(sig_vk1, sig_vk1.clone());
    assert_ne!(sig_vk1, sig_vk2);

    let (kct1, _) = kem::encapsulate(&kem_pk1, &mut rng)?;
    let (kct2, _) = kem::encapsulate(&kem_pk1, &mut rng)?;
    assert!(bool::from(kct1.ct_eq(&kct1.clone())));
    assert!(!bool::from(kct1.ct_eq(&kct2)));
    assert_ne!(kct1, kct2);

    let sig1 = sig_sk1.sign(b"ct-eq-msg", b"ctx", &mut rng)?;
    let mut sig_mut_bytes = sig1.to_bytes();
    if let Some(b) = sig_mut_bytes.last_mut() {
        *b ^= 0x01;
    }
    let sig_mut = QryptonSignature::from_bytes(&sig_mut_bytes)?;
    assert!(bool::from(sig1.ct_eq(&sig1.clone())));
    assert!(!bool::from(sig1.ct_eq(&sig_mut)));
    assert_eq!(sig1, sig1.clone());
    assert_ne!(sig1, sig_mut);

    let aead_key = QryptonAeadKey::generate(&mut rng)?;
    let act1 = aead::encrypt(
        &aead_key,
        QryptonNonce::generate(&mut rng)?,
        b"secret",
        b"aad",
    )?;
    let act2 = aead::encrypt(
        &aead_key,
        QryptonNonce::generate(&mut rng)?,
        b"secret",
        b"aad",
    )?;
    assert!(bool::from(act1.ct_eq(&act1.clone())));
    assert!(!bool::from(act1.ct_eq(&act2)));
    assert_eq!(act1, act1.clone());
    assert_ne!(act1, act2);

    let pt1 = aead::decrypt(&aead_key, &act1, b"aad")?;
    let pt2 = aead::decrypt(&aead_key, &act2, b"aad")?;
    assert_eq!(pt1.as_bytes(), b"secret");
    assert!(bool::from(pt1.ct_eq(&pt2)));
    Ok(())
}
