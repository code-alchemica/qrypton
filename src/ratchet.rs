//! Hybrid Post-Quantum Session Handshake & Double Ratchet (**PFS + PCS**).
//!
//! # Architecture
//! * **Ephemeral-Ephemeral + Ephemeral-Static Hybrid Handshake**:
//!   1. Initiator calls [`QryptonSession::initiate`] against Responder's static
//!      [`QryptonPublicKey`], producing a [`PendingSession`] (single-use) and
//!      [`HandshakeInit`] (`ct_static || initiator_ephemeral_pk`).
//!   2. Responder calls [`QryptonSession::respond`] (borrowing its static
//!      [`QryptonSecretKey`] only for the handshake; never retaining it), encapsulating
//!      a second hybrid KEM to `initiator_ephemeral_pk` and emitting [`HandshakeResponse`]
//!      (`ct_ephemeral || responder_ratchet_pk`).
//!   3. Initiator consumes [`PendingSession::finish`] to derive the identical session root
//!      key and directional chain keys.
//!
//!   Because both `ss_static` and `ss_ephemeral` are mixed into the session root key via
//!   HKDF-SHA3-512, compromising the Responder's long-term static key after the handshake
//!   **cannot** decrypt any recorded session traffic (*Harvest Now, Decrypt Later* defense).
//! * **Per-Message Symmetric Ratchet**: every message derives a unique one-time
//!   `(QryptonAeadKey, QryptonNonce)` and immediately overwrites + zeroizes the previous
//!   chain key.
//! * **PQ KEM Ratchet Step**: calling [`QryptonSession::ratchet_send`] encapsulates fresh
//!   X25519 + ML-KEM-1024 material to the peer's current ratchet key and advertises a brand-new
//!   local ephemeral hybrid public key, healing from full session state compromise (**PCS**).
//! * **Atomic State Transitions**: receiving a forged or corrupted message fails with
//!   [`QryptonError::AuthenticationFailed`] without modifying any session keys or counters.

use crate::aead;
use crate::error::{QryptonError, Result};
use crate::kdf;
use crate::kem::{
    self, KEM_CIPHERTEXT_LEN, PUBLIC_KEY_LEN, QryptonKemCiphertext, QryptonPublicKey,
    QryptonSecretKey,
};
use crate::rng::QryptonRng;
use crate::sig::{QryptonSignature, QryptonSigningKey, QryptonVerifyingKey, SIGNATURE_LEN};
use crate::types::{
    CipherSuite, ENVELOPE_HEADER_LEN, EnvelopeHeader, NONCE_LEN, QryptonAeadKey, QryptonCiphertext,
    QryptonNonce, QryptonPlaintext, QryptonSharedSecret, SecretBytes,
};
use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Exact wire byte length of a [`HandshakeInit`] (`1600 + 1600 = 3200` bytes).
pub const HANDSHAKE_INIT_LEN: usize = KEM_CIPHERTEXT_LEN + PUBLIC_KEY_LEN;

/// Exact wire byte length of a [`HandshakeResponse`] (`1600 + 1600 = 3200` bytes).
pub const HANDSHAKE_RESPONSE_LEN: usize = KEM_CIPHERTEXT_LEN + PUBLIC_KEY_LEN;

/// Exact wire byte length of an [`AuthenticatedHandshakeInit`] (`3200 + 4691 = 7891` bytes).
pub const AUTH_HANDSHAKE_INIT_LEN: usize = HANDSHAKE_INIT_LEN + SIGNATURE_LEN;

/// Exact wire byte length of an [`AuthenticatedHandshakeResponse`] (`3200 + 4691 = 7891` bytes).
pub const AUTH_HANDSHAKE_RESPONSE_LEN: usize = HANDSHAKE_RESPONSE_LEN + SIGNATURE_LEN;

/// Context label for mutually authenticated PQ handshake signatures.
const AUTH_HS_SIG_CTX: &[u8] = b"qrypton-ratchet-auth-v1";

/// Fixed metadata prefix inside every ratchet frame payload:
/// `flag (1 B) || epoch (8 B) || counter (8 B) = 17` bytes.
const RATCHET_META_LEN: usize = 1 + 8 + 8;

const FLAG_SYMMETRIC: u8 = 0x00;
const FLAG_KEM_RATCHET: u8 = 0x01;

/// Hard per-epoch message cap (`2^32`) forcing periodic PQ KEM ratcheting.
pub const MAX_MESSAGES_PER_EPOCH: u64 = 1u64 << 32;

/// First handshake message sent from Initiator to Responder (`3200` bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct HandshakeInit {
    kem_ct_static: QryptonKemCiphertext,
    initiator_ephemeral_pk: QryptonPublicKey,
}

impl HandshakeInit {
    /// Serialize to exact canonical bytes (`3200` bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HANDSHAKE_INIT_LEN);
        out.extend_from_slice(&self.kem_ct_static.to_bytes());
        out.extend_from_slice(&self.initiator_ephemeral_pk.to_bytes());
        out
    }

    /// Strictly deserialize from canonical bytes.
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidLength`] or [`QryptonError::InvalidEncoding`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HANDSHAKE_INIT_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (ct_slice, pk_slice) = bytes.split_at(KEM_CIPHERTEXT_LEN);
        let kem_ct_static = QryptonKemCiphertext::from_bytes(ct_slice)?;
        let initiator_ephemeral_pk = QryptonPublicKey::from_bytes(pk_slice)?;
        Ok(Self {
            kem_ct_static,
            initiator_ephemeral_pk,
        })
    }
}

impl fmt::Debug for HandshakeInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HandshakeInit({HANDSHAKE_INIT_LEN} bytes)")
    }
}

/// Second handshake message sent from Responder to Initiator (`3200` bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct HandshakeResponse {
    kem_ct_ephemeral: QryptonKemCiphertext,
    responder_ratchet_pk: QryptonPublicKey,
}

impl HandshakeResponse {
    /// Serialize to exact canonical bytes (`3200` bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HANDSHAKE_RESPONSE_LEN);
        out.extend_from_slice(&self.kem_ct_ephemeral.to_bytes());
        out.extend_from_slice(&self.responder_ratchet_pk.to_bytes());
        out
    }

    /// Strictly deserialize from canonical bytes.
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidLength`] or [`QryptonError::InvalidEncoding`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HANDSHAKE_RESPONSE_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (ct_slice, pk_slice) = bytes.split_at(KEM_CIPHERTEXT_LEN);
        let kem_ct_ephemeral = QryptonKemCiphertext::from_bytes(ct_slice)?;
        let responder_ratchet_pk = QryptonPublicKey::from_bytes(pk_slice)?;
        Ok(Self {
            kem_ct_ephemeral,
            responder_ratchet_pk,
        })
    }
}

impl fmt::Debug for HandshakeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HandshakeResponse({HANDSHAKE_RESPONSE_LEN} bytes)")
    }
}

/// Derive the shared session identifier and initial `(root, i2r_chain, r2i_chain)`.
fn derive_handshake_keys(
    responder_static_fp: &[u8; 32],
    init: &HandshakeInit,
    resp: &HandshakeResponse,
    ss_static: &QryptonSharedSecret,
    ss_ephemeral: &QryptonSharedSecret,
    context: &[u8],
) -> Result<([u8; 32], SecretBytes<32>, SecretBytes<32>, SecretBytes<32>)> {
    let ct_s = init.kem_ct_static.to_bytes();
    let pk_i = init.initiator_ephemeral_pk.to_bytes();
    let ct_e = resp.kem_ct_ephemeral.to_bytes();
    let pk_r = resp.responder_ratchet_pk.to_bytes();

    let session_id = kdf::sha3_256_lp(&[
        b"QRYPTON-RATCHET-SID-v1",
        responder_static_fp,
        &ct_s,
        &pk_i,
        &ct_e,
        &pk_r,
        context,
    ]);

    // IKM = ss_static (32 B) || ss_ephemeral (32 B).
    let mut ikm = Zeroizing::new([0u8; 64]);
    let (s_dst, e_dst) = ikm.split_at_mut(32);
    s_dst.copy_from_slice(ss_static.as_bytes());
    e_dst.copy_from_slice(ss_ephemeral.as_bytes());

    let mut material = Zeroizing::new([0u8; 96]);
    kdf::hkdf(
        &session_id,
        ikm.as_slice(),
        &[b"QRYPTON-RATCHET-HS-v1", &session_id],
        material.as_mut_slice(),
    )?;

    let (root_s, rest) = material.split_at(32);
    let (i2r_s, r2i_s) = rest.split_at(32);

    let mut root = SecretBytes::<32>::zeroed();
    root.expose_mut().copy_from_slice(root_s);
    let mut i2r = SecretBytes::<32>::zeroed();
    i2r.expose_mut().copy_from_slice(i2r_s);
    let mut r2i = SecretBytes::<32>::zeroed();
    r2i.expose_mut().copy_from_slice(r2i_s);

    Ok((session_id, root, i2r, r2i))
}

/// Derive `(next_root, ratcheter_to_peer_chain, peer_to_ratcheter_chain)` for a PQ KEM ratchet step.
fn derive_kem_ratchet_keys(
    current_root: &SecretBytes<32>,
    ss_ratchet: &QryptonSharedSecret,
    session_id: &[u8; 32],
    new_epoch: u64,
    new_sender_pk: &QryptonPublicKey,
) -> Result<(SecretBytes<32>, SecretBytes<32>, SecretBytes<32>)> {
    let pk_fp = new_sender_pk.fingerprint();
    let epoch_be = new_epoch.to_be_bytes();

    let mut ikm = Zeroizing::new([0u8; 64]);
    let (r_dst, s_dst) = ikm.split_at_mut(32);
    r_dst.copy_from_slice(current_root.expose());
    s_dst.copy_from_slice(ss_ratchet.as_bytes());

    let mut material = Zeroizing::new([0u8; 96]);
    kdf::hkdf(
        session_id,
        ikm.as_slice(),
        &[b"QRYPTON-RATCHET-KEM-STEP-v1", &epoch_be, &pk_fp],
        material.as_mut_slice(),
    )?;

    let (root_s, rest) = material.split_at(32);
    let (s2p_s, p2s_s) = rest.split_at(32);

    let mut next_root = SecretBytes::<32>::zeroed();
    next_root.expose_mut().copy_from_slice(root_s);
    let mut s2p = SecretBytes::<32>::zeroed();
    s2p.expose_mut().copy_from_slice(s2p_s);
    let mut p2s = SecretBytes::<32>::zeroed();
    p2s.expose_mut().copy_from_slice(p2s_s);

    Ok((next_root, s2p, p2s))
}

/// Derive `(msg_key, msg_nonce, next_chain_key)` from `chain_key` without mutating it yet
/// (allowing atomic rollback if decryption fails).
fn derive_message_step(
    chain_key: &SecretBytes<32>,
    session_id: &[u8; 32],
    epoch: u64,
    counter: u64,
) -> Result<(QryptonAeadKey, QryptonNonce, SecretBytes<32>)> {
    if counter >= MAX_MESSAGES_PER_EPOCH {
        return Err(QryptonError::LimitExceeded);
    }
    let epoch_be = epoch.to_be_bytes();
    let ctr_be = counter.to_be_bytes();

    let mut material = Zeroizing::new([0u8; 88]);
    kdf::hkdf(
        session_id,
        chain_key.expose(),
        &[b"QRYPTON-RATCHET-MSG-v1", &epoch_be, &ctr_be],
        material.as_mut_slice(),
    )?;

    let (k_s, rest) = material.split_at(32);
    let (n_s, next_s) = rest.split_at(NONCE_LEN);

    let msg_key = QryptonAeadKey::try_from_slice(k_s)?;
    let msg_nonce = QryptonNonce::try_from_slice(n_s)?;
    let mut next_chain = SecretBytes::<32>::zeroed();
    next_chain.expose_mut().copy_from_slice(next_s);

    Ok((msg_key, msg_nonce, next_chain))
}

/// Single-use Initiator state awaiting the Responder's [`HandshakeResponse`].
///
/// Consumed by value in [`PendingSession::finish`]; wipes all ephemeral secrets on drop.
pub struct PendingSession {
    responder_static_fp: [u8; 32],
    init: HandshakeInit,
    initiator_ephemeral_sk: QryptonSecretKey,
    ss_static: QryptonSharedSecret,
    context: Zeroizing<Vec<u8>>,
}

impl PendingSession {
    /// Complete the hybrid handshake with `response`, returning an established
    /// [`QryptonSession`] and wiping `ss_static`.
    ///
    /// # Errors
    /// Propagates KEM decapsulation or KDF errors.
    pub fn finish(self, response: &HandshakeResponse) -> Result<QryptonSession> {
        let ss_ephemeral = kem::decapsulate_for_suite(
            CipherSuite::HybridRatchet,
            &self.initiator_ephemeral_sk,
            &response.kem_ct_ephemeral,
        )?;
        let (session_id, root_key, send_chain, recv_chain) = derive_handshake_keys(
            &self.responder_static_fp,
            &self.init,
            response,
            &self.ss_static,
            &ss_ephemeral,
            &self.context,
        )?;
        Ok(QryptonSession {
            session_id,
            root_key,
            send_chain,
            recv_chain,
            local_ratchet_sk: self.initiator_ephemeral_sk,
            peer_ratchet_pk: response.responder_ratchet_pk.clone(),
            epoch: 0,
            send_counter: 0,
            recv_counter: 0,
        })
    }
}

impl fmt::Debug for PendingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingSession([REDACTED])")
    }
}

impl ZeroizeOnDrop for PendingSession {}

/// Established Zero-Trust Hybrid Post-Quantum session supporting per-message symmetric
/// ratcheting (PFS) and on-demand X25519 + ML-KEM-1024 KEM ratcheting (PCS).
///
/// All secret keys and chain keys are deterministically zeroized on `Drop`.
pub struct QryptonSession {
    session_id: [u8; 32],
    root_key: SecretBytes<32>,
    send_chain: SecretBytes<32>,
    recv_chain: SecretBytes<32>,
    local_ratchet_sk: QryptonSecretKey,
    peer_ratchet_pk: QryptonPublicKey,
    epoch: u64,
    send_counter: u64,
    recv_counter: u64,
}

impl QryptonSession {
    /// Initiator step 1: start a hybrid session with `responder_pk`.
    ///
    /// # Errors
    /// * [`QryptonError::ContextTooLong`] if `context.len() > 255`.
    /// * Propagates CSPRNG / KEM errors.
    pub fn initiate(
        responder_pk: &QryptonPublicKey,
        context: &[u8],
        rng: &mut QryptonRng,
    ) -> Result<(PendingSession, HandshakeInit)> {
        if context.len() > 255 {
            return Err(QryptonError::ContextTooLong);
        }
        let (initiator_ephemeral_sk, initiator_ephemeral_pk) = kem::generate_keypair(rng)?;
        let (kem_ct_static, ss_static) =
            kem::encapsulate_for_suite(CipherSuite::HybridRatchet, responder_pk, rng)?;

        let init = HandshakeInit {
            kem_ct_static,
            initiator_ephemeral_pk,
        };
        let pending = PendingSession {
            responder_static_fp: responder_pk.fingerprint(),
            init: init.clone(),
            initiator_ephemeral_sk,
            ss_static,
            context: Zeroizing::new(context.to_vec()),
        };
        Ok((pending, init))
    }

    /// Responder step: complete the hybrid handshake using `responder_sk` (borrowed only;
    /// never stored inside the returned session) and emit a [`HandshakeResponse`].
    ///
    /// # Errors
    /// * [`QryptonError::ContextTooLong`] if `context.len() > 255`.
    /// * Propagates CSPRNG / KEM errors.
    pub fn respond(
        responder_sk: &QryptonSecretKey,
        init: &HandshakeInit,
        context: &[u8],
        rng: &mut QryptonRng,
    ) -> Result<(Self, HandshakeResponse)> {
        if context.len() > 255 {
            return Err(QryptonError::ContextTooLong);
        }
        let ss_static = kem::decapsulate_for_suite(
            CipherSuite::HybridRatchet,
            responder_sk,
            &init.kem_ct_static,
        )?;
        let (kem_ct_ephemeral, ss_ephemeral) = kem::encapsulate_for_suite(
            CipherSuite::HybridRatchet,
            &init.initiator_ephemeral_pk,
            rng,
        )?;
        let (local_ratchet_sk, responder_ratchet_pk) = kem::generate_keypair(rng)?;

        let response = HandshakeResponse {
            kem_ct_ephemeral,
            responder_ratchet_pk,
        };
        let (session_id, root_key, i2r_chain, r2i_chain) = derive_handshake_keys(
            &responder_sk.public_key().fingerprint(),
            init,
            &response,
            &ss_static,
            &ss_ephemeral,
            context,
        )?;

        let session = Self {
            session_id,
            root_key,
            send_chain: r2i_chain,
            recv_chain: i2r_chain,
            local_ratchet_sk,
            peer_ratchet_pk: init.initiator_ephemeral_pk.clone(),
            epoch: 0,
            send_counter: 0,
            recv_counter: 0,
        };
        Ok((session, response))
    }

    /// The 32-byte transcript-bound session identifier (identical on both peers).
    #[must_use]
    pub const fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }

    /// Current PQ KEM ratchet epoch number.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Encrypt one message using the per-message symmetric ratchet (advances and wipes
    /// the sending chain key immediately).
    ///
    /// Wire format: `EnvelopeHeader(HybridRatchet) || 0x00 || epoch(8) || counter(8) || aead_ct`.
    ///
    /// # Errors
    /// Propagates limit or AEAD errors.
    pub fn encrypt_message(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let counter = self.send_counter;
        let epoch = self.epoch;
        let (msg_key, msg_nonce, next_chain) =
            derive_message_step(&self.send_chain, &self.session_id, epoch, counter)?;

        let ct_len_est = plaintext
            .len()
            .checked_add(crate::types::MIN_CIPHERTEXT_LEN)
            .ok_or(QryptonError::LimitExceeded)?;
        let payload_len = RATCHET_META_LEN
            .checked_add(ct_len_est)
            .ok_or(QryptonError::LimitExceeded)?;
        let header = EnvelopeHeader::new(CipherSuite::HybridRatchet, payload_len)?;
        let hdr_bytes = header.encode();

        let bound_aad = kdf::sha3_256_lp(&[
            b"QRYPTON-RATCHET-AAD-v1",
            &self.session_id,
            &hdr_bytes,
            &[FLAG_SYMMETRIC],
            &epoch.to_be_bytes(),
            &counter.to_be_bytes(),
            aad,
        ]);

        let ct = aead::encrypt(&msg_key, msg_nonce, plaintext, &bound_aad)?;
        let ct_bytes = ct.to_bytes();

        // Advance and immediately zeroize old sending chain key (per-message PFS).
        self.send_chain.zeroize();
        self.send_chain = next_chain;
        self.send_counter = counter.checked_add(1).ok_or(QryptonError::LimitExceeded)?;

        let mut wire = Vec::with_capacity(ENVELOPE_HEADER_LEN.saturating_add(payload_len));
        wire.extend_from_slice(&hdr_bytes);
        wire.push(FLAG_SYMMETRIC);
        wire.extend_from_slice(&epoch.to_be_bytes());
        wire.extend_from_slice(&counter.to_be_bytes());
        wire.extend_from_slice(&ct_bytes);
        Ok(wire)
    }

    /// Perform a full **Hybrid PQ KEM Ratchet Step** (X25519 + ML-KEM-1024) and encrypt
    /// `plaintext` under the newly ratcheted epoch, wiping the previous root, chain, and
    /// ephemeral decapsulation keys.
    ///
    /// Wire format:
    /// `EnvelopeHeader(HybridRatchet) || 0x01 || new_epoch(8) || 0u64(8) || kem_ct(1600) || new_local_pk(1600) || aead_ct`.
    ///
    /// # Errors
    /// Propagates CSPRNG, KEM, limit, or AEAD errors.
    pub fn ratchet_send(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
        rng: &mut QryptonRng,
    ) -> Result<Vec<u8>> {
        let new_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(QryptonError::LimitExceeded)?;

        // 1. Encapsulate fresh hybrid secret to peer's current ratchet key.
        let (kem_ct, ss_ratchet) =
            kem::encapsulate_for_suite(CipherSuite::HybridRatchet, &self.peer_ratchet_pk, rng)?;

        // 2. Rotate our own local ephemeral hybrid keypair for the peer's next ratchet.
        let (new_local_sk, new_local_pk) = kem::generate_keypair(rng)?;

        // 3. Advance root key & both directional chains.
        let (next_root, new_send_chain, new_recv_chain) = derive_kem_ratchet_keys(
            &self.root_key,
            &ss_ratchet,
            &self.session_id,
            new_epoch,
            &new_local_pk,
        )?;

        // 4. Derive message 0 of the new sending chain.
        let (msg_key, msg_nonce, send_chain_after_0) =
            derive_message_step(&new_send_chain, &self.session_id, new_epoch, 0)?;

        let kem_ct_bytes = kem_ct.to_bytes();
        let new_pk_bytes = new_local_pk.to_bytes();
        let ct_len_est = plaintext
            .len()
            .checked_add(crate::types::MIN_CIPHERTEXT_LEN)
            .ok_or(QryptonError::LimitExceeded)?;
        let payload_len = RATCHET_META_LEN
            .checked_add(KEM_CIPHERTEXT_LEN)
            .and_then(|v| v.checked_add(PUBLIC_KEY_LEN))
            .and_then(|v| v.checked_add(ct_len_est))
            .ok_or(QryptonError::LimitExceeded)?;
        let header = EnvelopeHeader::new(CipherSuite::HybridRatchet, payload_len)?;
        let hdr_bytes = header.encode();

        let bound_aad = kdf::sha3_256_lp(&[
            b"QRYPTON-RATCHET-AAD-v1",
            &self.session_id,
            &hdr_bytes,
            &[FLAG_KEM_RATCHET],
            &new_epoch.to_be_bytes(),
            &0u64.to_be_bytes(),
            &kem_ct_bytes,
            &new_pk_bytes,
            aad,
        ]);

        let ct = aead::encrypt(&msg_key, msg_nonce, plaintext, &bound_aad)?;
        let ct_bytes = ct.to_bytes();

        // 5. Commit rotated state & zeroize all old keys.
        self.root_key.zeroize();
        self.root_key = next_root;
        self.send_chain.zeroize();
        self.send_chain = send_chain_after_0;
        self.recv_chain.zeroize();
        self.recv_chain = new_recv_chain;
        self.local_ratchet_sk = new_local_sk;
        self.epoch = new_epoch;
        self.send_counter = 1;
        self.recv_counter = 0;

        let mut wire = Vec::with_capacity(ENVELOPE_HEADER_LEN.saturating_add(payload_len));
        wire.extend_from_slice(&hdr_bytes);
        wire.push(FLAG_KEM_RATCHET);
        wire.extend_from_slice(&new_epoch.to_be_bytes());
        wire.extend_from_slice(&0u64.to_be_bytes());
        wire.extend_from_slice(&kem_ct_bytes);
        wire.extend_from_slice(&new_pk_bytes);
        wire.extend_from_slice(&ct_bytes);
        Ok(wire)
    }

    /// Authenticate and decrypt either a symmetric-ratchet or PQ KEM-ratchet frame.
    ///
    /// State updates are strictly **atomic**: if authentication fails for any reason,
    /// no keys, epochs, or counters are mutated.
    ///
    /// # Errors
    /// Propagates framing, suite, encoding, or [`QryptonError::AuthenticationFailed`] errors.
    pub fn decrypt_message(&mut self, wire: &[u8], aad: &[u8]) -> Result<QryptonPlaintext> {
        let (header, hdr_bytes, payload) = EnvelopeHeader::split_frame(wire)?;
        if header.suite != CipherSuite::HybridRatchet {
            return Err(QryptonError::UnsupportedSuite);
        }
        if payload.len() < RATCHET_META_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (meta, body) = payload.split_at(RATCHET_META_LEN);
        let flag = *meta.first().ok_or(QryptonError::InvalidLength)?;
        let epoch_arr: [u8; 8] = meta
            .get(1..9)
            .ok_or(QryptonError::InvalidLength)?
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let ctr_arr: [u8; 8] = meta
            .get(9..17)
            .ok_or(QryptonError::InvalidLength)?
            .try_into()
            .map_err(|_| QryptonError::InvalidLength)?;
        let wire_epoch = u64::from_be_bytes(epoch_arr);
        let wire_counter = u64::from_be_bytes(ctr_arr);

        match flag {
            FLAG_SYMMETRIC => {
                if wire_epoch != self.epoch || wire_counter != self.recv_counter {
                    return Err(QryptonError::AuthenticationFailed);
                }
                let ct = QryptonCiphertext::from_bytes(body)?;
                let (msg_key, expected_nonce, next_recv_chain) = derive_message_step(
                    &self.recv_chain,
                    &self.session_id,
                    wire_epoch,
                    wire_counter,
                )?;
                let bound_aad = kdf::sha3_256_lp(&[
                    b"QRYPTON-RATCHET-AAD-v1",
                    &self.session_id,
                    hdr_bytes,
                    &[FLAG_SYMMETRIC],
                    &wire_epoch.to_be_bytes(),
                    &wire_counter.to_be_bytes(),
                    aad,
                ]);

                let nonce_ok = subtle::ConstantTimeEq::ct_eq(
                    ct.nonce().as_slice(),
                    expected_nonce.as_bytes().as_slice(),
                );
                let dec_res = aead::decrypt(&msg_key, &ct, &bound_aad);
                let pt = match (bool::from(nonce_ok), dec_res) {
                    (true, Ok(pt)) => pt,
                    _ => return Err(QryptonError::AuthenticationFailed),
                };

                // Commit atomically only after full authentication.
                self.recv_chain.zeroize();
                self.recv_chain = next_recv_chain;
                self.recv_counter = wire_counter
                    .checked_add(1)
                    .ok_or(QryptonError::LimitExceeded)?;
                Ok(pt)
            }
            FLAG_KEM_RATCHET => {
                let expected_epoch = self
                    .epoch
                    .checked_add(1)
                    .ok_or(QryptonError::LimitExceeded)?;
                if wire_epoch != expected_epoch || wire_counter != 0 {
                    return Err(QryptonError::AuthenticationFailed);
                }
                let kem_and_pk_len = KEM_CIPHERTEXT_LEN + PUBLIC_KEY_LEN;
                if body.len() < kem_and_pk_len {
                    return Err(QryptonError::InvalidLength);
                }
                let (kem_ct_slice, rest) = body.split_at(KEM_CIPHERTEXT_LEN);
                let (new_pk_slice, aead_slice) = rest.split_at(PUBLIC_KEY_LEN);

                let kem_ct = QryptonKemCiphertext::from_bytes(kem_ct_slice)?;
                let new_peer_pk = QryptonPublicKey::from_bytes(new_pk_slice)?;
                let ct = QryptonCiphertext::from_bytes(aead_slice)?;

                let ss_ratchet = kem::decapsulate_for_suite(
                    CipherSuite::HybridRatchet,
                    &self.local_ratchet_sk,
                    &kem_ct,
                )?;
                let (next_root, new_recv_chain, new_send_chain) = derive_kem_ratchet_keys(
                    &self.root_key,
                    &ss_ratchet,
                    &self.session_id,
                    wire_epoch,
                    &new_peer_pk,
                )?;
                let (msg_key, expected_nonce, recv_chain_after_0) =
                    derive_message_step(&new_recv_chain, &self.session_id, wire_epoch, 0)?;

                let bound_aad = kdf::sha3_256_lp(&[
                    b"QRYPTON-RATCHET-AAD-v1",
                    &self.session_id,
                    hdr_bytes,
                    &[FLAG_KEM_RATCHET],
                    &wire_epoch.to_be_bytes(),
                    &0u64.to_be_bytes(),
                    kem_ct_slice,
                    new_pk_slice,
                    aad,
                ]);

                let nonce_ok = subtle::ConstantTimeEq::ct_eq(
                    ct.nonce().as_slice(),
                    expected_nonce.as_bytes().as_slice(),
                );
                let dec_res = aead::decrypt(&msg_key, &ct, &bound_aad);
                let pt = match (bool::from(nonce_ok), dec_res) {
                    (true, Ok(pt)) => pt,
                    _ => return Err(QryptonError::AuthenticationFailed),
                };

                // Commit rotated epoch atomically only after full authentication.
                self.root_key.zeroize();
                self.root_key = next_root;
                self.recv_chain.zeroize();
                self.recv_chain = recv_chain_after_0;
                self.send_chain.zeroize();
                self.send_chain = new_send_chain;
                self.peer_ratchet_pk = new_peer_pk;
                self.epoch = wire_epoch;
                self.recv_counter = 1;
                self.send_counter = 0;
                Ok(pt)
            }
            _ => Err(QryptonError::InvalidEncoding),
        }
    }
}

impl fmt::Debug for QryptonSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "QryptonSession(epoch={}, send_ctr={}, recv_ctr={}, [REDACTED])",
            self.epoch, self.send_counter, self.recv_counter
        )
    }
}

impl ZeroizeOnDrop for QryptonSession {}

/// Mutually authenticated handshake init message: `HandshakeInit (3200 B) || HybridSignature (4691 B)`.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatedHandshakeInit {
    init: HandshakeInit,
    signature: QryptonSignature,
}

impl AuthenticatedHandshakeInit {
    /// Serialize to exact canonical wire bytes (`7891` bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(AUTH_HANDSHAKE_INIT_LEN);
        out.extend_from_slice(&self.init.to_bytes());
        out.extend_from_slice(&self.signature.to_bytes());
        out
    }

    /// Strictly deserialize from exact-length canonical bytes.
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidLength`] or [`QryptonError::InvalidEncoding`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != AUTH_HANDSHAKE_INIT_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (init_slice, sig_slice) = bytes.split_at(HANDSHAKE_INIT_LEN);
        let init = HandshakeInit::from_bytes(init_slice)?;
        let signature = QryptonSignature::from_bytes(sig_slice)?;
        Ok(Self { init, signature })
    }
}

impl fmt::Debug for AuthenticatedHandshakeInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AuthenticatedHandshakeInit({AUTH_HANDSHAKE_INIT_LEN} bytes)"
        )
    }
}

/// Mutually authenticated handshake response message: `HandshakeResponse (3200 B) || HybridSignature (4691 B)`.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatedHandshakeResponse {
    response: HandshakeResponse,
    signature: QryptonSignature,
}

impl AuthenticatedHandshakeResponse {
    /// Serialize to exact canonical wire bytes (`7891` bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(AUTH_HANDSHAKE_RESPONSE_LEN);
        out.extend_from_slice(&self.response.to_bytes());
        out.extend_from_slice(&self.signature.to_bytes());
        out
    }

    /// Strictly deserialize from exact-length canonical bytes.
    ///
    /// # Errors
    /// Returns [`QryptonError::InvalidLength`] or [`QryptonError::InvalidEncoding`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != AUTH_HANDSHAKE_RESPONSE_LEN {
            return Err(QryptonError::InvalidLength);
        }
        let (resp_slice, sig_slice) = bytes.split_at(HANDSHAKE_RESPONSE_LEN);
        let response = HandshakeResponse::from_bytes(resp_slice)?;
        let signature = QryptonSignature::from_bytes(sig_slice)?;
        Ok(Self {
            response,
            signature,
        })
    }
}

impl fmt::Debug for AuthenticatedHandshakeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AuthenticatedHandshakeResponse({AUTH_HANDSHAKE_RESPONSE_LEN} bytes)"
        )
    }
}

/// Single-use Initiator state for a mutually authenticated hybrid handshake.
pub struct PendingAuthenticatedSession {
    pending: PendingSession,
    responder_vk: QryptonVerifyingKey,
    initiator_vk_fp: [u8; 32],
    init_bytes: Vec<u8>,
    raw_context: Zeroizing<Vec<u8>>,
}

impl PendingAuthenticatedSession {
    /// Verify the Responder's hybrid Ed25519 + ML-DSA-87 signature over the full handshake
    /// transcript *before* decapsulating, then establish [`QryptonSession`].
    ///
    /// # Errors
    /// Returns [`QryptonError::VerificationFailed`] on invalid signature or propagates KEM/KDF errors.
    pub fn finish(self, response: &AuthenticatedHandshakeResponse) -> Result<QryptonSession> {
        let resp_bytes = response.response.to_bytes();
        let transcript = kdf::sha3_512_lp(&[
            b"QRYPTON-RATCHET-AUTH-RESP-v1",
            &self.pending.responder_static_fp,
            &self.initiator_vk_fp,
            self.responder_vk.fingerprint(),
            &self.init_bytes,
            &resp_bytes,
            self.raw_context.as_slice(),
        ]);
        self.responder_vk
            .verify(&transcript, AUTH_HS_SIG_CTX, &response.signature)?;
        self.pending.finish(&response.response)
    }
}

impl fmt::Debug for PendingAuthenticatedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingAuthenticatedSession([REDACTED])")
    }
}

impl ZeroizeOnDrop for PendingAuthenticatedSession {}

impl QryptonSession {
    /// Initiator step 1 (mutually authenticated Zero-Trust handshake):
    /// establishes ephemeral KEM state, binds both peers' verifying-key identities into the
    /// session context, and signs `HandshakeInit` with `initiator_sig_sk`.
    ///
    /// # Errors
    /// * [`QryptonError::ContextTooLong`] if `context.len() > 255`.
    /// * Propagates CSPRNG, KEM, or signature errors.
    pub fn initiate_authenticated(
        initiator_sig_sk: &QryptonSigningKey,
        responder_vk: &QryptonVerifyingKey,
        responder_pk: &QryptonPublicKey,
        context: &[u8],
        rng: &mut QryptonRng,
    ) -> Result<(PendingAuthenticatedSession, AuthenticatedHandshakeInit)> {
        if context.len() > 255 {
            return Err(QryptonError::ContextTooLong);
        }
        let responder_static_fp = responder_pk.fingerprint();
        let initiator_vk_fp = *initiator_sig_sk.verifying_key().fingerprint();
        let responder_vk_fp = *responder_vk.fingerprint();

        let bound_ctx = kdf::sha3_256_lp(&[
            b"QRYPTON-RATCHET-MUTUAL-CTX-v1",
            &initiator_vk_fp,
            &responder_vk_fp,
            context,
        ]);
        let (pending, init) = Self::initiate(responder_pk, &bound_ctx, rng)?;
        let init_bytes = init.to_bytes();

        let transcript = kdf::sha3_512_lp(&[
            b"QRYPTON-RATCHET-AUTH-INIT-v1",
            &responder_static_fp,
            &initiator_vk_fp,
            &responder_vk_fp,
            &init_bytes,
            context,
        ]);
        let signature = initiator_sig_sk.sign(&transcript, AUTH_HS_SIG_CTX, rng)?;

        let auth_init = AuthenticatedHandshakeInit { init, signature };
        let auth_pending = PendingAuthenticatedSession {
            pending,
            responder_vk: responder_vk.clone(),
            initiator_vk_fp,
            init_bytes,
            raw_context: Zeroizing::new(context.to_vec()),
        };
        Ok((auth_pending, auth_init))
    }

    /// Responder step (mutually authenticated Zero-Trust handshake):
    /// verifies `initiator_vk`'s hybrid signature over `init` *before* touching `responder_sk`,
    /// completes the hybrid handshake, and signs the complete transcript with `responder_sig_sk`.
    ///
    /// # Errors
    /// * [`QryptonError::ContextTooLong`] if `context.len() > 255`.
    /// * [`QryptonError::VerificationFailed`] if Initiator's signature is invalid.
    /// * Propagates CSPRNG, KEM, or signing errors.
    pub fn respond_authenticated(
        responder_sig_sk: &QryptonSigningKey,
        responder_sk: &QryptonSecretKey,
        initiator_vk: &QryptonVerifyingKey,
        auth_init: &AuthenticatedHandshakeInit,
        context: &[u8],
        rng: &mut QryptonRng,
    ) -> Result<(Self, AuthenticatedHandshakeResponse)> {
        if context.len() > 255 {
            return Err(QryptonError::ContextTooLong);
        }
        let responder_static_fp = responder_sk.public_key().fingerprint();
        let initiator_vk_fp = *initiator_vk.fingerprint();
        let responder_vk_fp = *responder_sig_sk.verifying_key().fingerprint();
        let init_bytes = auth_init.init.to_bytes();

        // 1. Verify Initiator identity BEFORE touching static KEM secret key.
        let init_transcript = kdf::sha3_512_lp(&[
            b"QRYPTON-RATCHET-AUTH-INIT-v1",
            &responder_static_fp,
            &initiator_vk_fp,
            &responder_vk_fp,
            &init_bytes,
            context,
        ]);
        initiator_vk.verify(&init_transcript, AUTH_HS_SIG_CTX, &auth_init.signature)?;

        // 2. Establish session bound to both identities.
        let bound_ctx = kdf::sha3_256_lp(&[
            b"QRYPTON-RATCHET-MUTUAL-CTX-v1",
            &initiator_vk_fp,
            &responder_vk_fp,
            context,
        ]);
        let (session, response) = Self::respond(responder_sk, &auth_init.init, &bound_ctx, rng)?;
        let resp_bytes = response.to_bytes();

        let resp_transcript = kdf::sha3_512_lp(&[
            b"QRYPTON-RATCHET-AUTH-RESP-v1",
            &responder_static_fp,
            &initiator_vk_fp,
            &responder_vk_fp,
            &init_bytes,
            &resp_bytes,
            context,
        ]);
        let signature = responder_sig_sk.sign(&resp_transcript, AUTH_HS_SIG_CTX, rng)?;

        Ok((
            session,
            AuthenticatedHandshakeResponse {
                response,
                signature,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_handshake_symmetric_and_pq_kem_ratchet_roundtrip() -> Result<()> {
        let mut rng = QryptonRng::new()?;
        let (bob_sk, bob_pk) = kem::generate_keypair(&mut rng)?;
        let ctx = b"qrypton-pfs-session";

        // 1. Ephemeral-ephemeral + ephemeral-static handshake.
        let (pending_alice, init) = QryptonSession::initiate(&bob_pk, ctx, &mut rng)?;
        let init_rt = HandshakeInit::from_bytes(&init.to_bytes())?;
        let (mut bob, resp) = QryptonSession::respond(&bob_sk, &init_rt, ctx, &mut rng)?;
        let resp_rt = HandshakeResponse::from_bytes(&resp.to_bytes())?;
        let mut alice = pending_alice.finish(&resp_rt)?;
        assert_eq!(alice.session_id(), bob.session_id());

        // 2. Per-message symmetric ratcheting in both directions.
        let m1 = alice.encrypt_message(b"hello bob #0", b"aad-0")?;
        let m2 = alice.encrypt_message(b"hello bob #1", b"aad-1")?;
        let r1 = bob.encrypt_message(b"hello alice #0", b"aad-r")?;

        assert_eq!(
            bob.decrypt_message(&m1, b"aad-0")?.as_slice(),
            b"hello bob #0"
        );
        // Replay of m1 must fail without corrupting session state!
        assert_eq!(
            bob.decrypt_message(&m1, b"aad-0").err(),
            Some(QryptonError::AuthenticationFailed)
        );
        assert_eq!(
            bob.decrypt_message(&m2, b"aad-1")?.as_slice(),
            b"hello bob #1"
        );
        assert_eq!(
            alice.decrypt_message(&r1, b"aad-r")?.as_slice(),
            b"hello alice #0"
        );

        // 3. PQ KEM ratchet step from Alice -> Bob (epoch 1).
        let rat1 = alice.ratchet_send(b"post-compromise msg", b"e1", &mut rng)?;
        // Tampered ratchet packet must fail AND leave Bob's state intact.
        let mut bad_rat = rat1.clone();
        if let Some(b) = bad_rat.last_mut() {
            *b ^= 0x01;
        }
        assert_eq!(
            bob.decrypt_message(&bad_rat, b"e1").err(),
            Some(QryptonError::AuthenticationFailed)
        );
        // Valid ratchet packet still succeeds!
        assert_eq!(
            bob.decrypt_message(&rat1, b"e1")?.as_slice(),
            b"post-compromise msg"
        );
        assert_eq!(alice.epoch(), 1);
        assert_eq!(bob.epoch(), 1);

        // 4. Reverse PQ KEM ratchet step from Bob -> Alice (epoch 2).
        let rat2 = bob.ratchet_send(b"bob rotated back", b"e2", &mut rng)?;
        assert_eq!(
            alice.decrypt_message(&rat2, b"e2")?.as_slice(),
            b"bob rotated back"
        );
        assert_eq!(alice.epoch(), 2);
        assert_eq!(bob.epoch(), 2);
        Ok(())
    }
}
