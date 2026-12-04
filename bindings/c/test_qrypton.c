#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "qrypton.h"

int main(void) {
    assert(strcmp(qrypton_version(), "0.1.0") == 0);
    assert(qrypton_harden_process() == QRYPTON_OK);

    /* NULL pointer safety */
    assert(qrypton_rng_new(NULL) == QRYPTON_ERR_NULL_POINTER);

    QryptonRngHandle *rng = NULL;
    assert(qrypton_rng_new(&rng) == QRYPTON_OK);
    assert(rng != NULL);

    /* 1. Hybrid KEM (X25519 + ML-KEM-1024) + IND-CCA2 Implicit Rejection */
    QryptonKemSecretKeyHandle *kem_sk = NULL;
    uint8_t kem_pk[QRYPTON_KEM_PUBLIC_KEY_LEN];
    assert(qrypton_kem_keypair_generate(rng, &kem_sk, kem_pk) == QRYPTON_OK);

    uint8_t kem_ct[QRYPTON_KEM_CIPHERTEXT_LEN];
    uint8_t ss_send[QRYPTON_SHARED_SECRET_LEN];
    uint8_t ss_recv[QRYPTON_SHARED_SECRET_LEN];
    assert(qrypton_kem_encapsulate(kem_pk, rng, kem_ct, ss_send) == QRYPTON_OK);
    assert(qrypton_kem_decapsulate(kem_sk, kem_ct, ss_recv) == QRYPTON_OK);
    assert(memcmp(ss_send, ss_recv, QRYPTON_SHARED_SECRET_LEN) == 0);

    /* Bit-flip inside ML-KEM ciphertext -> deterministic implicit rejection (returns OK, key differs) */
    kem_ct[50] ^= 0x01;
    uint8_t ss_bad1[QRYPTON_SHARED_SECRET_LEN];
    uint8_t ss_bad2[QRYPTON_SHARED_SECRET_LEN];
    assert(qrypton_kem_decapsulate(kem_sk, kem_ct, ss_bad1) == QRYPTON_OK);
    assert(qrypton_kem_decapsulate(kem_sk, kem_ct, ss_bad2) == QRYPTON_OK);
    assert(memcmp(ss_send, ss_bad1, QRYPTON_SHARED_SECRET_LEN) != 0);
    assert(memcmp(ss_bad1, ss_bad2, QRYPTON_SHARED_SECRET_LEN) == 0);

    qrypton_secure_zero(ss_send, sizeof(ss_send));
    qrypton_secure_zero(ss_recv, sizeof(ss_recv));
    qrypton_secure_zero(ss_bad1, sizeof(ss_bad1));
    qrypton_secure_zero(ss_bad2, sizeof(ss_bad2));

    /* 2. Hybrid Signatures (Ed25519 + ML-DSA-87) */
    QryptonSigningKeyHandle *sig_sk = NULL;
    uint8_t sig_vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    assert(qrypton_sig_keypair_generate(rng, &sig_sk, sig_vk) == QRYPTON_OK);

    const uint8_t msg[] = "C11 zero-trust post-quantum message";
    const uint8_t ctx[] = "c11-binding";
    uint8_t sig[QRYPTON_SIG_SIGNATURE_LEN];
    assert(qrypton_sig_sign(sig_sk, msg, sizeof(msg) - 1, ctx, sizeof(ctx) - 1, rng, sig) == QRYPTON_OK);
    assert(qrypton_sig_verify(sig_vk, msg, sizeof(msg) - 1, ctx, sizeof(ctx) - 1, sig) == QRYPTON_OK);

    /* Flip 1 bit in Ed25519 half and ML-DSA half -> both return VERIFICATION_FAILED */
    sig[4] ^= 0x01;
    assert(qrypton_sig_verify(sig_vk, msg, sizeof(msg) - 1, ctx, sizeof(ctx) - 1, sig) == QRYPTON_ERR_VERIFICATION_FAILED);
    sig[4] ^= 0x01;
    sig[200] ^= 0x01;
    assert(qrypton_sig_verify(sig_vk, msg, sizeof(msg) - 1, ctx, sizeof(ctx) - 1, sig) == QRYPTON_ERR_VERIFICATION_FAILED);

    /* 3. Signcrypted Hybrid Envelope (Suite 0x0002) */
    const uint8_t aad[] = "c-envelope-aad";
    QryptonBuffer env = {0};
    assert(qrypton_seal_authenticated(sig_sk, kem_pk, msg, sizeof(msg) - 1, aad, sizeof(aad) - 1, rng, &env) == QRYPTON_OK);
    assert(env.len > 1600 && memcmp(env.data, "QRYP", 4) == 0);

    QryptonBuffer pt = {0};
    assert(qrypton_open_authenticated(sig_vk, kem_sk, env.data, env.len, aad, sizeof(aad) - 1, &pt) == QRYPTON_OK);
    assert(pt.is_secret == 1);
    assert(pt.len == sizeof(msg) - 1 && memcmp(pt.data, msg, pt.len) == 0);
    qrypton_buffer_free(&pt);
    assert(pt.data == NULL && pt.len == 0);

    /* Tampered envelope fails cleanly */
    env.data[20] ^= 0x80;
    assert(qrypton_open_authenticated(sig_vk, kem_sk, env.data, env.len, aad, sizeof(aad) - 1, &pt) == QRYPTON_ERR_VERIFICATION_FAILED);
    qrypton_buffer_free(&env);

    /* 3b. Authenticated Streaming Envelope (Suite 0x0005) */
    QryptonBuffer st = {0}, st_pt = {0};
    assert(qrypton_seal_stream_authenticated(sig_sk, kem_pk, msg, sizeof(msg) - 1, aad, sizeof(aad) - 1, 1024, rng, &st) == QRYPTON_OK);
    assert(qrypton_open_stream_authenticated(sig_vk, kem_sk, st.data, st.len, aad, sizeof(aad) - 1, &st_pt) == QRYPTON_OK);
    assert(st_pt.len == sizeof(msg) - 1 && memcmp(st_pt.data, msg, st_pt.len) == 0);
    qrypton_buffer_free(&st_pt);
    qrypton_buffer_free(&st);

    /* 4. PQ Double Ratchet Session */
    QryptonPendingSessionHandle *pending = NULL;
    uint8_t hs_init[QRYPTON_HANDSHAKE_INIT_LEN];
    assert(qrypton_session_initiate(kem_pk, ctx, sizeof(ctx) - 1, rng, &pending, hs_init) == QRYPTON_OK);

    QryptonSessionHandle *bob = NULL;
    uint8_t hs_resp[QRYPTON_HANDSHAKE_RESPONSE_LEN];
    assert(qrypton_session_respond(kem_sk, hs_init, ctx, sizeof(ctx) - 1, rng, &bob, hs_resp) == QRYPTON_OK);

    QryptonSessionHandle *alice = NULL;
    assert(qrypton_session_pending_finish(&pending, hs_resp, &alice) == QRYPTON_OK);
    assert(pending == NULL); /* single-use enforced */

    QryptonBuffer w1 = {0}, p1 = {0};
    assert(qrypton_session_ratchet_send(alice, msg, sizeof(msg) - 1, aad, sizeof(aad) - 1, rng, &w1) == QRYPTON_OK);
    assert(qrypton_session_decrypt(bob, w1.data, w1.len, aad, sizeof(aad) - 1, &p1) == QRYPTON_OK);
    assert(p1.len == sizeof(msg) - 1 && memcmp(p1.data, msg, p1.len) == 0);

    uint64_t epoch = 0;
    assert(qrypton_session_epoch(bob, &epoch) == QRYPTON_OK && epoch == 1);

    qrypton_buffer_free(&w1);
    qrypton_buffer_free(&p1);
    qrypton_session_free(alice);
    qrypton_session_free(bob);
    qrypton_sig_secret_free(sig_sk);
    qrypton_kem_secret_free(kem_sk);
    qrypton_rng_free(rng);

    printf("[C11] All Qrypton C ABI checks passed!\n");
    return 0;
}
