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

    /* 2. Hybrid Signatures (Ed25519 + ML-DSA-87) + Fingerprints */
    QryptonSigningKeyHandle *sig_sk = NULL;
    uint8_t sig_vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    assert(qrypton_sig_keypair_generate(rng, &sig_sk, sig_vk) == QRYPTON_OK);

    uint8_t kem_fp[QRYPTON_FINGERPRINT_LEN];
    uint8_t sig_fp[QRYPTON_FINGERPRINT_LEN];
    assert(qrypton_kem_public_key_fingerprint(kem_pk, kem_fp) == QRYPTON_OK);
    assert(qrypton_sig_verifying_key_fingerprint(sig_vk, sig_fp) == QRYPTON_OK);
    assert(memcmp(kem_fp, sig_fp, QRYPTON_FINGERPRINT_LEN) != 0);

    /* 2b. Zeroizing RFC 5869 HKDF-SHA3-512 */
    const uint8_t hkdf_salt[] = "c11-salt";
    const uint8_t hkdf_ikm[] = "c11-ikm-secret";
    const uint8_t hkdf_info1[] = "c11-info-a";
    const uint8_t hkdf_info2[] = "c11-info-b";
    uint8_t okm1[32], okm1_again[32], okm2[32];
    assert(qrypton_hkdf_sha3_512(hkdf_salt, sizeof(hkdf_salt) - 1, hkdf_ikm, sizeof(hkdf_ikm) - 1,
                                 hkdf_info1, sizeof(hkdf_info1) - 1, okm1, sizeof(okm1)) == QRYPTON_OK);
    assert(qrypton_hkdf_sha3_512(hkdf_salt, sizeof(hkdf_salt) - 1, hkdf_ikm, sizeof(hkdf_ikm) - 1,
                                 hkdf_info1, sizeof(hkdf_info1) - 1, okm1_again, sizeof(okm1_again)) == QRYPTON_OK);
    assert(qrypton_hkdf_sha3_512(hkdf_salt, sizeof(hkdf_salt) - 1, hkdf_ikm, sizeof(hkdf_ikm) - 1,
                                 hkdf_info2, sizeof(hkdf_info2) - 1, okm2, sizeof(okm2)) == QRYPTON_OK);
    assert(memcmp(okm1, okm1_again, sizeof(okm1)) == 0);
    assert(memcmp(okm1, okm2, sizeof(okm1)) != 0);
    qrypton_secure_zero(okm1, sizeof(okm1));
    qrypton_secure_zero(okm1_again, sizeof(okm1_again));
    qrypton_secure_zero(okm2, sizeof(okm2));

    /* 2c. FIPS 205 SLH-DSA-SHAKE-256f & 256s Root of Trust */
    QryptonSlhDsa256fKeyHandle *slh_f = NULL;
    uint8_t slh_f_vk[QRYPTON_SLH_DSA_256F_VK_LEN];
    uint8_t slh_f_sk_raw[QRYPTON_SLH_DSA_256F_SK_LEN];
    uint8_t slh_f_fp[QRYPTON_FINGERPRINT_LEN];
    assert(qrypton_slh_dsa_256f_keypair_generate(rng, &slh_f, slh_f_vk) == QRYPTON_OK);
    assert(qrypton_slh_dsa_256f_secret_export_bytes(slh_f, slh_f_sk_raw) == QRYPTON_OK);
    assert(qrypton_slh_dsa_256f_verifying_key_fingerprint(slh_f_vk, slh_f_fp) == QRYPTON_OK);
    QryptonSlhDsa256fKeyHandle *slh_f_rt = NULL;
    uint8_t slh_f_vk_rt[QRYPTON_SLH_DSA_256F_VK_LEN];
    assert(qrypton_slh_dsa_256f_secret_from_bytes(slh_f_sk_raw, &slh_f_rt, slh_f_vk_rt) == QRYPTON_OK);
    assert(memcmp(slh_f_vk, slh_f_vk_rt, QRYPTON_SLH_DSA_256F_VK_LEN) == 0);
    qrypton_secure_zero(slh_f_sk_raw, sizeof(slh_f_sk_raw));

    const uint8_t root_msg[] = "C11 root CA certificate";
    const uint8_t root_ctx[] = "root-ca";
    QryptonBuffer slh_f_sig = {0};
    assert(qrypton_slh_dsa_256f_sign(slh_f_rt, root_msg, sizeof(root_msg) - 1, root_ctx, sizeof(root_ctx) - 1, rng, &slh_f_sig) == QRYPTON_OK);
    assert(slh_f_sig.len == QRYPTON_SLH_DSA_256F_SIG_LEN);
    assert(qrypton_slh_dsa_256f_verify(slh_f_vk, root_msg, sizeof(root_msg) - 1, root_ctx, sizeof(root_ctx) - 1, slh_f_sig.data, slh_f_sig.len) == QRYPTON_OK);
    slh_f_sig.data[10] ^= 0x01;
    assert(qrypton_slh_dsa_256f_verify(slh_f_vk, root_msg, sizeof(root_msg) - 1, root_ctx, sizeof(root_ctx) - 1, slh_f_sig.data, slh_f_sig.len) == QRYPTON_ERR_VERIFICATION_FAILED);
    qrypton_buffer_free(&slh_f_sig);
    qrypton_slh_dsa_256f_secret_free(slh_f);
    qrypton_slh_dsa_256f_secret_free(slh_f_rt);

    QryptonSlhDsa256sKeyHandle *slh_s = NULL;
    uint8_t slh_s_vk[QRYPTON_SLH_DSA_256S_VK_LEN];
    uint8_t slh_s_sk_raw[QRYPTON_SLH_DSA_256S_SK_LEN];
    uint8_t slh_s_fp[QRYPTON_FINGERPRINT_LEN];
    assert(qrypton_slh_dsa_256s_keypair_generate(rng, &slh_s, slh_s_vk) == QRYPTON_OK);
    assert(qrypton_slh_dsa_256s_secret_export_bytes(slh_s, slh_s_sk_raw) == QRYPTON_OK);
    assert(qrypton_slh_dsa_256s_verifying_key_fingerprint(slh_s_vk, slh_s_fp) == QRYPTON_OK);
    QryptonSlhDsa256sKeyHandle *slh_s_rt = NULL;
    uint8_t slh_s_vk_rt[QRYPTON_SLH_DSA_256S_VK_LEN];
    assert(qrypton_slh_dsa_256s_secret_from_bytes(slh_s_sk_raw, &slh_s_rt, slh_s_vk_rt) == QRYPTON_OK);
    assert(memcmp(slh_s_vk, slh_s_vk_rt, QRYPTON_SLH_DSA_256S_VK_LEN) == 0);
    qrypton_secure_zero(slh_s_sk_raw, sizeof(slh_s_sk_raw));

    QryptonBuffer slh_s_sig = {0};
    assert(qrypton_slh_dsa_256s_sign(slh_s_rt, root_msg, sizeof(root_msg) - 1, root_ctx, sizeof(root_ctx) - 1, rng, &slh_s_sig) == QRYPTON_OK);
    assert(slh_s_sig.len == QRYPTON_SLH_DSA_256S_SIG_LEN);
    assert(qrypton_slh_dsa_256s_verify(slh_s_vk, root_msg, sizeof(root_msg) - 1, root_ctx, sizeof(root_ctx) - 1, slh_s_sig.data, slh_s_sig.len) == QRYPTON_OK);
    slh_s_sig.data[10] ^= 0x01;
    assert(qrypton_slh_dsa_256s_verify(slh_s_vk, root_msg, sizeof(root_msg) - 1, root_ctx, sizeof(root_ctx) - 1, slh_s_sig.data, slh_s_sig.len) == QRYPTON_ERR_VERIFICATION_FAILED);
    qrypton_buffer_free(&slh_s_sig);
    qrypton_slh_dsa_256s_secret_free(slh_s);
    qrypton_slh_dsa_256s_secret_free(slh_s_rt);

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

    /* 3b. Anonymous & Authenticated Streaming Envelopes (Suites 0x0003 & 0x0005) */
    QryptonBuffer anon_st = {0}, anon_st_pt = {0};
    assert(qrypton_seal_stream(kem_pk, msg, sizeof(msg) - 1, aad, sizeof(aad) - 1, 1024, rng, &anon_st) == QRYPTON_OK);
    assert(qrypton_open_stream(kem_sk, anon_st.data, anon_st.len, aad, sizeof(aad) - 1, &anon_st_pt) == QRYPTON_OK);
    assert(anon_st_pt.len == sizeof(msg) - 1 && memcmp(anon_st_pt.data, msg, anon_st_pt.len) == 0);
    qrypton_buffer_free(&anon_st_pt);
    qrypton_buffer_free(&anon_st);

    QryptonBuffer st = {0}, st_pt = {0};
    assert(qrypton_seal_stream_authenticated(sig_sk, kem_pk, msg, sizeof(msg) - 1, aad, sizeof(aad) - 1, 1024, rng, &st) == QRYPTON_OK);
    assert(qrypton_open_stream_authenticated(sig_vk, kem_sk, st.data, st.len, aad, sizeof(aad) - 1, &st_pt) == QRYPTON_OK);
    assert(st_pt.len == sizeof(msg) - 1 && memcmp(st_pt.data, msg, st_pt.len) == 0);
    qrypton_buffer_free(&st_pt);
    qrypton_buffer_free(&st);

    /* 3c. Constant-RAM File Streaming (AEAD, Suite 0x0003, Suite 0x0005) */
    const char *p_in = "/tmp/qrypton_c11_in.bin";
    const char *p_enc = "/tmp/qrypton_c11_enc.qrypton";
    const char *p_dec = "/tmp/qrypton_c11_dec.bin";
    FILE *fp = fopen(p_in, "wb");
    assert(fp != NULL);
    assert(fwrite(msg, 1, sizeof(msg) - 1, fp) == sizeof(msg) - 1);
    fclose(fp);

    uint64_t n_enc = 0, n_dec = 0;
    assert(qrypton_seal_file(kem_pk, p_in, p_in, aad, sizeof(aad) - 1, 1024, rng, &n_enc) == QRYPTON_ERR_INVALID_STATE);
    assert(qrypton_seal_file(kem_pk, p_in, p_enc, aad, sizeof(aad) - 1, 1024, rng, &n_enc) == QRYPTON_OK);
    assert(n_enc == sizeof(msg) - 1);
    assert(qrypton_open_file(kem_sk, p_enc, p_dec, aad, sizeof(aad) - 1, &n_dec) == QRYPTON_OK);
    assert(n_dec == sizeof(msg) - 1);

    assert(qrypton_seal_file_authenticated(sig_sk, kem_pk, p_in, p_enc, aad, sizeof(aad) - 1, 1024, rng, &n_enc) == QRYPTON_OK);
    assert(qrypton_open_file_authenticated(sig_vk, kem_sk, p_enc, p_dec, aad, sizeof(aad) - 1, &n_dec) == QRYPTON_OK);
    assert(n_dec == sizeof(msg) - 1);
    /* Wrong AAD must fail while preserving pre-existing `p_dec` untouched and never creating a new output file */
    assert(qrypton_open_file_authenticated(sig_vk, kem_sk, p_enc, p_dec, ctx, sizeof(ctx) - 1, &n_dec) == QRYPTON_ERR_VERIFICATION_FAILED);
    assert(n_dec == 0);
    FILE *check_pre = fopen(p_dec, "rb");
    assert(check_pre != NULL);
    fclose(check_pre);

    const char *p_dec_new = "/tmp/qrypton_c11_dec_should_not_exist.bin";
    remove(p_dec_new);
    assert(qrypton_open_file_authenticated(sig_vk, kem_sk, p_enc, p_dec_new, ctx, sizeof(ctx) - 1, &n_dec) == QRYPTON_ERR_VERIFICATION_FAILED);
    assert(fopen(p_dec_new, "rb") == NULL);

    /* Uninitialized / poisoned out-buffer is deterministically reset to empty on error */
    QryptonBuffer uninit_buf;
    uninit_buf.data = (uint8_t *)(uintptr_t)0xDEADBEEF;
    uninit_buf.len = 9999;
    uninit_buf.cap = 9999;
    uninit_buf.is_secret = 1;
    assert(qrypton_open(kem_sk, msg, sizeof(msg) - 1, aad, sizeof(aad) - 1, &uninit_buf) != QRYPTON_OK);
    assert(uninit_buf.data == NULL && uninit_buf.len == 0 && uninit_buf.cap == 0 && uninit_buf.is_secret == 0);
    qrypton_buffer_free(&uninit_buf);

    QryptonAeadKeyHandle *f_key = NULL;
    assert(qrypton_aead_key_generate(rng, &f_key) == QRYPTON_OK);
    assert(qrypton_aead_encrypt_file(f_key, p_in, p_enc, aad, sizeof(aad) - 1, 1024, rng, &n_enc) == QRYPTON_OK);
    assert(qrypton_aead_decrypt_file(f_key, p_enc, p_dec, aad, sizeof(aad) - 1, &n_dec) == QRYPTON_OK);
    assert(n_dec == sizeof(msg) - 1);
    qrypton_aead_key_free(f_key);
    remove(p_in);
    remove(p_enc);
    remove(p_dec);

    /* 4. PQ Double Ratchet Session (Ephemeral & Mutually Authenticated) */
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

    /* 4b. Mutually Authenticated PQ Double Ratchet Handshake */
    QryptonSigningKeyHandle *bob_sig = NULL;
    uint8_t bob_vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    assert(qrypton_sig_keypair_generate(rng, &bob_sig, bob_vk) == QRYPTON_OK);

    QryptonPendingAuthSessionHandle *auth_pending = NULL;
    uint8_t auth_init[QRYPTON_AUTH_HANDSHAKE_INIT_LEN];
    assert(qrypton_session_initiate_authenticated(sig_sk, bob_vk, kem_pk, ctx, sizeof(ctx) - 1, rng, &auth_pending, auth_init) == QRYPTON_OK);

    QryptonSessionHandle *auth_bob = NULL;
    uint8_t auth_resp[QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN];
    assert(qrypton_session_respond_authenticated(bob_sig, kem_sk, sig_vk, auth_init, ctx, sizeof(ctx) - 1, rng, &auth_bob, auth_resp) == QRYPTON_OK);

    QryptonSessionHandle *auth_alice = NULL;
    assert(qrypton_session_pending_auth_finish(&auth_pending, auth_resp, &auth_alice) == QRYPTON_OK);
    assert(auth_pending == NULL);

    uint8_t sid_a[QRYPTON_SESSION_ID_LEN], sid_b[QRYPTON_SESSION_ID_LEN];
    assert(qrypton_session_id(auth_alice, sid_a) == QRYPTON_OK);
    assert(qrypton_session_id(auth_bob, sid_b) == QRYPTON_OK);
    assert(memcmp(sid_a, sid_b, QRYPTON_SESSION_ID_LEN) == 0);

    QryptonBuffer aw = {0}, ap = {0};
    assert(qrypton_session_encrypt(auth_alice, msg, sizeof(msg) - 1, aad, sizeof(aad) - 1, &aw) == QRYPTON_OK);
    assert(qrypton_session_decrypt(auth_bob, aw.data, aw.len, aad, sizeof(aad) - 1, &ap) == QRYPTON_OK);
    assert(ap.len == sizeof(msg) - 1 && memcmp(ap.data, msg, ap.len) == 0);
    qrypton_buffer_free(&aw);
    qrypton_buffer_free(&ap);
    qrypton_session_free(auth_alice);
    qrypton_session_free(auth_bob);
    qrypton_sig_secret_free(bob_sig);
    qrypton_sig_secret_free(sig_sk);
    qrypton_kem_secret_free(kem_sk);
    qrypton_rng_free(rng);

    printf("[C11] All Qrypton C ABI checks passed!\n");
    return 0;
}
