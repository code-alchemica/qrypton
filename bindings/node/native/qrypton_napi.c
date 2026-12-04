#include <node_api.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "qrypton.h"

/* Wrapper struct for opaque handles allowing explicit .close() + GC finalizer. */
typedef struct {
    void *ptr;
    void (*free_fn)(void *);
} QryptonWrap;

static void finalize_wrap(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    QryptonWrap *w = (QryptonWrap *)data;
    if (w != NULL) {
        if (w->ptr != NULL && w->free_fn != NULL) {
            w->free_fn(w->ptr);
            w->ptr = NULL;
        }
        free(w);
    }
}

static void throw_status(napi_env env, QryptonStatus st) {
    napi_value msg, err, code_val;
    napi_create_string_utf8(env, qrypton_status_message(st), NAPI_AUTO_LENGTH, &msg);
    napi_create_error(env, NULL, msg, &err);
    napi_create_int32(env, st, &code_val);
    napi_set_named_property(env, err, "code", code_val);
    napi_throw(env, err);
}

static int read_args(napi_env env, napi_callback_info info, size_t expected, napi_value *args) {
    size_t argc = expected;
    if (napi_get_cb_info(env, info, &argc, args, NULL, NULL) != napi_ok || argc < expected) {
        napi_throw_type_error(env, NULL, "insufficient arguments");
        return 0;
    }
    return 1;
}

static int get_bytes(napi_env env, napi_value val, const uint8_t **out_ptr, size_t *out_len) {
    bool is_buf = false;
    bool is_ta = false;
    napi_is_buffer(env, val, &is_buf);
    if (is_buf) {
        void *data = NULL;
        if (napi_get_buffer_info(env, val, &data, out_len) != napi_ok) {
            return 0;
        }
        *out_ptr = (const uint8_t *)data;
        return 1;
    }
    napi_is_typedarray(env, val, &is_ta);
    if (is_ta) {
        napi_typedarray_type t;
        size_t len = 0;
        void *data = NULL;
        if (napi_get_typedarray_info(env, val, &t, &len, &data, NULL, NULL) != napi_ok ||
            t != napi_uint8_array) {
            napi_throw_type_error(env, NULL, "expected Buffer or Uint8Array");
            return 0;
        }
        *out_ptr = (const uint8_t *)data;
        *out_len = len;
        return 1;
    }
    napi_throw_type_error(env, NULL, "expected Buffer or Uint8Array");
    return 0;
}

static napi_value make_external(napi_env env, void *ptr, void (*free_fn)(void *)) {
    QryptonWrap *w = (QryptonWrap *)malloc(sizeof(QryptonWrap));
    if (w == NULL) {
        free_fn(ptr);
        throw_status(env, QRYPTON_ERR_INTERNAL);
        return NULL;
    }
    w->ptr = ptr;
    w->free_fn = free_fn;
    napi_value ext = NULL;
    if (napi_create_external(env, w, finalize_wrap, NULL, &ext) != napi_ok) {
        finalize_wrap(env, w, NULL);
        return NULL;
    }
    return ext;
}

static void *unwrap_ptr(napi_env env, napi_value val) {
    QryptonWrap *w = NULL;
    if (napi_get_value_external(env, val, (void **)&w) != napi_ok || w == NULL || w->ptr == NULL) {
        throw_status(env, QRYPTON_ERR_INVALID_STATE);
        return NULL;
    }
    return w->ptr;
}

static napi_value take_qbuf(napi_env env, QryptonBuffer *qbuf) {
    napi_value out = NULL;
    void *dst = NULL;
    napi_status ns = napi_create_buffer_copy(
        env, qbuf->len, qbuf->len > 0 ? (const void *)qbuf->data : "", &dst, &out);
    qrypton_buffer_free(qbuf);
    return ns == napi_ok ? out : NULL;
}

static void rng_free_void(void *p) { qrypton_rng_free((QryptonRngHandle *)p); }
static void kem_free_void(void *p) { qrypton_kem_secret_free((QryptonKemSecretKeyHandle *)p); }
static void sig_free_void(void *p) { qrypton_sig_secret_free((QryptonSigningKeyHandle *)p); }
static void aead_free_void(void *p) { qrypton_aead_key_free((QryptonAeadKeyHandle *)p); }
static void pending_free_void(void *p) { qrypton_session_pending_free((QryptonPendingSessionHandle *)p); }
static void session_free_void(void *p) { qrypton_session_free((QryptonSessionHandle *)p); }

static napi_value js_version(napi_env env, napi_callback_info info) {
    (void)info;
    napi_value out;
    napi_create_string_utf8(env, qrypton_version(), NAPI_AUTO_LENGTH, &out);
    return out;
}

static napi_value js_harden_process(napi_env env, napi_callback_info info) {
    (void)info;
    QryptonStatus st = qrypton_harden_process();
    if (st != QRYPTON_OK) {
        throw_status(env, st);
    }
    return NULL;
}

static napi_value js_close_handle(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    QryptonWrap *w = NULL;
    if (napi_get_value_external(env, args[0], (void **)&w) == napi_ok && w != NULL) {
        if (w->ptr != NULL && w->free_fn != NULL) {
            w->free_fn(w->ptr);
            w->ptr = NULL;
        }
    }
    return NULL;
}

static napi_value js_secure_zero(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    const uint8_t *p = NULL;
    size_t n = 0;
    if (get_bytes(env, args[0], &p, &n)) {
        qrypton_secure_zero((uint8_t *)p, n);
    }
    return NULL;
}

static napi_value js_rng_new(napi_env env, napi_callback_info info) {
    (void)info;
    QryptonRngHandle *h = NULL;
    QryptonStatus st = qrypton_rng_new(&h);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return make_external(env, h, rng_free_void);
}

static napi_value js_kem_generate(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[0]);
    if (!rng) return NULL;

    QryptonKemSecretKeyHandle *sk = NULL;
    uint8_t pk[QRYPTON_KEM_PUBLIC_KEY_LEN];
    QryptonStatus st = qrypton_kem_keypair_generate(rng, &sk, pk);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value sk_ext = make_external(env, sk, kem_free_void);
    if (!sk_ext) return NULL;
    napi_value obj = NULL, pk_buf = NULL;
    napi_create_object(env, &obj);
    napi_create_buffer_copy(env, QRYPTON_KEM_PUBLIC_KEY_LEN, pk, NULL, &pk_buf);
    napi_set_named_property(env, obj, "handle", sk_ext);
    napi_set_named_property(env, obj, "publicKey", pk_buf);
    return obj;
}

static napi_value js_kem_from_seed(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    const uint8_t *seed = NULL;
    size_t seed_len = 0;
    if (!get_bytes(env, args[0], &seed, &seed_len)) return NULL;
    if (seed_len != QRYPTON_KEM_SECRET_SEED_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonKemSecretKeyHandle *sk = NULL;
    uint8_t pk[QRYPTON_KEM_PUBLIC_KEY_LEN];
    QryptonStatus st = qrypton_kem_secret_from_seed(seed, &sk, pk);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value sk_ext = make_external(env, sk, kem_free_void);
    if (!sk_ext) return NULL;
    napi_value obj = NULL, pk_buf = NULL;
    napi_create_object(env, &obj);
    napi_create_buffer_copy(env, QRYPTON_KEM_PUBLIC_KEY_LEN, pk, NULL, &pk_buf);
    napi_set_named_property(env, obj, "handle", sk_ext);
    napi_set_named_property(env, obj, "publicKey", pk_buf);
    return obj;
}

static napi_value js_kem_export_seed(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    QryptonKemSecretKeyHandle *sk = (QryptonKemSecretKeyHandle *)unwrap_ptr(env, args[0]);
    if (!sk) return NULL;

    uint8_t seed[QRYPTON_KEM_SECRET_SEED_LEN];
    QryptonStatus st = qrypton_kem_secret_export_seed(sk, seed);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(seed, sizeof(seed));
        throw_status(env, st);
        return NULL;
    }
    napi_value out = NULL;
    napi_create_buffer_copy(env, QRYPTON_KEM_SECRET_SEED_LEN, seed, NULL, &out);
    qrypton_secure_zero(seed, sizeof(seed));
    return out;
}

static napi_value js_kem_fingerprint(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    const uint8_t *pk = NULL;
    size_t pk_len = 0;
    if (!get_bytes(env, args[0], &pk, &pk_len)) return NULL;
    if (pk_len != QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    uint8_t fp[QRYPTON_FINGERPRINT_LEN];
    QryptonStatus st = qrypton_kem_public_key_fingerprint(pk, fp);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value out = NULL;
    napi_create_buffer_copy(env, QRYPTON_FINGERPRINT_LEN, fp, NULL, &out);
    return out;
}

static napi_value js_kem_encapsulate(napi_env env, napi_callback_info info) {
    napi_value args[2] = {NULL};
    if (!read_args(env, info, 2, args)) return NULL;
    const uint8_t *pk = NULL;
    size_t pk_len = 0;
    if (!get_bytes(env, args[0], &pk, &pk_len)) return NULL;
    if (pk_len != QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[1]);
    if (!rng) return NULL;

    uint8_t ct[QRYPTON_KEM_CIPHERTEXT_LEN];
    uint8_t ss[QRYPTON_SHARED_SECRET_LEN];
    QryptonStatus st = qrypton_kem_encapsulate(pk, rng, ct, ss);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(ss, sizeof(ss));
        throw_status(env, st);
        return NULL;
    }
    napi_value obj = NULL, ct_buf = NULL, ss_buf = NULL;
    napi_create_object(env, &obj);
    napi_create_buffer_copy(env, QRYPTON_KEM_CIPHERTEXT_LEN, ct, NULL, &ct_buf);
    napi_create_buffer_copy(env, QRYPTON_SHARED_SECRET_LEN, ss, NULL, &ss_buf);
    qrypton_secure_zero(ss, sizeof(ss));
    napi_set_named_property(env, obj, "ciphertext", ct_buf);
    napi_set_named_property(env, obj, "sharedSecret", ss_buf);
    return obj;
}

static napi_value js_kem_decapsulate(napi_env env, napi_callback_info info) {
    napi_value args[2] = {NULL};
    if (!read_args(env, info, 2, args)) return NULL;
    QryptonKemSecretKeyHandle *sk = (QryptonKemSecretKeyHandle *)unwrap_ptr(env, args[0]);
    if (!sk) return NULL;
    const uint8_t *ct = NULL;
    size_t ct_len = 0;
    if (!get_bytes(env, args[1], &ct, &ct_len)) return NULL;
    if (ct_len != QRYPTON_KEM_CIPHERTEXT_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    uint8_t ss[QRYPTON_SHARED_SECRET_LEN];
    QryptonStatus st = qrypton_kem_decapsulate(sk, ct, ss);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(ss, sizeof(ss));
        throw_status(env, st);
        return NULL;
    }
    napi_value out = NULL;
    napi_create_buffer_copy(env, QRYPTON_SHARED_SECRET_LEN, ss, NULL, &out);
    qrypton_secure_zero(ss, sizeof(ss));
    return out;
}

static napi_value js_sig_generate(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[0]);
    if (!rng) return NULL;

    QryptonSigningKeyHandle *sk = NULL;
    uint8_t vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    QryptonStatus st = qrypton_sig_keypair_generate(rng, &sk, vk);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value sk_ext = make_external(env, sk, sig_free_void);
    if (!sk_ext) return NULL;
    napi_value obj = NULL, vk_buf = NULL;
    napi_create_object(env, &obj);
    napi_create_buffer_copy(env, QRYPTON_SIG_VERIFYING_KEY_LEN, vk, NULL, &vk_buf);
    napi_set_named_property(env, obj, "handle", sk_ext);
    napi_set_named_property(env, obj, "verifyingKey", vk_buf);
    return obj;
}

static napi_value js_sig_from_seed(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    const uint8_t *seed = NULL;
    size_t seed_len = 0;
    if (!get_bytes(env, args[0], &seed, &seed_len)) return NULL;
    if (seed_len != QRYPTON_SIG_SECRET_SEED_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonSigningKeyHandle *sk = NULL;
    uint8_t vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    QryptonStatus st = qrypton_sig_secret_from_seed(seed, &sk, vk);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value sk_ext = make_external(env, sk, sig_free_void);
    if (!sk_ext) return NULL;
    napi_value obj = NULL, vk_buf = NULL;
    napi_create_object(env, &obj);
    napi_create_buffer_copy(env, QRYPTON_SIG_VERIFYING_KEY_LEN, vk, NULL, &vk_buf);
    napi_set_named_property(env, obj, "handle", sk_ext);
    napi_set_named_property(env, obj, "verifyingKey", vk_buf);
    return obj;
}

static napi_value js_sig_export_seed(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    QryptonSigningKeyHandle *sk = (QryptonSigningKeyHandle *)unwrap_ptr(env, args[0]);
    if (!sk) return NULL;

    uint8_t seed[QRYPTON_SIG_SECRET_SEED_LEN];
    QryptonStatus st = qrypton_sig_secret_export_seed(sk, seed);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(seed, sizeof(seed));
        throw_status(env, st);
        return NULL;
    }
    napi_value out = NULL;
    napi_create_buffer_copy(env, QRYPTON_SIG_SECRET_SEED_LEN, seed, NULL, &out);
    qrypton_secure_zero(seed, sizeof(seed));
    return out;
}

static napi_value js_sig_sign(napi_env env, napi_callback_info info) {
    napi_value args[4] = {NULL};
    if (!read_args(env, info, 4, args)) return NULL;
    QryptonSigningKeyHandle *sk = (QryptonSigningKeyHandle *)unwrap_ptr(env, args[0]);
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[3]);
    if (!sk || !rng) return NULL;

    const uint8_t *msg = NULL, *ctx = NULL;
    size_t msg_len = 0, ctx_len = 0;
    if (!get_bytes(env, args[1], &msg, &msg_len) || !get_bytes(env, args[2], &ctx, &ctx_len)) {
        return NULL;
    }
    uint8_t sig[QRYPTON_SIG_SIGNATURE_LEN];
    QryptonStatus st = qrypton_sig_sign(sk, msg, msg_len, ctx, ctx_len, rng, sig);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value out;
    napi_create_buffer_copy(env, QRYPTON_SIG_SIGNATURE_LEN, sig, NULL, &out);
    return out;
}

static napi_value js_sig_verify(napi_env env, napi_callback_info info) {
    napi_value args[4] = {NULL};
    if (!read_args(env, info, 4, args)) return NULL;
    const uint8_t *vk = NULL, *msg = NULL, *ctx = NULL, *sig = NULL;
    size_t vk_len = 0, msg_len = 0, ctx_len = 0, sig_len = 0;
    if (!get_bytes(env, args[0], &vk, &vk_len) || !get_bytes(env, args[1], &msg, &msg_len) ||
        !get_bytes(env, args[2], &ctx, &ctx_len) || !get_bytes(env, args[3], &sig, &sig_len)) {
        return NULL;
    }
    if (vk_len != QRYPTON_SIG_VERIFYING_KEY_LEN || sig_len != QRYPTON_SIG_SIGNATURE_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonStatus st = qrypton_sig_verify(vk, msg, msg_len, ctx, ctx_len, sig);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
    }
    return NULL;
}

static napi_value js_aead_generate(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[0]);
    if (!rng) return NULL;
    QryptonAeadKeyHandle *k = NULL;
    QryptonStatus st = qrypton_aead_key_generate(rng, &k);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return make_external(env, k, aead_free_void);
}

static napi_value js_aead_from_bytes(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    const uint8_t *key = NULL;
    size_t key_len = 0;
    if (!get_bytes(env, args[0], &key, &key_len)) return NULL;
    if (key_len != QRYPTON_AEAD_KEY_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonAeadKeyHandle *k = NULL;
    QryptonStatus st = qrypton_aead_key_from_bytes(key, &k);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return make_external(env, k, aead_free_void);
}

static napi_value js_aead_encrypt(napi_env env, napi_callback_info info) {
    napi_value args[4] = {NULL};
    if (!read_args(env, info, 4, args)) return NULL;
    QryptonAeadKeyHandle *k = (QryptonAeadKeyHandle *)unwrap_ptr(env, args[0]);
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[3]);
    if (!k || !rng) return NULL;
    const uint8_t *pt = NULL, *aad = NULL;
    size_t pt_len = 0, aad_len = 0;
    if (!get_bytes(env, args[1], &pt, &pt_len) || !get_bytes(env, args[2], &aad, &aad_len)) {
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_aead_encrypt(k, rng, pt, pt_len, aad, aad_len, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_aead_decrypt(napi_env env, napi_callback_info info) {
    napi_value args[3] = {NULL};
    if (!read_args(env, info, 3, args)) return NULL;
    QryptonAeadKeyHandle *k = (QryptonAeadKeyHandle *)unwrap_ptr(env, args[0]);
    if (!k) return NULL;
    const uint8_t *ct = NULL, *aad = NULL;
    size_t ct_len = 0, aad_len = 0;
    if (!get_bytes(env, args[1], &ct, &ct_len) || !get_bytes(env, args[2], &aad, &aad_len)) {
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_aead_decrypt(k, ct, ct_len, aad, aad_len, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_seal(napi_env env, napi_callback_info info) {
    napi_value args[4] = {NULL};
    if (!read_args(env, info, 4, args)) return NULL;
    const uint8_t *pk = NULL, *pt = NULL, *aad = NULL;
    size_t pk_len = 0, pt_len = 0, aad_len = 0;
    if (!get_bytes(env, args[0], &pk, &pk_len) || !get_bytes(env, args[1], &pt, &pt_len) ||
        !get_bytes(env, args[2], &aad, &aad_len)) {
        return NULL;
    }
    if (pk_len != QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[3]);
    if (!rng) return NULL;
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_seal(pk, pt, pt_len, aad, aad_len, rng, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_open(napi_env env, napi_callback_info info) {
    napi_value args[3] = {NULL};
    if (!read_args(env, info, 3, args)) return NULL;
    QryptonKemSecretKeyHandle *sk = (QryptonKemSecretKeyHandle *)unwrap_ptr(env, args[0]);
    if (!sk) return NULL;
    const uint8_t *wire = NULL, *aad = NULL;
    size_t wire_len = 0, aad_len = 0;
    if (!get_bytes(env, args[1], &wire, &wire_len) || !get_bytes(env, args[2], &aad, &aad_len)) {
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_open(sk, wire, wire_len, aad, aad_len, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_seal_authenticated(napi_env env, napi_callback_info info) {
    napi_value args[5] = {NULL};
    if (!read_args(env, info, 5, args)) return NULL;
    QryptonSigningKeyHandle *sk = (QryptonSigningKeyHandle *)unwrap_ptr(env, args[0]);
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[4]);
    if (!sk || !rng) return NULL;
    const uint8_t *pk = NULL, *pt = NULL, *aad = NULL;
    size_t pk_len = 0, pt_len = 0, aad_len = 0;
    if (!get_bytes(env, args[1], &pk, &pk_len) || !get_bytes(env, args[2], &pt, &pt_len) ||
        !get_bytes(env, args[3], &aad, &aad_len)) {
        return NULL;
    }
    if (pk_len != QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_seal_authenticated(sk, pk, pt, pt_len, aad, aad_len, rng, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_open_authenticated(napi_env env, napi_callback_info info) {
    napi_value args[4] = {NULL};
    if (!read_args(env, info, 4, args)) return NULL;
    QryptonKemSecretKeyHandle *sk = (QryptonKemSecretKeyHandle *)unwrap_ptr(env, args[1]);
    if (!sk) return NULL;
    const uint8_t *vk = NULL, *wire = NULL, *aad = NULL;
    size_t vk_len = 0, wire_len = 0, aad_len = 0;
    if (!get_bytes(env, args[0], &vk, &vk_len) || !get_bytes(env, args[2], &wire, &wire_len) ||
        !get_bytes(env, args[3], &aad, &aad_len)) {
        return NULL;
    }
    if (vk_len != QRYPTON_SIG_VERIFYING_KEY_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_open_authenticated(vk, sk, wire, wire_len, aad, aad_len, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_seal_stream_authenticated(napi_env env, napi_callback_info info) {
    napi_value args[6] = {NULL};
    if (!read_args(env, info, 6, args)) return NULL;
    QryptonSigningKeyHandle *sk = (QryptonSigningKeyHandle *)unwrap_ptr(env, args[0]);
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[5]);
    if (!sk || !rng) return NULL;
    const uint8_t *pk = NULL, *pt = NULL, *aad = NULL;
    size_t pk_len = 0, pt_len = 0, aad_len = 0;
    uint32_t chunk_size = 0;
    if (!get_bytes(env, args[1], &pk, &pk_len) || !get_bytes(env, args[2], &pt, &pt_len) ||
        !get_bytes(env, args[3], &aad, &aad_len)) {
        return NULL;
    }
    if (napi_get_value_uint32(env, args[4], &chunk_size) != napi_ok) {
        napi_throw_type_error(env, NULL, "chunkSize must be a uint32");
        return NULL;
    }
    if (pk_len != QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st =
        qrypton_seal_stream_authenticated(sk, pk, pt, pt_len, aad, aad_len, chunk_size, rng, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_open_stream_authenticated(napi_env env, napi_callback_info info) {
    napi_value args[4] = {NULL};
    if (!read_args(env, info, 4, args)) return NULL;
    QryptonKemSecretKeyHandle *sk = (QryptonKemSecretKeyHandle *)unwrap_ptr(env, args[1]);
    if (!sk) return NULL;
    const uint8_t *vk = NULL, *stream = NULL, *aad = NULL;
    size_t vk_len = 0, stream_len = 0, aad_len = 0;
    if (!get_bytes(env, args[0], &vk, &vk_len) || !get_bytes(env, args[2], &stream, &stream_len) ||
        !get_bytes(env, args[3], &aad, &aad_len)) {
        return NULL;
    }
    if (vk_len != QRYPTON_SIG_VERIFYING_KEY_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st =
        qrypton_open_stream_authenticated(vk, sk, stream, stream_len, aad, aad_len, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_session_initiate(napi_env env, napi_callback_info info) {
    napi_value args[3] = {NULL};
    if (!read_args(env, info, 3, args)) return NULL;
    const uint8_t *pk = NULL, *ctx = NULL;
    size_t pk_len = 0, ctx_len = 0;
    if (!get_bytes(env, args[0], &pk, &pk_len) || !get_bytes(env, args[1], &ctx, &ctx_len)) {
        return NULL;
    }
    if (pk_len != QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[2]);
    if (!rng) return NULL;

    QryptonPendingSessionHandle *pending = NULL;
    uint8_t init_msg[QRYPTON_HANDSHAKE_INIT_LEN];
    QryptonStatus st = qrypton_session_initiate(pk, ctx, ctx_len, rng, &pending, init_msg);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value ext = make_external(env, pending, pending_free_void);
    if (!ext) return NULL;
    napi_value obj = NULL, init_buf = NULL;
    napi_create_object(env, &obj);
    napi_create_buffer_copy(env, QRYPTON_HANDSHAKE_INIT_LEN, init_msg, NULL, &init_buf);
    napi_set_named_property(env, obj, "pending", ext);
    napi_set_named_property(env, obj, "init", init_buf);
    return obj;
}

static napi_value js_session_respond(napi_env env, napi_callback_info info) {
    napi_value args[4] = {NULL};
    if (!read_args(env, info, 4, args)) return NULL;
    QryptonKemSecretKeyHandle *sk = (QryptonKemSecretKeyHandle *)unwrap_ptr(env, args[0]);
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[3]);
    if (!sk || !rng) return NULL;
    const uint8_t *init_msg = NULL, *ctx = NULL;
    size_t init_len = 0, ctx_len = 0;
    if (!get_bytes(env, args[1], &init_msg, &init_len) ||
        !get_bytes(env, args[2], &ctx, &ctx_len)) {
        return NULL;
    }
    if (init_len != QRYPTON_HANDSHAKE_INIT_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonSessionHandle *sess = NULL;
    uint8_t resp[QRYPTON_HANDSHAKE_RESPONSE_LEN];
    QryptonStatus st = qrypton_session_respond(sk, init_msg, ctx, ctx_len, rng, &sess, resp);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value ext = make_external(env, sess, session_free_void);
    if (!ext) return NULL;
    napi_value obj = NULL, resp_buf = NULL;
    napi_create_object(env, &obj);
    napi_create_buffer_copy(env, QRYPTON_HANDSHAKE_RESPONSE_LEN, resp, NULL, &resp_buf);
    napi_set_named_property(env, obj, "session", ext);
    napi_set_named_property(env, obj, "response", resp_buf);
    return obj;
}

static napi_value js_session_pending_finish(napi_env env, napi_callback_info info) {
    napi_value args[2] = {NULL};
    if (!read_args(env, info, 2, args)) return NULL;
    QryptonWrap *w = NULL;
    if (napi_get_value_external(env, args[0], (void **)&w) != napi_ok || w == NULL || w->ptr == NULL) {
        throw_status(env, QRYPTON_ERR_INVALID_STATE);
        return NULL;
    }
    const uint8_t *resp = NULL;
    size_t resp_len = 0;
    if (!get_bytes(env, args[1], &resp, &resp_len)) return NULL;
    if (resp_len != QRYPTON_HANDSHAKE_RESPONSE_LEN) {
        throw_status(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    QryptonPendingSessionHandle *pending = (QryptonPendingSessionHandle *)w->ptr;
    w->ptr = NULL; /* enforce single-use before FFI call */
    QryptonSessionHandle *sess = NULL;
    QryptonStatus st = qrypton_session_pending_finish(&pending, resp, &sess);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return make_external(env, sess, session_free_void);
}

static napi_value js_session_id(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    QryptonSessionHandle *s = (QryptonSessionHandle *)unwrap_ptr(env, args[0]);
    if (!s) return NULL;
    uint8_t sid[QRYPTON_SESSION_ID_LEN];
    QryptonStatus st = qrypton_session_id(s, sid);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value out = NULL;
    napi_create_buffer_copy(env, QRYPTON_SESSION_ID_LEN, sid, NULL, &out);
    return out;
}

static napi_value js_session_encrypt(napi_env env, napi_callback_info info) {
    napi_value args[3] = {NULL};
    if (!read_args(env, info, 3, args)) return NULL;
    QryptonSessionHandle *s = (QryptonSessionHandle *)unwrap_ptr(env, args[0]);
    if (!s) return NULL;
    const uint8_t *pt = NULL, *aad = NULL;
    size_t pt_len = 0, aad_len = 0;
    if (!get_bytes(env, args[1], &pt, &pt_len) || !get_bytes(env, args[2], &aad, &aad_len)) {
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_session_encrypt(s, pt, pt_len, aad, aad_len, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_session_ratchet_send(napi_env env, napi_callback_info info) {
    napi_value args[4] = {NULL};
    if (!read_args(env, info, 4, args)) return NULL;
    QryptonSessionHandle *s = (QryptonSessionHandle *)unwrap_ptr(env, args[0]);
    QryptonRngHandle *rng = (QryptonRngHandle *)unwrap_ptr(env, args[3]);
    if (!s || !rng) return NULL;
    const uint8_t *pt = NULL, *aad = NULL;
    size_t pt_len = 0, aad_len = 0;
    if (!get_bytes(env, args[1], &pt, &pt_len) || !get_bytes(env, args[2], &aad, &aad_len)) {
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_session_ratchet_send(s, pt, pt_len, aad, aad_len, rng, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_session_decrypt(napi_env env, napi_callback_info info) {
    napi_value args[3] = {NULL};
    if (!read_args(env, info, 3, args)) return NULL;
    QryptonSessionHandle *s = (QryptonSessionHandle *)unwrap_ptr(env, args[0]);
    if (!s) return NULL;
    const uint8_t *wire = NULL, *aad = NULL;
    size_t wire_len = 0, aad_len = 0;
    if (!get_bytes(env, args[1], &wire, &wire_len) || !get_bytes(env, args[2], &aad, &aad_len)) {
        return NULL;
    }
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_session_decrypt(s, wire, wire_len, aad, aad_len, &qbuf);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

static napi_value js_session_epoch(napi_env env, napi_callback_info info) {
    napi_value args[1] = {NULL};
    if (!read_args(env, info, 1, args)) return NULL;
    QryptonSessionHandle *s = (QryptonSessionHandle *)unwrap_ptr(env, args[0]);
    if (!s) return NULL;
    uint64_t ep = 0;
    QryptonStatus st = qrypton_session_epoch(s, &ep);
    if (st != QRYPTON_OK) {
        throw_status(env, st);
        return NULL;
    }
    napi_value out;
    napi_create_bigint_uint64(env, ep, &out);
    return out;
}

#define EXPORT_FN(name, fn)                                        \
    do {                                                           \
        napi_value f;                                              \
        napi_create_function(env, name, NAPI_AUTO_LENGTH, fn, NULL, &f); \
        napi_set_named_property(env, exports, name, f);            \
    } while (0)

static napi_value Init(napi_env env, napi_value exports) {
    EXPORT_FN("version", js_version);
    EXPORT_FN("hardenProcess", js_harden_process);
    EXPORT_FN("closeHandle", js_close_handle);
    EXPORT_FN("secureZero", js_secure_zero);
    EXPORT_FN("rngNew", js_rng_new);
    EXPORT_FN("kemGenerate", js_kem_generate);
    EXPORT_FN("kemFromSeed", js_kem_from_seed);
    EXPORT_FN("kemExportSeed", js_kem_export_seed);
    EXPORT_FN("kemFingerprint", js_kem_fingerprint);
    EXPORT_FN("kemEncapsulate", js_kem_encapsulate);
    EXPORT_FN("kemDecapsulate", js_kem_decapsulate);
    EXPORT_FN("sigGenerate", js_sig_generate);
    EXPORT_FN("sigFromSeed", js_sig_from_seed);
    EXPORT_FN("sigExportSeed", js_sig_export_seed);
    EXPORT_FN("sigSign", js_sig_sign);
    EXPORT_FN("sigVerify", js_sig_verify);
    EXPORT_FN("aeadGenerate", js_aead_generate);
    EXPORT_FN("aeadFromBytes", js_aead_from_bytes);
    EXPORT_FN("aeadEncrypt", js_aead_encrypt);
    EXPORT_FN("aeadDecrypt", js_aead_decrypt);
    EXPORT_FN("seal", js_seal);
    EXPORT_FN("open", js_open);
    EXPORT_FN("sealAuthenticated", js_seal_authenticated);
    EXPORT_FN("openAuthenticated", js_open_authenticated);
    EXPORT_FN("sealStreamAuthenticated", js_seal_stream_authenticated);
    EXPORT_FN("openStreamAuthenticated", js_open_stream_authenticated);
    EXPORT_FN("sessionInitiate", js_session_initiate);
    EXPORT_FN("sessionRespond", js_session_respond);
    EXPORT_FN("sessionPendingFinish", js_session_pending_finish);
    EXPORT_FN("sessionId", js_session_id);
    EXPORT_FN("sessionEncrypt", js_session_encrypt);
    EXPORT_FN("sessionRatchetSend", js_session_ratchet_send);
    EXPORT_FN("sessionDecrypt", js_session_decrypt);
    EXPORT_FN("sessionEpoch", js_session_epoch);
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
