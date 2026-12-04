#include <jni.h>
#include <stdint.h>

#include "qrypton.h"

static void throw_qrypton(JNIEnv *env, QryptonStatus st) {
    jclass cls = (*env)->FindClass(env, "io/qrypton/Qrypton$QryptonException");
    if (cls == NULL) return;
    jmethodID ctor = (*env)->GetMethodID(env, cls, "<init>", "(ILjava/lang/String;)V");
    if (ctor == NULL) return;
    jstring msg = (*env)->NewStringUTF(env, qrypton_status_message(st));
    jobject ex = (*env)->NewObject(env, cls, ctor, (jint)st, msg);
    if (ex != NULL) {
        (*env)->Throw(env, (jthrowable)ex);
    }
}

static jbyteArray take_qbuf(JNIEnv *env, QryptonBuffer *qbuf) {
    jbyteArray out = (*env)->NewByteArray(env, (jsize)qbuf->len);
    if (out != NULL && qbuf->len > 0 && qbuf->data != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)qbuf->len, (const jbyte *)qbuf->data);
    }
    qrypton_buffer_free(qbuf);
    return out;
}

typedef struct {
    jbyte *ptr;
    jsize len;
} JniBytes;

static JniBytes pin_bytes(JNIEnv *env, jbyteArray arr) {
    JniBytes b = {NULL, 0};
    if (arr != NULL) {
        b.len = (*env)->GetArrayLength(env, arr);
        if (b.len > 0) {
            b.ptr = (*env)->GetByteArrayElements(env, arr, NULL);
        }
    }
    return b;
}

static void unpin_bytes(JNIEnv *env, jbyteArray arr, JniBytes b) {
    if (arr != NULL && b.ptr != NULL) {
        (*env)->ReleaseByteArrayElements(env, arr, b.ptr, JNI_ABORT);
    }
}

JNIEXPORT jstring JNICALL Java_io_qrypton_Qrypton_version(JNIEnv *env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, qrypton_version());
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_hardenProcess(JNIEnv *env, jclass cls) {
    (void)cls;
    QryptonStatus st = qrypton_harden_process();
    if (st != QRYPTON_OK) throw_qrypton(env, st);
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_secureZero(JNIEnv *env, jclass cls, jbyteArray buf) {
    (void)cls;
    if (buf == NULL) return;
    jsize len = (*env)->GetArrayLength(env, buf);
    if (len <= 0) return;
    jbyte *ptr = (*env)->GetByteArrayElements(env, buf, NULL);
    if (ptr != NULL) {
        qrypton_secure_zero((uint8_t *)ptr, (size_t)len);
        (*env)->ReleaseByteArrayElements(env, buf, ptr, 0);
    }
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeRngNew(JNIEnv *env, jclass cls) {
    (void)cls;
    QryptonRngHandle *h = NULL;
    QryptonStatus st = qrypton_rng_new(&h);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)(uintptr_t)h;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeRngFill(
    JNIEnv *env, jclass cls, jlong rng, jint len) {
    (void)cls;
    if (len < 0) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)len);
    if (out == NULL || len == 0) return out;
    jbyte *ptr = (*env)->GetByteArrayElements(env, out, NULL);
    if (ptr == NULL) return NULL;
    QryptonStatus st = qrypton_rng_fill((QryptonRngHandle *)(uintptr_t)rng, (uint8_t *)ptr, (size_t)len);
    (*env)->ReleaseByteArrayElements(env, out, ptr, 0);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return out;
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeRngFree(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    qrypton_rng_free((QryptonRngHandle *)(uintptr_t)h);
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeKemGenerate(
    JNIEnv *env, jclass cls, jlong rng, jbyteArray out_pk) {
    (void)cls;
    if (out_pk == NULL || (*env)->GetArrayLength(env, out_pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    QryptonKemSecretKeyHandle *sk = NULL;
    uint8_t pk[QRYPTON_KEM_PUBLIC_KEY_LEN];
    QryptonStatus st = qrypton_kem_keypair_generate((QryptonRngHandle *)(uintptr_t)rng, &sk, pk);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_pk, 0, (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN, (const jbyte *)pk);
    return (jlong)(uintptr_t)sk;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeKemFromSeed(
    JNIEnv *env, jclass cls, jbyteArray seed, jbyteArray out_pk) {
    (void)cls;
    if (seed == NULL || (*env)->GetArrayLength(env, seed) != (jsize)QRYPTON_KEM_SECRET_SEED_LEN ||
        out_pk == NULL || (*env)->GetArrayLength(env, out_pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    JniBytes s = pin_bytes(env, seed);
    QryptonKemSecretKeyHandle *sk = NULL;
    uint8_t pk[QRYPTON_KEM_PUBLIC_KEY_LEN];
    QryptonStatus st = qrypton_kem_secret_from_seed((const uint8_t *)s.ptr, &sk, pk);
    unpin_bytes(env, seed, s);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_pk, 0, (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN, (const jbyte *)pk);
    return (jlong)(uintptr_t)sk;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeKemExportSeed(
    JNIEnv *env, jclass cls, jlong sk) {
    (void)cls;
    uint8_t seed[QRYPTON_KEM_SECRET_SEED_LEN];
    QryptonStatus st = qrypton_kem_secret_export_seed((const QryptonKemSecretKeyHandle *)(uintptr_t)sk, seed);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(seed, sizeof(seed));
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_KEM_SECRET_SEED_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_KEM_SECRET_SEED_LEN, (const jbyte *)seed);
    }
    qrypton_secure_zero(seed, sizeof(seed));
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeKemEncapsulate(
    JNIEnv *env, jclass cls, jbyteArray pk, jlong rng, jbyteArray out_ct) {
    (void)cls;
    if (pk == NULL || (*env)->GetArrayLength(env, pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN ||
        out_ct == NULL || (*env)->GetArrayLength(env, out_ct) != (jsize)QRYPTON_KEM_CIPHERTEXT_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes k = pin_bytes(env, pk);
    uint8_t ct[QRYPTON_KEM_CIPHERTEXT_LEN];
    uint8_t ss[QRYPTON_SHARED_SECRET_LEN];
    QryptonStatus st = qrypton_kem_encapsulate(
        (const uint8_t *)k.ptr, (QryptonRngHandle *)(uintptr_t)rng, ct, ss);
    unpin_bytes(env, pk, k);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(ss, sizeof(ss));
        throw_qrypton(env, st);
        return NULL;
    }
    (*env)->SetByteArrayRegion(env, out_ct, 0, (jsize)QRYPTON_KEM_CIPHERTEXT_LEN, (const jbyte *)ct);
    jbyteArray out_ss = (*env)->NewByteArray(env, (jsize)QRYPTON_SHARED_SECRET_LEN);
    if (out_ss != NULL) {
        (*env)->SetByteArrayRegion(env, out_ss, 0, (jsize)QRYPTON_SHARED_SECRET_LEN, (const jbyte *)ss);
    }
    qrypton_secure_zero(ss, sizeof(ss));
    return out_ss;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeKemDecapsulate(
    JNIEnv *env, jclass cls, jlong sk, jbyteArray ct) {
    (void)cls;
    if (ct == NULL || (*env)->GetArrayLength(env, ct) != (jsize)QRYPTON_KEM_CIPHERTEXT_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes c = pin_bytes(env, ct);
    uint8_t ss[QRYPTON_SHARED_SECRET_LEN];
    QryptonStatus st = qrypton_kem_decapsulate(
        (const QryptonKemSecretKeyHandle *)(uintptr_t)sk, (const uint8_t *)c.ptr, ss);
    unpin_bytes(env, ct, c);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(ss, sizeof(ss));
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_SHARED_SECRET_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_SHARED_SECRET_LEN, (const jbyte *)ss);
    }
    qrypton_secure_zero(ss, sizeof(ss));
    return out;
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeKemFree(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    qrypton_kem_secret_free((QryptonKemSecretKeyHandle *)(uintptr_t)h);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeKemFingerprint(
    JNIEnv *env, jclass cls, jbyteArray pk) {
    (void)cls;
    if (pk == NULL || (*env)->GetArrayLength(env, pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes k = pin_bytes(env, pk);
    uint8_t fp[QRYPTON_FINGERPRINT_LEN];
    QryptonStatus st = qrypton_kem_public_key_fingerprint((const uint8_t *)k.ptr, fp);
    unpin_bytes(env, pk, k);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_FINGERPRINT_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_FINGERPRINT_LEN, (const jbyte *)fp);
    }
    return out;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSigGenerate(
    JNIEnv *env, jclass cls, jlong rng, jbyteArray out_vk) {
    (void)cls;
    if (out_vk == NULL || (*env)->GetArrayLength(env, out_vk) != (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    QryptonSigningKeyHandle *sk = NULL;
    uint8_t vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    QryptonStatus st = qrypton_sig_keypair_generate((QryptonRngHandle *)(uintptr_t)rng, &sk, vk);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_vk, 0, (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN, (const jbyte *)vk);
    return (jlong)(uintptr_t)sk;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSigFromSeed(
    JNIEnv *env, jclass cls, jbyteArray seed, jbyteArray out_vk) {
    (void)cls;
    if (seed == NULL || (*env)->GetArrayLength(env, seed) != (jsize)QRYPTON_SIG_SECRET_SEED_LEN ||
        out_vk == NULL || (*env)->GetArrayLength(env, out_vk) != (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    JniBytes s = pin_bytes(env, seed);
    QryptonSigningKeyHandle *sk = NULL;
    uint8_t vk[QRYPTON_SIG_VERIFYING_KEY_LEN];
    QryptonStatus st = qrypton_sig_secret_from_seed((const uint8_t *)s.ptr, &sk, vk);
    unpin_bytes(env, seed, s);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_vk, 0, (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN, (const jbyte *)vk);
    return (jlong)(uintptr_t)sk;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSigExportSeed(
    JNIEnv *env, jclass cls, jlong sk) {
    (void)cls;
    uint8_t seed[QRYPTON_SIG_SECRET_SEED_LEN];
    QryptonStatus st = qrypton_sig_secret_export_seed((const QryptonSigningKeyHandle *)(uintptr_t)sk, seed);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(seed, sizeof(seed));
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_SIG_SECRET_SEED_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_SIG_SECRET_SEED_LEN, (const jbyte *)seed);
    }
    qrypton_secure_zero(seed, sizeof(seed));
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSigSign(
    JNIEnv *env, jclass cls, jlong sk, jbyteArray msg, jbyteArray ctx, jlong rng) {
    (void)cls;
    JniBytes m = pin_bytes(env, msg);
    JniBytes c = pin_bytes(env, ctx);
    uint8_t sig[QRYPTON_SIG_SIGNATURE_LEN];
    QryptonStatus st = qrypton_sig_sign(
        (const QryptonSigningKeyHandle *)(uintptr_t)sk,
        (const uint8_t *)m.ptr, (size_t)m.len,
        (const uint8_t *)c.ptr, (size_t)c.len,
        (QryptonRngHandle *)(uintptr_t)rng, sig);
    unpin_bytes(env, msg, m);
    unpin_bytes(env, ctx, c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_SIG_SIGNATURE_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_SIG_SIGNATURE_LEN, (const jbyte *)sig);
    }
    return out;
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeSigVerify(
    JNIEnv *env, jclass cls, jbyteArray vk, jbyteArray msg, jbyteArray ctx, jbyteArray sig) {
    (void)cls;
    if (vk == NULL || (*env)->GetArrayLength(env, vk) != (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN ||
        sig == NULL || (*env)->GetArrayLength(env, sig) != (jsize)QRYPTON_SIG_SIGNATURE_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return;
    }
    JniBytes v = pin_bytes(env, vk);
    JniBytes m = pin_bytes(env, msg);
    JniBytes c = pin_bytes(env, ctx);
    JniBytes s = pin_bytes(env, sig);
    QryptonStatus st = qrypton_sig_verify(
        (const uint8_t *)v.ptr, (const uint8_t *)m.ptr, (size_t)m.len,
        (const uint8_t *)c.ptr, (size_t)c.len, (const uint8_t *)s.ptr);
    unpin_bytes(env, vk, v);
    unpin_bytes(env, msg, m);
    unpin_bytes(env, ctx, c);
    unpin_bytes(env, sig, s);
    if (st != QRYPTON_OK) throw_qrypton(env, st);
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeSigFree(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    qrypton_sig_secret_free((QryptonSigningKeyHandle *)(uintptr_t)h);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSigFingerprint(
    JNIEnv *env, jclass cls, jbyteArray vk) {
    (void)cls;
    if (vk == NULL || (*env)->GetArrayLength(env, vk) != (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes v = pin_bytes(env, vk);
    uint8_t fp[QRYPTON_FINGERPRINT_LEN];
    QryptonStatus st = qrypton_sig_verifying_key_fingerprint((const uint8_t *)v.ptr, fp);
    unpin_bytes(env, vk, v);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_FINGERPRINT_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_FINGERPRINT_LEN, (const jbyte *)fp);
    }
    return out;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSlh256fGenerate(
    JNIEnv *env, jclass cls, jlong rng, jbyteArray out_vk) {
    (void)cls;
    if (out_vk == NULL || (*env)->GetArrayLength(env, out_vk) != (jsize)QRYPTON_SLH_DSA_256F_VK_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    QryptonSlhDsa256fKeyHandle *sk = NULL;
    uint8_t vk[QRYPTON_SLH_DSA_256F_VK_LEN];
    QryptonStatus st = qrypton_slh_dsa_256f_keypair_generate((QryptonRngHandle *)(uintptr_t)rng, &sk, vk);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_vk, 0, (jsize)QRYPTON_SLH_DSA_256F_VK_LEN, (const jbyte *)vk);
    return (jlong)(uintptr_t)sk;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSlh256fFromBytes(
    JNIEnv *env, jclass cls, jbyteArray raw, jbyteArray out_vk) {
    (void)cls;
    if (raw == NULL || (*env)->GetArrayLength(env, raw) != (jsize)QRYPTON_SLH_DSA_256F_SK_LEN ||
        out_vk == NULL || (*env)->GetArrayLength(env, out_vk) != (jsize)QRYPTON_SLH_DSA_256F_VK_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    JniBytes r = pin_bytes(env, raw);
    QryptonSlhDsa256fKeyHandle *sk = NULL;
    uint8_t vk[QRYPTON_SLH_DSA_256F_VK_LEN];
    QryptonStatus st = qrypton_slh_dsa_256f_secret_from_bytes((const uint8_t *)r.ptr, &sk, vk);
    unpin_bytes(env, raw, r);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_vk, 0, (jsize)QRYPTON_SLH_DSA_256F_VK_LEN, (const jbyte *)vk);
    return (jlong)(uintptr_t)sk;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSlh256fExportBytes(
    JNIEnv *env, jclass cls, jlong sk) {
    (void)cls;
    uint8_t raw[QRYPTON_SLH_DSA_256F_SK_LEN];
    QryptonStatus st = qrypton_slh_dsa_256f_secret_export_bytes((const QryptonSlhDsa256fKeyHandle *)(uintptr_t)sk, raw);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(raw, sizeof(raw));
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_SLH_DSA_256F_SK_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_SLH_DSA_256F_SK_LEN, (const jbyte *)raw);
    }
    qrypton_secure_zero(raw, sizeof(raw));
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSlh256fFingerprint(
    JNIEnv *env, jclass cls, jbyteArray vk) {
    (void)cls;
    if (vk == NULL || (*env)->GetArrayLength(env, vk) != (jsize)QRYPTON_SLH_DSA_256F_VK_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes v = pin_bytes(env, vk);
    uint8_t fp[QRYPTON_FINGERPRINT_LEN];
    QryptonStatus st = qrypton_slh_dsa_256f_verifying_key_fingerprint((const uint8_t *)v.ptr, fp);
    unpin_bytes(env, vk, v);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_FINGERPRINT_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_FINGERPRINT_LEN, (const jbyte *)fp);
    }
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSlh256fSign(
    JNIEnv *env, jclass cls, jlong sk, jbyteArray msg, jbyteArray ctx, jlong rng) {
    (void)cls;
    JniBytes m = pin_bytes(env, msg);
    JniBytes c = pin_bytes(env, ctx);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_slh_dsa_256f_sign(
        (const QryptonSlhDsa256fKeyHandle *)(uintptr_t)sk,
        (const uint8_t *)m.ptr, (size_t)m.len,
        (const uint8_t *)c.ptr, (size_t)c.len,
        (QryptonRngHandle *)(uintptr_t)rng, &qbuf);
    unpin_bytes(env, msg, m);
    unpin_bytes(env, ctx, c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeSlh256fVerify(
    JNIEnv *env, jclass cls, jbyteArray vk, jbyteArray msg, jbyteArray ctx, jbyteArray sig) {
    (void)cls;
    if (vk == NULL || (*env)->GetArrayLength(env, vk) != (jsize)QRYPTON_SLH_DSA_256F_VK_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return;
    }
    JniBytes v = pin_bytes(env, vk);
    JniBytes m = pin_bytes(env, msg);
    JniBytes c = pin_bytes(env, ctx);
    JniBytes s = pin_bytes(env, sig);
    QryptonStatus st = qrypton_slh_dsa_256f_verify(
        (const uint8_t *)v.ptr, (const uint8_t *)m.ptr, (size_t)m.len,
        (const uint8_t *)c.ptr, (size_t)c.len, (const uint8_t *)s.ptr, (size_t)s.len);
    unpin_bytes(env, vk, v);
    unpin_bytes(env, msg, m);
    unpin_bytes(env, ctx, c);
    unpin_bytes(env, sig, s);
    if (st != QRYPTON_OK) throw_qrypton(env, st);
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeSlh256fFree(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    qrypton_slh_dsa_256f_secret_free((QryptonSlhDsa256fKeyHandle *)(uintptr_t)h);
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSlh256sGenerate(
    JNIEnv *env, jclass cls, jlong rng, jbyteArray out_vk) {
    (void)cls;
    if (out_vk == NULL || (*env)->GetArrayLength(env, out_vk) != (jsize)QRYPTON_SLH_DSA_256S_VK_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    QryptonSlhDsa256sKeyHandle *sk = NULL;
    uint8_t vk[QRYPTON_SLH_DSA_256S_VK_LEN];
    QryptonStatus st = qrypton_slh_dsa_256s_keypair_generate((QryptonRngHandle *)(uintptr_t)rng, &sk, vk);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_vk, 0, (jsize)QRYPTON_SLH_DSA_256S_VK_LEN, (const jbyte *)vk);
    return (jlong)(uintptr_t)sk;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSlh256sFromBytes(
    JNIEnv *env, jclass cls, jbyteArray raw, jbyteArray out_vk) {
    (void)cls;
    if (raw == NULL || (*env)->GetArrayLength(env, raw) != (jsize)QRYPTON_SLH_DSA_256S_SK_LEN ||
        out_vk == NULL || (*env)->GetArrayLength(env, out_vk) != (jsize)QRYPTON_SLH_DSA_256S_VK_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    JniBytes r = pin_bytes(env, raw);
    QryptonSlhDsa256sKeyHandle *sk = NULL;
    uint8_t vk[QRYPTON_SLH_DSA_256S_VK_LEN];
    QryptonStatus st = qrypton_slh_dsa_256s_secret_from_bytes((const uint8_t *)r.ptr, &sk, vk);
    unpin_bytes(env, raw, r);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_vk, 0, (jsize)QRYPTON_SLH_DSA_256S_VK_LEN, (const jbyte *)vk);
    return (jlong)(uintptr_t)sk;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSlh256sExportBytes(
    JNIEnv *env, jclass cls, jlong sk) {
    (void)cls;
    uint8_t raw[QRYPTON_SLH_DSA_256S_SK_LEN];
    QryptonStatus st = qrypton_slh_dsa_256s_secret_export_bytes((const QryptonSlhDsa256sKeyHandle *)(uintptr_t)sk, raw);
    if (st != QRYPTON_OK) {
        qrypton_secure_zero(raw, sizeof(raw));
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_SLH_DSA_256S_SK_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_SLH_DSA_256S_SK_LEN, (const jbyte *)raw);
    }
    qrypton_secure_zero(raw, sizeof(raw));
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSlh256sFingerprint(
    JNIEnv *env, jclass cls, jbyteArray vk) {
    (void)cls;
    if (vk == NULL || (*env)->GetArrayLength(env, vk) != (jsize)QRYPTON_SLH_DSA_256S_VK_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes v = pin_bytes(env, vk);
    uint8_t fp[QRYPTON_FINGERPRINT_LEN];
    QryptonStatus st = qrypton_slh_dsa_256s_verifying_key_fingerprint((const uint8_t *)v.ptr, fp);
    unpin_bytes(env, vk, v);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_FINGERPRINT_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_FINGERPRINT_LEN, (const jbyte *)fp);
    }
    return out;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSlh256sSign(
    JNIEnv *env, jclass cls, jlong sk, jbyteArray msg, jbyteArray ctx, jlong rng) {
    (void)cls;
    JniBytes m = pin_bytes(env, msg);
    JniBytes c = pin_bytes(env, ctx);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_slh_dsa_256s_sign(
        (const QryptonSlhDsa256sKeyHandle *)(uintptr_t)sk,
        (const uint8_t *)m.ptr, (size_t)m.len,
        (const uint8_t *)c.ptr, (size_t)c.len,
        (QryptonRngHandle *)(uintptr_t)rng, &qbuf);
    unpin_bytes(env, msg, m);
    unpin_bytes(env, ctx, c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeSlh256sVerify(
    JNIEnv *env, jclass cls, jbyteArray vk, jbyteArray msg, jbyteArray ctx, jbyteArray sig) {
    (void)cls;
    if (vk == NULL || (*env)->GetArrayLength(env, vk) != (jsize)QRYPTON_SLH_DSA_256S_VK_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return;
    }
    JniBytes v = pin_bytes(env, vk);
    JniBytes m = pin_bytes(env, msg);
    JniBytes c = pin_bytes(env, ctx);
    JniBytes s = pin_bytes(env, sig);
    QryptonStatus st = qrypton_slh_dsa_256s_verify(
        (const uint8_t *)v.ptr, (const uint8_t *)m.ptr, (size_t)m.len,
        (const uint8_t *)c.ptr, (size_t)c.len, (const uint8_t *)s.ptr, (size_t)s.len);
    unpin_bytes(env, vk, v);
    unpin_bytes(env, msg, m);
    unpin_bytes(env, ctx, c);
    unpin_bytes(env, sig, s);
    if (st != QRYPTON_OK) throw_qrypton(env, st);
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeSlh256sFree(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    qrypton_slh_dsa_256s_secret_free((QryptonSlhDsa256sKeyHandle *)(uintptr_t)h);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeHkdfSha3512(
    JNIEnv *env, jclass cls, jbyteArray salt, jbyteArray ikm, jbyteArray info, jint out_len) {
    (void)cls;
    if (out_len < 0) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)out_len);
    if (out == NULL) return NULL;
    JniBytes s = pin_bytes(env, salt);
    JniBytes i = pin_bytes(env, ikm);
    JniBytes inf = pin_bytes(env, info);
    jbyte *out_ptr = out_len > 0 ? (*env)->GetByteArrayElements(env, out, NULL) : NULL;
    QryptonStatus st = qrypton_hkdf_sha3_512(
        (const uint8_t *)s.ptr, (size_t)s.len,
        (const uint8_t *)i.ptr, (size_t)i.len,
        (const uint8_t *)inf.ptr, (size_t)inf.len,
        (uint8_t *)out_ptr, (size_t)out_len);
    if (out_ptr != NULL) {
        if (st != QRYPTON_OK) qrypton_secure_zero((uint8_t *)out_ptr, (size_t)out_len);
        (*env)->ReleaseByteArrayElements(env, out, out_ptr, 0);
    }
    unpin_bytes(env, salt, s);
    unpin_bytes(env, ikm, i);
    unpin_bytes(env, info, inf);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return out;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeAeadGenerate(JNIEnv *env, jclass cls, jlong rng) {
    (void)cls;
    QryptonAeadKeyHandle *k = NULL;
    QryptonStatus st = qrypton_aead_key_generate((QryptonRngHandle *)(uintptr_t)rng, &k);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)(uintptr_t)k;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeAeadFromBytes(JNIEnv *env, jclass cls, jbyteArray raw) {
    (void)cls;
    if (raw == NULL || (*env)->GetArrayLength(env, raw) != (jsize)QRYPTON_AEAD_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    JniBytes r = pin_bytes(env, raw);
    QryptonAeadKeyHandle *k = NULL;
    QryptonStatus st = qrypton_aead_key_from_bytes((const uint8_t *)r.ptr, &k);
    unpin_bytes(env, raw, r);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)(uintptr_t)k;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeAeadEncrypt(
    JNIEnv *env, jclass cls, jlong key, jbyteArray pt, jbyteArray aad, jlong rng) {
    (void)cls;
    JniBytes p = pin_bytes(env, pt);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_aead_encrypt(
        (const QryptonAeadKeyHandle *)(uintptr_t)key,
        (QryptonRngHandle *)(uintptr_t)rng,
        (const uint8_t *)p.ptr, (size_t)p.len,
        (const uint8_t *)a.ptr, (size_t)a.len, &qbuf);
    unpin_bytes(env, pt, p);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeAeadDecrypt(
    JNIEnv *env, jclass cls, jlong key, jbyteArray ct, jbyteArray aad) {
    (void)cls;
    JniBytes c = pin_bytes(env, ct);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_aead_decrypt(
        (const QryptonAeadKeyHandle *)(uintptr_t)key,
        (const uint8_t *)c.ptr, (size_t)c.len,
        (const uint8_t *)a.ptr, (size_t)a.len, &qbuf);
    unpin_bytes(env, ct, c);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeAeadFree(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    qrypton_aead_key_free((QryptonAeadKeyHandle *)(uintptr_t)h);
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeAeadEncryptFile(
    JNIEnv *env, jclass cls, jlong key, jstring in_path, jstring out_path, jbyteArray aad, jint chunk_size, jlong rng) {
    (void)cls;
    if (in_path == NULL || out_path == NULL) {
        throw_qrypton(env, QRYPTON_ERR_NULL_POINTER);
        return 0;
    }
    const char *in_c = (*env)->GetStringUTFChars(env, in_path, NULL);
    const char *out_c = (*env)->GetStringUTFChars(env, out_path, NULL);
    JniBytes a = pin_bytes(env, aad);
    uint64_t processed = 0;
    QryptonStatus st = qrypton_aead_encrypt_file(
        (const QryptonAeadKeyHandle *)(uintptr_t)key, in_c, out_c,
        (const uint8_t *)a.ptr, (size_t)a.len, (uint32_t)chunk_size,
        (QryptonRngHandle *)(uintptr_t)rng, &processed);
    unpin_bytes(env, aad, a);
    if (in_c != NULL) (*env)->ReleaseStringUTFChars(env, in_path, in_c);
    if (out_c != NULL) (*env)->ReleaseStringUTFChars(env, out_path, out_c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)processed;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeAeadDecryptFile(
    JNIEnv *env, jclass cls, jlong key, jstring in_path, jstring out_path, jbyteArray aad) {
    (void)cls;
    if (in_path == NULL || out_path == NULL) {
        throw_qrypton(env, QRYPTON_ERR_NULL_POINTER);
        return 0;
    }
    const char *in_c = (*env)->GetStringUTFChars(env, in_path, NULL);
    const char *out_c = (*env)->GetStringUTFChars(env, out_path, NULL);
    JniBytes a = pin_bytes(env, aad);
    uint64_t processed = 0;
    QryptonStatus st = qrypton_aead_decrypt_file(
        (const QryptonAeadKeyHandle *)(uintptr_t)key, in_c, out_c,
        (const uint8_t *)a.ptr, (size_t)a.len, &processed);
    unpin_bytes(env, aad, a);
    if (in_c != NULL) (*env)->ReleaseStringUTFChars(env, in_path, in_c);
    if (out_c != NULL) (*env)->ReleaseStringUTFChars(env, out_path, out_c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)processed;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSeal(
    JNIEnv *env, jclass cls, jbyteArray pk, jbyteArray pt, jbyteArray aad, jlong rng) {
    (void)cls;
    if (pk == NULL || (*env)->GetArrayLength(env, pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes k = pin_bytes(env, pk);
    JniBytes p = pin_bytes(env, pt);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_seal(
        (const uint8_t *)k.ptr, (const uint8_t *)p.ptr, (size_t)p.len,
        (const uint8_t *)a.ptr, (size_t)a.len, (QryptonRngHandle *)(uintptr_t)rng, &qbuf);
    unpin_bytes(env, pk, k);
    unpin_bytes(env, pt, p);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeOpen(
    JNIEnv *env, jclass cls, jlong sk, jbyteArray wire, jbyteArray aad) {
    (void)cls;
    JniBytes w = pin_bytes(env, wire);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_open(
        (const QryptonKemSecretKeyHandle *)(uintptr_t)sk,
        (const uint8_t *)w.ptr, (size_t)w.len,
        (const uint8_t *)a.ptr, (size_t)a.len, &qbuf);
    unpin_bytes(env, wire, w);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSealAuthenticated(
    JNIEnv *env, jclass cls, jlong sender_sk, jbyteArray pk, jbyteArray pt, jbyteArray aad, jlong rng) {
    (void)cls;
    if (pk == NULL || (*env)->GetArrayLength(env, pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes k = pin_bytes(env, pk);
    JniBytes p = pin_bytes(env, pt);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_seal_authenticated(
        (const QryptonSigningKeyHandle *)(uintptr_t)sender_sk,
        (const uint8_t *)k.ptr, (const uint8_t *)p.ptr, (size_t)p.len,
        (const uint8_t *)a.ptr, (size_t)a.len, (QryptonRngHandle *)(uintptr_t)rng, &qbuf);
    unpin_bytes(env, pk, k);
    unpin_bytes(env, pt, p);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeOpenAuthenticated(
    JNIEnv *env, jclass cls, jbyteArray vk, jlong sk, jbyteArray wire, jbyteArray aad) {
    (void)cls;
    if (vk == NULL || (*env)->GetArrayLength(env, vk) != (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes v = pin_bytes(env, vk);
    JniBytes w = pin_bytes(env, wire);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_open_authenticated(
        (const uint8_t *)v.ptr, (const QryptonKemSecretKeyHandle *)(uintptr_t)sk,
        (const uint8_t *)w.ptr, (size_t)w.len, (const uint8_t *)a.ptr, (size_t)a.len, &qbuf);
    unpin_bytes(env, vk, v);
    unpin_bytes(env, wire, w);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSealStream(
    JNIEnv *env, jclass cls, jbyteArray pk, jbyteArray pt, jbyteArray aad, jint chunk_size, jlong rng) {
    (void)cls;
    if (pk == NULL || (*env)->GetArrayLength(env, pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes k = pin_bytes(env, pk);
    JniBytes p = pin_bytes(env, pt);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_seal_stream(
        (const uint8_t *)k.ptr, (const uint8_t *)p.ptr, (size_t)p.len,
        (const uint8_t *)a.ptr, (size_t)a.len, (uint32_t)chunk_size,
        (QryptonRngHandle *)(uintptr_t)rng, &qbuf);
    unpin_bytes(env, pk, k);
    unpin_bytes(env, pt, p);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeOpenStream(
    JNIEnv *env, jclass cls, jlong sk, jbyteArray stream, jbyteArray aad) {
    (void)cls;
    JniBytes s = pin_bytes(env, stream);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_open_stream(
        (const QryptonKemSecretKeyHandle *)(uintptr_t)sk,
        (const uint8_t *)s.ptr, (size_t)s.len,
        (const uint8_t *)a.ptr, (size_t)a.len, &qbuf);
    unpin_bytes(env, stream, s);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSealStreamAuthenticated(
    JNIEnv *env, jclass cls, jlong sender_sk, jbyteArray pk, jbyteArray pt, jbyteArray aad, jint chunk_size, jlong rng) {
    (void)cls;
    if (pk == NULL || (*env)->GetArrayLength(env, pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes k = pin_bytes(env, pk);
    JniBytes p = pin_bytes(env, pt);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_seal_stream_authenticated(
        (const QryptonSigningKeyHandle *)(uintptr_t)sender_sk,
        (const uint8_t *)k.ptr, (const uint8_t *)p.ptr, (size_t)p.len,
        (const uint8_t *)a.ptr, (size_t)a.len, (uint32_t)chunk_size,
        (QryptonRngHandle *)(uintptr_t)rng, &qbuf);
    unpin_bytes(env, pk, k);
    unpin_bytes(env, pt, p);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeOpenStreamAuthenticated(
    JNIEnv *env, jclass cls, jbyteArray vk, jlong sk, jbyteArray stream, jbyteArray aad) {
    (void)cls;
    if (vk == NULL || (*env)->GetArrayLength(env, vk) != (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return NULL;
    }
    JniBytes v = pin_bytes(env, vk);
    JniBytes s = pin_bytes(env, stream);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_open_stream_authenticated(
        (const uint8_t *)v.ptr, (const QryptonKemSecretKeyHandle *)(uintptr_t)sk,
        (const uint8_t *)s.ptr, (size_t)s.len, (const uint8_t *)a.ptr, (size_t)a.len, &qbuf);
    unpin_bytes(env, vk, v);
    unpin_bytes(env, stream, s);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSealFile(
    JNIEnv *env, jclass cls, jbyteArray pk, jstring in_path, jstring out_path, jbyteArray aad, jint chunk_size, jlong rng) {
    (void)cls;
    if (in_path == NULL || out_path == NULL) {
        throw_qrypton(env, QRYPTON_ERR_NULL_POINTER);
        return 0;
    }
    if (pk == NULL || (*env)->GetArrayLength(env, pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    const char *in_c = (*env)->GetStringUTFChars(env, in_path, NULL);
    const char *out_c = (*env)->GetStringUTFChars(env, out_path, NULL);
    JniBytes k = pin_bytes(env, pk);
    JniBytes a = pin_bytes(env, aad);
    uint64_t processed = 0;
    QryptonStatus st = qrypton_seal_file(
        (const uint8_t *)k.ptr, in_c, out_c,
        (const uint8_t *)a.ptr, (size_t)a.len, (uint32_t)chunk_size,
        (QryptonRngHandle *)(uintptr_t)rng, &processed);
    unpin_bytes(env, pk, k);
    unpin_bytes(env, aad, a);
    if (in_c != NULL) (*env)->ReleaseStringUTFChars(env, in_path, in_c);
    if (out_c != NULL) (*env)->ReleaseStringUTFChars(env, out_path, out_c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)processed;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeOpenFile(
    JNIEnv *env, jclass cls, jlong sk, jstring in_path, jstring out_path, jbyteArray aad) {
    (void)cls;
    if (in_path == NULL || out_path == NULL) {
        throw_qrypton(env, QRYPTON_ERR_NULL_POINTER);
        return 0;
    }
    const char *in_c = (*env)->GetStringUTFChars(env, in_path, NULL);
    const char *out_c = (*env)->GetStringUTFChars(env, out_path, NULL);
    JniBytes a = pin_bytes(env, aad);
    uint64_t processed = 0;
    QryptonStatus st = qrypton_open_file(
        (const QryptonKemSecretKeyHandle *)(uintptr_t)sk, in_c, out_c,
        (const uint8_t *)a.ptr, (size_t)a.len, &processed);
    unpin_bytes(env, aad, a);
    if (in_c != NULL) (*env)->ReleaseStringUTFChars(env, in_path, in_c);
    if (out_c != NULL) (*env)->ReleaseStringUTFChars(env, out_path, out_c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)processed;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSealFileAuthenticated(
    JNIEnv *env, jclass cls, jlong sender_sk, jbyteArray pk, jstring in_path, jstring out_path, jbyteArray aad, jint chunk_size, jlong rng) {
    (void)cls;
    if (in_path == NULL || out_path == NULL) {
        throw_qrypton(env, QRYPTON_ERR_NULL_POINTER);
        return 0;
    }
    if (pk == NULL || (*env)->GetArrayLength(env, pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    const char *in_c = (*env)->GetStringUTFChars(env, in_path, NULL);
    const char *out_c = (*env)->GetStringUTFChars(env, out_path, NULL);
    JniBytes k = pin_bytes(env, pk);
    JniBytes a = pin_bytes(env, aad);
    uint64_t processed = 0;
    QryptonStatus st = qrypton_seal_file_authenticated(
        (const QryptonSigningKeyHandle *)(uintptr_t)sender_sk,
        (const uint8_t *)k.ptr, in_c, out_c,
        (const uint8_t *)a.ptr, (size_t)a.len, (uint32_t)chunk_size,
        (QryptonRngHandle *)(uintptr_t)rng, &processed);
    unpin_bytes(env, pk, k);
    unpin_bytes(env, aad, a);
    if (in_c != NULL) (*env)->ReleaseStringUTFChars(env, in_path, in_c);
    if (out_c != NULL) (*env)->ReleaseStringUTFChars(env, out_path, out_c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)processed;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeOpenFileAuthenticated(
    JNIEnv *env, jclass cls, jbyteArray vk, jlong sk, jstring in_path, jstring out_path, jbyteArray aad) {
    (void)cls;
    if (in_path == NULL || out_path == NULL) {
        throw_qrypton(env, QRYPTON_ERR_NULL_POINTER);
        return 0;
    }
    if (vk == NULL || (*env)->GetArrayLength(env, vk) != (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    const char *in_c = (*env)->GetStringUTFChars(env, in_path, NULL);
    const char *out_c = (*env)->GetStringUTFChars(env, out_path, NULL);
    JniBytes v = pin_bytes(env, vk);
    JniBytes a = pin_bytes(env, aad);
    uint64_t processed = 0;
    QryptonStatus st = qrypton_open_file_authenticated(
        (const uint8_t *)v.ptr, (const QryptonKemSecretKeyHandle *)(uintptr_t)sk,
        in_c, out_c, (const uint8_t *)a.ptr, (size_t)a.len, &processed);
    unpin_bytes(env, vk, v);
    unpin_bytes(env, aad, a);
    if (in_c != NULL) (*env)->ReleaseStringUTFChars(env, in_path, in_c);
    if (out_c != NULL) (*env)->ReleaseStringUTFChars(env, out_path, out_c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)processed;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSessionInitiate(
    JNIEnv *env, jclass cls, jbyteArray pk, jbyteArray ctx, jlong rng, jbyteArray out_init) {
    (void)cls;
    if (pk == NULL || (*env)->GetArrayLength(env, pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN ||
        out_init == NULL || (*env)->GetArrayLength(env, out_init) != (jsize)QRYPTON_HANDSHAKE_INIT_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    JniBytes k = pin_bytes(env, pk);
    JniBytes c = pin_bytes(env, ctx);
    QryptonPendingSessionHandle *pending = NULL;
    uint8_t init_buf[QRYPTON_HANDSHAKE_INIT_LEN];
    QryptonStatus st = qrypton_session_initiate(
        (const uint8_t *)k.ptr, (const uint8_t *)c.ptr, (size_t)c.len,
        (QryptonRngHandle *)(uintptr_t)rng, &pending, init_buf);
    unpin_bytes(env, pk, k);
    unpin_bytes(env, ctx, c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_init, 0, (jsize)QRYPTON_HANDSHAKE_INIT_LEN, (const jbyte *)init_buf);
    return (jlong)(uintptr_t)pending;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSessionRespond(
    JNIEnv *env, jclass cls, jlong sk, jbyteArray init, jbyteArray ctx, jlong rng, jbyteArray out_resp) {
    (void)cls;
    if (init == NULL || (*env)->GetArrayLength(env, init) != (jsize)QRYPTON_HANDSHAKE_INIT_LEN ||
        out_resp == NULL || (*env)->GetArrayLength(env, out_resp) != (jsize)QRYPTON_HANDSHAKE_RESPONSE_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    JniBytes i = pin_bytes(env, init);
    JniBytes c = pin_bytes(env, ctx);
    QryptonSessionHandle *sess = NULL;
    uint8_t resp_buf[QRYPTON_HANDSHAKE_RESPONSE_LEN];
    QryptonStatus st = qrypton_session_respond(
        (const QryptonKemSecretKeyHandle *)(uintptr_t)sk,
        (const uint8_t *)i.ptr, (const uint8_t *)c.ptr, (size_t)c.len,
        (QryptonRngHandle *)(uintptr_t)rng, &sess, resp_buf);
    unpin_bytes(env, init, i);
    unpin_bytes(env, ctx, c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_resp, 0, (jsize)QRYPTON_HANDSHAKE_RESPONSE_LEN, (const jbyte *)resp_buf);
    return (jlong)(uintptr_t)sess;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSessionPendingFinish(
    JNIEnv *env, jclass cls, jlong pending_h, jbyteArray resp) {
    (void)cls;
    if (resp == NULL || (*env)->GetArrayLength(env, resp) != (jsize)QRYPTON_HANDSHAKE_RESPONSE_LEN) {
        qrypton_session_pending_free((QryptonPendingSessionHandle *)(uintptr_t)pending_h);
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    QryptonPendingSessionHandle *pending = (QryptonPendingSessionHandle *)(uintptr_t)pending_h;
    JniBytes r = pin_bytes(env, resp);
    QryptonSessionHandle *sess = NULL;
    QryptonStatus st = qrypton_session_pending_finish(&pending, (const uint8_t *)r.ptr, &sess);
    unpin_bytes(env, resp, r);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)(uintptr_t)sess;
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeSessionPendingFree(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    qrypton_session_pending_free((QryptonPendingSessionHandle *)(uintptr_t)h);
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSessionInitiateAuthenticated(
    JNIEnv *env, jclass cls, jlong initiator_sig_sk, jbyteArray responder_vk, jbyteArray responder_pk, jbyteArray ctx, jlong rng, jbyteArray out_init) {
    (void)cls;
    if (responder_vk == NULL || (*env)->GetArrayLength(env, responder_vk) != (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN ||
        responder_pk == NULL || (*env)->GetArrayLength(env, responder_pk) != (jsize)QRYPTON_KEM_PUBLIC_KEY_LEN ||
        out_init == NULL || (*env)->GetArrayLength(env, out_init) != (jsize)QRYPTON_AUTH_HANDSHAKE_INIT_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    JniBytes rvk = pin_bytes(env, responder_vk);
    JniBytes rpk = pin_bytes(env, responder_pk);
    JniBytes c = pin_bytes(env, ctx);
    QryptonPendingAuthSessionHandle *pending = NULL;
    uint8_t init_buf[QRYPTON_AUTH_HANDSHAKE_INIT_LEN];
    QryptonStatus st = qrypton_session_initiate_authenticated(
        (const QryptonSigningKeyHandle *)(uintptr_t)initiator_sig_sk,
        (const uint8_t *)rvk.ptr, (const uint8_t *)rpk.ptr,
        (const uint8_t *)c.ptr, (size_t)c.len,
        (QryptonRngHandle *)(uintptr_t)rng, &pending, init_buf);
    unpin_bytes(env, responder_vk, rvk);
    unpin_bytes(env, responder_pk, rpk);
    unpin_bytes(env, ctx, c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_init, 0, (jsize)QRYPTON_AUTH_HANDSHAKE_INIT_LEN, (const jbyte *)init_buf);
    return (jlong)(uintptr_t)pending;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSessionRespondAuthenticated(
    JNIEnv *env, jclass cls, jlong responder_sig_sk, jlong responder_sk, jbyteArray initiator_vk, jbyteArray init, jbyteArray ctx, jlong rng, jbyteArray out_resp) {
    (void)cls;
    if (initiator_vk == NULL || (*env)->GetArrayLength(env, initiator_vk) != (jsize)QRYPTON_SIG_VERIFYING_KEY_LEN ||
        init == NULL || (*env)->GetArrayLength(env, init) != (jsize)QRYPTON_AUTH_HANDSHAKE_INIT_LEN ||
        out_resp == NULL || (*env)->GetArrayLength(env, out_resp) != (jsize)QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN) {
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    JniBytes ivk = pin_bytes(env, initiator_vk);
    JniBytes i = pin_bytes(env, init);
    JniBytes c = pin_bytes(env, ctx);
    QryptonSessionHandle *sess = NULL;
    uint8_t resp_buf[QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN];
    QryptonStatus st = qrypton_session_respond_authenticated(
        (const QryptonSigningKeyHandle *)(uintptr_t)responder_sig_sk,
        (const QryptonKemSecretKeyHandle *)(uintptr_t)responder_sk,
        (const uint8_t *)ivk.ptr, (const uint8_t *)i.ptr,
        (const uint8_t *)c.ptr, (size_t)c.len,
        (QryptonRngHandle *)(uintptr_t)rng, &sess, resp_buf);
    unpin_bytes(env, initiator_vk, ivk);
    unpin_bytes(env, init, i);
    unpin_bytes(env, ctx, c);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    (*env)->SetByteArrayRegion(env, out_resp, 0, (jsize)QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN, (const jbyte *)resp_buf);
    return (jlong)(uintptr_t)sess;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSessionPendingAuthFinish(
    JNIEnv *env, jclass cls, jlong pending_h, jbyteArray resp) {
    (void)cls;
    if (resp == NULL || (*env)->GetArrayLength(env, resp) != (jsize)QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN) {
        qrypton_session_pending_auth_free((QryptonPendingAuthSessionHandle *)(uintptr_t)pending_h);
        throw_qrypton(env, QRYPTON_ERR_INVALID_LENGTH);
        return 0;
    }
    QryptonPendingAuthSessionHandle *pending = (QryptonPendingAuthSessionHandle *)(uintptr_t)pending_h;
    JniBytes r = pin_bytes(env, resp);
    QryptonSessionHandle *sess = NULL;
    QryptonStatus st = qrypton_session_pending_auth_finish(&pending, (const uint8_t *)r.ptr, &sess);
    unpin_bytes(env, resp, r);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)(uintptr_t)sess;
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeSessionPendingAuthFree(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    qrypton_session_pending_auth_free((QryptonPendingAuthSessionHandle *)(uintptr_t)h);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSessionId(JNIEnv *env, jclass cls, jlong sess) {
    (void)cls;
    uint8_t sid[QRYPTON_SESSION_ID_LEN];
    QryptonStatus st = qrypton_session_id((const QryptonSessionHandle *)(uintptr_t)sess, sid);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)QRYPTON_SESSION_ID_LEN);
    if (out != NULL) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)QRYPTON_SESSION_ID_LEN, (const jbyte *)sid);
    }
    return out;
}

JNIEXPORT jlong JNICALL Java_io_qrypton_Qrypton_nativeSessionEpoch(JNIEnv *env, jclass cls, jlong sess) {
    (void)cls;
    uint64_t ep = 0;
    QryptonStatus st = qrypton_session_epoch((const QryptonSessionHandle *)(uintptr_t)sess, &ep);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return 0;
    }
    return (jlong)ep;
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSessionEncrypt(
    JNIEnv *env, jclass cls, jlong sess, jbyteArray pt, jbyteArray aad) {
    (void)cls;
    JniBytes p = pin_bytes(env, pt);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_session_encrypt(
        (QryptonSessionHandle *)(uintptr_t)sess,
        (const uint8_t *)p.ptr, (size_t)p.len,
        (const uint8_t *)a.ptr, (size_t)a.len, &qbuf);
    unpin_bytes(env, pt, p);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSessionRatchetSend(
    JNIEnv *env, jclass cls, jlong sess, jbyteArray pt, jbyteArray aad, jlong rng) {
    (void)cls;
    JniBytes p = pin_bytes(env, pt);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_session_ratchet_send(
        (QryptonSessionHandle *)(uintptr_t)sess,
        (const uint8_t *)p.ptr, (size_t)p.len,
        (const uint8_t *)a.ptr, (size_t)a.len,
        (QryptonRngHandle *)(uintptr_t)rng, &qbuf);
    unpin_bytes(env, pt, p);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT jbyteArray JNICALL Java_io_qrypton_Qrypton_nativeSessionDecrypt(
    JNIEnv *env, jclass cls, jlong sess, jbyteArray wire, jbyteArray aad) {
    (void)cls;
    JniBytes w = pin_bytes(env, wire);
    JniBytes a = pin_bytes(env, aad);
    QryptonBuffer qbuf = {0};
    QryptonStatus st = qrypton_session_decrypt(
        (QryptonSessionHandle *)(uintptr_t)sess,
        (const uint8_t *)w.ptr, (size_t)w.len,
        (const uint8_t *)a.ptr, (size_t)a.len, &qbuf);
    unpin_bytes(env, wire, w);
    unpin_bytes(env, aad, a);
    if (st != QRYPTON_OK) {
        throw_qrypton(env, st);
        return NULL;
    }
    return take_qbuf(env, &qbuf);
}

JNIEXPORT void JNICALL Java_io_qrypton_Qrypton_nativeSessionFree(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    qrypton_session_free((QryptonSessionHandle *)(uintptr_t)h);
}
