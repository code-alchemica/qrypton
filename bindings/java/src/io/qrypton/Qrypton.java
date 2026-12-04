package io.qrypton;

import java.io.File;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Idiomatic, zero-dependency Java bindings for Qrypton Post-Quantum Cryptography.
 *
 * <p>Every secret key, RNG, and PQ Double Ratchet session lives inside a Rust-owned opaque
 * handle and implements {@link AutoCloseable} for deterministic memory zeroization via
 * try-with-resources.
 */
public final class Qrypton {
    public static final int KEM_PUBLIC_KEY_LEN = 1600;
    public static final int KEM_CIPHERTEXT_LEN = 1600;
    public static final int KEM_SECRET_SEED_LEN = 96;
    public static final int SHARED_SECRET_LEN = 32;
    public static final int SIG_VERIFYING_KEY_LEN = 2624;
    public static final int SIG_SIGNATURE_LEN = 4691;
    public static final int SIG_SECRET_SEED_LEN = 64;
    public static final int AEAD_KEY_LEN = 32;
    public static final int SESSION_ID_LEN = 32;
    public static final int HANDSHAKE_INIT_LEN = 3200;
    public static final int HANDSHAKE_RESPONSE_LEN = 3200;

    public static final int ERR_INVALID_LENGTH = 1;
    public static final int ERR_UNSUPPORTED_VERSION = 3;
    public static final int ERR_AUTHENTICATION_FAILED = 5;
    public static final int ERR_VERIFICATION_FAILED = 6;
    public static final int ERR_INVALID_STATE = 11;

    static {
        String explicit = System.getenv("QRYPTON_JNI_LIB_PATH");
        if (explicit != null && new File(explicit).isFile()) {
            System.load(explicit);
        } else {
            System.loadLibrary("qrypton_jni");
        }
    }

    private Qrypton() {}

    public static final class QryptonException extends RuntimeException {
        private final int code;

        public QryptonException(int code, String message) {
            super(message);
            this.code = code;
        }

        public int getCode() {
            return code;
        }
    }

    public static native String version();

    public static native void hardenProcess();

    public static native void secureZero(byte[] buf);

    private static native long nativeRngNew();
    private static native void nativeRngFree(long h);

    private static native long nativeKemGenerate(long rng, byte[] outPk);
    private static native long nativeKemFromSeed(byte[] seed, byte[] outPk);
    private static native byte[] nativeKemExportSeed(long sk);
    private static native byte[] nativeKemEncapsulate(byte[] pk, long rng, byte[] outCt);
    private static native byte[] nativeKemDecapsulate(long sk, byte[] ct);
    private static native void nativeKemFree(long h);

    private static native long nativeSigGenerate(long rng, byte[] outVk);
    private static native long nativeSigFromSeed(byte[] seed, byte[] outVk);
    private static native byte[] nativeSigExportSeed(long sk);
    private static native byte[] nativeSigSign(long sk, byte[] msg, byte[] ctx, long rng);
    private static native void nativeSigVerify(byte[] vk, byte[] msg, byte[] ctx, byte[] sig);
    private static native void nativeSigFree(long h);

    private static native long nativeAeadGenerate(long rng);
    private static native long nativeAeadFromBytes(byte[] raw);
    private static native byte[] nativeAeadEncrypt(long key, byte[] pt, byte[] aad, long rng);
    private static native byte[] nativeAeadDecrypt(long key, byte[] ct, byte[] aad);
    private static native void nativeAeadFree(long h);

    private static native byte[] nativeSeal(byte[] recipientPk, byte[] pt, byte[] aad, long rng);
    private static native byte[] nativeOpen(long recipientSk, byte[] env, byte[] aad);
    private static native byte[] nativeSealAuthenticated(
            long senderSk, byte[] recipientPk, byte[] pt, byte[] aad, long rng);
    private static native byte[] nativeOpenAuthenticated(
            byte[] senderVk, long recipientSk, byte[] env, byte[] aad);
    private static native byte[] nativeSealStreamAuthenticated(
            long senderSk, byte[] recipientPk, byte[] pt, byte[] aad, int chunkSize, long rng);
    private static native byte[] nativeOpenStreamAuthenticated(
            byte[] senderVk, long recipientSk, byte[] stream, byte[] aad);

    private static native long nativeSessionInitiate(
            byte[] responderPk, byte[] ctx, long rng, byte[] outInit);
    private static native long nativeSessionRespond(
            long responderSk, byte[] init, byte[] ctx, long rng, byte[] outResp);
    private static native long nativeSessionPendingFinish(long pending, byte[] resp);
    private static native void nativeSessionPendingFree(long h);
    private static native byte[] nativeSessionId(long sess);
    private static native long nativeSessionEpoch(long sess);
    private static native byte[] nativeSessionEncrypt(long sess, byte[] pt, byte[] aad);
    private static native byte[] nativeSessionRatchetSend(
            long sess, byte[] pt, byte[] aad, long rng);
    private static native byte[] nativeSessionDecrypt(long sess, byte[] wire, byte[] aad);
    private static native void nativeSessionFree(long h);

    private static long requireOpen(AtomicLong slot) {
        long h = slot.get();
        if (h == 0L) {
            throw new QryptonException(ERR_INVALID_STATE, "qrypton: handle closed");
        }
        return h;
    }

    public static final class Rng implements AutoCloseable {
        private final AtomicLong handle;

        public Rng() {
            this.handle = new AtomicLong(nativeRngNew());
        }

        long raw() {
            return requireOpen(handle);
        }

        @Override
        public void close() {
            long h = handle.getAndSet(0L);
            if (h != 0L) {
                nativeRngFree(h);
            }
        }

        @Override
        public String toString() {
            return "QryptonRng([REDACTED])";
        }
    }

    public static final class KemSecretKey implements AutoCloseable {
        private final AtomicLong handle;
        private final byte[] publicKey;

        private KemSecretKey(long handle, byte[] publicKey) {
            this.handle = new AtomicLong(handle);
            this.publicKey = publicKey;
        }

        public static KemSecretKey generate(Rng rng) {
            byte[] pk = new byte[KEM_PUBLIC_KEY_LEN];
            long h = nativeKemGenerate(rng.raw(), pk);
            return new KemSecretKey(h, pk);
        }

        public static KemSecretKey fromSeed(byte[] seed) {
            byte[] pk = new byte[KEM_PUBLIC_KEY_LEN];
            long h = nativeKemFromSeed(seed, pk);
            return new KemSecretKey(h, pk);
        }

        public byte[] publicKey() {
            return publicKey.clone();
        }

        public byte[] exportSeed() {
            return nativeKemExportSeed(raw());
        }

        public byte[] decapsulate(byte[] ciphertext) {
            return nativeKemDecapsulate(raw(), ciphertext);
        }

        long raw() {
            return requireOpen(handle);
        }

        @Override
        public void close() {
            long h = handle.getAndSet(0L);
            if (h != 0L) {
                nativeKemFree(h);
            }
        }

        @Override
        public String toString() {
            return "QryptonKemSecretKey([REDACTED])";
        }
    }

    public static final class SigningKey implements AutoCloseable {
        private final AtomicLong handle;
        private final byte[] verifyingKey;

        private SigningKey(long handle, byte[] verifyingKey) {
            this.handle = new AtomicLong(handle);
            this.verifyingKey = verifyingKey;
        }

        public static SigningKey generate(Rng rng) {
            byte[] vk = new byte[SIG_VERIFYING_KEY_LEN];
            long h = nativeSigGenerate(rng.raw(), vk);
            return new SigningKey(h, vk);
        }

        public static SigningKey fromSeed(byte[] seed) {
            byte[] vk = new byte[SIG_VERIFYING_KEY_LEN];
            long h = nativeSigFromSeed(seed, vk);
            return new SigningKey(h, vk);
        }

        public byte[] verifyingKey() {
            return verifyingKey.clone();
        }

        public byte[] exportSeed() {
            return nativeSigExportSeed(raw());
        }

        public byte[] sign(byte[] msg, byte[] ctx, Rng rng) {
            return nativeSigSign(raw(), msg, ctx, rng.raw());
        }

        long raw() {
            return requireOpen(handle);
        }

        @Override
        public void close() {
            long h = handle.getAndSet(0L);
            if (h != 0L) {
                nativeSigFree(h);
            }
        }

        @Override
        public String toString() {
            return "QryptonSigningKey([REDACTED])";
        }
    }

    public static void verifySignature(byte[] vk, byte[] msg, byte[] ctx, byte[] sig) {
        nativeSigVerify(vk, msg, ctx, sig);
    }

    public static final class AeadKey implements AutoCloseable {
        private final AtomicLong handle;

        private AeadKey(long handle) {
            this.handle = new AtomicLong(handle);
        }

        public static AeadKey generate(Rng rng) {
            return new AeadKey(nativeAeadGenerate(rng.raw()));
        }

        public static AeadKey fromBytes(byte[] raw) {
            return new AeadKey(nativeAeadFromBytes(raw));
        }

        public byte[] encrypt(byte[] plaintext, byte[] aad, Rng rng) {
            return nativeAeadEncrypt(requireOpen(handle), plaintext, aad, rng.raw());
        }

        public byte[] decrypt(byte[] ciphertext, byte[] aad) {
            return nativeAeadDecrypt(requireOpen(handle), ciphertext, aad);
        }

        @Override
        public void close() {
            long h = handle.getAndSet(0L);
            if (h != 0L) {
                nativeAeadFree(h);
            }
        }

        @Override
        public String toString() {
            return "QryptonAeadKey([REDACTED])";
        }
    }

    public static final class KemEncapResult {
        public final byte[] ciphertext;
        public final byte[] sharedSecret;

        KemEncapResult(byte[] ciphertext, byte[] sharedSecret) {
            this.ciphertext = ciphertext;
            this.sharedSecret = sharedSecret;
        }
    }

    public static KemEncapResult kemEncapsulate(byte[] recipientPk, Rng rng) {
        byte[] ct = new byte[KEM_CIPHERTEXT_LEN];
        byte[] ss = nativeKemEncapsulate(recipientPk, rng.raw(), ct);
        return new KemEncapResult(ct, ss);
    }

    public static byte[] seal(byte[] recipientPk, byte[] plaintext, byte[] aad, Rng rng) {
        return nativeSeal(recipientPk, plaintext, aad, rng.raw());
    }

    public static byte[] open(KemSecretKey recipientSk, byte[] envelope, byte[] aad) {
        return nativeOpen(recipientSk.raw(), envelope, aad);
    }

    public static byte[] sealAuthenticated(
            SigningKey senderSk, byte[] recipientPk, byte[] plaintext, byte[] aad, Rng rng) {
        return nativeSealAuthenticated(senderSk.raw(), recipientPk, plaintext, aad, rng.raw());
    }

    public static byte[] openAuthenticated(
            byte[] senderVk, KemSecretKey recipientSk, byte[] envelope, byte[] aad) {
        return nativeOpenAuthenticated(senderVk, recipientSk.raw(), envelope, aad);
    }

    public static byte[] sealStreamAuthenticated(
            SigningKey senderSk, byte[] recipientPk, byte[] plaintext, byte[] aad, int chunkSize, Rng rng) {
        return nativeSealStreamAuthenticated(senderSk.raw(), recipientPk, plaintext, aad, chunkSize, rng.raw());
    }

    public static byte[] openStreamAuthenticated(
            byte[] senderVk, KemSecretKey recipientSk, byte[] stream, byte[] aad) {
        return nativeOpenStreamAuthenticated(senderVk, recipientSk.raw(), stream, aad);
    }

    public static final class InitResult {
        public final PendingSession pending;
        public final byte[] initMessage;

        InitResult(PendingSession pending, byte[] initMessage) {
            this.pending = pending;
            this.initMessage = initMessage;
        }
    }

    public static final class RespondResult {
        public final Session session;
        public final byte[] responseMessage;

        RespondResult(Session session, byte[] responseMessage) {
            this.session = session;
            this.responseMessage = responseMessage;
        }
    }

    public static final class PendingSession implements AutoCloseable {
        private final AtomicLong handle;

        PendingSession(long handle) {
            this.handle = new AtomicLong(handle);
        }

        public Session finish(byte[] response) {
            long h = handle.getAndSet(0L);
            if (h == 0L) {
                throw new QryptonException(ERR_INVALID_STATE, "qrypton: pending session already used");
            }
            return new Session(nativeSessionPendingFinish(h, response));
        }

        @Override
        public void close() {
            long h = handle.getAndSet(0L);
            if (h != 0L) {
                nativeSessionPendingFree(h);
            }
        }
    }

    public static final class Session implements AutoCloseable {
        private final AtomicLong handle;

        Session(long handle) {
            this.handle = new AtomicLong(handle);
        }

        public static InitResult initiate(byte[] responderPk, byte[] context, Rng rng) {
            byte[] init = new byte[HANDSHAKE_INIT_LEN];
            long p = nativeSessionInitiate(responderPk, context, rng.raw(), init);
            return new InitResult(new PendingSession(p), init);
        }

        public static RespondResult respond(
                KemSecretKey responderSk, byte[] init, byte[] context, Rng rng) {
            byte[] resp = new byte[HANDSHAKE_RESPONSE_LEN];
            long s = nativeSessionRespond(responderSk.raw(), init, context, rng.raw(), resp);
            return new RespondResult(new Session(s), resp);
        }

        public byte[] sessionId() {
            return nativeSessionId(requireOpen(handle));
        }

        public long epoch() {
            return nativeSessionEpoch(requireOpen(handle));
        }

        public byte[] encrypt(byte[] plaintext, byte[] aad) {
            return nativeSessionEncrypt(requireOpen(handle), plaintext, aad);
        }

        public byte[] ratchetSend(byte[] plaintext, byte[] aad, Rng rng) {
            return nativeSessionRatchetSend(requireOpen(handle), plaintext, aad, rng.raw());
        }

        public byte[] decrypt(byte[] wire, byte[] aad) {
            return nativeSessionDecrypt(requireOpen(handle), wire, aad);
        }

        @Override
        public void close() {
            long h = handle.getAndSet(0L);
            if (h != 0L) {
                nativeSessionFree(h);
            }
        }

        @Override
        public String toString() {
            return "QryptonSession([REDACTED])";
        }
    }
}
