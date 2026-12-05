import io.qrypton.Qrypton;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public final class QryptonTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws Exception {
        check("0.1.1".equals(Qrypton.version()), "version mismatch");
        Qrypton.hardenProcess();

        byte[] msg = "Java JNI zero-trust post-quantum message".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "java-aad".getBytes(StandardCharsets.UTF_8);

        try (Qrypton.Rng rng = new Qrypton.Rng();
             Qrypton.KemSecretKey bobSk = Qrypton.KemSecretKey.generate(rng);
             Qrypton.SigningKey aliceSk = Qrypton.SigningKey.generate(rng)) {

            check("QryptonKemSecretKey([REDACTED])".equals(bobSk.toString()), "redaction check");

            byte[] env = Qrypton.sealAuthenticated(aliceSk, bobSk.publicKey(), msg, aad, rng);
            byte[] pt = Qrypton.openAuthenticated(aliceSk.verifyingKey(), bobSk, env, aad);
            check(Arrays.equals(pt, msg), "envelope roundtrip mismatch");
            Qrypton.secureZero(pt);

            byte[] st = Qrypton.sealStreamAuthenticated(aliceSk, bobSk.publicKey(), msg, aad, 1024, rng);
            check(Arrays.equals(Qrypton.openStreamAuthenticated(aliceSk.verifyingKey(), bobSk, st, aad), msg),
                    "auth stream roundtrip mismatch");

            env[env.length - 3] ^= 0x01;
            boolean threw = false;
            try {
                Qrypton.openAuthenticated(aliceSk.verifyingKey(), bobSk, env, aad);
            } catch (Qrypton.QryptonException e) {
                check(e.getCode() == Qrypton.ERR_VERIFICATION_FAILED, "expected VERIFICATION_FAILED");
                threw = true;
            }
            check(threw, "tampered envelope must fail");

            Qrypton.InitResult initRes = Qrypton.Session.initiate(bobSk.publicKey(), aad, rng);
            try (Qrypton.PendingSession pending = initRes.pending) {
                Qrypton.RespondResult respRes = Qrypton.Session.respond(bobSk, initRes.initMessage, aad, rng);
                try (Qrypton.Session bob = respRes.session;
                     Qrypton.Session alice = pending.finish(respRes.responseMessage)) {
                    byte[] w = alice.ratchetSend(msg, aad, rng);
                    byte[] dec = bob.decrypt(w, aad);
                    check(Arrays.equals(dec, msg), "ratchet roundtrip mismatch");
                    check(bob.epoch() == 1L, "expected epoch 1");
                }
            }

            // RNG fill, Fingerprints, HKDF, Anonymous STREAM, Constant-RAM File Streaming, SLH-DSA, Mutual Auth Ratchet.
            check(rng.randomBytes(32).length == 32, "rng fill length");
            check(!Arrays.equals(
                    Qrypton.kemPublicKeyFingerprint(bobSk.publicKey()),
                    Qrypton.sigVerifyingKeyFingerprint(aliceSk.verifyingKey())), "fp mismatch");
            byte[] okm1 = Qrypton.hkdfSha3512("salt".getBytes(StandardCharsets.UTF_8),
                    "ikm".getBytes(StandardCharsets.UTF_8), "info-1".getBytes(StandardCharsets.UTF_8), 32);
            byte[] okm2 = Qrypton.hkdfSha3512("salt".getBytes(StandardCharsets.UTF_8),
                    "ikm".getBytes(StandardCharsets.UTF_8), "info-2".getBytes(StandardCharsets.UTF_8), 32);
            check(okm1.length == 32 && !Arrays.equals(okm1, okm2), "hkdf check");
            Qrypton.secureZero(okm1);
            Qrypton.secureZero(okm2);

            byte[] anonSt = Qrypton.sealStream(bobSk.publicKey(), msg, aad, 1024, rng);
            check(Arrays.equals(Qrypton.openStream(bobSk, anonSt, aad), msg), "anon stream mismatch");

            Path td = Files.createTempDirectory("qrypton-java-");
            try {
                Path pIn = td.resolve("in.bin");
                Path pEnc = td.resolve("enc.qrypton");
                Path pDec = td.resolve("dec.bin");
                Files.write(pIn, msg);
                check(Qrypton.sealFile(bobSk.publicKey(), pIn.toString(), pEnc.toString(), aad, 1024, rng) == msg.length, "sealFile");
                check(Qrypton.openFile(bobSk, pEnc.toString(), pDec.toString(), aad) == msg.length, "openFile");
                check(Arrays.equals(Files.readAllBytes(pDec), msg), "openFile content");
                check(Qrypton.sealFileAuthenticated(aliceSk, bobSk.publicKey(), pIn.toString(), pEnc.toString(), aad, 1024, rng) == msg.length, "sealFileAuth");
                check(Qrypton.openFileAuthenticated(aliceSk.verifyingKey(), bobSk, pEnc.toString(), pDec.toString(), aad) == msg.length, "openFileAuth");
                check(Arrays.equals(Files.readAllBytes(pDec), msg), "openFileAuth content");
                try (Qrypton.AeadKey fk = Qrypton.AeadKey.generate(rng)) {
                    check(fk.encryptFile(pIn.toString(), pEnc.toString(), aad, 1024, rng) == msg.length, "aead encFile");
                    check(fk.decryptFile(pEnc.toString(), pDec.toString(), aad) == msg.length, "aead decFile");
                    check(Arrays.equals(Files.readAllBytes(pDec), msg), "aead decFile content");
                }
            } finally {
                Files.deleteIfExists(td.resolve("in.bin"));
                Files.deleteIfExists(td.resolve("enc.qrypton"));
                Files.deleteIfExists(td.resolve("dec.bin"));
                Files.deleteIfExists(td);
            }

            try (Qrypton.SlhDsa256fKey slhF = Qrypton.SlhDsa256fKey.generate(rng)) {
                byte[] rawF = slhF.exportBytes();
                try (Qrypton.SlhDsa256fKey slhFRt = Qrypton.SlhDsa256fKey.fromBytes(rawF)) {
                    check(Arrays.equals(slhFRt.verifyingKey(), slhF.verifyingKey()), "slh256f vk");
                    check(Qrypton.slhDsa256fVerifyingKeyFingerprint(slhF.verifyingKey()).length == 32, "slh256f fp");
                    byte[] sigF = slhFRt.sign(msg, "java-slh-f".getBytes(StandardCharsets.UTF_8), rng);
                    check(sigF.length == Qrypton.SLH_DSA_256F_SIG_LEN, "slh256f sig len");
                    Qrypton.slhDsa256fVerify(slhF.verifyingKey(), msg, "java-slh-f".getBytes(StandardCharsets.UTF_8), sigF);
                } finally {
                    Qrypton.secureZero(rawF);
                }
            }

            try (Qrypton.SlhDsa256sKey slhS = Qrypton.SlhDsa256sKey.generate(rng)) {
                byte[] rawS = slhS.exportBytes();
                try (Qrypton.SlhDsa256sKey slhSRt = Qrypton.SlhDsa256sKey.fromBytes(rawS)) {
                    check(Arrays.equals(slhSRt.verifyingKey(), slhS.verifyingKey()), "slh256s vk");
                    check(Qrypton.slhDsa256sVerifyingKeyFingerprint(slhS.verifyingKey()).length == 32, "slh256s fp");
                    byte[] sigS = slhSRt.sign(msg, "java-slh-s".getBytes(StandardCharsets.UTF_8), rng);
                    check(sigS.length == Qrypton.SLH_DSA_256S_SIG_LEN, "slh256s sig len");
                    Qrypton.slhDsa256sVerify(slhS.verifyingKey(), msg, "java-slh-s".getBytes(StandardCharsets.UTF_8), sigS);
                } finally {
                    Qrypton.secureZero(rawS);
                }
            }

            try (Qrypton.SigningKey bobSig = Qrypton.SigningKey.generate(rng)) {
                Qrypton.AuthInitResult aInit = Qrypton.Session.initiateAuthenticated(
                        aliceSk, bobSig.verifyingKey(), bobSk.publicKey(), aad, rng);
                try (Qrypton.PendingAuthenticatedSession apend = aInit.pending) {
                    Qrypton.RespondResult aResp = Qrypton.Session.respondAuthenticated(
                            bobSig, bobSk, aliceSk.verifyingKey(), aInit.initMessage, aad, rng);
                    try (Qrypton.Session abob = aResp.session;
                         Qrypton.Session aalice = apend.finish(aResp.responseMessage)) {
                        check(Arrays.equals(aalice.sessionId(), abob.sessionId()), "auth session id");
                        byte[] aw = aalice.encrypt(msg, aad);
                        check(Arrays.equals(abob.decrypt(aw, aad), msg), "auth session roundtrip");
                    }
                }
            }
        }
        System.out.println("[Java] All Qrypton JNI checks passed!");
    }
}
