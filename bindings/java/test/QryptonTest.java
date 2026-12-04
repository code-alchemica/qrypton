import io.qrypton.Qrypton;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class QryptonTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) {
        check("0.1.0".equals(Qrypton.version()), "version mismatch");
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
        }
        System.out.println("[Java] All Qrypton JNI checks passed!");
    }
}
