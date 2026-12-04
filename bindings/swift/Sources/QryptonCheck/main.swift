import CQrypton
import Foundation
import Qrypton

func must(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
}

do {
    must(Qrypton.version == "0.1.0", "version mismatch")
    try Qrypton.hardenProcess()

    let rng = try QryptonRng()
    let bobSk = try QryptonKemSecretKey.generate(rng: rng)
    let aliceSk = try QryptonSigningKey.generate(rng: rng)
    must(String(describing: bobSk) == "QryptonKemSecretKey([REDACTED])", "redaction check")

    let msg = Data("Swift 6 zero-trust post-quantum message".utf8)
    let aad = Data("swift-aad".utf8)
    let ctx = Data("swift-ctx".utf8)

    let sig = try aliceSk.sign(message: msg, context: ctx, rng: rng)
    try Qrypton.verifySignature(verifyingKey: aliceSk.verifyingKey, message: msg, context: ctx, signature: sig)

    var env = try Qrypton.sealAuthenticated(
        sender: aliceSk, recipientPublicKey: bobSk.publicKey, plaintext: msg, aad: aad, rng: rng
    )
    let pt = try Qrypton.openAuthenticated(
        senderVerifyingKey: aliceSk.verifyingKey, recipient: bobSk, envelope: env, aad: aad
    )
    must(pt == msg, "envelope roundtrip mismatch")

    env[env.count - 1] ^= 0x01
    var rejected = false
    do {
        _ = try Qrypton.openAuthenticated(
            senderVerifyingKey: aliceSk.verifyingKey, recipient: bobSk, envelope: env, aad: aad
        )
    } catch let e as QryptonError {
        must(e.code == QRYPTON_ERR_VERIFICATION_FAILED, "expected VERIFICATION_FAILED")
        rejected = true
    }
    must(rejected, "tampered envelope must fail")
    print("[Swift] All Qrypton Swift bindings checks passed!")
} catch {
    fputs("Swift test error: \(error)\n", stderr)
    exit(1)
}
