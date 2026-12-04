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

    let stWire = try Qrypton.sealStreamAuthenticated(
        sender: aliceSk, recipientPublicKey: bobSk.publicKey, plaintext: msg, aad: aad, chunkSize: 1024, rng: rng
    )
    let stPt = try Qrypton.openStreamAuthenticated(
        senderVerifyingKey: aliceSk.verifyingKey, recipient: bobSk, stream: stWire, aad: aad
    )
    must(stPt == msg, "auth stream roundtrip mismatch")

    let (pending, hsInit) = try QryptonSession.initiate(responderPublicKey: bobSk.publicKey, context: ctx, rng: rng)
    let (bobSess, hsResp) = try QryptonSession.respond(responder: bobSk, initMessage: hsInit, context: ctx, rng: rng)
    let aliceSess = try pending.finish(response: hsResp)
    must(try aliceSess.sessionId() == bobSess.sessionId(), "session id mismatch")
    let rw = try aliceSess.ratchetSend(plaintext: msg, aad: aad, rng: rng)
    must(try bobSess.decrypt(wire: rw, aad: aad) == msg, "ratchet roundtrip mismatch")
    must(try bobSess.epoch() == 1, "expected epoch 1")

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
