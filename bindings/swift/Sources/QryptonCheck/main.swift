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

    // Fingerprints, HKDF, Anonymous STREAM, Constant-RAM File Streaming, SLH-DSA, Mutual Auth Ratchet.
    must(try Qrypton.kemPublicKeyFingerprint(bobSk.publicKey) != Qrypton.sigVerifyingKeyFingerprint(aliceSk.verifyingKey), "fp mismatch")
    var okm1 = try Qrypton.hkdfSha3512(salt: Data("salt".utf8), ikm: Data("ikm".utf8), info: Data("info-1".utf8), length: 32)
    var okm2 = try Qrypton.hkdfSha3512(salt: Data("salt".utf8), ikm: Data("ikm".utf8), info: Data("info-2".utf8), length: 32)
    must(okm1.count == 32 && okm1 != okm2, "hkdf check")
    Qrypton.secureZero(&okm1)
    Qrypton.secureZero(&okm2)

    let anonSt = try Qrypton.sealStream(recipientPublicKey: bobSk.publicKey, plaintext: msg, aad: aad, chunkSize: 1024, rng: rng)
    must(try Qrypton.openStream(recipient: bobSk, stream: anonSt, aad: aad) == msg, "anon stream mismatch")

    let fm = FileManager.default
    let tmpDir = fm.temporaryDirectory.appendingPathComponent("qrypton-swift-\(UUID().uuidString)")
    try fm.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: tmpDir) }
    let pIn = tmpDir.appendingPathComponent("in.bin")
    let pEnc = tmpDir.appendingPathComponent("enc.qrypton")
    let pDec = tmpDir.appendingPathComponent("dec.bin")
    try msg.write(to: pIn)
    must(try Qrypton.sealFile(recipientPublicKey: bobSk.publicKey, inputPath: pIn.path, outputPath: pEnc.path, aad: aad, chunkSize: 1024, rng: rng) == UInt64(msg.count), "sealFile")
    must(try Qrypton.openFile(recipient: bobSk, inputPath: pEnc.path, outputPath: pDec.path, aad: aad) == UInt64(msg.count), "openFile")
    must(try Data(contentsOf: pDec) == msg, "openFile content")
    must(try Qrypton.sealFileAuthenticated(sender: aliceSk, recipientPublicKey: bobSk.publicKey, inputPath: pIn.path, outputPath: pEnc.path, aad: aad, chunkSize: 1024, rng: rng) == UInt64(msg.count), "sealFileAuth")
    must(try Qrypton.openFileAuthenticated(senderVerifyingKey: aliceSk.verifyingKey, recipient: bobSk, inputPath: pEnc.path, outputPath: pDec.path, aad: aad) == UInt64(msg.count), "openFileAuth")
    must(try Data(contentsOf: pDec) == msg, "openFileAuth content")
    let fk = try QryptonAeadKey.generate(rng: rng)
    must(try fk.encryptFile(inputPath: pIn.path, outputPath: pEnc.path, aad: aad, chunkSize: 1024, rng: rng) == UInt64(msg.count), "aead encFile")
    must(try fk.decryptFile(inputPath: pEnc.path, outputPath: pDec.path, aad: aad) == UInt64(msg.count), "aead decFile")
    must(try Data(contentsOf: pDec) == msg, "aead decFile content")

    let slhF = try QryptonSlhDsa256fKey.generate(rng: rng)
    var rawF = try slhF.exportBytes()
    let slhFRt = try QryptonSlhDsa256fKey.fromBytes(rawF)
    Qrypton.secureZero(&rawF)
    must(slhFRt.verifyingKey == slhF.verifyingKey, "slh256f vk")
    must(try Qrypton.slhDsa256fVerifyingKeyFingerprint(slhF.verifyingKey).count == 32, "slh256f fp")
    let sigF = try slhFRt.sign(message: msg, context: Data("swift-slh-f".utf8), rng: rng)
    must(sigF.count == Int(QRYPTON_SLH_DSA_256F_SIG_LEN), "slh256f sig len")
    try Qrypton.slhDsa256fVerify(verifyingKey: slhF.verifyingKey, message: msg, context: Data("swift-slh-f".utf8), signature: sigF)

    let slhS = try QryptonSlhDsa256sKey.generate(rng: rng)
    var rawS = try slhS.exportBytes()
    let slhSRt = try QryptonSlhDsa256sKey.fromBytes(rawS)
    Qrypton.secureZero(&rawS)
    must(slhSRt.verifyingKey == slhS.verifyingKey, "slh256s vk")
    must(try Qrypton.slhDsa256sVerifyingKeyFingerprint(slhS.verifyingKey).count == 32, "slh256s fp")
    let sigS = try slhSRt.sign(message: msg, context: Data("swift-slh-s".utf8), rng: rng)
    must(sigS.count == Int(QRYPTON_SLH_DSA_256S_SIG_LEN), "slh256s sig len")
    try Qrypton.slhDsa256sVerify(verifyingKey: slhS.verifyingKey, message: msg, context: Data("swift-slh-s".utf8), signature: sigS)

    let bobSig = try QryptonSigningKey.generate(rng: rng)
    let (apend, ainit) = try QryptonSession.initiateAuthenticated(
        initiatorSigningKey: aliceSk, responderVerifyingKey: bobSig.verifyingKey, responderPublicKey: bobSk.publicKey, context: ctx, rng: rng
    )
    let (abob, aresp) = try QryptonSession.respondAuthenticated(
        responderSigningKey: bobSig, responder: bobSk, initiatorVerifyingKey: aliceSk.verifyingKey, initMessage: ainit, context: ctx, rng: rng
    )
    let aalice = try apend.finish(response: aresp)
    must(try aalice.sessionId() == abob.sessionId(), "auth session id mismatch")
    let aw = try aalice.encrypt(plaintext: msg, aad: aad)
    must(try abob.decrypt(wire: aw, aad: aad) == msg, "auth session roundtrip mismatch")

    print("[Swift] All Qrypton Swift bindings checks passed!")
} catch {
    fputs("Swift test error: \(error)\n", stderr)
    exit(1)
}
