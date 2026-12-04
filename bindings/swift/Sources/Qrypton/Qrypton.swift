import CQrypton
import Foundation

/// Typed opaque error thrown by Qrypton Swift bindings.
public struct QryptonError: Error, Equatable, CustomStringConvertible {
    public let code: Int32
    public let message: String

    public init(code: Int32) {
        self.code = code
        self.message = String(cString: qrypton_status_message(code))
    }

    public var description: String { message }
}

private func check(_ status: QryptonStatus) throws {
    if status != QRYPTON_OK {
        throw QryptonError(code: status)
    }
}

private func takeBuffer(_ buf: inout QryptonBuffer) -> Data {
    defer { qrypton_buffer_free(&buf) }
    guard buf.len > 0, let ptr = buf.data else { return Data() }
    return Data(bytes: ptr, count: buf.len)
}

/// Namespace for top-level Qrypton utilities and envelope operations.
public enum Qrypton {
    public static var version: String { String(cString: qrypton_version()) }

    public static func hardenProcess() throws {
        try check(qrypton_harden_process())
    }

    public static func secureZero(_ data: inout Data) {
        let len = data.count
        guard len > 0 else { return }
        data.withUnsafeMutableBytes { ptr in
            qrypton_secure_zero(ptr.bindMemory(to: UInt8.self).baseAddress, len)
        }
    }

    public static func kemPublicKeyFingerprint(_ publicKey: Data) throws -> Data {
        guard publicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var fp = Data(count: Int(QRYPTON_FINGERPRINT_LEN))
        try publicKey.withUnsafeBytes { pk in
            try fp.withUnsafeMutableBytes { out in
                try check(qrypton_kem_public_key_fingerprint(
                    pk.bindMemory(to: UInt8.self).baseAddress,
                    out.bindMemory(to: UInt8.self).baseAddress
                ))
            }
        }
        return fp
    }

    public static func kemEncapsulate(recipientPublicKey: Data, rng: QryptonRng) throws -> (ciphertext: Data, sharedSecret: Data) {
        guard recipientPublicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var ct = Data(count: Int(QRYPTON_KEM_CIPHERTEXT_LEN))
        var ss = Data(count: Int(QRYPTON_SHARED_SECRET_LEN))
        try recipientPublicKey.withUnsafeBytes { pk in
            try ct.withUnsafeMutableBytes { ctPtr in
                try ss.withUnsafeMutableBytes { ssPtr in
                    try check(qrypton_kem_encapsulate(
                        pk.bindMemory(to: UInt8.self).baseAddress,
                        try rng.raw(),
                        ctPtr.bindMemory(to: UInt8.self).baseAddress,
                        ssPtr.bindMemory(to: UInt8.self).baseAddress
                    ))
                }
            }
        }
        return (ct, ss)
    }

    public static func sigVerifyingKeyFingerprint(_ verifyingKey: Data) throws -> Data {
        guard verifyingKey.count == Int(QRYPTON_SIG_VERIFYING_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var fp = Data(count: Int(QRYPTON_FINGERPRINT_LEN))
        try verifyingKey.withUnsafeBytes { vk in
            try fp.withUnsafeMutableBytes { out in
                try check(qrypton_sig_verifying_key_fingerprint(
                    vk.bindMemory(to: UInt8.self).baseAddress,
                    out.bindMemory(to: UInt8.self).baseAddress
                ))
            }
        }
        return fp
    }

    public static func verifySignature(
        verifyingKey: Data, message: Data, context: Data, signature: Data
    ) throws {
        guard verifyingKey.count == Int(QRYPTON_SIG_VERIFYING_KEY_LEN),
              signature.count == Int(QRYPTON_SIG_SIGNATURE_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        try verifyingKey.withUnsafeBytes { vk in
            try message.withUnsafeBytes { msg in
                try context.withUnsafeBytes { ctx in
                    try signature.withUnsafeBytes { sig in
                        try check(qrypton_sig_verify(
                            vk.bindMemory(to: UInt8.self).baseAddress,
                            msg.bindMemory(to: UInt8.self).baseAddress, message.count,
                            ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                            sig.bindMemory(to: UInt8.self).baseAddress
                        ))
                    }
                }
            }
        }
    }

    public static func slhDsa256fVerifyingKeyFingerprint(_ verifyingKey: Data) throws -> Data {
        guard verifyingKey.count == Int(QRYPTON_SLH_DSA_256F_VK_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var fp = Data(count: Int(QRYPTON_FINGERPRINT_LEN))
        try verifyingKey.withUnsafeBytes { vk in
            try fp.withUnsafeMutableBytes { out in
                try check(qrypton_slh_dsa_256f_verifying_key_fingerprint(
                    vk.bindMemory(to: UInt8.self).baseAddress,
                    out.bindMemory(to: UInt8.self).baseAddress
                ))
            }
        }
        return fp
    }

    public static func slhDsa256fVerify(
        verifyingKey: Data, message: Data, context: Data, signature: Data
    ) throws {
        guard verifyingKey.count == Int(QRYPTON_SLH_DSA_256F_VK_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        try verifyingKey.withUnsafeBytes { vk in
            try message.withUnsafeBytes { msg in
                try context.withUnsafeBytes { ctx in
                    try signature.withUnsafeBytes { sig in
                        try check(qrypton_slh_dsa_256f_verify(
                            vk.bindMemory(to: UInt8.self).baseAddress,
                            msg.bindMemory(to: UInt8.self).baseAddress, message.count,
                            ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                            sig.bindMemory(to: UInt8.self).baseAddress, signature.count
                        ))
                    }
                }
            }
        }
    }

    public static func slhDsa256sVerifyingKeyFingerprint(_ verifyingKey: Data) throws -> Data {
        guard verifyingKey.count == Int(QRYPTON_SLH_DSA_256S_VK_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var fp = Data(count: Int(QRYPTON_FINGERPRINT_LEN))
        try verifyingKey.withUnsafeBytes { vk in
            try fp.withUnsafeMutableBytes { out in
                try check(qrypton_slh_dsa_256s_verifying_key_fingerprint(
                    vk.bindMemory(to: UInt8.self).baseAddress,
                    out.bindMemory(to: UInt8.self).baseAddress
                ))
            }
        }
        return fp
    }

    public static func slhDsa256sVerify(
        verifyingKey: Data, message: Data, context: Data, signature: Data
    ) throws {
        guard verifyingKey.count == Int(QRYPTON_SLH_DSA_256S_VK_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        try verifyingKey.withUnsafeBytes { vk in
            try message.withUnsafeBytes { msg in
                try context.withUnsafeBytes { ctx in
                    try signature.withUnsafeBytes { sig in
                        try check(qrypton_slh_dsa_256s_verify(
                            vk.bindMemory(to: UInt8.self).baseAddress,
                            msg.bindMemory(to: UInt8.self).baseAddress, message.count,
                            ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                            sig.bindMemory(to: UInt8.self).baseAddress, signature.count
                        ))
                    }
                }
            }
        }
    }

    public static func hkdfSha3512(salt: Data, ikm: Data, info: Data, length: Int) throws -> Data {
        guard length >= 0 else { throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH) }
        var out = Data(count: length)
        try salt.withUnsafeBytes { s in
            try ikm.withUnsafeBytes { i in
                try info.withUnsafeBytes { inf in
                    try out.withUnsafeMutableBytes { dst in
                        try check(qrypton_hkdf_sha3_512(
                            s.bindMemory(to: UInt8.self).baseAddress, salt.count,
                            i.bindMemory(to: UInt8.self).baseAddress, ikm.count,
                            inf.bindMemory(to: UInt8.self).baseAddress, info.count,
                            dst.bindMemory(to: UInt8.self).baseAddress, length
                        ))
                    }
                }
            }
        }
        return out
    }

    public static func seal(
        recipientPublicKey: Data, plaintext: Data, aad: Data, rng: QryptonRng
    ) throws -> Data {
        guard recipientPublicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var out = QryptonBuffer()
        try recipientPublicKey.withUnsafeBytes { pk in
            try plaintext.withUnsafeBytes { pt in
                try aad.withUnsafeBytes { ad in
                    try check(qrypton_seal(
                        pk.bindMemory(to: UInt8.self).baseAddress,
                        pt.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                        ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                        try rng.raw(),
                        &out
                    ))
                }
            }
        }
        return takeBuffer(&out)
    }

    public static func open(
        recipient: QryptonKemSecretKey, envelope: Data, aad: Data
    ) throws -> Data {
        var out = QryptonBuffer()
        try envelope.withUnsafeBytes { env in
            try aad.withUnsafeBytes { ad in
                try check(qrypton_open(
                    try recipient.raw(),
                    env.bindMemory(to: UInt8.self).baseAddress, envelope.count,
                    ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                    &out
                ))
            }
        }
        return takeBuffer(&out)
    }

    public static func sealAuthenticated(
        sender: QryptonSigningKey, recipientPublicKey: Data, plaintext: Data, aad: Data, rng: QryptonRng
    ) throws -> Data {
        guard recipientPublicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var out = QryptonBuffer()
        try recipientPublicKey.withUnsafeBytes { pk in
            try plaintext.withUnsafeBytes { pt in
                try aad.withUnsafeBytes { ad in
                    try check(qrypton_seal_authenticated(
                        try sender.raw(),
                        pk.bindMemory(to: UInt8.self).baseAddress,
                        pt.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                        ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                        try rng.raw(),
                        &out
                    ))
                }
            }
        }
        return takeBuffer(&out)
    }

    public static func openAuthenticated(
        senderVerifyingKey: Data, recipient: QryptonKemSecretKey, envelope: Data, aad: Data
    ) throws -> Data {
        guard senderVerifyingKey.count == Int(QRYPTON_SIG_VERIFYING_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var out = QryptonBuffer()
        try senderVerifyingKey.withUnsafeBytes { vk in
            try envelope.withUnsafeBytes { env in
                try aad.withUnsafeBytes { ad in
                    try check(qrypton_open_authenticated(
                        vk.bindMemory(to: UInt8.self).baseAddress,
                        try recipient.raw(),
                        env.bindMemory(to: UInt8.self).baseAddress, envelope.count,
                        ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                        &out
                    ))
                }
            }
        }
        return takeBuffer(&out)
    }

    public static func sealStream(
        recipientPublicKey: Data, plaintext: Data, aad: Data, chunkSize: UInt32, rng: QryptonRng
    ) throws -> Data {
        guard recipientPublicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var out = QryptonBuffer()
        try recipientPublicKey.withUnsafeBytes { pk in
            try plaintext.withUnsafeBytes { pt in
                try aad.withUnsafeBytes { ad in
                    try check(qrypton_seal_stream(
                        pk.bindMemory(to: UInt8.self).baseAddress,
                        pt.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                        ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                        chunkSize,
                        try rng.raw(),
                        &out
                    ))
                }
            }
        }
        return takeBuffer(&out)
    }

    public static func openStream(
        recipient: QryptonKemSecretKey, stream: Data, aad: Data
    ) throws -> Data {
        var out = QryptonBuffer()
        try stream.withUnsafeBytes { st in
            try aad.withUnsafeBytes { ad in
                try check(qrypton_open_stream(
                    try recipient.raw(),
                    st.bindMemory(to: UInt8.self).baseAddress, stream.count,
                    ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                    &out
                ))
            }
        }
        return takeBuffer(&out)
    }

    public static func sealStreamAuthenticated(
        sender: QryptonSigningKey, recipientPublicKey: Data, plaintext: Data, aad: Data, chunkSize: UInt32, rng: QryptonRng
    ) throws -> Data {
        guard recipientPublicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var out = QryptonBuffer()
        try recipientPublicKey.withUnsafeBytes { pk in
            try plaintext.withUnsafeBytes { pt in
                try aad.withUnsafeBytes { ad in
                    try check(qrypton_seal_stream_authenticated(
                        try sender.raw(),
                        pk.bindMemory(to: UInt8.self).baseAddress,
                        pt.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                        ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                        chunkSize,
                        try rng.raw(),
                        &out
                    ))
                }
            }
        }
        return takeBuffer(&out)
    }

    public static func openStreamAuthenticated(
        senderVerifyingKey: Data, recipient: QryptonKemSecretKey, stream: Data, aad: Data
    ) throws -> Data {
        guard senderVerifyingKey.count == Int(QRYPTON_SIG_VERIFYING_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var out = QryptonBuffer()
        try senderVerifyingKey.withUnsafeBytes { vk in
            try stream.withUnsafeBytes { st in
                try aad.withUnsafeBytes { ad in
                    try check(qrypton_open_stream_authenticated(
                        vk.bindMemory(to: UInt8.self).baseAddress,
                        try recipient.raw(),
                        st.bindMemory(to: UInt8.self).baseAddress, stream.count,
                        ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                        &out
                    ))
                }
            }
        }
        return takeBuffer(&out)
    }

    public static func sealFile(
        recipientPublicKey: Data, inputPath: String, outputPath: String, aad: Data, chunkSize: UInt32, rng: QryptonRng
    ) throws -> UInt64 {
        guard recipientPublicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var processed: UInt64 = 0
        try recipientPublicKey.withUnsafeBytes { pk in
            try aad.withUnsafeBytes { ad in
                try inputPath.withCString { inPtr in
                    try outputPath.withCString { outPtr in
                        try check(qrypton_seal_file(
                            pk.bindMemory(to: UInt8.self).baseAddress,
                            inPtr, outPtr,
                            ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                            chunkSize, try rng.raw(), &processed
                        ))
                    }
                }
            }
        }
        return processed
    }

    public static func openFile(
        recipient: QryptonKemSecretKey, inputPath: String, outputPath: String, aad: Data
    ) throws -> UInt64 {
        var processed: UInt64 = 0
        try aad.withUnsafeBytes { ad in
            try inputPath.withCString { inPtr in
                try outputPath.withCString { outPtr in
                    try check(qrypton_open_file(
                        try recipient.raw(), inPtr, outPtr,
                        ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                        &processed
                    ))
                }
            }
        }
        return processed
    }

    public static func sealFileAuthenticated(
        sender: QryptonSigningKey, recipientPublicKey: Data, inputPath: String, outputPath: String, aad: Data, chunkSize: UInt32, rng: QryptonRng
    ) throws -> UInt64 {
        guard recipientPublicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var processed: UInt64 = 0
        try recipientPublicKey.withUnsafeBytes { pk in
            try aad.withUnsafeBytes { ad in
                try inputPath.withCString { inPtr in
                    try outputPath.withCString { outPtr in
                        try check(qrypton_seal_file_authenticated(
                            try sender.raw(),
                            pk.bindMemory(to: UInt8.self).baseAddress,
                            inPtr, outPtr,
                            ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                            chunkSize, try rng.raw(), &processed
                        ))
                    }
                }
            }
        }
        return processed
    }

    public static func openFileAuthenticated(
        senderVerifyingKey: Data, recipient: QryptonKemSecretKey, inputPath: String, outputPath: String, aad: Data
    ) throws -> UInt64 {
        guard senderVerifyingKey.count == Int(QRYPTON_SIG_VERIFYING_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var processed: UInt64 = 0
        try senderVerifyingKey.withUnsafeBytes { vk in
            try aad.withUnsafeBytes { ad in
                try inputPath.withCString { inPtr in
                    try outputPath.withCString { outPtr in
                        try check(qrypton_open_file_authenticated(
                            vk.bindMemory(to: UInt8.self).baseAddress,
                            try recipient.raw(), inPtr, outPtr,
                            ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                            &processed
                        ))
                    }
                }
            }
        }
        return processed
    }
}

public final class QryptonRng: CustomStringConvertible {
    private var handle: OpaquePointer?

    public init() throws {
        var h: OpaquePointer?
        try check(qrypton_rng_new(&h))
        self.handle = h
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            handle = nil
            qrypton_rng_free(h)
        }
    }

    public func randomBytes(_ count: Int) throws -> Data {
        guard count >= 0 else { throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH) }
        if count == 0 { return Data() }
        var out = Data(count: count)
        try out.withUnsafeMutableBytes { ptr in
            try check(qrypton_rng_fill(try raw(), ptr.bindMemory(to: UInt8.self).baseAddress, count))
        }
        return out
    }

    func raw() throws -> OpaquePointer {
        guard let h = handle else { throw QryptonError(code: QRYPTON_ERR_INVALID_STATE) }
        return h
    }

    public var description: String { "QryptonRng([REDACTED])" }
}

public final class QryptonKemSecretKey: CustomStringConvertible {
    private var handle: OpaquePointer?
    public let publicKey: Data

    private init(handle: OpaquePointer, publicKey: Data) {
        self.handle = handle
        self.publicKey = publicKey
    }

    public static func generate(rng: QryptonRng) throws -> QryptonKemSecretKey {
        var h: OpaquePointer?
        var pk = Data(count: Int(QRYPTON_KEM_PUBLIC_KEY_LEN))
        try pk.withUnsafeMutableBytes { ptr in
            try check(qrypton_kem_keypair_generate(
                try rng.raw(), &h, ptr.bindMemory(to: UInt8.self).baseAddress
            ))
        }
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonKemSecretKey(handle: valid, publicKey: pk)
    }

    public static func fromSeed(_ seed: Data) throws -> QryptonKemSecretKey {
        guard seed.count == Int(QRYPTON_KEM_SECRET_SEED_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var h: OpaquePointer?
        var pk = Data(count: Int(QRYPTON_KEM_PUBLIC_KEY_LEN))
        try seed.withUnsafeBytes { s in
            try pk.withUnsafeMutableBytes { ptr in
                try check(qrypton_kem_secret_from_seed(
                    s.bindMemory(to: UInt8.self).baseAddress, &h, ptr.bindMemory(to: UInt8.self).baseAddress
                ))
            }
        }
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonKemSecretKey(handle: valid, publicKey: pk)
    }

    public func exportSeed() throws -> Data {
        var seed = Data(count: Int(QRYPTON_KEM_SECRET_SEED_LEN))
        try seed.withUnsafeMutableBytes { ptr in
            try check(qrypton_kem_secret_export_seed(try raw(), ptr.bindMemory(to: UInt8.self).baseAddress))
        }
        return seed
    }

    public func decapsulate(_ ciphertext: Data) throws -> Data {
        guard ciphertext.count == Int(QRYPTON_KEM_CIPHERTEXT_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var ss = Data(count: Int(QRYPTON_SHARED_SECRET_LEN))
        try ciphertext.withUnsafeBytes { ct in
            try ss.withUnsafeMutableBytes { out in
                try check(qrypton_kem_decapsulate(
                    try raw(),
                    ct.bindMemory(to: UInt8.self).baseAddress,
                    out.bindMemory(to: UInt8.self).baseAddress
                ))
            }
        }
        return ss
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            handle = nil
            qrypton_kem_secret_free(h)
        }
    }

    func raw() throws -> OpaquePointer {
        guard let h = handle else { throw QryptonError(code: QRYPTON_ERR_INVALID_STATE) }
        return h
    }

    public var description: String { "QryptonKemSecretKey([REDACTED])" }
}

public final class QryptonSigningKey: CustomStringConvertible {
    private var handle: OpaquePointer?
    public let verifyingKey: Data

    private init(handle: OpaquePointer, verifyingKey: Data) {
        self.handle = handle
        self.verifyingKey = verifyingKey
    }

    public static func generate(rng: QryptonRng) throws -> QryptonSigningKey {
        var h: OpaquePointer?
        var vk = Data(count: Int(QRYPTON_SIG_VERIFYING_KEY_LEN))
        try vk.withUnsafeMutableBytes { ptr in
            try check(qrypton_sig_keypair_generate(
                try rng.raw(), &h, ptr.bindMemory(to: UInt8.self).baseAddress
            ))
        }
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonSigningKey(handle: valid, verifyingKey: vk)
    }

    public static func fromSeed(_ seed: Data) throws -> QryptonSigningKey {
        guard seed.count == Int(QRYPTON_SIG_SECRET_SEED_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var h: OpaquePointer?
        var vk = Data(count: Int(QRYPTON_SIG_VERIFYING_KEY_LEN))
        try seed.withUnsafeBytes { s in
            try vk.withUnsafeMutableBytes { ptr in
                try check(qrypton_sig_secret_from_seed(
                    s.bindMemory(to: UInt8.self).baseAddress, &h, ptr.bindMemory(to: UInt8.self).baseAddress
                ))
            }
        }
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonSigningKey(handle: valid, verifyingKey: vk)
    }

    public func exportSeed() throws -> Data {
        var seed = Data(count: Int(QRYPTON_SIG_SECRET_SEED_LEN))
        try seed.withUnsafeMutableBytes { ptr in
            try check(qrypton_sig_secret_export_seed(try raw(), ptr.bindMemory(to: UInt8.self).baseAddress))
        }
        return seed
    }

    public func sign(message: Data, context: Data, rng: QryptonRng) throws -> Data {
        var sig = Data(count: Int(QRYPTON_SIG_SIGNATURE_LEN))
        try message.withUnsafeBytes { msg in
            try context.withUnsafeBytes { ctx in
                try sig.withUnsafeMutableBytes { dst in
                    try check(qrypton_sig_sign(
                        try raw(),
                        msg.bindMemory(to: UInt8.self).baseAddress, message.count,
                        ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                        try rng.raw(),
                        dst.bindMemory(to: UInt8.self).baseAddress
                    ))
                }
            }
        }
        return sig
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            handle = nil
            qrypton_sig_secret_free(h)
        }
    }

    func raw() throws -> OpaquePointer {
        guard let h = handle else { throw QryptonError(code: QRYPTON_ERR_INVALID_STATE) }
        return h
    }

    public var description: String { "QryptonSigningKey([REDACTED])" }
}

public final class QryptonSlhDsa256fKey: CustomStringConvertible {
    private var handle: OpaquePointer?
    public let verifyingKey: Data

    private init(handle: OpaquePointer, verifyingKey: Data) {
        self.handle = handle
        self.verifyingKey = verifyingKey
    }

    public static func generate(rng: QryptonRng) throws -> QryptonSlhDsa256fKey {
        var h: OpaquePointer?
        var vk = Data(count: Int(QRYPTON_SLH_DSA_256F_VK_LEN))
        try vk.withUnsafeMutableBytes { ptr in
            try check(qrypton_slh_dsa_256f_keypair_generate(
                try rng.raw(), &h, ptr.bindMemory(to: UInt8.self).baseAddress
            ))
        }
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonSlhDsa256fKey(handle: valid, verifyingKey: vk)
    }

    public static func fromBytes(_ rawBytes: Data) throws -> QryptonSlhDsa256fKey {
        guard rawBytes.count == Int(QRYPTON_SLH_DSA_256F_SK_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var h: OpaquePointer?
        var vk = Data(count: Int(QRYPTON_SLH_DSA_256F_VK_LEN))
        try rawBytes.withUnsafeBytes { r in
            try vk.withUnsafeMutableBytes { ptr in
                try check(qrypton_slh_dsa_256f_secret_from_bytes(
                    r.bindMemory(to: UInt8.self).baseAddress, &h, ptr.bindMemory(to: UInt8.self).baseAddress
                ))
            }
        }
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonSlhDsa256fKey(handle: valid, verifyingKey: vk)
    }

    public func exportBytes() throws -> Data {
        var rawOut = Data(count: Int(QRYPTON_SLH_DSA_256F_SK_LEN))
        try rawOut.withUnsafeMutableBytes { ptr in
            try check(qrypton_slh_dsa_256f_secret_export_bytes(try raw(), ptr.bindMemory(to: UInt8.self).baseAddress))
        }
        return rawOut
    }

    public func sign(message: Data, context: Data, rng: QryptonRng) throws -> Data {
        var out = QryptonBuffer()
        try message.withUnsafeBytes { msg in
            try context.withUnsafeBytes { ctx in
                try check(qrypton_slh_dsa_256f_sign(
                    try raw(),
                    msg.bindMemory(to: UInt8.self).baseAddress, message.count,
                    ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                    try rng.raw(), &out
                ))
            }
        }
        return takeBuffer(&out)
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            handle = nil
            qrypton_slh_dsa_256f_secret_free(h)
        }
    }

    func raw() throws -> OpaquePointer {
        guard let h = handle else { throw QryptonError(code: QRYPTON_ERR_INVALID_STATE) }
        return h
    }

    public var description: String { "QryptonSlhDsa256fKey([REDACTED])" }
}

public final class QryptonSlhDsa256sKey: CustomStringConvertible {
    private var handle: OpaquePointer?
    public let verifyingKey: Data

    private init(handle: OpaquePointer, verifyingKey: Data) {
        self.handle = handle
        self.verifyingKey = verifyingKey
    }

    public static func generate(rng: QryptonRng) throws -> QryptonSlhDsa256sKey {
        var h: OpaquePointer?
        var vk = Data(count: Int(QRYPTON_SLH_DSA_256S_VK_LEN))
        try vk.withUnsafeMutableBytes { ptr in
            try check(qrypton_slh_dsa_256s_keypair_generate(
                try rng.raw(), &h, ptr.bindMemory(to: UInt8.self).baseAddress
            ))
        }
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonSlhDsa256sKey(handle: valid, verifyingKey: vk)
    }

    public static func fromBytes(_ rawBytes: Data) throws -> QryptonSlhDsa256sKey {
        guard rawBytes.count == Int(QRYPTON_SLH_DSA_256S_SK_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var h: OpaquePointer?
        var vk = Data(count: Int(QRYPTON_SLH_DSA_256S_VK_LEN))
        try rawBytes.withUnsafeBytes { r in
            try vk.withUnsafeMutableBytes { ptr in
                try check(qrypton_slh_dsa_256s_secret_from_bytes(
                    r.bindMemory(to: UInt8.self).baseAddress, &h, ptr.bindMemory(to: UInt8.self).baseAddress
                ))
            }
        }
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonSlhDsa256sKey(handle: valid, verifyingKey: vk)
    }

    public func exportBytes() throws -> Data {
        var rawOut = Data(count: Int(QRYPTON_SLH_DSA_256S_SK_LEN))
        try rawOut.withUnsafeMutableBytes { ptr in
            try check(qrypton_slh_dsa_256s_secret_export_bytes(try raw(), ptr.bindMemory(to: UInt8.self).baseAddress))
        }
        return rawOut
    }

    public func sign(message: Data, context: Data, rng: QryptonRng) throws -> Data {
        var out = QryptonBuffer()
        try message.withUnsafeBytes { msg in
            try context.withUnsafeBytes { ctx in
                try check(qrypton_slh_dsa_256s_sign(
                    try raw(),
                    msg.bindMemory(to: UInt8.self).baseAddress, message.count,
                    ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                    try rng.raw(), &out
                ))
            }
        }
        return takeBuffer(&out)
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            handle = nil
            qrypton_slh_dsa_256s_secret_free(h)
        }
    }

    func raw() throws -> OpaquePointer {
        guard let h = handle else { throw QryptonError(code: QRYPTON_ERR_INVALID_STATE) }
        return h
    }

    public var description: String { "QryptonSlhDsa256sKey([REDACTED])" }
}

public final class QryptonAeadKey: CustomStringConvertible {
    private var handle: OpaquePointer?

    private init(handle: OpaquePointer) {
        self.handle = handle
    }

    public static func generate(rng: QryptonRng) throws -> QryptonAeadKey {
        var h: OpaquePointer?
        try check(qrypton_aead_key_generate(try rng.raw(), &h))
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonAeadKey(handle: valid)
    }

    public static func fromBytes(_ rawBytes: Data) throws -> QryptonAeadKey {
        guard rawBytes.count == Int(QRYPTON_AEAD_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var h: OpaquePointer?
        try rawBytes.withUnsafeBytes { ptr in
            try check(qrypton_aead_key_from_bytes(ptr.bindMemory(to: UInt8.self).baseAddress, &h))
        }
        guard let valid = h else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonAeadKey(handle: valid)
    }

    public func encrypt(plaintext: Data, aad: Data, rng: QryptonRng) throws -> Data {
        var out = QryptonBuffer()
        try plaintext.withUnsafeBytes { pt in
            try aad.withUnsafeBytes { ad in
                try check(qrypton_aead_encrypt(
                    try raw(), try rng.raw(),
                    pt.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                    ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                    &out
                ))
            }
        }
        return takeBuffer(&out)
    }

    public func decrypt(ciphertext: Data, aad: Data) throws -> Data {
        var out = QryptonBuffer()
        try ciphertext.withUnsafeBytes { ct in
            try aad.withUnsafeBytes { ad in
                try check(qrypton_aead_decrypt(
                    try raw(),
                    ct.bindMemory(to: UInt8.self).baseAddress, ciphertext.count,
                    ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                    &out
                ))
            }
        }
        return takeBuffer(&out)
    }

    public func encryptFile(inputPath: String, outputPath: String, aad: Data, chunkSize: UInt32, rng: QryptonRng) throws -> UInt64 {
        var processed: UInt64 = 0
        try aad.withUnsafeBytes { ad in
            try inputPath.withCString { inPtr in
                try outputPath.withCString { outPtr in
                    try check(qrypton_aead_encrypt_file(
                        try raw(), inPtr, outPtr,
                        ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                        chunkSize, try rng.raw(), &processed
                    ))
                }
            }
        }
        return processed
    }

    public func decryptFile(inputPath: String, outputPath: String, aad: Data) throws -> UInt64 {
        var processed: UInt64 = 0
        try aad.withUnsafeBytes { ad in
            try inputPath.withCString { inPtr in
                try outputPath.withCString { outPtr in
                    try check(qrypton_aead_decrypt_file(
                        try raw(), inPtr, outPtr,
                        ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                        &processed
                    ))
                }
            }
        }
        return processed
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            handle = nil
            qrypton_aead_key_free(h)
        }
    }

    func raw() throws -> OpaquePointer {
        guard let h = handle else { throw QryptonError(code: QRYPTON_ERR_INVALID_STATE) }
        return h
    }

    public var description: String { "QryptonAeadKey([REDACTED])" }
}

public final class QryptonPendingSession {
    private var handle: OpaquePointer?

    init(handle: OpaquePointer) {
        self.handle = handle
    }

    public func finish(response: Data) throws -> QryptonSession {
        guard response.count == Int(QRYPTON_HANDSHAKE_RESPONSE_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        guard let raw = handle else { throw QryptonError(code: QRYPTON_ERR_INVALID_STATE) }
        handle = nil
        var pendingPtr: OpaquePointer? = raw
        defer {
            if let leftover = pendingPtr {
                qrypton_session_pending_free(leftover)
            }
        }
        var sessPtr: OpaquePointer?
        try response.withUnsafeBytes { resp in
            try check(qrypton_session_pending_finish(
                &pendingPtr, resp.bindMemory(to: UInt8.self).baseAddress, &sessPtr
            ))
        }
        guard let valid = sessPtr else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonSession(handle: valid)
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            handle = nil
            qrypton_session_pending_free(h)
        }
    }
}

public final class QryptonPendingAuthenticatedSession {
    private var handle: OpaquePointer?

    init(handle: OpaquePointer) {
        self.handle = handle
    }

    public func finish(response: Data) throws -> QryptonSession {
        guard response.count == Int(QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        guard let raw = handle else { throw QryptonError(code: QRYPTON_ERR_INVALID_STATE) }
        handle = nil
        var pendingPtr: OpaquePointer? = raw
        defer {
            if let leftover = pendingPtr {
                qrypton_session_pending_auth_free(leftover)
            }
        }
        var sessPtr: OpaquePointer?
        try response.withUnsafeBytes { resp in
            try check(qrypton_session_pending_auth_finish(
                &pendingPtr, resp.bindMemory(to: UInt8.self).baseAddress, &sessPtr
            ))
        }
        guard let valid = sessPtr else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return QryptonSession(handle: valid)
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            handle = nil
            qrypton_session_pending_auth_free(h)
        }
    }
}

public final class QryptonSession: CustomStringConvertible {
    private var handle: OpaquePointer?

    init(handle: OpaquePointer) {
        self.handle = handle
    }

    public static func initiate(responderPublicKey: Data, context: Data, rng: QryptonRng) throws -> (pending: QryptonPendingSession, initMessage: Data) {
        guard responderPublicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var pendingPtr: OpaquePointer?
        var initMsg = Data(count: Int(QRYPTON_HANDSHAKE_INIT_LEN))
        try responderPublicKey.withUnsafeBytes { pk in
            try context.withUnsafeBytes { ctx in
                try initMsg.withUnsafeMutableBytes { out in
                    try check(qrypton_session_initiate(
                        pk.bindMemory(to: UInt8.self).baseAddress,
                        ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                        try rng.raw(),
                        &pendingPtr,
                        out.bindMemory(to: UInt8.self).baseAddress
                    ))
                }
            }
        }
        guard let valid = pendingPtr else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return (QryptonPendingSession(handle: valid), initMsg)
    }

    public static func respond(responder: QryptonKemSecretKey, initMessage: Data, context: Data, rng: QryptonRng) throws -> (session: QryptonSession, responseMessage: Data) {
        guard initMessage.count == Int(QRYPTON_HANDSHAKE_INIT_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var sessPtr: OpaquePointer?
        var respMsg = Data(count: Int(QRYPTON_HANDSHAKE_RESPONSE_LEN))
        try initMessage.withUnsafeBytes { initPtr in
            try context.withUnsafeBytes { ctx in
                try respMsg.withUnsafeMutableBytes { out in
                    try check(qrypton_session_respond(
                        try responder.raw(),
                        initPtr.bindMemory(to: UInt8.self).baseAddress,
                        ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                        try rng.raw(),
                        &sessPtr,
                        out.bindMemory(to: UInt8.self).baseAddress
                    ))
                }
            }
        }
        guard let valid = sessPtr else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return (QryptonSession(handle: valid), respMsg)
    }

    public static func initiateAuthenticated(
        initiatorSigningKey: QryptonSigningKey,
        responderVerifyingKey: Data,
        responderPublicKey: Data,
        context: Data,
        rng: QryptonRng
    ) throws -> (pending: QryptonPendingAuthenticatedSession, initMessage: Data) {
        guard responderVerifyingKey.count == Int(QRYPTON_SIG_VERIFYING_KEY_LEN),
              responderPublicKey.count == Int(QRYPTON_KEM_PUBLIC_KEY_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var pendingPtr: OpaquePointer?
        var initMsg = Data(count: Int(QRYPTON_AUTH_HANDSHAKE_INIT_LEN))
        try responderVerifyingKey.withUnsafeBytes { rvk in
            try responderPublicKey.withUnsafeBytes { rpk in
                try context.withUnsafeBytes { ctx in
                    try initMsg.withUnsafeMutableBytes { out in
                        try check(qrypton_session_initiate_authenticated(
                            try initiatorSigningKey.raw(),
                            rvk.bindMemory(to: UInt8.self).baseAddress,
                            rpk.bindMemory(to: UInt8.self).baseAddress,
                            ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                            try rng.raw(),
                            &pendingPtr,
                            out.bindMemory(to: UInt8.self).baseAddress
                        ))
                    }
                }
            }
        }
        guard let valid = pendingPtr else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return (QryptonPendingAuthenticatedSession(handle: valid), initMsg)
    }

    public static func respondAuthenticated(
        responderSigningKey: QryptonSigningKey,
        responder: QryptonKemSecretKey,
        initiatorVerifyingKey: Data,
        initMessage: Data,
        context: Data,
        rng: QryptonRng
    ) throws -> (session: QryptonSession, responseMessage: Data) {
        guard initiatorVerifyingKey.count == Int(QRYPTON_SIG_VERIFYING_KEY_LEN),
              initMessage.count == Int(QRYPTON_AUTH_HANDSHAKE_INIT_LEN) else {
            throw QryptonError(code: QRYPTON_ERR_INVALID_LENGTH)
        }
        var sessPtr: OpaquePointer?
        var respMsg = Data(count: Int(QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN))
        try initiatorVerifyingKey.withUnsafeBytes { ivk in
            try initMessage.withUnsafeBytes { initPtr in
                try context.withUnsafeBytes { ctx in
                    try respMsg.withUnsafeMutableBytes { out in
                        try check(qrypton_session_respond_authenticated(
                            try responderSigningKey.raw(),
                            try responder.raw(),
                            ivk.bindMemory(to: UInt8.self).baseAddress,
                            initPtr.bindMemory(to: UInt8.self).baseAddress,
                            ctx.bindMemory(to: UInt8.self).baseAddress, context.count,
                            try rng.raw(),
                            &sessPtr,
                            out.bindMemory(to: UInt8.self).baseAddress
                        ))
                    }
                }
            }
        }
        guard let valid = sessPtr else { throw QryptonError(code: QRYPTON_ERR_INTERNAL) }
        return (QryptonSession(handle: valid), respMsg)
    }

    public func sessionId() throws -> Data {
        var sid = Data(count: Int(QRYPTON_SESSION_ID_LEN))
        try sid.withUnsafeMutableBytes { ptr in
            try check(qrypton_session_id(try raw(), ptr.bindMemory(to: UInt8.self).baseAddress))
        }
        return sid
    }

    public func epoch() throws -> UInt64 {
        var ep: UInt64 = 0
        try check(qrypton_session_epoch(try raw(), &ep))
        return ep
    }

    public func encrypt(plaintext: Data, aad: Data = Data()) throws -> Data {
        var out = QryptonBuffer()
        try plaintext.withUnsafeBytes { pt in
            try aad.withUnsafeBytes { ad in
                try check(qrypton_session_encrypt(
                    try raw(),
                    pt.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                    ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                    &out
                ))
            }
        }
        return takeBuffer(&out)
    }

    public func ratchetSend(plaintext: Data, aad: Data, rng: QryptonRng) throws -> Data {
        var out = QryptonBuffer()
        try plaintext.withUnsafeBytes { pt in
            try aad.withUnsafeBytes { ad in
                try check(qrypton_session_ratchet_send(
                    try raw(),
                    pt.bindMemory(to: UInt8.self).baseAddress, plaintext.count,
                    ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                    try rng.raw(),
                    &out
                ))
            }
        }
        return takeBuffer(&out)
    }

    public func decrypt(wire: Data, aad: Data = Data()) throws -> Data {
        var out = QryptonBuffer()
        try wire.withUnsafeBytes { w in
            try aad.withUnsafeBytes { ad in
                try check(qrypton_session_decrypt(
                    try raw(),
                    w.bindMemory(to: UInt8.self).baseAddress, wire.count,
                    ad.bindMemory(to: UInt8.self).baseAddress, aad.count,
                    &out
                ))
            }
        }
        return takeBuffer(&out)
    }

    deinit { close() }

    public func close() {
        if let h = handle {
            handle = nil
            qrypton_session_free(h)
        }
    }

    func raw() throws -> OpaquePointer {
        guard let h = handle else { throw QryptonError(code: QRYPTON_ERR_INVALID_STATE) }
        return h
    }

    public var description: String { "QryptonSession([REDACTED])" }
}
