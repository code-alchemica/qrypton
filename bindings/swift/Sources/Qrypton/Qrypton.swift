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
