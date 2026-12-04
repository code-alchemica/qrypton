import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import path from "node:path";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const addon = require(process.env.QRYPTON_NODE_ADDON || path.join(__dirname, "build", "qrypton.node"));

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

export const Status = Object.freeze({
  OK: 0,
  INVALID_LENGTH: 1,
  INVALID_ENCODING: 2,
  UNSUPPORTED_VERSION: 3,
  UNSUPPORTED_SUITE: 4,
  AUTHENTICATION_FAILED: 5,
  VERIFICATION_FAILED: 6,
  INVALID_KEY_AGREEMENT: 7,
  ENTROPY_FAILURE: 8,
  CONTEXT_TOO_LONG: 9,
  LIMIT_EXCEEDED: 10,
  INVALID_STATE: 11,
  CRYPTO_FAILURE: 12,
  HARDENING_UNAVAILABLE: 13,
  IO: 14,
  NULL_POINTER: 15,
  INTERNAL: 99,
});

export function version() {
  return addon.version();
}

export function hardenProcess() {
  addon.hardenProcess();
}

export function secureZero(buf) {
  addon.secureZero(buf);
}

class OpaqueHandle {
  #handle;
  #name;
  constructor(handle, name) {
    this.#handle = handle;
    this.#name = name;
  }
  _raw() {
    if (!this.#handle) {
      const err = new Error("qrypton: invalid state");
      err.code = Status.INVALID_STATE;
      throw err;
    }
    return this.#handle;
  }
  close() {
    if (this.#handle) {
      addon.closeHandle(this.#handle);
      this.#handle = null;
    }
  }
  [Symbol.dispose]() {
    this.close();
  }
  [INSPECT]() {
    return `${this.#name}([REDACTED])`;
  }
}

export class Rng extends OpaqueHandle {
  constructor() {
    super(addon.rngNew(), "QryptonRng");
  }
}

export class KemSecretKey extends OpaqueHandle {
  #publicKey;
  constructor(handle, publicKey) {
    super(handle, "QryptonKemSecretKey");
    this.#publicKey = publicKey;
  }
  static generate(rng) {
    const { handle, publicKey } = addon.kemGenerate(rng._raw());
    return new KemSecretKey(handle, publicKey);
  }
  static fromSeed(seed) {
    const { handle, publicKey } = addon.kemFromSeed(seed);
    return new KemSecretKey(handle, publicKey);
  }
  get publicKey() {
    return this.#publicKey;
  }
  exportSeed() {
    return addon.kemExportSeed(this._raw());
  }
  decapsulate(ciphertext) {
    return addon.kemDecapsulate(this._raw(), ciphertext);
  }
}

export function kemPublicKeyFingerprint(publicKey) {
  return addon.kemFingerprint(publicKey);
}

export function kemEncapsulate(recipientPk, rng) {
  return addon.kemEncapsulate(recipientPk, rng._raw());
}

export class SigningKey extends OpaqueHandle {
  #verifyingKey;
  constructor(handle, verifyingKey) {
    super(handle, "QryptonSigningKey");
    this.#verifyingKey = verifyingKey;
  }
  static generate(rng) {
    const { handle, verifyingKey } = addon.sigGenerate(rng._raw());
    return new SigningKey(handle, verifyingKey);
  }
  static fromSeed(seed) {
    const { handle, verifyingKey } = addon.sigFromSeed(seed);
    return new SigningKey(handle, verifyingKey);
  }
  get verifyingKey() {
    return this.#verifyingKey;
  }
  exportSeed() {
    return addon.sigExportSeed(this._raw());
  }
  sign(msg, ctx, rng) {
    return addon.sigSign(this._raw(), msg, ctx, rng._raw());
  }
}

export function verifySignature(verifyingKey, msg, ctx, signature) {
  addon.sigVerify(verifyingKey, msg, ctx, signature);
}

export class AeadKey extends OpaqueHandle {
  static generate(rng) {
    return new AeadKey(addon.aeadGenerate(rng._raw()), "QryptonAeadKey");
  }
  static fromBytes(keyBytes) {
    return new AeadKey(addon.aeadFromBytes(keyBytes), "QryptonAeadKey");
  }
  encrypt(plaintext, aad, rng) {
    return addon.aeadEncrypt(this._raw(), plaintext, aad, rng._raw());
  }
  decrypt(ciphertext, aad) {
    return addon.aeadDecrypt(this._raw(), ciphertext, aad);
  }
}

export function seal(recipientPk, plaintext, aad, rng) {
  return addon.seal(recipientPk, plaintext, aad, rng._raw());
}

export function open(recipientSk, envelope, aad) {
  return addon.open(recipientSk._raw(), envelope, aad);
}

export function sealAuthenticated(senderSk, recipientPk, plaintext, aad, rng) {
  return addon.sealAuthenticated(senderSk._raw(), recipientPk, plaintext, aad, rng._raw());
}

export function openAuthenticated(senderVk, recipientSk, envelope, aad) {
  return addon.openAuthenticated(senderVk, recipientSk._raw(), envelope, aad);
}

export function sealStreamAuthenticated(senderSk, recipientPk, plaintext, aad, chunkSize, rng) {
  return addon.sealStreamAuthenticated(
    senderSk._raw(),
    recipientPk,
    plaintext,
    aad,
    chunkSize,
    rng._raw()
  );
}

export function openStreamAuthenticated(senderVk, recipientSk, stream, aad) {
  return addon.openStreamAuthenticated(senderVk, recipientSk._raw(), stream, aad);
}

export class PendingSession extends OpaqueHandle {
  constructor(handle) {
    super(handle, "QryptonPendingSession");
  }
  finish(response) {
    const raw = this._raw();
    const sessHandle = addon.sessionPendingFinish(raw, response);
    this.close();
    return new Session(sessHandle);
  }
}

export class Session extends OpaqueHandle {
  constructor(handle) {
    super(handle, "QryptonSession");
  }
  static initiate(responderPk, context, rng) {
    const { pending, init } = addon.sessionInitiate(responderPk, context, rng._raw());
    return { pending: new PendingSession(pending), init };
  }
  static respond(responderSk, init, context, rng) {
    const { session, response } = addon.sessionRespond(responderSk._raw(), init, context, rng._raw());
    return { session: new Session(session), response };
  }
  get sessionId() {
    return addon.sessionId(this._raw());
  }
  get epoch() {
    return addon.sessionEpoch(this._raw());
  }
  encrypt(plaintext, aad = Buffer.alloc(0)) {
    return addon.sessionEncrypt(this._raw(), plaintext, aad);
  }
  ratchetSend(plaintext, aad, rng) {
    return addon.sessionRatchetSend(this._raw(), plaintext, aad, rng._raw());
  }
  decrypt(wire, aad = Buffer.alloc(0)) {
    return addon.sessionDecrypt(this._raw(), wire, aad);
  }
}
