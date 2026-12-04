export interface QryptonError extends Error {
  readonly code: number;
}

export declare const Status: Readonly<{
  OK: 0;
  INVALID_LENGTH: 1;
  INVALID_ENCODING: 2;
  UNSUPPORTED_VERSION: 3;
  UNSUPPORTED_SUITE: 4;
  AUTHENTICATION_FAILED: 5;
  VERIFICATION_FAILED: 6;
  INVALID_KEY_AGREEMENT: 7;
  ENTROPY_FAILURE: 8;
  CONTEXT_TOO_LONG: 9;
  LIMIT_EXCEEDED: 10;
  INVALID_STATE: 11;
  CRYPTO_FAILURE: 12;
  HARDENING_UNAVAILABLE: 13;
  IO: 14;
  NULL_POINTER: 15;
  INTERNAL: 99;
}>;

export declare function version(): string;
export declare function hardenProcess(): void;
export declare function secureZero(buf: Uint8Array): void;

export declare class Rng implements Disposable {
  constructor();
  close(): void;
  [Symbol.dispose](): void;
}

export declare class KemSecretKey implements Disposable {
  static generate(rng: Rng): KemSecretKey;
  static fromSeed(seed: Uint8Array): KemSecretKey;
  readonly publicKey: Buffer;
  exportSeed(): Buffer;
  decapsulate(ciphertext: Uint8Array): Buffer;
  close(): void;
  [Symbol.dispose](): void;
}

export declare function kemPublicKeyFingerprint(publicKey: Uint8Array): Buffer;
export declare function kemEncapsulate(
  recipientPk: Uint8Array,
  rng: Rng
): { ciphertext: Buffer; sharedSecret: Buffer };

export declare class SigningKey implements Disposable {
  static generate(rng: Rng): SigningKey;
  static fromSeed(seed: Uint8Array): SigningKey;
  readonly verifyingKey: Buffer;
  exportSeed(): Buffer;
  sign(msg: Uint8Array, ctx: Uint8Array, rng: Rng): Buffer;
  close(): void;
  [Symbol.dispose](): void;
}

export declare function verifySignature(
  verifyingKey: Uint8Array,
  msg: Uint8Array,
  ctx: Uint8Array,
  signature: Uint8Array
): void;

export declare class AeadKey implements Disposable {
  static generate(rng: Rng): AeadKey;
  static fromBytes(keyBytes: Uint8Array): AeadKey;
  encrypt(plaintext: Uint8Array, aad: Uint8Array, rng: Rng): Buffer;
  decrypt(ciphertext: Uint8Array, aad: Uint8Array): Buffer;
  close(): void;
  [Symbol.dispose](): void;
}

export declare function seal(
  recipientPk: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
  rng: Rng
): Buffer;

export declare function open(
  recipientSk: KemSecretKey,
  envelope: Uint8Array,
  aad: Uint8Array
): Buffer;

export declare function sealAuthenticated(
  senderSk: SigningKey,
  recipientPk: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
  rng: Rng
): Buffer;

export declare function openAuthenticated(
  senderVk: Uint8Array,
  recipientSk: KemSecretKey,
  envelope: Uint8Array,
  aad: Uint8Array
): Buffer;

export declare function sealStreamAuthenticated(
  senderSk: SigningKey,
  recipientPk: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
  chunkSize: number,
  rng: Rng
): Buffer;

export declare function openStreamAuthenticated(
  senderVk: Uint8Array,
  recipientSk: KemSecretKey,
  stream: Uint8Array,
  aad: Uint8Array
): Buffer;

export declare class PendingSession implements Disposable {
  finish(response: Uint8Array): Session;
  close(): void;
  [Symbol.dispose](): void;
}

export declare class Session implements Disposable {
  static initiate(
    responderPk: Uint8Array,
    context: Uint8Array,
    rng: Rng
  ): { pending: PendingSession; init: Buffer };
  static respond(
    responderSk: KemSecretKey,
    init: Uint8Array,
    context: Uint8Array,
    rng: Rng
  ): { session: Session; response: Buffer };
  readonly sessionId: Buffer;
  readonly epoch: bigint;
  encrypt(plaintext: Uint8Array, aad?: Uint8Array): Buffer;
  ratchetSend(plaintext: Uint8Array, aad: Uint8Array, rng: Rng): Buffer;
  decrypt(wire: Uint8Array, aad?: Uint8Array): Buffer;
  close(): void;
  [Symbol.dispose](): void;
}
