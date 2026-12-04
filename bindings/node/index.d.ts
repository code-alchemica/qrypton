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
  randomBytes(length: number): Buffer;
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

export declare function sigVerifyingKeyFingerprint(verifyingKey: Uint8Array): Buffer;

export declare function verifySignature(
  verifyingKey: Uint8Array,
  msg: Uint8Array,
  ctx: Uint8Array,
  signature: Uint8Array
): void;

export declare class SlhDsa256fKey implements Disposable {
  static generate(rng: Rng): SlhDsa256fKey;
  static fromBytes(skBytes: Uint8Array): SlhDsa256fKey;
  readonly verifyingKey: Buffer;
  exportBytes(): Buffer;
  sign(msg: Uint8Array, ctx: Uint8Array, rng: Rng): Buffer;
  close(): void;
  [Symbol.dispose](): void;
}

export declare function slhDsa256fVerifyingKeyFingerprint(verifyingKey: Uint8Array): Buffer;
export declare function slhDsa256fVerify(
  verifyingKey: Uint8Array,
  msg: Uint8Array,
  ctx: Uint8Array,
  signature: Uint8Array
): void;

export declare class SlhDsa256sKey implements Disposable {
  static generate(rng: Rng): SlhDsa256sKey;
  static fromBytes(skBytes: Uint8Array): SlhDsa256sKey;
  readonly verifyingKey: Buffer;
  exportBytes(): Buffer;
  sign(msg: Uint8Array, ctx: Uint8Array, rng: Rng): Buffer;
  close(): void;
  [Symbol.dispose](): void;
}

export declare function slhDsa256sVerifyingKeyFingerprint(verifyingKey: Uint8Array): Buffer;
export declare function slhDsa256sVerify(
  verifyingKey: Uint8Array,
  msg: Uint8Array,
  ctx: Uint8Array,
  signature: Uint8Array
): void;

export declare function hkdfSha3512(
  salt: Uint8Array,
  ikm: Uint8Array,
  info: Uint8Array,
  length: number
): Buffer;

export declare class AeadKey implements Disposable {
  static generate(rng: Rng): AeadKey;
  static fromBytes(keyBytes: Uint8Array): AeadKey;
  encrypt(plaintext: Uint8Array, aad: Uint8Array, rng: Rng): Buffer;
  decrypt(ciphertext: Uint8Array, aad: Uint8Array): Buffer;
  encryptFile(
    inputPath: string,
    outputPath: string,
    aad: Uint8Array,
    chunkSize: number,
    rng: Rng
  ): bigint;
  decryptFile(inputPath: string, outputPath: string, aad: Uint8Array): bigint;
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

export declare function sealStream(
  recipientPk: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
  chunkSize: number,
  rng: Rng
): Buffer;

export declare function openStream(
  recipientSk: KemSecretKey,
  stream: Uint8Array,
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

export declare function sealFile(
  recipientPk: Uint8Array,
  inputPath: string,
  outputPath: string,
  aad: Uint8Array,
  chunkSize: number,
  rng: Rng
): bigint;

export declare function openFile(
  recipientSk: KemSecretKey,
  inputPath: string,
  outputPath: string,
  aad: Uint8Array
): bigint;

export declare function sealFileAuthenticated(
  senderSk: SigningKey,
  recipientPk: Uint8Array,
  inputPath: string,
  outputPath: string,
  aad: Uint8Array,
  chunkSize: number,
  rng: Rng
): bigint;

export declare function openFileAuthenticated(
  senderVk: Uint8Array,
  recipientSk: KemSecretKey,
  inputPath: string,
  outputPath: string,
  aad: Uint8Array
): bigint;

export declare class PendingSession implements Disposable {
  finish(response: Uint8Array): Session;
  close(): void;
  [Symbol.dispose](): void;
}

export declare class PendingAuthenticatedSession implements Disposable {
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
  static initiateAuthenticated(
    initiatorSigSk: SigningKey,
    responderVk: Uint8Array,
    responderPk: Uint8Array,
    context: Uint8Array,
    rng: Rng
  ): { pending: PendingAuthenticatedSession; init: Buffer };
  static respondAuthenticated(
    responderSigSk: SigningKey,
    responderSk: KemSecretKey,
    initiatorVk: Uint8Array,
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
