import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import util from "node:util";
import {
  AeadKey,
  KemSecretKey,
  Rng,
  Session,
  SigningKey,
  SlhDsa256fKey,
  SlhDsa256sKey,
  Status,
  hardenProcess,
  hkdfSha3512,
  kemPublicKeyFingerprint,
  open,
  openAuthenticated,
  openFile,
  openFileAuthenticated,
  openStream,
  openStreamAuthenticated,
  seal,
  sealAuthenticated,
  sealFile,
  sealFileAuthenticated,
  sealStream,
  sealStreamAuthenticated,
  secureZero,
  sigVerifyingKeyFingerprint,
  slhDsa256fVerify,
  slhDsa256fVerifyingKeyFingerprint,
  slhDsa256sVerify,
  slhDsa256sVerifyingKeyFingerprint,
  verifySignature,
  version,
} from "../index.mjs";

assert.equal(version(), "0.1.0");
hardenProcess();

using rng = new Rng();
using bobSk = KemSecretKey.generate(rng);
using aliceSk = SigningKey.generate(rng);

assert.equal(util.inspect(bobSk), "QryptonKemSecretKey([REDACTED])");

const msg = Buffer.from("Node.js N-API zero-trust post-quantum message");
const aad = Buffer.from("node-aad");

// 1. Hybrid signatures + strict AND verification.
const sig = aliceSk.sign(msg, Buffer.from("node-ctx"), rng);
verifySignature(aliceSk.verifyingKey, msg, Buffer.from("node-ctx"), sig);
const badSig = Buffer.from(sig);
badSig[100] ^= 0x01;
assert.throws(
  () => verifySignature(aliceSk.verifyingKey, msg, Buffer.from("node-ctx"), badSig),
  (e) => e.code === Status.VERIFICATION_FAILED
);

// 2. Signcrypted hybrid envelope + tamper rejection.
const env = sealAuthenticated(aliceSk, bobSk.publicKey, msg, aad, rng);
assert.equal(env.subarray(0, 4).toString("ascii"), "QRYP");
const pt = openAuthenticated(aliceSk.verifyingKey, bobSk, env, aad);
assert.deepEqual(pt, msg);
secureZero(pt);
assert.ok(pt.every((b) => b === 0));

const anonWire = seal(bobSk.publicKey, msg, aad, rng);
assert.deepEqual(open(bobSk, anonWire, aad), msg);
const stWire = sealStreamAuthenticated(aliceSk, bobSk.publicKey, msg, aad, 1024, rng);
assert.deepEqual(openStreamAuthenticated(aliceSk.verifyingKey, bobSk, stWire, aad), msg);

// Missing/wrong arguments to native addon must throw TypeError instead of reading stack garbage
assert.throws(() => verifySignature(), TypeError);
assert.throws(() => verifySignature(aliceSk.verifyingKey), TypeError);
assert.throws(
  () => verifySignature(aliceSk.verifyingKey, msg, aad, badSig),
  (e) => e.code === Status.VERIFICATION_FAILED
);

// 3. Key-committing AEAD cross-key rejection.
using k1 = AeadKey.generate(rng);
using k2 = AeadKey.generate(rng);
const ct = k1.encrypt(msg, aad, rng);
assert.deepEqual(k1.decrypt(ct, aad), msg);
assert.throws(() => k2.decrypt(ct, aad), (e) => e.code === Status.AUTHENTICATION_FAILED);

// 4. PQ Double Ratchet Session.
const { pending, init } = Session.initiate(bobSk.publicKey, Buffer.from("node-sess"), rng);
const { session: bob, response } = Session.respond(bobSk, init, Buffer.from("node-sess"), rng);
using alice = pending.finish(response);
try {
  const w1 = alice.encrypt(Buffer.from("node-pfs-0"), aad);
  assert.deepEqual(bob.decrypt(w1, aad), Buffer.from("node-pfs-0"));
  const w2 = bob.ratchetSend(Buffer.from("node-pcs-1"), aad, rng);
  assert.deepEqual(alice.decrypt(w2, aad), Buffer.from("node-pcs-1"));
  assert.equal(alice.epoch, 1n);
} finally {
  bob.close();
}

// 5. RNG fill, Fingerprints, HKDF, Anonymous STREAM, Constant-RAM File Streaming, SLH-DSA, Mutual Auth Ratchet.
const rand = rng.randomBytes(32);
assert.equal(rand.length, 32);
assert.notDeepEqual(
  kemPublicKeyFingerprint(bobSk.publicKey),
  sigVerifyingKeyFingerprint(aliceSk.verifyingKey)
);

const okm1 = hkdfSha3512(Buffer.from("salt"), Buffer.from("ikm"), Buffer.from("info-1"), 32);
const okm2 = hkdfSha3512(Buffer.from("salt"), Buffer.from("ikm"), Buffer.from("info-2"), 32);
assert.equal(okm1.length, 32);
assert.notDeepEqual(okm1, okm2);
secureZero(okm1);
secureZero(okm2);

const anonSt = sealStream(bobSk.publicKey, msg, aad, 1024, rng);
assert.deepEqual(openStream(bobSk, anonSt, aad), msg);

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "qrypton-node-"));
try {
  const pIn = path.join(tmpDir, "in.bin");
  const pEnc = path.join(tmpDir, "enc.qrypton");
  const pDec = path.join(tmpDir, "dec.bin");
  fs.writeFileSync(pIn, msg);
  assert.equal(sealFile(bobSk.publicKey, pIn, pEnc, aad, 1024, rng), BigInt(msg.length));
  assert.equal(openFile(bobSk, pEnc, pDec, aad), BigInt(msg.length));
  assert.deepEqual(fs.readFileSync(pDec), msg);
  assert.equal(sealFileAuthenticated(aliceSk, bobSk.publicKey, pIn, pEnc, aad, 1024, rng), BigInt(msg.length));
  assert.equal(openFileAuthenticated(aliceSk.verifyingKey, bobSk, pEnc, pDec, aad), BigInt(msg.length));
  assert.deepEqual(fs.readFileSync(pDec), msg);
  assert.equal(k1.encryptFile(pIn, pEnc, aad, 1024, rng), BigInt(msg.length));
  assert.equal(k1.decryptFile(pEnc, pDec, aad), BigInt(msg.length));
  assert.deepEqual(fs.readFileSync(pDec), msg);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

using slhF = SlhDsa256fKey.generate(rng);
const rawF = slhF.exportBytes();
using slhFRt = SlhDsa256fKey.fromBytes(rawF);
secureZero(rawF);
assert.deepEqual(slhFRt.verifyingKey, slhF.verifyingKey);
assert.equal(slhDsa256fVerifyingKeyFingerprint(slhF.verifyingKey).length, 32);
const sigF = slhFRt.sign(msg, Buffer.from("node-slh-f"), rng);
assert.equal(sigF.length, 49856);
slhDsa256fVerify(slhF.verifyingKey, msg, Buffer.from("node-slh-f"), sigF);

using slhS = SlhDsa256sKey.generate(rng);
const rawS = slhS.exportBytes();
using slhSRt = SlhDsa256sKey.fromBytes(rawS);
secureZero(rawS);
assert.deepEqual(slhSRt.verifyingKey, slhS.verifyingKey);
assert.equal(slhDsa256sVerifyingKeyFingerprint(slhS.verifyingKey).length, 32);
const sigS = slhSRt.sign(msg, Buffer.from("node-slh-s"), rng);
assert.equal(sigS.length, 29792);
slhDsa256sVerify(slhS.verifyingKey, msg, Buffer.from("node-slh-s"), sigS);

using bobSig = SigningKey.generate(rng);
const { pending: apend, init: ainit } = Session.initiateAuthenticated(
  aliceSk, bobSig.verifyingKey, bobSk.publicKey, Buffer.from("node-auth"), rng
);
const { session: abob, response: aresp } = Session.respondAuthenticated(
  bobSig, bobSk, aliceSk.verifyingKey, ainit, Buffer.from("node-auth"), rng
);
using aalice = apend.finish(aresp);
try {
  assert.deepEqual(aalice.sessionId, abob.sessionId);
  const aw = aalice.encrypt(Buffer.from("node-mutual-auth"), aad);
  assert.deepEqual(abob.decrypt(aw, aad), Buffer.from("node-mutual-auth"));
} finally {
  abob.close();
}

console.log("[Node.js/TS] All Qrypton N-API checks passed!");
