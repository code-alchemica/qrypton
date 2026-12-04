import assert from "node:assert/strict";
import util from "node:util";
import {
  AeadKey,
  KemSecretKey,
  Rng,
  Session,
  SigningKey,
  Status,
  hardenProcess,
  open,
  openAuthenticated,
  openStreamAuthenticated,
  seal,
  sealAuthenticated,
  sealStreamAuthenticated,
  secureZero,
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

console.log("[Node.js/TS] All Qrypton N-API checks passed!");
