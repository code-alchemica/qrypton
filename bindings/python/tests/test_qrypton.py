import tempfile
import unittest
from pathlib import Path

import qrypton


class QryptonPythonBindingTest(unittest.TestCase):
    def test_full_suite(self) -> None:
        self.assertEqual(qrypton.version(), "0.1.0")
        qrypton.harden_process()

        with qrypton.Rng() as rng:
            with qrypton.KemSecretKey.generate(rng) as bob_sk, qrypton.SigningKey.generate(
                rng
            ) as alice_sk:
                self.assertEqual(repr(bob_sk), "KemSecretKey([REDACTED])")
                self.assertEqual(repr(alice_sk), "SigningKey([REDACTED])")

                # 1. Hybrid KEM + IND-CCA2 implicit rejection
                ct, ss1 = qrypton.kem_encapsulate(bob_sk.public_key, rng)
                ss2 = bob_sk.decapsulate(ct)
                self.assertEqual(ss1, ss2)
                qrypton.secure_zero(ss1)
                self.assertEqual(ss1, bytearray(32))

                bad_ct = bytearray(ct)
                bad_ct[48] ^= 0x01
                rej1 = bob_sk.decapsulate(bytes(bad_ct))
                rej2 = bob_sk.decapsulate(bytes(bad_ct))
                self.assertNotEqual(rej1, ss2)
                self.assertEqual(rej1, rej2)
                qrypton.secure_zero(ss2)
                qrypton.secure_zero(rej1)
                qrypton.secure_zero(rej2)

                # 2. Hybrid Signcrypted Envelope + Tamper Rejection
                msg = b"Python zero-trust post-quantum envelope"
                aad = b"py-aad"
                env = qrypton.seal_authenticated(alice_sk, bob_sk.public_key, msg, aad, rng)
                self.assertEqual(env[:4], b"QRYP")
                self.assertEqual(
                    qrypton.open_authenticated(alice_sk.verifying_key, bob_sk, env, aad), msg
                )
                st_wire = qrypton.seal_stream_authenticated(
                    alice_sk, bob_sk.public_key, msg, aad, 1024, rng
                )
                self.assertEqual(
                    qrypton.open_stream_authenticated(
                        alice_sk.verifying_key, bob_sk, st_wire, aad
                    ),
                    msg,
                )

                tampered = bytearray(env)
                tampered[-10] ^= 0x01
                with self.assertRaises(qrypton.QryptonError) as ctx:
                    qrypton.open_authenticated(
                        alice_sk.verifying_key, bob_sk, bytes(tampered), aad
                    )
                self.assertEqual(ctx.exception.code, qrypton.ERR_VERIFICATION_FAILED)

                # 3. Key-Committing AEAD
                with qrypton.AeadKey.generate(rng) as k1, qrypton.AeadKey.generate(rng) as k2:
                    c = k1.encrypt(msg, aad, rng)
                    self.assertEqual(k1.decrypt(c, aad), msg)
                    with self.assertRaises(qrypton.QryptonError) as ctx2:
                        k2.decrypt(c, aad)
                    self.assertEqual(ctx2.exception.code, qrypton.ERR_AUTHENTICATION_FAILED)

                # 4. PQ Double Ratchet Session
                pending, hs_init = qrypton.Session.initiate(bob_sk.public_key, b"py-sess", rng)
                with pending:
                    bob_sess, hs_resp = qrypton.Session.respond(bob_sk, hs_init, b"py-sess", rng)
                    alice_sess = pending.finish(hs_resp)
                with alice_sess, bob_sess:
                    self.assertEqual(alice_sess.session_id, bob_sess.session_id)
                    w1 = alice_sess.encrypt(b"pfs-msg", b"a1")
                    self.assertEqual(bob_sess.decrypt(w1, b"a1"), b"pfs-msg")
                    w2 = bob_sess.ratchet_send(b"pcs-epoch-1", b"a2", rng)
                    self.assertEqual(alice_sess.decrypt(w2, b"a2"), b"pcs-epoch-1")
                    self.assertEqual(alice_sess.epoch, 1)

                # 5. Fingerprints, HKDF-SHA3-512, Anonymous STREAM, File Streaming, SLH-DSA, Mutual Auth Ratchet
                self.assertNotEqual(
                    qrypton.kem_public_key_fingerprint(bob_sk.public_key),
                    qrypton.sig_verifying_key_fingerprint(alice_sk.verifying_key),
                )
                okm1 = qrypton.hkdf_sha3_512(b"salt", b"ikm", b"info-1", 32)
                okm2 = qrypton.hkdf_sha3_512(b"salt", b"ikm", b"info-2", 32)
                self.assertEqual(len(okm1), 32)
                self.assertNotEqual(okm1, okm2)
                qrypton.secure_zero(okm1)
                qrypton.secure_zero(okm2)

                anon_st = qrypton.seal_stream(bob_sk.public_key, msg, aad, 1024, rng)
                self.assertEqual(qrypton.open_stream(bob_sk, anon_st, aad), msg)

                with tempfile.TemporaryDirectory() as td:
                    p_in = Path(td) / "plain.bin"
                    p_enc = Path(td) / "enc.qrypton"
                    p_dec = Path(td) / "dec.bin"
                    p_in.write_bytes(msg)
                    self.assertEqual(
                        qrypton.seal_file(bob_sk.public_key, p_in, p_enc, aad, 1024, rng), len(msg)
                    )
                    self.assertEqual(qrypton.open_file(bob_sk, p_enc, p_dec, aad), len(msg))
                    self.assertEqual(p_dec.read_bytes(), msg)

                    self.assertEqual(
                        qrypton.seal_file_authenticated(
                            alice_sk, bob_sk.public_key, p_in, p_enc, aad, 1024, rng
                        ),
                        len(msg),
                    )
                    self.assertEqual(
                        qrypton.open_file_authenticated(
                            alice_sk.verifying_key, bob_sk, p_enc, p_dec, aad
                        ),
                        len(msg),
                    )
                    self.assertEqual(p_dec.read_bytes(), msg)

                    with qrypton.AeadKey.generate(rng) as fk:
                        self.assertEqual(fk.encrypt_file(p_in, p_enc, aad, 1024, rng), len(msg))
                        self.assertEqual(fk.decrypt_file(p_enc, p_dec, aad), len(msg))
                        self.assertEqual(p_dec.read_bytes(), msg)

                with qrypton.SlhDsa256fKey.generate(rng) as sf:
                    raw_f = sf.export_bytes()
                    with qrypton.SlhDsa256fKey.from_bytes(bytes(raw_f)) as sf_rt:
                        self.assertEqual(sf_rt.verifying_key, sf.verifying_key)
                        self.assertEqual(
                            len(qrypton.slh_dsa_256f_verifying_key_fingerprint(sf.verifying_key)),
                            32,
                        )
                        sig_f = sf_rt.sign(msg, b"py-slh-f", rng)
                        self.assertEqual(len(sig_f), qrypton.SLH_DSA_256F_SIG_LEN)
                        qrypton.slh_dsa_256f_verify(sf.verifying_key, msg, b"py-slh-f", sig_f)
                    qrypton.secure_zero(raw_f)

                with qrypton.SlhDsa256sKey.generate(rng) as ss:
                    raw_s = ss.export_bytes()
                    with qrypton.SlhDsa256sKey.from_bytes(bytes(raw_s)) as ss_rt:
                        self.assertEqual(ss_rt.verifying_key, ss.verifying_key)
                        self.assertEqual(
                            len(qrypton.slh_dsa_256s_verifying_key_fingerprint(ss.verifying_key)),
                            32,
                        )
                        sig_s = ss_rt.sign(msg, b"py-slh-s", rng)
                        self.assertEqual(len(sig_s), qrypton.SLH_DSA_256S_SIG_LEN)
                        qrypton.slh_dsa_256s_verify(ss.verifying_key, msg, b"py-slh-s", sig_s)
                    qrypton.secure_zero(raw_s)

                with qrypton.SigningKey.generate(rng) as bob_sig:
                    apend, ainit = qrypton.Session.initiate_authenticated(
                        alice_sk, bob_sig.verifying_key, bob_sk.public_key, b"py-auth", rng
                    )
                    with apend:
                        abob, aresp = qrypton.Session.respond_authenticated(
                            bob_sig, bob_sk, alice_sk.verifying_key, ainit, b"py-auth", rng
                        )
                        aalice = apend.finish(aresp)
                    with aalice, abob:
                        self.assertEqual(aalice.session_id, abob.session_id)
                        aw = aalice.encrypt(b"py-mutual-auth", aad)
                        self.assertEqual(abob.decrypt(aw, aad), b"py-mutual-auth")


if __name__ == "__main__":
    unittest.main()
