import unittest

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


if __name__ == "__main__":
    unittest.main()
