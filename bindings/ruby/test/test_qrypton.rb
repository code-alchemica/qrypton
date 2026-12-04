# frozen_string_literal: true

require_relative "../lib/qrypton"

def assert_eq(a, b, msg = "assertion failed")
  raise "#{msg}: expected #{b.inspect}, got #{a.inspect}" unless a == b
end

assert_eq(Qrypton.version, "0.1.0", "version mismatch")
Qrypton.harden_process

Qrypton::Rng.open do |rng|
  bob_sk = Qrypton::KemSecretKey.generate(rng)
  alice_sk = Qrypton::SigningKey.generate(rng)
  begin
    assert_eq(bob_sk.inspect, "Qrypton::KemSecretKey([REDACTED])")
    msg = "Ruby Fiddle post-quantum authenticated payload".b
    aad = "ruby-aad".b

    sig = alice_sk.sign(msg, "ruby-ctx", rng)
    Qrypton.verify_signature(alice_sk.verifying_key, msg, "ruby-ctx", sig)

    env = Qrypton.seal_authenticated(alice_sk, bob_sk.public_key, msg, aad, rng)
    assert_eq(env[0, 4], "QRYP".b)
    pt = Qrypton.open_authenticated(alice_sk.verifying_key, bob_sk, env, aad)
    assert_eq(pt, msg)

    st_wire = Qrypton.seal_stream_authenticated(alice_sk, bob_sk.public_key, msg, aad, 1024, rng)
    assert_eq(Qrypton.open_stream_authenticated(alice_sk.verifying_key, bob_sk, st_wire, aad), msg)

    # Test AEAD + PQ Double Ratchet in Ruby
    k1 = Qrypton::AeadKey.generate(rng)
    k2 = Qrypton::AeadKey.generate(rng)
    begin
      ct = k1.encrypt(msg, aad, rng)
      assert_eq(k1.decrypt(ct, aad), msg)
      aead_err = false
      begin
        k2.decrypt(ct, aad)
      rescue Qrypton::Error => e
        assert_eq(e.code, Qrypton::ERR_AUTHENTICATION_FAILED)
        aead_err = true
      end
      raise "cross-key AEAD did not fail!" unless aead_err
    ensure
      k1.close
      k2.close
    end

    pending, hs_init = Qrypton::Session.initiate(bob_sk.public_key, "ruby-sess", rng)
    bob_sess, hs_resp = Qrypton::Session.respond(bob_sk, hs_init, "ruby-sess", rng)
    alice_sess = pending.finish(hs_resp)
    begin
      assert_eq(alice_sess.session_id, bob_sess.session_id)
      w = alice_sess.ratchet_send(msg, aad, rng)
      assert_eq(bob_sess.decrypt(w, aad), msg)
      assert_eq(bob_sess.epoch, 1)
    ensure
      alice_sess.close
      bob_sess.close
    end

    tampered = env.dup
    tampered.setbyte(env.bytesize - 1, tampered.getbyte(env.bytesize - 1) ^ 0x01)
    raised = false
    begin
      Qrypton.open_authenticated(alice_sk.verifying_key, bob_sk, tampered, aad)
    rescue Qrypton::Error => e
      assert_eq(e.code, Qrypton::ERR_VERIFICATION_FAILED)
      raised = true
    end
    raise "tampered envelope did not fail!" unless raised
  ensure
    alice_sk.close
    bob_sk.close
  end
end

puts "[Ruby] All Qrypton Fiddle binding checks passed!"
