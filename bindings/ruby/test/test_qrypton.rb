# frozen_string_literal: true

require "tmpdir"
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

    # Fingerprints, HKDF, Anonymous STREAM, Constant-RAM File Streaming, SLH-DSA, Mutual Auth Ratchet.
    raise "fp check failed" if Qrypton.kem_public_key_fingerprint(bob_sk.public_key) == Qrypton.sig_verifying_key_fingerprint(alice_sk.verifying_key)

    okm1 = Qrypton.hkdf_sha3_512("salt", "ikm", "info-1", 32)
    okm2 = Qrypton.hkdf_sha3_512("salt", "ikm", "info-2", 32)
    assert_eq(okm1.bytesize, 32)
    raise "hkdf check failed" if okm1 == okm2
    Qrypton.secure_zero(okm1)
    Qrypton.secure_zero(okm2)

    anon_st = Qrypton.seal_stream(bob_sk.public_key, msg, aad, 1024, rng)
    assert_eq(Qrypton.open_stream(bob_sk, anon_st, aad), msg)

    Dir.mktmpdir("qrypton-rb-") do |td|
      p_in = File.join(td, "in.bin")
      p_enc = File.join(td, "enc.qrypton")
      p_dec = File.join(td, "dec.bin")
      File.binwrite(p_in, msg)
      assert_eq(Qrypton.seal_file(bob_sk.public_key, p_in, p_enc, aad, 1024, rng), msg.bytesize)
      assert_eq(Qrypton.open_file(bob_sk, p_enc, p_dec, aad), msg.bytesize)
      assert_eq(File.binread(p_dec), msg)
      assert_eq(Qrypton.seal_file_authenticated(alice_sk, bob_sk.public_key, p_in, p_enc, aad, 1024, rng), msg.bytesize)
      assert_eq(Qrypton.open_file_authenticated(alice_sk.verifying_key, bob_sk, p_enc, p_dec, aad), msg.bytesize)
      assert_eq(File.binread(p_dec), msg)
      fk = Qrypton::AeadKey.generate(rng)
      begin
        assert_eq(fk.encrypt_file(p_in, p_enc, aad, 1024, rng), msg.bytesize)
        assert_eq(fk.decrypt_file(p_enc, p_dec, aad), msg.bytesize)
        assert_eq(File.binread(p_dec), msg)
      ensure
        fk.close
      end
    end

    slh_f = Qrypton::SlhDsa256fKey.generate(rng)
    begin
      raw_f = slh_f.export_bytes
      slh_f_rt = Qrypton::SlhDsa256fKey.from_bytes(raw_f)
      Qrypton.secure_zero(raw_f)
      begin
        assert_eq(slh_f_rt.verifying_key, slh_f.verifying_key)
        assert_eq(Qrypton.slh_dsa_256f_verifying_key_fingerprint(slh_f.verifying_key).bytesize, 32)
        sig_f = slh_f_rt.sign(msg, "rb-slh-f", rng)
        assert_eq(sig_f.bytesize, Qrypton::SLH_DSA_256F_SIG_LEN)
        Qrypton.slh_dsa_256f_verify(slh_f.verifying_key, msg, "rb-slh-f", sig_f)
      ensure
        slh_f_rt.close
      end
    ensure
      slh_f.close
    end

    slh_s = Qrypton::SlhDsa256sKey.generate(rng)
    begin
      raw_s = slh_s.export_bytes
      slh_s_rt = Qrypton::SlhDsa256sKey.from_bytes(raw_s)
      Qrypton.secure_zero(raw_s)
      begin
        assert_eq(slh_s_rt.verifying_key, slh_s.verifying_key)
        assert_eq(Qrypton.slh_dsa_256s_verifying_key_fingerprint(slh_s.verifying_key).bytesize, 32)
        sig_s = slh_s_rt.sign(msg, "rb-slh-s", rng)
        assert_eq(sig_s.bytesize, Qrypton::SLH_DSA_256S_SIG_LEN)
        Qrypton.slh_dsa_256s_verify(slh_s.verifying_key, msg, "rb-slh-s", sig_s)
      ensure
        slh_s_rt.close
      end
    ensure
      slh_s.close
    end

    bob_sig = Qrypton::SigningKey.generate(rng)
    begin
      apend, ainit = Qrypton::Session.initiate_authenticated(alice_sk, bob_sig.verifying_key, bob_sk.public_key, "rb-auth", rng)
      abob, aresp = Qrypton::Session.respond_authenticated(bob_sig, bob_sk, alice_sk.verifying_key, ainit, "rb-auth", rng)
      aalice = apend.finish(aresp)
      begin
        assert_eq(aalice.session_id, abob.session_id)
        aw = aalice.encrypt(msg, aad)
        assert_eq(abob.decrypt(aw, aad), msg)
      ensure
        aalice.close
        abob.close
      end
    ensure
      bob_sig.close
    end
  ensure
    alice_sk.close
    bob_sk.close
  end
end

puts "[Ruby] All Qrypton Fiddle binding checks passed!"
