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
