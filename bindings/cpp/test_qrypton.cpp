#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string_view>

#include "qrypton.hpp"

namespace {
std::span<const uint8_t> as_bytes(std::string_view s) {
    return {reinterpret_cast<const uint8_t *>(s.data()), s.size()};
}
} // namespace

int main() {
    qrypton::harden_process();
    assert(qrypton::version() == "0.1.0");

    qrypton::Rng rng;
    auto bob_kem = qrypton::KemSecretKey::generate(rng);
    auto alice_sig = qrypton::SigningKey::generate(rng);

    const auto msg = as_bytes("C++20 RAII post-quantum authenticated payload");
    const auto aad = as_bytes("cpp20-aad");

    // 1. Authenticated signcrypted envelope roundtrip + tamper rejection.
    auto wire = qrypton::seal_authenticated(alice_sig, bob_kem.public_key(), msg, aad, rng);
    auto pt = qrypton::open_authenticated(alice_sig.verifying_key(), bob_kem, wire, aad);
    assert(pt.to_string() == "C++20 RAII post-quantum authenticated payload");

    auto st_wire = qrypton::seal_stream_authenticated(alice_sig, bob_kem.public_key(), msg, aad, 1024, rng);
    auto st_pt = qrypton::open_stream_authenticated(alice_sig.verifying_key(), bob_kem, st_wire, aad);
    assert(st_pt.to_string() == "C++20 RAII post-quantum authenticated payload");

    wire[4] ^= 0x01; // version downgrade attempt
    bool threw = false;
    try {
        (void)qrypton::open_authenticated(alice_sig.verifying_key(), bob_kem, wire, aad);
    } catch (const qrypton::Error &e) {
        assert(e.code() == QRYPTON_ERR_UNSUPPORTED_VERSION);
        threw = true;
    }
    assert(threw);

    // 2. Key-Committing AEAD cross-key rejection.
    auto k1 = qrypton::AeadKey::generate(rng);
    auto k2 = qrypton::AeadKey::generate(rng);
    auto ct = k1.encrypt(msg, aad, rng);
    assert(k1.decrypt(ct, aad).to_string() == "C++20 RAII post-quantum authenticated payload");
    threw = false;
    try {
        (void)k2.decrypt(ct, aad);
    } catch (const qrypton::Error &e) {
        assert(e.code() == QRYPTON_ERR_AUTHENTICATION_FAILED);
        threw = true;
    }
    assert(threw);

    // 3. PQ Double Ratchet session (single-use rvalue `finish`).
    const auto ctx = as_bytes("cpp-session");
    auto [pending, init] = qrypton::Session::initiate(bob_kem.public_key(), ctx, rng);
    auto [bob, resp] = qrypton::Session::respond(bob_kem, init, ctx, rng);
    auto alice = std::move(pending).finish(resp);
    assert(alice.session_id() == bob.session_id());

    auto f1 = alice.encrypt(as_bytes("msg-0"), aad);
    assert(bob.decrypt(f1, aad).to_string() == "msg-0");
    auto f2 = bob.ratchet_send(as_bytes("epoch-1-pcs"), aad, rng);
    assert(alice.decrypt(f2, aad).to_string() == "epoch-1-pcs");
    assert(alice.epoch() == 1 && bob.epoch() == 1);

    // 4. Fingerprints, HKDF-SHA3-512, Anonymous STREAM, Constant-RAM File Streaming, SLH-DSA, & Mutual Auth Ratchet.
    auto kem_fp = qrypton::kem_public_key_fingerprint(bob_kem.public_key());
    auto sig_fp = qrypton::sig_verifying_key_fingerprint(alice_sig.verifying_key());
    assert(kem_fp != sig_fp);

    std::array<uint8_t, 32> okm1{}, okm2{};
    qrypton::hkdf_sha3_512(as_bytes("salt"), as_bytes("ikm"), as_bytes("info-1"), okm1);
    qrypton::hkdf_sha3_512(as_bytes("salt"), as_bytes("ikm"), as_bytes("info-2"), okm2);
    assert(okm1 != okm2);

    auto anon_st = qrypton::seal_stream(bob_kem.public_key(), msg, aad, 1024, rng);
    assert(qrypton::open_stream(bob_kem, anon_st, aad).to_string() ==
           "C++20 RAII post-quantum authenticated payload");

    const auto p_in = std::filesystem::temp_directory_path() / "qrypton_cpp_in.bin";
    const auto p_enc = std::filesystem::temp_directory_path() / "qrypton_cpp_enc.qrypton";
    const auto p_dec = std::filesystem::temp_directory_path() / "qrypton_cpp_dec.bin";
    {
        std::ofstream ofs(p_in, std::ios::binary);
        ofs.write(reinterpret_cast<const char *>(msg.data()), static_cast<std::streamsize>(msg.size()));
    }
    assert(qrypton::seal_file(bob_kem.public_key(), p_in, p_enc, aad, 1024, rng) == msg.size());
    assert(qrypton::open_file(bob_kem, p_enc, p_dec, aad) == msg.size());
    assert(qrypton::seal_file_authenticated(alice_sig, bob_kem.public_key(), p_in, p_enc, aad, 1024, rng) == msg.size());
    assert(qrypton::open_file_authenticated(alice_sig.verifying_key(), bob_kem, p_enc, p_dec, aad) == msg.size());
    assert(k1.encrypt_file(p_in, p_enc, aad, 1024, rng) == msg.size());
    assert(k1.decrypt_file(p_enc, p_dec, aad) == msg.size());
    std::filesystem::remove(p_in);
    std::filesystem::remove(p_enc);
    std::filesystem::remove(p_dec);

    auto slh_f = qrypton::SlhDsa256fKey::generate(rng);
    auto slh_f_sig = slh_f.sign(msg, as_bytes("root-f"), rng);
    assert(slh_f_sig.size() == qrypton::kSlhDsa256fSigLen);
    qrypton::slh_dsa_256f_verify(slh_f.verifying_key(), msg, as_bytes("root-f"), slh_f_sig);
    (void)qrypton::slh_dsa_256f_verifying_key_fingerprint(slh_f.verifying_key());
    auto slh_f_rt = qrypton::SlhDsa256fKey::from_bytes(slh_f.export_bytes().span());
    assert(slh_f_rt.verifying_key() == slh_f.verifying_key());

    auto slh_s = qrypton::SlhDsa256sKey::generate(rng);
    auto slh_s_sig = slh_s.sign(msg, as_bytes("root-s"), rng);
    assert(slh_s_sig.size() == qrypton::kSlhDsa256sSigLen);
    qrypton::slh_dsa_256s_verify(slh_s.verifying_key(), msg, as_bytes("root-s"), slh_s_sig);
    (void)qrypton::slh_dsa_256s_verifying_key_fingerprint(slh_s.verifying_key());
    auto slh_s_rt = qrypton::SlhDsa256sKey::from_bytes(slh_s.export_bytes().span());
    assert(slh_s_rt.verifying_key() == slh_s.verifying_key());

    auto bob_sig = qrypton::SigningKey::generate(rng);
    auto [apending, ainit] = qrypton::Session::initiate_authenticated(
        alice_sig, bob_sig.verifying_key(), bob_kem.public_key(), ctx, rng);
    auto [abob, aresp] = qrypton::Session::respond_authenticated(
        bob_sig, bob_kem, alice_sig.verifying_key(), ainit, ctx, rng);
    auto aalice = std::move(apending).finish(aresp);
    assert(aalice.session_id() == abob.session_id());
    auto af = aalice.encrypt(as_bytes("mutual-auth-cpp"), aad);
    assert(abob.decrypt(af, aad).to_string() == "mutual-auth-cpp");

    std::cout << "[C++20] All Qrypton RAII checks passed!\n";
    return 0;
}
