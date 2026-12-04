#include <cassert>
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

    std::cout << "[C++20] All Qrypton RAII checks passed!\n";
    return 0;
}
