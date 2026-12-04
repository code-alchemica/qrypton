package qrypton_test

import (
	"bytes"
	"errors"
	"testing"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"
)

func TestQryptonGoBinding(t *testing.T) {
	if qrypton.Version() != "0.1.0" {
		t.Fatalf("unexpected version: %s", qrypton.Version())
	}
	if err := qrypton.HardenProcess(); err != nil {
		t.Fatalf("HardenProcess failed: %v", err)
	}

	rng, err := qrypton.NewRng()
	if err != nil {
		t.Fatalf("NewRng failed: %v", err)
	}
	defer rng.Close()

	bobSK, err := qrypton.GenerateKemKeypair(rng)
	if err != nil {
		t.Fatalf("GenerateKemKeypair failed: %v", err)
	}
	defer bobSK.Close()

	aliceSK, err := qrypton.GenerateSigningKeypair(rng)
	if err != nil {
		t.Fatalf("GenerateSigningKeypair failed: %v", err)
	}
	defer aliceSK.Close()

	msg := []byte("Go cgo zero-trust post-quantum message")
	aad := []byte("go-aad")

	// 1. Authenticated signcrypted envelope roundtrip & tamper rejection.
	env, err := qrypton.SealAuthenticated(aliceSK, bobSK.PublicKey(), msg, aad, rng)
	if err != nil {
		t.Fatalf("SealAuthenticated failed: %v", err)
	}
	pt, err := qrypton.OpenAuthenticated(aliceSK.VerifyingKey(), bobSK, env, aad)
	if err != nil {
		t.Fatalf("OpenAuthenticated failed: %v", err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatalf("plaintext mismatch")
	}
	qrypton.SecureZero(pt)

	stWire, err := qrypton.SealStreamAuthenticated(aliceSK, bobSK.PublicKey(), msg, aad, 1024, rng)
	if err != nil {
		t.Fatalf("SealStreamAuthenticated failed: %v", err)
	}
	stPt, err := qrypton.OpenStreamAuthenticated(aliceSK.VerifyingKey(), bobSK, stWire, aad)
	if err != nil || !bytes.Equal(stPt, msg) {
		t.Fatalf("OpenStreamAuthenticated failed: %v", err)
	}
	qrypton.SecureZero(stPt)

	env[len(env)-5] ^= 0x01
	if _, err := qrypton.OpenAuthenticated(aliceSK.VerifyingKey(), bobSK, env, aad); !errors.Is(err, qrypton.ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed, got %v", err)
	}

	// 2. Key-Committing AEAD cross-key rejection.
	k1, err := qrypton.GenerateAeadKey(rng)
	if err != nil {
		t.Fatalf("GenerateAeadKey failed: %v", err)
	}
	defer k1.Close()
	k2, err := qrypton.GenerateAeadKey(rng)
	if err != nil {
		t.Fatalf("GenerateAeadKey failed: %v", err)
	}
	defer k2.Close()

	ct, err := k1.Encrypt(msg, aad, rng)
	if err != nil {
		t.Fatalf("AEAD encrypt failed: %v", err)
	}
	dec, err := k1.Decrypt(ct, aad)
	if err != nil || !bytes.Equal(dec, msg) {
		t.Fatalf("AEAD decrypt failed: %v", err)
	}
	qrypton.SecureZero(dec)
	if _, err := k2.Decrypt(ct, aad); !errors.Is(err, qrypton.ErrAuthenticationFailed) {
		t.Fatalf("expected ErrAuthenticationFailed on wrong key, got %v", err)
	}

	// 3. PQ Double Ratchet Session.
	pending, hsInit, err := qrypton.InitiateSession(bobSK.PublicKey(), []byte("go-session"), rng)
	if err != nil {
		t.Fatalf("InitiateSession failed: %v", err)
	}
	defer pending.Close()

	bobSess, hsResp, err := qrypton.RespondSession(bobSK, hsInit, []byte("go-session"), rng)
	if err != nil {
		t.Fatalf("RespondSession failed: %v", err)
	}
	defer bobSess.Close()

	aliceSess, err := pending.Finish(hsResp)
	if err != nil {
		t.Fatalf("PendingSession.Finish failed: %v", err)
	}
	defer aliceSess.Close()

	w1, err := aliceSess.Encrypt([]byte("go-pfs-0"), aad)
	if err != nil {
		t.Fatalf("session encrypt failed: %v", err)
	}
	p1, err := bobSess.Decrypt(w1, aad)
	if err != nil || !bytes.Equal(p1, []byte("go-pfs-0")) {
		t.Fatalf("session decrypt failed: %v", err)
	}
	w2, err := bobSess.RatchetSend([]byte("go-pcs-1"), aad, rng)
	if err != nil {
		t.Fatalf("ratchet send failed: %v", err)
	}
	p2, err := aliceSess.Decrypt(w2, aad)
	if err != nil || !bytes.Equal(p2, []byte("go-pcs-1")) {
		t.Fatalf("ratchet decrypt failed: %v", err)
	}
	ep, err := aliceSess.Epoch()
	if err != nil || ep != 1 {
		t.Fatalf("expected epoch 1, got %d (%v)", ep, err)
	}
}
