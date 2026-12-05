package qrypton_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"
)

func TestQryptonGoBinding(t *testing.T) {
	if qrypton.Version() != "0.1.1" {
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

	// 4. Fingerprints, HKDF, Anonymous STREAM, Constant-RAM File Streaming, SLH-DSA, Mutual Auth Ratchet.
	kemFP, err := qrypton.KemPublicKeyFingerprint(bobSK.PublicKey())
	if err != nil {
		t.Fatalf("KemPublicKeyFingerprint failed: %v", err)
	}
	sigFP, err := qrypton.SigVerifyingKeyFingerprint(aliceSK.VerifyingKey())
	if err != nil || bytes.Equal(kemFP, sigFP) {
		t.Fatalf("SigVerifyingKeyFingerprint failed: %v", err)
	}

	okm1, err := qrypton.HkdfSha3512([]byte("salt"), []byte("ikm"), []byte("info-1"), 32)
	if err != nil {
		t.Fatalf("HkdfSha3512 failed: %v", err)
	}
	okm2, err := qrypton.HkdfSha3512([]byte("salt"), []byte("ikm"), []byte("info-2"), 32)
	if err != nil || bytes.Equal(okm1, okm2) {
		t.Fatalf("HkdfSha3512 domain separation failed: %v", err)
	}
	qrypton.SecureZero(okm1)
	qrypton.SecureZero(okm2)

	anonSt, err := qrypton.SealStream(bobSK.PublicKey(), msg, aad, 1024, rng)
	if err != nil {
		t.Fatalf("SealStream failed: %v", err)
	}
	anonPt, err := qrypton.OpenStream(bobSK, anonSt, aad)
	if err != nil || !bytes.Equal(anonPt, msg) {
		t.Fatalf("OpenStream failed: %v", err)
	}

	td := t.TempDir()
	pIn := filepath.Join(td, "in.bin")
	pEnc := filepath.Join(td, "enc.qrypton")
	pDec := filepath.Join(td, "dec.bin")
	if err := os.WriteFile(pIn, msg, 0o600); err != nil {
		t.Fatalf("write temp input failed: %v", err)
	}
	if n, err := qrypton.SealFile(bobSK.PublicKey(), pIn, pEnc, aad, 1024, rng); err != nil || n != uint64(len(msg)) {
		t.Fatalf("SealFile failed: %d %v", n, err)
	}
	if n, err := qrypton.OpenFile(bobSK, pEnc, pDec, aad); err != nil || n != uint64(len(msg)) {
		t.Fatalf("OpenFile failed: %d %v", n, err)
	}
	if n, err := qrypton.SealFileAuthenticated(aliceSK, bobSK.PublicKey(), pIn, pEnc, aad, 1024, rng); err != nil || n != uint64(len(msg)) {
		t.Fatalf("SealFileAuthenticated failed: %d %v", n, err)
	}
	if n, err := qrypton.OpenFileAuthenticated(aliceSK.VerifyingKey(), bobSK, pEnc, pDec, aad); err != nil || n != uint64(len(msg)) {
		t.Fatalf("OpenFileAuthenticated failed: %d %v", n, err)
	}
	if n, err := k1.EncryptFile(pIn, pEnc, aad, 1024, rng); err != nil || n != uint64(len(msg)) {
		t.Fatalf("AeadKey.EncryptFile failed: %d %v", n, err)
	}
	if n, err := k1.DecryptFile(pEnc, pDec, aad); err != nil || n != uint64(len(msg)) {
		t.Fatalf("AeadKey.DecryptFile failed: %d %v", n, err)
	}

	slhF, err := qrypton.GenerateSlhDsa256fKeypair(rng)
	if err != nil {
		t.Fatalf("GenerateSlhDsa256fKeypair failed: %v", err)
	}
	defer slhF.Close()
	rawF, err := slhF.ExportBytes()
	if err != nil {
		t.Fatalf("SlhDsa256f ExportBytes failed: %v", err)
	}
	slhFRt, err := qrypton.SlhDsa256fKeyFromBytes(rawF)
	qrypton.SecureZero(rawF)
	if err != nil {
		t.Fatalf("SlhDsa256fKeyFromBytes failed: %v", err)
	}
	defer slhFRt.Close()
	if _, err := qrypton.SlhDsa256fVerifyingKeyFingerprint(slhF.VerifyingKey()); err != nil {
		t.Fatalf("SlhDsa256f fingerprint failed: %v", err)
	}
	sigF, err := slhFRt.Sign(msg, []byte("go-slh-f"), rng)
	if err != nil || len(sigF) != qrypton.SlhDsa256fSigLen {
		t.Fatalf("SlhDsa256f Sign failed: %v", err)
	}
	if err := qrypton.SlhDsa256fVerify(slhF.VerifyingKey(), msg, []byte("go-slh-f"), sigF); err != nil {
		t.Fatalf("SlhDsa256fVerify failed: %v", err)
	}

	slhS, err := qrypton.GenerateSlhDsa256sKeypair(rng)
	if err != nil {
		t.Fatalf("GenerateSlhDsa256sKeypair failed: %v", err)
	}
	defer slhS.Close()
	rawS, err := slhS.ExportBytes()
	if err != nil {
		t.Fatalf("SlhDsa256s ExportBytes failed: %v", err)
	}
	slhSRt, err := qrypton.SlhDsa256sKeyFromBytes(rawS)
	qrypton.SecureZero(rawS)
	if err != nil {
		t.Fatalf("SlhDsa256sKeyFromBytes failed: %v", err)
	}
	defer slhSRt.Close()
	if _, err := qrypton.SlhDsa256sVerifyingKeyFingerprint(slhS.VerifyingKey()); err != nil {
		t.Fatalf("SlhDsa256s fingerprint failed: %v", err)
	}
	sigS, err := slhSRt.Sign(msg, []byte("go-slh-s"), rng)
	if err != nil || len(sigS) != qrypton.SlhDsa256sSigLen {
		t.Fatalf("SlhDsa256s Sign failed: %v", err)
	}
	if err := qrypton.SlhDsa256sVerify(slhS.VerifyingKey(), msg, []byte("go-slh-s"), sigS); err != nil {
		t.Fatalf("SlhDsa256sVerify failed: %v", err)
	}

	bobSig, err := qrypton.GenerateSigningKeypair(rng)
	if err != nil {
		t.Fatalf("GenerateSigningKeypair bob failed: %v", err)
	}
	defer bobSig.Close()
	apend, ainit, err := qrypton.InitiateSessionAuthenticated(aliceSK, bobSig.VerifyingKey(), bobSK.PublicKey(), []byte("go-auth"), rng)
	if err != nil {
		t.Fatalf("InitiateSessionAuthenticated failed: %v", err)
	}
	defer apend.Close()
	abob, aresp, err := qrypton.RespondSessionAuthenticated(bobSig, bobSK, aliceSK.VerifyingKey(), ainit, []byte("go-auth"), rng)
	if err != nil {
		t.Fatalf("RespondSessionAuthenticated failed: %v", err)
	}
	defer abob.Close()
	aalice, err := apend.Finish(aresp)
	if err != nil {
		t.Fatalf("PendingAuthenticatedSession.Finish failed: %v", err)
	}
	defer aalice.Close()
	aw, err := aalice.Encrypt([]byte("go-mutual-auth"), aad)
	if err != nil {
		t.Fatalf("auth session encrypt failed: %v", err)
	}
	ap, err := abob.Decrypt(aw, aad)
	if err != nil || !bytes.Equal(ap, []byte("go-mutual-auth")) {
		t.Fatalf("auth session decrypt failed: %v", err)
	}
}
