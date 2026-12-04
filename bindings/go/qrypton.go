// Package qrypton provides idiomatic, zero-trust Go bindings over Qrypton's
// hardened Rust C ABI (X25519+ML-KEM-1024, Ed25519+ML-DSA-87, Key-Committing
// XChaCha20-Poly1305, STREAM, and PQ Double Ratchet).
package qrypton

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo darwin LDFLAGS: -L${SRCDIR}/../../target/release -lqrypton_ffi -Wl,-rpath,${SRCDIR}/../../target/release
#cgo linux LDFLAGS: -L${SRCDIR}/../../target/release -lqrypton_ffi -Wl,-rpath,${SRCDIR}/../../target/release
#cgo windows LDFLAGS: -L${SRCDIR}/../../target/release -lqrypton_ffi
#include <stdlib.h>
#include "qrypton.h"
*/
import "C"

import (
	"errors"
	"runtime"
	"unsafe"
)

const (
	KemPublicKeyLen      = int(C.QRYPTON_KEM_PUBLIC_KEY_LEN)
	KemCiphertextLen     = int(C.QRYPTON_KEM_CIPHERTEXT_LEN)
	KemSecretSeedLen     = int(C.QRYPTON_KEM_SECRET_SEED_LEN)
	SharedSecretLen      = int(C.QRYPTON_SHARED_SECRET_LEN)
	SigVerifyingKeyLen       = int(C.QRYPTON_SIG_VERIFYING_KEY_LEN)
	SigSignatureLen          = int(C.QRYPTON_SIG_SIGNATURE_LEN)
	SigSecretSeedLen         = int(C.QRYPTON_SIG_SECRET_SEED_LEN)
	SlhDsa256fVkLen          = int(C.QRYPTON_SLH_DSA_256F_VK_LEN)
	SlhDsa256fSkLen          = int(C.QRYPTON_SLH_DSA_256F_SK_LEN)
	SlhDsa256fSigLen         = int(C.QRYPTON_SLH_DSA_256F_SIG_LEN)
	SlhDsa256sVkLen          = int(C.QRYPTON_SLH_DSA_256S_VK_LEN)
	SlhDsa256sSkLen          = int(C.QRYPTON_SLH_DSA_256S_SK_LEN)
	SlhDsa256sSigLen         = int(C.QRYPTON_SLH_DSA_256S_SIG_LEN)
	AeadKeyLen               = int(C.QRYPTON_AEAD_KEY_LEN)
	FingerprintLen           = int(C.QRYPTON_FINGERPRINT_LEN)
	SessionIDLen             = int(C.QRYPTON_SESSION_ID_LEN)
	DefaultChunkSize         = uint32(C.QRYPTON_DEFAULT_CHUNK_SIZE)
	HkdfMaxOutputLen         = int(C.QRYPTON_HKDF_MAX_OUTPUT_LEN)
	HandshakeInitLen         = int(C.QRYPTON_HANDSHAKE_INIT_LEN)
	HandshakeResponseLen     = int(C.QRYPTON_HANDSHAKE_RESPONSE_LEN)
	AuthHandshakeInitLen     = int(C.QRYPTON_AUTH_HANDSHAKE_INIT_LEN)
	AuthHandshakeResponseLen = int(C.QRYPTON_AUTH_HANDSHAKE_RESPONSE_LEN)
)

// Error wraps an opaque QryptonStatus error code.
type Error struct {
	Code    int32
	Message string
}

func (e *Error) Error() string { return e.Message }

func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

var (
	ErrInvalidLength        = &Error{Code: int32(C.QRYPTON_ERR_INVALID_LENGTH), Message: "qrypton: invalid length"}
	ErrInvalidEncoding      = &Error{Code: int32(C.QRYPTON_ERR_INVALID_ENCODING), Message: "qrypton: invalid encoding"}
	ErrUnsupportedVersion   = &Error{Code: int32(C.QRYPTON_ERR_UNSUPPORTED_VERSION), Message: "qrypton: unsupported protocol version"}
	ErrUnsupportedSuite     = &Error{Code: int32(C.QRYPTON_ERR_UNSUPPORTED_SUITE), Message: "qrypton: unsupported cipher suite"}
	ErrAuthenticationFailed = &Error{Code: int32(C.QRYPTON_ERR_AUTHENTICATION_FAILED), Message: "qrypton: authentication failed"}
	ErrVerificationFailed   = &Error{Code: int32(C.QRYPTON_ERR_VERIFICATION_FAILED), Message: "qrypton: signature verification failed"}
	ErrInvalidKeyAgreement  = &Error{Code: int32(C.QRYPTON_ERR_INVALID_KEY_AGREEMENT), Message: "qrypton: invalid key agreement input"}
	ErrEntropyFailure       = &Error{Code: int32(C.QRYPTON_ERR_ENTROPY_FAILURE), Message: "qrypton: entropy source failure"}
	ErrContextTooLong       = &Error{Code: int32(C.QRYPTON_ERR_CONTEXT_TOO_LONG), Message: "qrypton: context string too long"}
	ErrLimitExceeded        = &Error{Code: int32(C.QRYPTON_ERR_LIMIT_EXCEEDED), Message: "qrypton: protocol limit exceeded"}
	ErrInvalidState         = &Error{Code: int32(C.QRYPTON_ERR_INVALID_STATE), Message: "qrypton: invalid state"}
	ErrCryptoFailure        = &Error{Code: int32(C.QRYPTON_ERR_CRYPTO_FAILURE), Message: "qrypton: cryptographic primitive failure"}
	ErrIO                   = &Error{Code: int32(C.QRYPTON_ERR_IO), Message: "qrypton: i/o failure"}
)

func check(st C.QryptonStatus) error {
	if st == C.QRYPTON_OK {
		return nil
	}
	return &Error{
		Code:    int32(st),
		Message: C.GoString(C.qrypton_status_message(st)),
	}
}

func bytesPtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func takeBuffer(buf *C.QryptonBuffer) []byte {
	defer C.qrypton_buffer_free(buf)
	if buf.len == 0 || buf.data == nil {
		return []byte{}
	}
	return C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
}

// Version returns the native Qrypton semantic version string.
func Version() string { return C.GoString(C.qrypton_version()) }

// HardenProcess disables OS core dumps (RLIMIT_CORE = 0).
func HardenProcess() error { return check(C.qrypton_harden_process()) }

// SecureZero deterministically wipes a byte slice using volatile writes.
func SecureZero(b []byte) {
	if len(b) > 0 {
		C.qrypton_secure_zero((*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b)))
		runtime.KeepAlive(b)
	}
}

// Rng is an opaque SP 800-90B health-tested kernel CSPRNG.
type Rng struct{ h *C.QryptonRngHandle }

func NewRng() (*Rng, error) {
	var h *C.QryptonRngHandle
	if err := check(C.qrypton_rng_new(&h)); err != nil {
		return nil, err
	}
	r := &Rng{h: h}
	runtime.SetFinalizer(r, (*Rng).Close)
	return r, nil
}

func (r *Rng) Close() {
	if r != nil && r.h != nil {
		C.qrypton_rng_free(r.h)
		r.h = nil
	}
}

func (r *Rng) String() string { return "QryptonRng([REDACTED])" }

func (r *Rng) Fill(dst []byte) error {
	if r == nil || r.h == nil {
		return ErrInvalidState
	}
	p, n := bytesPtr(dst)
	err := check(C.qrypton_rng_fill(r.h, p, n))
	runtime.KeepAlive(dst)
	return err
}

// KemSecretKey holds an opaque X25519 + ML-KEM-1024 secret key.
type KemSecretKey struct {
	h  *C.QryptonKemSecretKeyHandle
	pk [KemPublicKeyLen]byte
}

func GenerateKemKeypair(rng *Rng) (*KemSecretKey, error) {
	if rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	var h *C.QryptonKemSecretKeyHandle
	var pk [KemPublicKeyLen]byte
	if err := check(C.qrypton_kem_keypair_generate(rng.h, &h, (*C.uint8_t)(unsafe.Pointer(&pk[0])))); err != nil {
		return nil, err
	}
	k := &KemSecretKey{h: h, pk: pk}
	runtime.SetFinalizer(k, (*KemSecretKey).Close)
	return k, nil
}

func KemSecretKeyFromSeed(seed []byte) (*KemSecretKey, error) {
	if len(seed) != KemSecretSeedLen {
		return nil, ErrInvalidLength
	}
	var h *C.QryptonKemSecretKeyHandle
	var pk [KemPublicKeyLen]byte
	err := check(C.qrypton_kem_secret_from_seed((*C.uint8_t)(unsafe.Pointer(&seed[0])), &h, (*C.uint8_t)(unsafe.Pointer(&pk[0]))))
	runtime.KeepAlive(seed)
	if err != nil {
		return nil, err
	}
	k := &KemSecretKey{h: h, pk: pk}
	runtime.SetFinalizer(k, (*KemSecretKey).Close)
	return k, nil
}

func (k *KemSecretKey) Close() {
	if k != nil && k.h != nil {
		C.qrypton_kem_secret_free(k.h)
		k.h = nil
	}
}

func (k *KemSecretKey) String() string { return "KemSecretKey([REDACTED])" }

func (k *KemSecretKey) PublicKey() []byte {
	out := make([]byte, KemPublicKeyLen)
	copy(out, k.pk[:])
	return out
}

func (k *KemSecretKey) ExportSeed() ([]byte, error) {
	if k == nil || k.h == nil {
		return nil, ErrInvalidState
	}
	out := make([]byte, KemSecretSeedLen)
	err := check(C.qrypton_kem_secret_export_seed(k.h, (*C.uint8_t)(unsafe.Pointer(&out[0]))))
	runtime.KeepAlive(out)
	if err != nil {
		SecureZero(out)
		return nil, err
	}
	return out, nil
}

func (k *KemSecretKey) Decapsulate(ct []byte) ([]byte, error) {
	if k == nil || k.h == nil {
		return nil, ErrInvalidState
	}
	if len(ct) != KemCiphertextLen {
		return nil, ErrInvalidLength
	}
	ss := make([]byte, SharedSecretLen)
	err := check(C.qrypton_kem_decapsulate(k.h, (*C.uint8_t)(unsafe.Pointer(&ct[0])), (*C.uint8_t)(unsafe.Pointer(&ss[0]))))
	runtime.KeepAlive(ct)
	runtime.KeepAlive(ss)
	if err != nil {
		SecureZero(ss)
		return nil, err
	}
	return ss, nil
}

func KemPublicKeyFingerprint(pk []byte) ([]byte, error) {
	if len(pk) != KemPublicKeyLen {
		return nil, ErrInvalidLength
	}
	fp := make([]byte, FingerprintLen)
	err := check(C.qrypton_kem_public_key_fingerprint((*C.uint8_t)(unsafe.Pointer(&pk[0])), (*C.uint8_t)(unsafe.Pointer(&fp[0]))))
	runtime.KeepAlive(pk)
	runtime.KeepAlive(fp)
	if err != nil {
		return nil, err
	}
	return fp, nil
}

func KemEncapsulate(recipientPK []byte, rng *Rng) (ct []byte, sharedSecret []byte, err error) {
	if rng == nil || rng.h == nil {
		return nil, nil, ErrInvalidState
	}
	if len(recipientPK) != KemPublicKeyLen {
		return nil, nil, ErrInvalidLength
	}
	ct = make([]byte, KemCiphertextLen)
	sharedSecret = make([]byte, SharedSecretLen)
	err = check(C.qrypton_kem_encapsulate(
		(*C.uint8_t)(unsafe.Pointer(&recipientPK[0])),
		rng.h,
		(*C.uint8_t)(unsafe.Pointer(&ct[0])),
		(*C.uint8_t)(unsafe.Pointer(&sharedSecret[0])),
	))
	runtime.KeepAlive(recipientPK)
	runtime.KeepAlive(ct)
	runtime.KeepAlive(sharedSecret)
	if err != nil {
		SecureZero(sharedSecret)
		return nil, nil, err
	}
	return ct, sharedSecret, nil
}

// SigningKey holds an opaque Ed25519 + ML-DSA-87 signing key.
type SigningKey struct {
	h  *C.QryptonSigningKeyHandle
	vk [SigVerifyingKeyLen]byte
}

func GenerateSigningKeypair(rng *Rng) (*SigningKey, error) {
	if rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	var h *C.QryptonSigningKeyHandle
	var vk [SigVerifyingKeyLen]byte
	if err := check(C.qrypton_sig_keypair_generate(rng.h, &h, (*C.uint8_t)(unsafe.Pointer(&vk[0])))); err != nil {
		return nil, err
	}
	k := &SigningKey{h: h, vk: vk}
	runtime.SetFinalizer(k, (*SigningKey).Close)
	return k, nil
}

func SigningKeyFromSeed(seed []byte) (*SigningKey, error) {
	if len(seed) != SigSecretSeedLen {
		return nil, ErrInvalidLength
	}
	var h *C.QryptonSigningKeyHandle
	var vk [SigVerifyingKeyLen]byte
	err := check(C.qrypton_sig_secret_from_seed((*C.uint8_t)(unsafe.Pointer(&seed[0])), &h, (*C.uint8_t)(unsafe.Pointer(&vk[0]))))
	runtime.KeepAlive(seed)
	if err != nil {
		return nil, err
	}
	k := &SigningKey{h: h, vk: vk}
	runtime.SetFinalizer(k, (*SigningKey).Close)
	return k, nil
}

func (k *SigningKey) Close() {
	if k != nil && k.h != nil {
		C.qrypton_sig_secret_free(k.h)
		k.h = nil
	}
}

func (k *SigningKey) String() string { return "SigningKey([REDACTED])" }

func (k *SigningKey) VerifyingKey() []byte {
	out := make([]byte, SigVerifyingKeyLen)
	copy(out, k.vk[:])
	return out
}

func (k *SigningKey) ExportSeed() ([]byte, error) {
	if k == nil || k.h == nil {
		return nil, ErrInvalidState
	}
	out := make([]byte, SigSecretSeedLen)
	err := check(C.qrypton_sig_secret_export_seed(k.h, (*C.uint8_t)(unsafe.Pointer(&out[0]))))
	runtime.KeepAlive(out)
	if err != nil {
		SecureZero(out)
		return nil, err
	}
	return out, nil
}

func (k *SigningKey) Sign(msg, ctx []byte, rng *Rng) ([]byte, error) {
	if k == nil || k.h == nil || rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	mp, mn := bytesPtr(msg)
	cp, cn := bytesPtr(ctx)
	sig := make([]byte, SigSignatureLen)
	err := check(C.qrypton_sig_sign(k.h, mp, mn, cp, cn, rng.h, (*C.uint8_t)(unsafe.Pointer(&sig[0]))))
	runtime.KeepAlive(msg)
	runtime.KeepAlive(ctx)
	runtime.KeepAlive(sig)
	if err != nil {
		return nil, err
	}
	return sig, nil
}

func SigVerifyingKeyFingerprint(vk []byte) ([]byte, error) {
	if len(vk) != SigVerifyingKeyLen {
		return nil, ErrInvalidLength
	}
	fp := make([]byte, FingerprintLen)
	err := check(C.qrypton_sig_verifying_key_fingerprint((*C.uint8_t)(unsafe.Pointer(&vk[0])), (*C.uint8_t)(unsafe.Pointer(&fp[0]))))
	runtime.KeepAlive(vk)
	runtime.KeepAlive(fp)
	if err != nil {
		return nil, err
	}
	return fp, nil
}

func VerifySignature(vk, msg, ctx, sig []byte) error {
	if len(vk) != SigVerifyingKeyLen || len(sig) != SigSignatureLen {
		return ErrInvalidLength
	}
	mp, mn := bytesPtr(msg)
	cp, cn := bytesPtr(ctx)
	err := check(C.qrypton_sig_verify(
		(*C.uint8_t)(unsafe.Pointer(&vk[0])),
		mp, mn, cp, cn,
		(*C.uint8_t)(unsafe.Pointer(&sig[0])),
	))
	runtime.KeepAlive(vk)
	runtime.KeepAlive(msg)
	runtime.KeepAlive(ctx)
	runtime.KeepAlive(sig)
	return err
}

// SlhDsa256fKey holds an opaque FIPS 205 SLH-DSA-SHAKE-256f root signing key.
type SlhDsa256fKey struct {
	h  *C.QryptonSlhDsa256fKeyHandle
	vk [SlhDsa256fVkLen]byte
}

func GenerateSlhDsa256fKeypair(rng *Rng) (*SlhDsa256fKey, error) {
	if rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	var h *C.QryptonSlhDsa256fKeyHandle
	var vk [SlhDsa256fVkLen]byte
	if err := check(C.qrypton_slh_dsa_256f_keypair_generate(rng.h, &h, (*C.uint8_t)(unsafe.Pointer(&vk[0])))); err != nil {
		return nil, err
	}
	k := &SlhDsa256fKey{h: h, vk: vk}
	runtime.SetFinalizer(k, (*SlhDsa256fKey).Close)
	return k, nil
}

func SlhDsa256fKeyFromBytes(raw []byte) (*SlhDsa256fKey, error) {
	if len(raw) != SlhDsa256fSkLen {
		return nil, ErrInvalidLength
	}
	var h *C.QryptonSlhDsa256fKeyHandle
	var vk [SlhDsa256fVkLen]byte
	err := check(C.qrypton_slh_dsa_256f_secret_from_bytes((*C.uint8_t)(unsafe.Pointer(&raw[0])), &h, (*C.uint8_t)(unsafe.Pointer(&vk[0]))))
	runtime.KeepAlive(raw)
	if err != nil {
		return nil, err
	}
	k := &SlhDsa256fKey{h: h, vk: vk}
	runtime.SetFinalizer(k, (*SlhDsa256fKey).Close)
	return k, nil
}

func (k *SlhDsa256fKey) Close() {
	if k != nil && k.h != nil {
		C.qrypton_slh_dsa_256f_secret_free(k.h)
		k.h = nil
	}
}

func (k *SlhDsa256fKey) String() string { return "SlhDsa256fKey([REDACTED])" }

func (k *SlhDsa256fKey) VerifyingKey() []byte {
	out := make([]byte, SlhDsa256fVkLen)
	copy(out, k.vk[:])
	return out
}

func (k *SlhDsa256fKey) ExportBytes() ([]byte, error) {
	if k == nil || k.h == nil {
		return nil, ErrInvalidState
	}
	out := make([]byte, SlhDsa256fSkLen)
	err := check(C.qrypton_slh_dsa_256f_secret_export_bytes(k.h, (*C.uint8_t)(unsafe.Pointer(&out[0]))))
	runtime.KeepAlive(out)
	if err != nil {
		SecureZero(out)
		return nil, err
	}
	return out, nil
}

func (k *SlhDsa256fKey) Sign(msg, ctx []byte, rng *Rng) ([]byte, error) {
	if k == nil || k.h == nil || rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	mp, mn := bytesPtr(msg)
	cp, cn := bytesPtr(ctx)
	var buf C.QryptonBuffer
	err := check(C.qrypton_slh_dsa_256f_sign(k.h, mp, mn, cp, cn, rng.h, &buf))
	runtime.KeepAlive(msg)
	runtime.KeepAlive(ctx)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

func SlhDsa256fVerifyingKeyFingerprint(vk []byte) ([]byte, error) {
	if len(vk) != SlhDsa256fVkLen {
		return nil, ErrInvalidLength
	}
	fp := make([]byte, FingerprintLen)
	err := check(C.qrypton_slh_dsa_256f_verifying_key_fingerprint((*C.uint8_t)(unsafe.Pointer(&vk[0])), (*C.uint8_t)(unsafe.Pointer(&fp[0]))))
	runtime.KeepAlive(vk)
	runtime.KeepAlive(fp)
	if err != nil {
		return nil, err
	}
	return fp, nil
}

func SlhDsa256fVerify(vk, msg, ctx, sig []byte) error {
	if len(vk) != SlhDsa256fVkLen {
		return ErrInvalidLength
	}
	mp, mn := bytesPtr(msg)
	cp, cn := bytesPtr(ctx)
	sp, sn := bytesPtr(sig)
	err := check(C.qrypton_slh_dsa_256f_verify((*C.uint8_t)(unsafe.Pointer(&vk[0])), mp, mn, cp, cn, sp, sn))
	runtime.KeepAlive(vk)
	runtime.KeepAlive(msg)
	runtime.KeepAlive(ctx)
	runtime.KeepAlive(sig)
	return err
}

// SlhDsa256sKey holds an opaque FIPS 205 SLH-DSA-SHAKE-256s root signing key.
type SlhDsa256sKey struct {
	h  *C.QryptonSlhDsa256sKeyHandle
	vk [SlhDsa256sVkLen]byte
}

func GenerateSlhDsa256sKeypair(rng *Rng) (*SlhDsa256sKey, error) {
	if rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	var h *C.QryptonSlhDsa256sKeyHandle
	var vk [SlhDsa256sVkLen]byte
	if err := check(C.qrypton_slh_dsa_256s_keypair_generate(rng.h, &h, (*C.uint8_t)(unsafe.Pointer(&vk[0])))); err != nil {
		return nil, err
	}
	k := &SlhDsa256sKey{h: h, vk: vk}
	runtime.SetFinalizer(k, (*SlhDsa256sKey).Close)
	return k, nil
}

func SlhDsa256sKeyFromBytes(raw []byte) (*SlhDsa256sKey, error) {
	if len(raw) != SlhDsa256sSkLen {
		return nil, ErrInvalidLength
	}
	var h *C.QryptonSlhDsa256sKeyHandle
	var vk [SlhDsa256sVkLen]byte
	err := check(C.qrypton_slh_dsa_256s_secret_from_bytes((*C.uint8_t)(unsafe.Pointer(&raw[0])), &h, (*C.uint8_t)(unsafe.Pointer(&vk[0]))))
	runtime.KeepAlive(raw)
	if err != nil {
		return nil, err
	}
	k := &SlhDsa256sKey{h: h, vk: vk}
	runtime.SetFinalizer(k, (*SlhDsa256sKey).Close)
	return k, nil
}

func (k *SlhDsa256sKey) Close() {
	if k != nil && k.h != nil {
		C.qrypton_slh_dsa_256s_secret_free(k.h)
		k.h = nil
	}
}

func (k *SlhDsa256sKey) String() string { return "SlhDsa256sKey([REDACTED])" }

func (k *SlhDsa256sKey) VerifyingKey() []byte {
	out := make([]byte, SlhDsa256sVkLen)
	copy(out, k.vk[:])
	return out
}

func (k *SlhDsa256sKey) ExportBytes() ([]byte, error) {
	if k == nil || k.h == nil {
		return nil, ErrInvalidState
	}
	out := make([]byte, SlhDsa256sSkLen)
	err := check(C.qrypton_slh_dsa_256s_secret_export_bytes(k.h, (*C.uint8_t)(unsafe.Pointer(&out[0]))))
	runtime.KeepAlive(out)
	if err != nil {
		SecureZero(out)
		return nil, err
	}
	return out, nil
}

func (k *SlhDsa256sKey) Sign(msg, ctx []byte, rng *Rng) ([]byte, error) {
	if k == nil || k.h == nil || rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	mp, mn := bytesPtr(msg)
	cp, cn := bytesPtr(ctx)
	var buf C.QryptonBuffer
	err := check(C.qrypton_slh_dsa_256s_sign(k.h, mp, mn, cp, cn, rng.h, &buf))
	runtime.KeepAlive(msg)
	runtime.KeepAlive(ctx)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

func SlhDsa256sVerifyingKeyFingerprint(vk []byte) ([]byte, error) {
	if len(vk) != SlhDsa256sVkLen {
		return nil, ErrInvalidLength
	}
	fp := make([]byte, FingerprintLen)
	err := check(C.qrypton_slh_dsa_256s_verifying_key_fingerprint((*C.uint8_t)(unsafe.Pointer(&vk[0])), (*C.uint8_t)(unsafe.Pointer(&fp[0]))))
	runtime.KeepAlive(vk)
	runtime.KeepAlive(fp)
	if err != nil {
		return nil, err
	}
	return fp, nil
}

func SlhDsa256sVerify(vk, msg, ctx, sig []byte) error {
	if len(vk) != SlhDsa256sVkLen {
		return ErrInvalidLength
	}
	mp, mn := bytesPtr(msg)
	cp, cn := bytesPtr(ctx)
	sp, sn := bytesPtr(sig)
	err := check(C.qrypton_slh_dsa_256s_verify((*C.uint8_t)(unsafe.Pointer(&vk[0])), mp, mn, cp, cn, sp, sn))
	runtime.KeepAlive(vk)
	runtime.KeepAlive(msg)
	runtime.KeepAlive(ctx)
	runtime.KeepAlive(sig)
	return err
}

// HkdfSha3512 derives `outLen` bytes using zeroizing RFC 5869 HKDF-SHA3-512 (max 16,320 bytes).
func HkdfSha3512(salt, ikm, info []byte, outLen int) ([]byte, error) {
	if outLen < 0 {
		return nil, ErrInvalidLength
	}
	out := make([]byte, outLen)
	sp, sn := bytesPtr(salt)
	ip, in := bytesPtr(ikm)
	infp, infn := bytesPtr(info)
	op, on := bytesPtr(out)
	err := check(C.qrypton_hkdf_sha3_512(sp, sn, ip, in, infp, infn, op, on))
	runtime.KeepAlive(salt)
	runtime.KeepAlive(ikm)
	runtime.KeepAlive(info)
	runtime.KeepAlive(out)
	if err != nil {
		SecureZero(out)
		return nil, err
	}
	return out, nil
}

// AeadKey holds an opaque 256-bit key-committing AEAD key.
type AeadKey struct{ h *C.QryptonAeadKeyHandle }

func GenerateAeadKey(rng *Rng) (*AeadKey, error) {
	if rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	var h *C.QryptonAeadKeyHandle
	if err := check(C.qrypton_aead_key_generate(rng.h, &h)); err != nil {
		return nil, err
	}
	k := &AeadKey{h: h}
	runtime.SetFinalizer(k, (*AeadKey).Close)
	return k, nil
}

func AeadKeyFromBytes(raw []byte) (*AeadKey, error) {
	if len(raw) != AeadKeyLen {
		return nil, ErrInvalidLength
	}
	var h *C.QryptonAeadKeyHandle
	err := check(C.qrypton_aead_key_from_bytes((*C.uint8_t)(unsafe.Pointer(&raw[0])), &h))
	runtime.KeepAlive(raw)
	if err != nil {
		return nil, err
	}
	k := &AeadKey{h: h}
	runtime.SetFinalizer(k, (*AeadKey).Close)
	return k, nil
}

func (k *AeadKey) Close() {
	if k != nil && k.h != nil {
		C.qrypton_aead_key_free(k.h)
		k.h = nil
	}
}

func (k *AeadKey) String() string { return "AeadKey([REDACTED])" }

func (k *AeadKey) Encrypt(plaintext, aad []byte, rng *Rng) ([]byte, error) {
	if k == nil || k.h == nil || rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	pp, pn := bytesPtr(plaintext)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_aead_encrypt(k.h, rng.h, pp, pn, ap, an, &buf))
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

func (k *AeadKey) Decrypt(ciphertext, aad []byte) ([]byte, error) {
	if k == nil || k.h == nil {
		return nil, ErrInvalidState
	}
	cp, cn := bytesPtr(ciphertext)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_aead_decrypt(k.h, cp, cn, ap, an, &buf))
	runtime.KeepAlive(ciphertext)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

func (k *AeadKey) EncryptFile(inputPath, outputPath string, aad []byte, chunkSize uint32, rng *Rng) (uint64, error) {
	if k == nil || k.h == nil || rng == nil || rng.h == nil {
		return 0, ErrInvalidState
	}
	cIn := C.CString(inputPath)
	defer C.free(unsafe.Pointer(cIn))
	cOut := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cOut))
	ap, an := bytesPtr(aad)
	var processed C.uint64_t
	err := check(C.qrypton_aead_encrypt_file(k.h, cIn, cOut, ap, an, C.uint32_t(chunkSize), rng.h, &processed))
	runtime.KeepAlive(aad)
	return uint64(processed), err
}

func (k *AeadKey) DecryptFile(inputPath, outputPath string, aad []byte) (uint64, error) {
	if k == nil || k.h == nil {
		return 0, ErrInvalidState
	}
	cIn := C.CString(inputPath)
	defer C.free(unsafe.Pointer(cIn))
	cOut := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cOut))
	ap, an := bytesPtr(aad)
	var processed C.uint64_t
	err := check(C.qrypton_aead_decrypt_file(k.h, cIn, cOut, ap, an, &processed))
	runtime.KeepAlive(aad)
	return uint64(processed), err
}

// Seal encrypts an anonymous hybrid envelope (Suite 0x0001).
func Seal(recipientPK, plaintext, aad []byte, rng *Rng) ([]byte, error) {
	if rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	if len(recipientPK) != KemPublicKeyLen {
		return nil, ErrInvalidLength
	}
	pp, pn := bytesPtr(plaintext)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_seal((*C.uint8_t)(unsafe.Pointer(&recipientPK[0])), pp, pn, ap, an, rng.h, &buf))
	runtime.KeepAlive(recipientPK)
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

// Open decrypts an anonymous hybrid envelope (Suite 0x0001).
func Open(recipientSK *KemSecretKey, envelope, aad []byte) ([]byte, error) {
	if recipientSK == nil || recipientSK.h == nil {
		return nil, ErrInvalidState
	}
	ep, en := bytesPtr(envelope)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_open(recipientSK.h, ep, en, ap, an, &buf))
	runtime.KeepAlive(envelope)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

// SealAuthenticated signcrypts an authenticated hybrid envelope (Suite 0x0002).
func SealAuthenticated(senderSK *SigningKey, recipientPK, plaintext, aad []byte, rng *Rng) ([]byte, error) {
	if senderSK == nil || senderSK.h == nil || rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	if len(recipientPK) != KemPublicKeyLen {
		return nil, ErrInvalidLength
	}
	pp, pn := bytesPtr(plaintext)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_seal_authenticated(senderSK.h, (*C.uint8_t)(unsafe.Pointer(&recipientPK[0])), pp, pn, ap, an, rng.h, &buf))
	runtime.KeepAlive(recipientPK)
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

// OpenAuthenticated verifies-then-decrypts an authenticated hybrid envelope (Suite 0x0002).
func OpenAuthenticated(senderVK []byte, recipientSK *KemSecretKey, envelope, aad []byte) ([]byte, error) {
	if recipientSK == nil || recipientSK.h == nil {
		return nil, ErrInvalidState
	}
	if len(senderVK) != SigVerifyingKeyLen {
		return nil, ErrInvalidLength
	}
	ep, en := bytesPtr(envelope)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_open_authenticated((*C.uint8_t)(unsafe.Pointer(&senderVK[0])), recipientSK.h, ep, en, ap, an, &buf))
	runtime.KeepAlive(senderVK)
	runtime.KeepAlive(envelope)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

// SealStream seals an anonymous chunked STREAM envelope (Suite 0x0003).
func SealStream(recipientPK, plaintext, aad []byte, chunkSize uint32, rng *Rng) ([]byte, error) {
	if rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	if len(recipientPK) != KemPublicKeyLen {
		return nil, ErrInvalidLength
	}
	pp, pn := bytesPtr(plaintext)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_seal_stream((*C.uint8_t)(unsafe.Pointer(&recipientPK[0])), pp, pn, ap, an, C.uint32_t(chunkSize), rng.h, &buf))
	runtime.KeepAlive(recipientPK)
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

// OpenStream opens an anonymous chunked STREAM envelope (Suite 0x0003).
func OpenStream(recipientSK *KemSecretKey, stream, aad []byte) ([]byte, error) {
	if recipientSK == nil || recipientSK.h == nil {
		return nil, ErrInvalidState
	}
	sp, sn := bytesPtr(stream)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_open_stream(recipientSK.h, sp, sn, ap, an, &buf))
	runtime.KeepAlive(stream)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

// SealStreamAuthenticated signcrypts a chunked STREAM envelope (Suite 0x0005).
func SealStreamAuthenticated(senderSK *SigningKey, recipientPK, plaintext, aad []byte, chunkSize uint32, rng *Rng) ([]byte, error) {
	if senderSK == nil || senderSK.h == nil || rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	if len(recipientPK) != KemPublicKeyLen {
		return nil, ErrInvalidLength
	}
	pp, pn := bytesPtr(plaintext)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_seal_stream_authenticated(senderSK.h, (*C.uint8_t)(unsafe.Pointer(&recipientPK[0])), pp, pn, ap, an, C.uint32_t(chunkSize), rng.h, &buf))
	runtime.KeepAlive(recipientPK)
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

// OpenStreamAuthenticated verifies preamble signature then decrypts a chunked STREAM envelope (Suite 0x0005).
func OpenStreamAuthenticated(senderVK []byte, recipientSK *KemSecretKey, stream, aad []byte) ([]byte, error) {
	if recipientSK == nil || recipientSK.h == nil {
		return nil, ErrInvalidState
	}
	if len(senderVK) != SigVerifyingKeyLen {
		return nil, ErrInvalidLength
	}
	sp, sn := bytesPtr(stream)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_open_stream_authenticated((*C.uint8_t)(unsafe.Pointer(&senderVK[0])), recipientSK.h, sp, sn, ap, an, &buf))
	runtime.KeepAlive(senderVK)
	runtime.KeepAlive(stream)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

// SealFile seals an arbitrarily large file in O(chunkSize) RAM (Suite 0x0003).
func SealFile(recipientPK []byte, inputPath, outputPath string, aad []byte, chunkSize uint32, rng *Rng) (uint64, error) {
	if rng == nil || rng.h == nil {
		return 0, ErrInvalidState
	}
	if len(recipientPK) != KemPublicKeyLen {
		return 0, ErrInvalidLength
	}
	cIn := C.CString(inputPath)
	defer C.free(unsafe.Pointer(cIn))
	cOut := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cOut))
	ap, an := bytesPtr(aad)
	var processed C.uint64_t
	err := check(C.qrypton_seal_file((*C.uint8_t)(unsafe.Pointer(&recipientPK[0])), cIn, cOut, ap, an, C.uint32_t(chunkSize), rng.h, &processed))
	runtime.KeepAlive(recipientPK)
	runtime.KeepAlive(aad)
	return uint64(processed), err
}

// OpenFile opens an anonymous streaming file in O(chunkSize) RAM (Suite 0x0003).
func OpenFile(recipientSK *KemSecretKey, inputPath, outputPath string, aad []byte) (uint64, error) {
	if recipientSK == nil || recipientSK.h == nil {
		return 0, ErrInvalidState
	}
	cIn := C.CString(inputPath)
	defer C.free(unsafe.Pointer(cIn))
	cOut := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cOut))
	ap, an := bytesPtr(aad)
	var processed C.uint64_t
	err := check(C.qrypton_open_file(recipientSK.h, cIn, cOut, ap, an, &processed))
	runtime.KeepAlive(aad)
	return uint64(processed), err
}

// SealFileAuthenticated signcrypts a file in O(chunkSize) RAM (Suite 0x0005).
func SealFileAuthenticated(senderSK *SigningKey, recipientPK []byte, inputPath, outputPath string, aad []byte, chunkSize uint32, rng *Rng) (uint64, error) {
	if senderSK == nil || senderSK.h == nil || rng == nil || rng.h == nil {
		return 0, ErrInvalidState
	}
	if len(recipientPK) != KemPublicKeyLen {
		return 0, ErrInvalidLength
	}
	cIn := C.CString(inputPath)
	defer C.free(unsafe.Pointer(cIn))
	cOut := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cOut))
	ap, an := bytesPtr(aad)
	var processed C.uint64_t
	err := check(C.qrypton_seal_file_authenticated(senderSK.h, (*C.uint8_t)(unsafe.Pointer(&recipientPK[0])), cIn, cOut, ap, an, C.uint32_t(chunkSize), rng.h, &processed))
	runtime.KeepAlive(recipientPK)
	runtime.KeepAlive(aad)
	return uint64(processed), err
}

// OpenFileAuthenticated verifies-before-decrypting an authenticated file in O(chunkSize) RAM (Suite 0x0005).
func OpenFileAuthenticated(senderVK []byte, recipientSK *KemSecretKey, inputPath, outputPath string, aad []byte) (uint64, error) {
	if recipientSK == nil || recipientSK.h == nil {
		return 0, ErrInvalidState
	}
	if len(senderVK) != SigVerifyingKeyLen {
		return 0, ErrInvalidLength
	}
	cIn := C.CString(inputPath)
	defer C.free(unsafe.Pointer(cIn))
	cOut := C.CString(outputPath)
	defer C.free(unsafe.Pointer(cOut))
	ap, an := bytesPtr(aad)
	var processed C.uint64_t
	err := check(C.qrypton_open_file_authenticated((*C.uint8_t)(unsafe.Pointer(&senderVK[0])), recipientSK.h, cIn, cOut, ap, an, &processed))
	runtime.KeepAlive(senderVK)
	runtime.KeepAlive(aad)
	return uint64(processed), err
}

// PendingSession holds single-use initiator handshake state.
type PendingSession struct{ h *C.QryptonPendingSessionHandle }

func (p *PendingSession) Close() {
	if p != nil && p.h != nil {
		C.qrypton_session_pending_free(p.h)
		p.h = nil
	}
}

func (p *PendingSession) Finish(response []byte) (*Session, error) {
	if p == nil || p.h == nil {
		return nil, ErrInvalidState
	}
	if len(response) != HandshakeResponseLen {
		return nil, ErrInvalidLength
	}
	var sh *C.QryptonSessionHandle
	err := check(C.qrypton_session_pending_finish(&p.h, (*C.uint8_t)(unsafe.Pointer(&response[0])), &sh))
	runtime.KeepAlive(response)
	if err != nil {
		return nil, err
	}
	s := &Session{h: sh}
	runtime.SetFinalizer(s, (*Session).Close)
	return s, nil
}

// PendingAuthenticatedSession holds single-use initiator state for a mutually authenticated handshake.
type PendingAuthenticatedSession struct {
	h *C.QryptonPendingAuthSessionHandle
}

func (p *PendingAuthenticatedSession) Close() {
	if p != nil && p.h != nil {
		C.qrypton_session_pending_auth_free(p.h)
		p.h = nil
	}
}

func (p *PendingAuthenticatedSession) Finish(response []byte) (*Session, error) {
	if p == nil || p.h == nil {
		return nil, ErrInvalidState
	}
	if len(response) != AuthHandshakeResponseLen {
		return nil, ErrInvalidLength
	}
	var sh *C.QryptonSessionHandle
	err := check(C.qrypton_session_pending_auth_finish(&p.h, (*C.uint8_t)(unsafe.Pointer(&response[0])), &sh))
	runtime.KeepAlive(response)
	if err != nil {
		return nil, err
	}
	s := &Session{h: sh}
	runtime.SetFinalizer(s, (*Session).Close)
	return s, nil
}

// Session is an established PQ Double Ratchet session.
type Session struct{ h *C.QryptonSessionHandle }

func InitiateSessionAuthenticated(
	initiatorSigSK *SigningKey, responderVK, responderPK, ctx []byte, rng *Rng,
) (*PendingAuthenticatedSession, []byte, error) {
	if initiatorSigSK == nil || initiatorSigSK.h == nil || rng == nil || rng.h == nil {
		return nil, nil, ErrInvalidState
	}
	if len(responderVK) != SigVerifyingKeyLen || len(responderPK) != KemPublicKeyLen {
		return nil, nil, ErrInvalidLength
	}
	cp, cn := bytesPtr(ctx)
	var ph *C.QryptonPendingAuthSessionHandle
	initMsg := make([]byte, AuthHandshakeInitLen)
	err := check(C.qrypton_session_initiate_authenticated(
		initiatorSigSK.h,
		(*C.uint8_t)(unsafe.Pointer(&responderVK[0])),
		(*C.uint8_t)(unsafe.Pointer(&responderPK[0])),
		cp, cn, rng.h, &ph, (*C.uint8_t)(unsafe.Pointer(&initMsg[0])),
	))
	runtime.KeepAlive(responderVK)
	runtime.KeepAlive(responderPK)
	runtime.KeepAlive(ctx)
	if err != nil {
		return nil, nil, err
	}
	p := &PendingAuthenticatedSession{h: ph}
	runtime.SetFinalizer(p, (*PendingAuthenticatedSession).Close)
	return p, initMsg, nil
}

func RespondSessionAuthenticated(
	responderSigSK *SigningKey, responderSK *KemSecretKey, initiatorVK, initMsg, ctx []byte, rng *Rng,
) (*Session, []byte, error) {
	if responderSigSK == nil || responderSigSK.h == nil || responderSK == nil || responderSK.h == nil || rng == nil || rng.h == nil {
		return nil, nil, ErrInvalidState
	}
	if len(initiatorVK) != SigVerifyingKeyLen || len(initMsg) != AuthHandshakeInitLen {
		return nil, nil, ErrInvalidLength
	}
	cp, cn := bytesPtr(ctx)
	var sh *C.QryptonSessionHandle
	respMsg := make([]byte, AuthHandshakeResponseLen)
	err := check(C.qrypton_session_respond_authenticated(
		responderSigSK.h,
		responderSK.h,
		(*C.uint8_t)(unsafe.Pointer(&initiatorVK[0])),
		(*C.uint8_t)(unsafe.Pointer(&initMsg[0])),
		cp, cn, rng.h, &sh, (*C.uint8_t)(unsafe.Pointer(&respMsg[0])),
	))
	runtime.KeepAlive(initiatorVK)
	runtime.KeepAlive(initMsg)
	runtime.KeepAlive(ctx)
	if err != nil {
		return nil, nil, err
	}
	s := &Session{h: sh}
	runtime.SetFinalizer(s, (*Session).Close)
	return s, respMsg, nil
}

func InitiateSession(responderPK, ctx []byte, rng *Rng) (*PendingSession, []byte, error) {
	if rng == nil || rng.h == nil {
		return nil, nil, ErrInvalidState
	}
	if len(responderPK) != KemPublicKeyLen {
		return nil, nil, ErrInvalidLength
	}
	cp, cn := bytesPtr(ctx)
	var ph *C.QryptonPendingSessionHandle
	initMsg := make([]byte, HandshakeInitLen)
	err := check(C.qrypton_session_initiate((*C.uint8_t)(unsafe.Pointer(&responderPK[0])), cp, cn, rng.h, &ph, (*C.uint8_t)(unsafe.Pointer(&initMsg[0]))))
	runtime.KeepAlive(responderPK)
	runtime.KeepAlive(ctx)
	if err != nil {
		return nil, nil, err
	}
	p := &PendingSession{h: ph}
	runtime.SetFinalizer(p, (*PendingSession).Close)
	return p, initMsg, nil
}

func RespondSession(responderSK *KemSecretKey, initMsg, ctx []byte, rng *Rng) (*Session, []byte, error) {
	if responderSK == nil || responderSK.h == nil || rng == nil || rng.h == nil {
		return nil, nil, ErrInvalidState
	}
	if len(initMsg) != HandshakeInitLen {
		return nil, nil, ErrInvalidLength
	}
	cp, cn := bytesPtr(ctx)
	var sh *C.QryptonSessionHandle
	respMsg := make([]byte, HandshakeResponseLen)
	err := check(C.qrypton_session_respond(responderSK.h, (*C.uint8_t)(unsafe.Pointer(&initMsg[0])), cp, cn, rng.h, &sh, (*C.uint8_t)(unsafe.Pointer(&respMsg[0]))))
	runtime.KeepAlive(initMsg)
	runtime.KeepAlive(ctx)
	if err != nil {
		return nil, nil, err
	}
	s := &Session{h: sh}
	runtime.SetFinalizer(s, (*Session).Close)
	return s, respMsg, nil
}

func (s *Session) Close() {
	if s != nil && s.h != nil {
		C.qrypton_session_free(s.h)
		s.h = nil
	}
}

func (s *Session) String() string { return "QryptonSession([REDACTED])" }

func (s *Session) SessionID() ([]byte, error) {
	if s == nil || s.h == nil {
		return nil, ErrInvalidState
	}
	out := make([]byte, SessionIDLen)
	if err := check(C.qrypton_session_id(s.h, (*C.uint8_t)(unsafe.Pointer(&out[0])))); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Session) Epoch() (uint64, error) {
	if s == nil || s.h == nil {
		return 0, ErrInvalidState
	}
	var ep C.uint64_t
	if err := check(C.qrypton_session_epoch(s.h, &ep)); err != nil {
		return 0, err
	}
	return uint64(ep), nil
}

func (s *Session) Encrypt(plaintext, aad []byte) ([]byte, error) {
	if s == nil || s.h == nil {
		return nil, ErrInvalidState
	}
	pp, pn := bytesPtr(plaintext)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_session_encrypt(s.h, pp, pn, ap, an, &buf))
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

func (s *Session) RatchetSend(plaintext, aad []byte, rng *Rng) ([]byte, error) {
	if s == nil || s.h == nil || rng == nil || rng.h == nil {
		return nil, ErrInvalidState
	}
	pp, pn := bytesPtr(plaintext)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_session_ratchet_send(s.h, pp, pn, ap, an, rng.h, &buf))
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

func (s *Session) Decrypt(wire, aad []byte) ([]byte, error) {
	if s == nil || s.h == nil {
		return nil, ErrInvalidState
	}
	wp, wn := bytesPtr(wire)
	ap, an := bytesPtr(aad)
	var buf C.QryptonBuffer
	err := check(C.qrypton_session_decrypt(s.h, wp, wn, ap, an, &buf))
	runtime.KeepAlive(wire)
	runtime.KeepAlive(aad)
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buf), nil
}

var _ = errors.Is
