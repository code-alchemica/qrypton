"""Python bindings for Qrypton — Zero-Trust Post-Quantum Cryptography.

Zero external dependencies (uses Python stdlib `ctypes` over the hardened Rust C ABI).
All secret keys, RNGs, and PQ Double Ratchet sessions live inside Rust opaque handles
and are deterministically zeroized on `close()` / `with`-block exit.
"""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import (
    POINTER,
    Structure,
    byref,
    c_char_p,
    c_int32,
    c_size_t,
    c_uint8,
    c_uint32,
    c_uint64,
    c_void_p,
)
from pathlib import Path
from typing import Optional, Tuple, Union

PathLikeStr = Union[str, bytes, os.PathLike]

KEM_PUBLIC_KEY_LEN = 1600
KEM_CIPHERTEXT_LEN = 1600
KEM_SECRET_SEED_LEN = 96
SHARED_SECRET_LEN = 32

SIG_VERIFYING_KEY_LEN = 2624
SIG_SIGNATURE_LEN = 4691
SIG_SECRET_SEED_LEN = 64

SLH_DSA_256F_VK_LEN = 64
SLH_DSA_256F_SK_LEN = 128
SLH_DSA_256F_SIG_LEN = 49856

SLH_DSA_256S_VK_LEN = 64
SLH_DSA_256S_SK_LEN = 128
SLH_DSA_256S_SIG_LEN = 29792

AEAD_KEY_LEN = 32
FINGERPRINT_LEN = 32
SESSION_ID_LEN = 32
DEFAULT_CHUNK_SIZE = 65536
HKDF_MAX_OUTPUT_LEN = 16320
HANDSHAKE_INIT_LEN = 3200
HANDSHAKE_RESPONSE_LEN = 3200
AUTH_HANDSHAKE_INIT_LEN = 7891
AUTH_HANDSHAKE_RESPONSE_LEN = 7891

STATUS_OK = 0
ERR_INVALID_LENGTH = 1
ERR_INVALID_ENCODING = 2
ERR_UNSUPPORTED_VERSION = 3
ERR_UNSUPPORTED_SUITE = 4
ERR_AUTHENTICATION_FAILED = 5
ERR_VERIFICATION_FAILED = 6
ERR_INVALID_KEY_AGREEMENT = 7
ERR_ENTROPY_FAILURE = 8
ERR_CONTEXT_TOO_LONG = 9
ERR_LIMIT_EXCEEDED = 10
ERR_INVALID_STATE = 11
ERR_CRYPTO_FAILURE = 12
ERR_HARDENING_UNAVAILABLE = 13
ERR_IO = 14
ERR_NULL_POINTER = 15
ERR_INTERNAL = 99


class QryptonError(Exception):
    """Opaque cryptographic error raised by Qrypton."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _QryptonBuffer(Structure):
    _fields_ = [
        ("data", POINTER(c_uint8)),
        ("len", c_size_t),
        ("cap", c_size_t),
        ("is_secret", c_uint8),
    ]


def _default_lib_name() -> str:
    if sys.platform == "darwin":
        return "libqrypton_ffi.dylib"
    if sys.platform.startswith("win"):
        return "qrypton_ffi.dll"
    return "libqrypton_ffi.so"


def _load_library() -> ctypes.CDLL:
    env_path = os.environ.get("QRYPTON_LIB_PATH")
    candidates = []
    if env_path:
        candidates.append(Path(env_path))
    lib_name = _default_lib_name()
    here = Path(__file__).resolve()
    candidates.extend(
        [
            here.parent / lib_name,
            here.parents[3] / "target" / "release" / lib_name,
            here.parents[3] / "target" / "debug" / lib_name,
        ]
    )
    for path in candidates:
        if path.is_file():
            return ctypes.CDLL(str(path))
    return ctypes.CDLL(lib_name)


_LIB = _load_library()

# Function signatures
_LIB.qrypton_version.restype = c_char_p
_LIB.qrypton_version.argtypes = []

_LIB.qrypton_status_message.restype = c_char_p
_LIB.qrypton_status_message.argtypes = [c_int32]

_LIB.qrypton_harden_process.restype = c_int32
_LIB.qrypton_harden_process.argtypes = []

_LIB.qrypton_secure_zero.restype = None
_LIB.qrypton_secure_zero.argtypes = [c_void_p, c_size_t]

_LIB.qrypton_buffer_free.restype = None
_LIB.qrypton_buffer_free.argtypes = [POINTER(_QryptonBuffer)]

_LIB.qrypton_rng_new.restype = c_int32
_LIB.qrypton_rng_new.argtypes = [POINTER(c_void_p)]

_LIB.qrypton_rng_fill.restype = c_int32
_LIB.qrypton_rng_fill.argtypes = [c_void_p, c_void_p, c_size_t]

_LIB.qrypton_rng_free.restype = None
_LIB.qrypton_rng_free.argtypes = [c_void_p]

_LIB.qrypton_kem_keypair_generate.restype = c_int32
_LIB.qrypton_kem_keypair_generate.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]

_LIB.qrypton_kem_secret_from_seed.restype = c_int32
_LIB.qrypton_kem_secret_from_seed.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]

_LIB.qrypton_kem_secret_export_seed.restype = c_int32
_LIB.qrypton_kem_secret_export_seed.argtypes = [c_void_p, c_void_p]

_LIB.qrypton_kem_public_key_fingerprint.restype = c_int32
_LIB.qrypton_kem_public_key_fingerprint.argtypes = [c_void_p, c_void_p]

_LIB.qrypton_kem_encapsulate.restype = c_int32
_LIB.qrypton_kem_encapsulate.argtypes = [c_void_p, c_void_p, c_void_p, c_void_p]

_LIB.qrypton_kem_decapsulate.restype = c_int32
_LIB.qrypton_kem_decapsulate.argtypes = [c_void_p, c_void_p, c_void_p]

_LIB.qrypton_kem_secret_free.restype = None
_LIB.qrypton_kem_secret_free.argtypes = [c_void_p]

_LIB.qrypton_sig_keypair_generate.restype = c_int32
_LIB.qrypton_sig_keypair_generate.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]

_LIB.qrypton_sig_secret_from_seed.restype = c_int32
_LIB.qrypton_sig_secret_from_seed.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]

_LIB.qrypton_sig_secret_export_seed.restype = c_int32
_LIB.qrypton_sig_secret_export_seed.argtypes = [c_void_p, c_void_p]

_LIB.qrypton_sig_verifying_key_fingerprint.restype = c_int32
_LIB.qrypton_sig_verifying_key_fingerprint.argtypes = [c_void_p, c_void_p]

_LIB.qrypton_sig_sign.restype = c_int32
_LIB.qrypton_sig_sign.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    c_void_p,
    c_void_p,
]

_LIB.qrypton_sig_verify.restype = c_int32
_LIB.qrypton_sig_verify.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    c_void_p,
]

_LIB.qrypton_sig_secret_free.restype = None
_LIB.qrypton_sig_secret_free.argtypes = [c_void_p]

_LIB.qrypton_slh_dsa_256f_keypair_generate.restype = c_int32
_LIB.qrypton_slh_dsa_256f_keypair_generate.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]

_LIB.qrypton_slh_dsa_256f_secret_from_bytes.restype = c_int32
_LIB.qrypton_slh_dsa_256f_secret_from_bytes.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]

_LIB.qrypton_slh_dsa_256f_secret_export_bytes.restype = c_int32
_LIB.qrypton_slh_dsa_256f_secret_export_bytes.argtypes = [c_void_p, c_void_p]

_LIB.qrypton_slh_dsa_256f_verifying_key_fingerprint.restype = c_int32
_LIB.qrypton_slh_dsa_256f_verifying_key_fingerprint.argtypes = [c_void_p, c_void_p]

_LIB.qrypton_slh_dsa_256f_sign.restype = c_int32
_LIB.qrypton_slh_dsa_256f_sign.argtypes = [
    c_void_p, c_void_p, c_size_t, c_void_p, c_size_t, c_void_p, POINTER(_QryptonBuffer),
]

_LIB.qrypton_slh_dsa_256f_verify.restype = c_int32
_LIB.qrypton_slh_dsa_256f_verify.argtypes = [
    c_void_p, c_void_p, c_size_t, c_void_p, c_size_t, c_void_p, c_size_t,
]

_LIB.qrypton_slh_dsa_256f_secret_free.restype = None
_LIB.qrypton_slh_dsa_256f_secret_free.argtypes = [c_void_p]

_LIB.qrypton_slh_dsa_256s_keypair_generate.restype = c_int32
_LIB.qrypton_slh_dsa_256s_keypair_generate.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]

_LIB.qrypton_slh_dsa_256s_secret_from_bytes.restype = c_int32
_LIB.qrypton_slh_dsa_256s_secret_from_bytes.argtypes = [c_void_p, POINTER(c_void_p), c_void_p]

_LIB.qrypton_slh_dsa_256s_secret_export_bytes.restype = c_int32
_LIB.qrypton_slh_dsa_256s_secret_export_bytes.argtypes = [c_void_p, c_void_p]

_LIB.qrypton_slh_dsa_256s_verifying_key_fingerprint.restype = c_int32
_LIB.qrypton_slh_dsa_256s_verifying_key_fingerprint.argtypes = [c_void_p, c_void_p]

_LIB.qrypton_slh_dsa_256s_sign.restype = c_int32
_LIB.qrypton_slh_dsa_256s_sign.argtypes = [
    c_void_p, c_void_p, c_size_t, c_void_p, c_size_t, c_void_p, POINTER(_QryptonBuffer),
]

_LIB.qrypton_slh_dsa_256s_verify.restype = c_int32
_LIB.qrypton_slh_dsa_256s_verify.argtypes = [
    c_void_p, c_void_p, c_size_t, c_void_p, c_size_t, c_void_p, c_size_t,
]

_LIB.qrypton_slh_dsa_256s_secret_free.restype = None
_LIB.qrypton_slh_dsa_256s_secret_free.argtypes = [c_void_p]

_LIB.qrypton_hkdf_sha3_512.restype = c_int32
_LIB.qrypton_hkdf_sha3_512.argtypes = [
    c_void_p, c_size_t, c_void_p, c_size_t, c_void_p, c_size_t, c_void_p, c_size_t,
]

_LIB.qrypton_aead_key_generate.restype = c_int32
_LIB.qrypton_aead_key_generate.argtypes = [c_void_p, POINTER(c_void_p)]

_LIB.qrypton_aead_key_from_bytes.restype = c_int32
_LIB.qrypton_aead_key_from_bytes.argtypes = [c_void_p, POINTER(c_void_p)]

_LIB.qrypton_aead_encrypt.restype = c_int32
_LIB.qrypton_aead_encrypt.argtypes = [
    c_void_p,
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_aead_decrypt.restype = c_int32
_LIB.qrypton_aead_decrypt.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_aead_key_free.restype = None
_LIB.qrypton_aead_key_free.argtypes = [c_void_p]

_LIB.qrypton_aead_encrypt_file.restype = c_int32
_LIB.qrypton_aead_encrypt_file.argtypes = [
    c_void_p, c_char_p, c_char_p, c_void_p, c_size_t, c_uint32, c_void_p, POINTER(c_uint64),
]

_LIB.qrypton_aead_decrypt_file.restype = c_int32
_LIB.qrypton_aead_decrypt_file.argtypes = [
    c_void_p, c_char_p, c_char_p, c_void_p, c_size_t, POINTER(c_uint64),
]

_LIB.qrypton_seal.restype = c_int32
_LIB.qrypton_seal.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    c_void_p,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_open.restype = c_int32
_LIB.qrypton_open.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_seal_authenticated.restype = c_int32
_LIB.qrypton_seal_authenticated.argtypes = [
    c_void_p,
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    c_void_p,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_open_authenticated.restype = c_int32
_LIB.qrypton_open_authenticated.argtypes = [
    c_void_p,
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_seal_stream.restype = c_int32
_LIB.qrypton_seal_stream.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    c_uint32,
    c_void_p,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_open_stream.restype = c_int32
_LIB.qrypton_open_stream.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_seal_stream_authenticated.restype = c_int32
_LIB.qrypton_seal_stream_authenticated.argtypes = [
    c_void_p,
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    c_uint32,
    c_void_p,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_open_stream_authenticated.restype = c_int32
_LIB.qrypton_open_stream_authenticated.argtypes = [
    c_void_p,
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_seal_file.restype = c_int32
_LIB.qrypton_seal_file.argtypes = [
    c_void_p, c_char_p, c_char_p, c_void_p, c_size_t, c_uint32, c_void_p, POINTER(c_uint64),
]

_LIB.qrypton_open_file.restype = c_int32
_LIB.qrypton_open_file.argtypes = [
    c_void_p, c_char_p, c_char_p, c_void_p, c_size_t, POINTER(c_uint64),
]

_LIB.qrypton_seal_file_authenticated.restype = c_int32
_LIB.qrypton_seal_file_authenticated.argtypes = [
    c_void_p, c_void_p, c_char_p, c_char_p, c_void_p, c_size_t, c_uint32, c_void_p, POINTER(c_uint64),
]

_LIB.qrypton_open_file_authenticated.restype = c_int32
_LIB.qrypton_open_file_authenticated.argtypes = [
    c_void_p, c_void_p, c_char_p, c_char_p, c_void_p, c_size_t, POINTER(c_uint64),
]

_LIB.qrypton_session_initiate.restype = c_int32
_LIB.qrypton_session_initiate.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    POINTER(c_void_p),
    c_void_p,
]

_LIB.qrypton_session_respond.restype = c_int32
_LIB.qrypton_session_respond.argtypes = [
    c_void_p,
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    POINTER(c_void_p),
    c_void_p,
]

_LIB.qrypton_session_pending_finish.restype = c_int32
_LIB.qrypton_session_pending_finish.argtypes = [
    POINTER(c_void_p),
    c_void_p,
    POINTER(c_void_p),
]

_LIB.qrypton_session_pending_free.restype = None
_LIB.qrypton_session_pending_free.argtypes = [c_void_p]

_LIB.qrypton_session_initiate_authenticated.restype = c_int32
_LIB.qrypton_session_initiate_authenticated.argtypes = [
    c_void_p, c_void_p, c_void_p, c_void_p, c_size_t, c_void_p, POINTER(c_void_p), c_void_p,
]

_LIB.qrypton_session_respond_authenticated.restype = c_int32
_LIB.qrypton_session_respond_authenticated.argtypes = [
    c_void_p, c_void_p, c_void_p, c_void_p, c_void_p, c_size_t, c_void_p, POINTER(c_void_p), c_void_p,
]

_LIB.qrypton_session_pending_auth_finish.restype = c_int32
_LIB.qrypton_session_pending_auth_finish.argtypes = [
    POINTER(c_void_p), c_void_p, POINTER(c_void_p),
]

_LIB.qrypton_session_pending_auth_free.restype = None
_LIB.qrypton_session_pending_auth_free.argtypes = [c_void_p]

_LIB.qrypton_session_id.restype = c_int32
_LIB.qrypton_session_id.argtypes = [c_void_p, c_void_p]

_LIB.qrypton_session_epoch.restype = c_int32
_LIB.qrypton_session_epoch.argtypes = [c_void_p, POINTER(c_uint64)]

_LIB.qrypton_session_encrypt.restype = c_int32
_LIB.qrypton_session_encrypt.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_session_ratchet_send.restype = c_int32
_LIB.qrypton_session_ratchet_send.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    c_void_p,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_session_decrypt.restype = c_int32
_LIB.qrypton_session_decrypt.argtypes = [
    c_void_p,
    c_void_p,
    c_size_t,
    c_void_p,
    c_size_t,
    POINTER(_QryptonBuffer),
]

_LIB.qrypton_session_free.restype = None
_LIB.qrypton_session_free.argtypes = [c_void_p]


def _check(code: int) -> None:
    if code != STATUS_OK:
        msg = _LIB.qrypton_status_message(code).decode("ascii", errors="replace")
        raise QryptonError(code, msg)


def _as_buf(data: bytes) -> Tuple[Optional[bytes], int]:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("expected bytes-like object")
    b = bytes(data)
    return (b if len(b) > 0 else None, len(b))


def _take_buffer(buf: _QryptonBuffer) -> bytes:
    try:
        if buf.len == 0 or not buf.data:
            return b""
        return ctypes.string_at(buf.data, buf.len)
    finally:
        _LIB.qrypton_buffer_free(byref(buf))


def _check_len(data: bytes, expected: int) -> bytes:
    b = bytes(data)
    if len(b) != expected:
        raise QryptonError(ERR_INVALID_LENGTH, f"qrypton: invalid length (expected {expected})")
    return b


def _encode_path(path: PathLikeStr) -> bytes:
    raw = os.fsencode(path)
    if not raw or b"\x00" in raw:
        raise QryptonError(ERR_INVALID_ENCODING, "qrypton: invalid path")
    return raw


def version() -> str:
    """Return the semantic version of the underlying Qrypton native library."""
    return _LIB.qrypton_version().decode("ascii")


def harden_process() -> None:
    """Apply process-level hardening (RLIMIT_CORE = 0)."""
    _check(_LIB.qrypton_harden_process())


def secure_zero(buf: bytearray) -> None:
    """Deterministically wipe a mutable Python `bytearray` using volatile writes."""
    if not isinstance(buf, bytearray):
        raise TypeError("secure_zero requires a mutable bytearray")
    if len(buf) > 0:
        arr = (c_uint8 * len(buf)).from_buffer(buf)
        _LIB.qrypton_secure_zero(arr, len(buf))


class _OpaqueHandle:
    _free_fn = None

    def __init__(self, ptr: c_void_p) -> None:
        self._ptr: Optional[c_void_p] = ptr

    def _raw(self) -> c_void_p:
        if self._ptr is None or not self._ptr.value:
            raise QryptonError(ERR_INVALID_STATE, "qrypton: handle already closed")
        return self._ptr

    def close(self) -> None:
        ptr = getattr(self, "_ptr", None)
        if ptr is not None and ptr.value:
            self._ptr = None
            type(self)._free_fn(ptr)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"{type(self).__name__}([REDACTED])"


class Rng(_OpaqueHandle):
    """SP 800-90B health-tested kernel CSPRNG handle."""

    _free_fn = staticmethod(_LIB.qrypton_rng_free)

    def __init__(self) -> None:
        ptr = c_void_p()
        _check(_LIB.qrypton_rng_new(byref(ptr)))
        super().__init__(ptr)

    def random_bytes(self, length: int) -> bytes:
        if length < 0:
            raise QryptonError(ERR_INVALID_LENGTH, "qrypton: invalid length")
        if length == 0:
            return b""
        out = (c_uint8 * length)()
        _check(_LIB.qrypton_rng_fill(self._raw(), out, length))
        return bytes(out)


class KemSecretKey(_OpaqueHandle):
    """Hybrid KEM secret key (X25519 + ML-KEM-1024)."""

    _free_fn = staticmethod(_LIB.qrypton_kem_secret_free)

    def __init__(self, ptr: c_void_p, public_key: bytes) -> None:
        super().__init__(ptr)
        self._public_key = public_key

    @classmethod
    def generate(cls, rng: Rng) -> KemSecretKey:
        ptr = c_void_p()
        pk = (c_uint8 * KEM_PUBLIC_KEY_LEN)()
        _check(_LIB.qrypton_kem_keypair_generate(rng._raw(), byref(ptr), pk))
        return cls(ptr, bytes(pk))

    @classmethod
    def from_seed(cls, seed: bytes) -> KemSecretKey:
        s = _check_len(seed, KEM_SECRET_SEED_LEN)
        ptr = c_void_p()
        pk = (c_uint8 * KEM_PUBLIC_KEY_LEN)()
        _check(_LIB.qrypton_kem_secret_from_seed(s, byref(ptr), pk))
        return cls(ptr, bytes(pk))

    @property
    def public_key(self) -> bytes:
        return self._public_key

    def export_seed(self) -> bytearray:
        out = bytearray(KEM_SECRET_SEED_LEN)
        arr = (c_uint8 * KEM_SECRET_SEED_LEN).from_buffer(out)
        _check(_LIB.qrypton_kem_secret_export_seed(self._raw(), arr))
        return out

    def decapsulate(self, ciphertext: bytes) -> bytearray:
        ct = _check_len(ciphertext, KEM_CIPHERTEXT_LEN)
        out = bytearray(SHARED_SECRET_LEN)
        arr = (c_uint8 * SHARED_SECRET_LEN).from_buffer(out)
        _check(_LIB.qrypton_kem_decapsulate(self._raw(), ct, arr))
        return out


def kem_public_key_fingerprint(public_key: bytes) -> bytes:
    pk = _check_len(public_key, KEM_PUBLIC_KEY_LEN)
    out = (c_uint8 * FINGERPRINT_LEN)()
    _check(_LIB.qrypton_kem_public_key_fingerprint(pk, out))
    return bytes(out)


def kem_encapsulate(recipient_pk: bytes, rng: Rng) -> Tuple[bytes, bytearray]:
    pk = _check_len(recipient_pk, KEM_PUBLIC_KEY_LEN)
    ct = (c_uint8 * KEM_CIPHERTEXT_LEN)()
    ss = bytearray(SHARED_SECRET_LEN)
    ss_arr = (c_uint8 * SHARED_SECRET_LEN).from_buffer(ss)
    _check(_LIB.qrypton_kem_encapsulate(pk, rng._raw(), ct, ss_arr))
    return bytes(ct), ss


class SigningKey(_OpaqueHandle):
    """Hybrid signing key (Ed25519 + ML-DSA-87)."""

    _free_fn = staticmethod(_LIB.qrypton_sig_secret_free)

    def __init__(self, ptr: c_void_p, verifying_key: bytes) -> None:
        super().__init__(ptr)
        self._verifying_key = verifying_key

    @classmethod
    def generate(cls, rng: Rng) -> SigningKey:
        ptr = c_void_p()
        vk = (c_uint8 * SIG_VERIFYING_KEY_LEN)()
        _check(_LIB.qrypton_sig_keypair_generate(rng._raw(), byref(ptr), vk))
        return cls(ptr, bytes(vk))

    @classmethod
    def from_seed(cls, seed: bytes) -> SigningKey:
        s = _check_len(seed, SIG_SECRET_SEED_LEN)
        ptr = c_void_p()
        vk = (c_uint8 * SIG_VERIFYING_KEY_LEN)()
        _check(_LIB.qrypton_sig_secret_from_seed(s, byref(ptr), vk))
        return cls(ptr, bytes(vk))

    @property
    def verifying_key(self) -> bytes:
        return self._verifying_key

    def export_seed(self) -> bytearray:
        out = bytearray(SIG_SECRET_SEED_LEN)
        arr = (c_uint8 * SIG_SECRET_SEED_LEN).from_buffer(out)
        _check(_LIB.qrypton_sig_secret_export_seed(self._raw(), arr))
        return out

    def sign(self, message: bytes, context: bytes, rng: Rng) -> bytes:
        msg_p, msg_n = _as_buf(message)
        ctx_p, ctx_n = _as_buf(context)
        out = (c_uint8 * SIG_SIGNATURE_LEN)()
        _check(
            _LIB.qrypton_sig_sign(self._raw(), msg_p, msg_n, ctx_p, ctx_n, rng._raw(), out)
        )
        return bytes(out)


def sig_verifying_key_fingerprint(verifying_key: bytes) -> bytes:
    vk = _check_len(verifying_key, SIG_VERIFYING_KEY_LEN)
    out = (c_uint8 * FINGERPRINT_LEN)()
    _check(_LIB.qrypton_sig_verifying_key_fingerprint(vk, out))
    return bytes(out)


def verify_signature(
    verifying_key: bytes, message: bytes, context: bytes, signature: bytes
) -> None:
    vk = _check_len(verifying_key, SIG_VERIFYING_KEY_LEN)
    sig = _check_len(signature, SIG_SIGNATURE_LEN)
    msg_p, msg_n = _as_buf(message)
    ctx_p, ctx_n = _as_buf(context)
    _check(_LIB.qrypton_sig_verify(vk, msg_p, msg_n, ctx_p, ctx_n, sig))


class SlhDsa256fKey(_OpaqueHandle):
    """FIPS 205 SLH-DSA-SHAKE-256f stateless hash-based root signing key."""

    _free_fn = staticmethod(_LIB.qrypton_slh_dsa_256f_secret_free)

    def __init__(self, ptr: c_void_p, verifying_key: bytes) -> None:
        super().__init__(ptr)
        self._verifying_key = verifying_key

    @classmethod
    def generate(cls, rng: Rng) -> SlhDsa256fKey:
        ptr = c_void_p()
        vk = (c_uint8 * SLH_DSA_256F_VK_LEN)()
        _check(_LIB.qrypton_slh_dsa_256f_keypair_generate(rng._raw(), byref(ptr), vk))
        return cls(ptr, bytes(vk))

    @classmethod
    def from_bytes(cls, sk_bytes: bytes) -> SlhDsa256fKey:
        raw = _check_len(sk_bytes, SLH_DSA_256F_SK_LEN)
        ptr = c_void_p()
        vk = (c_uint8 * SLH_DSA_256F_VK_LEN)()
        _check(_LIB.qrypton_slh_dsa_256f_secret_from_bytes(raw, byref(ptr), vk))
        return cls(ptr, bytes(vk))

    @property
    def verifying_key(self) -> bytes:
        return self._verifying_key

    def export_bytes(self) -> bytearray:
        out = bytearray(SLH_DSA_256F_SK_LEN)
        arr = (c_uint8 * SLH_DSA_256F_SK_LEN).from_buffer(out)
        _check(_LIB.qrypton_slh_dsa_256f_secret_export_bytes(self._raw(), arr))
        return out

    def sign(self, message: bytes, context: bytes, rng: Rng) -> bytes:
        msg_p, msg_n = _as_buf(message)
        ctx_p, ctx_n = _as_buf(context)
        out = _QryptonBuffer()
        _check(
            _LIB.qrypton_slh_dsa_256f_sign(
                self._raw(), msg_p, msg_n, ctx_p, ctx_n, rng._raw(), byref(out)
            )
        )
        return _take_buffer(out)


def slh_dsa_256f_verifying_key_fingerprint(verifying_key: bytes) -> bytes:
    vk = _check_len(verifying_key, SLH_DSA_256F_VK_LEN)
    out = (c_uint8 * FINGERPRINT_LEN)()
    _check(_LIB.qrypton_slh_dsa_256f_verifying_key_fingerprint(vk, out))
    return bytes(out)


def slh_dsa_256f_verify(
    verifying_key: bytes, message: bytes, context: bytes, signature: bytes
) -> None:
    vk = _check_len(verifying_key, SLH_DSA_256F_VK_LEN)
    msg_p, msg_n = _as_buf(message)
    ctx_p, ctx_n = _as_buf(context)
    sig_p, sig_n = _as_buf(signature)
    _check(_LIB.qrypton_slh_dsa_256f_verify(vk, msg_p, msg_n, ctx_p, ctx_n, sig_p, sig_n))


class SlhDsa256sKey(_OpaqueHandle):
    """FIPS 205 SLH-DSA-SHAKE-256s stateless hash-based root signing key."""

    _free_fn = staticmethod(_LIB.qrypton_slh_dsa_256s_secret_free)

    def __init__(self, ptr: c_void_p, verifying_key: bytes) -> None:
        super().__init__(ptr)
        self._verifying_key = verifying_key

    @classmethod
    def generate(cls, rng: Rng) -> SlhDsa256sKey:
        ptr = c_void_p()
        vk = (c_uint8 * SLH_DSA_256S_VK_LEN)()
        _check(_LIB.qrypton_slh_dsa_256s_keypair_generate(rng._raw(), byref(ptr), vk))
        return cls(ptr, bytes(vk))

    @classmethod
    def from_bytes(cls, sk_bytes: bytes) -> SlhDsa256sKey:
        raw = _check_len(sk_bytes, SLH_DSA_256S_SK_LEN)
        ptr = c_void_p()
        vk = (c_uint8 * SLH_DSA_256S_VK_LEN)()
        _check(_LIB.qrypton_slh_dsa_256s_secret_from_bytes(raw, byref(ptr), vk))
        return cls(ptr, bytes(vk))

    @property
    def verifying_key(self) -> bytes:
        return self._verifying_key

    def export_bytes(self) -> bytearray:
        out = bytearray(SLH_DSA_256S_SK_LEN)
        arr = (c_uint8 * SLH_DSA_256S_SK_LEN).from_buffer(out)
        _check(_LIB.qrypton_slh_dsa_256s_secret_export_bytes(self._raw(), arr))
        return out

    def sign(self, message: bytes, context: bytes, rng: Rng) -> bytes:
        msg_p, msg_n = _as_buf(message)
        ctx_p, ctx_n = _as_buf(context)
        out = _QryptonBuffer()
        _check(
            _LIB.qrypton_slh_dsa_256s_sign(
                self._raw(), msg_p, msg_n, ctx_p, ctx_n, rng._raw(), byref(out)
            )
        )
        return _take_buffer(out)


def slh_dsa_256s_verifying_key_fingerprint(verifying_key: bytes) -> bytes:
    vk = _check_len(verifying_key, SLH_DSA_256S_VK_LEN)
    out = (c_uint8 * FINGERPRINT_LEN)()
    _check(_LIB.qrypton_slh_dsa_256s_verifying_key_fingerprint(vk, out))
    return bytes(out)


def slh_dsa_256s_verify(
    verifying_key: bytes, message: bytes, context: bytes, signature: bytes
) -> None:
    vk = _check_len(verifying_key, SLH_DSA_256S_VK_LEN)
    msg_p, msg_n = _as_buf(message)
    ctx_p, ctx_n = _as_buf(context)
    sig_p, sig_n = _as_buf(signature)
    _check(_LIB.qrypton_slh_dsa_256s_verify(vk, msg_p, msg_n, ctx_p, ctx_n, sig_p, sig_n))


def hkdf_sha3_512(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytearray:
    """Derive `length` bytes using zeroizing RFC 5869 HKDF-SHA3-512 (max 16,320 bytes)."""
    if length < 0:
        raise QryptonError(ERR_INVALID_LENGTH, "qrypton: invalid length")
    salt_p, salt_n = _as_buf(salt)
    ikm_p, ikm_n = _as_buf(ikm)
    info_p, info_n = _as_buf(info)
    out = bytearray(length)
    out_arr = (c_uint8 * length).from_buffer(out) if length > 0 else None
    _check(_LIB.qrypton_hkdf_sha3_512(salt_p, salt_n, ikm_p, ikm_n, info_p, info_n, out_arr, length))
    return out


class AeadKey(_OpaqueHandle):
    """256-bit key-committing AEAD key (XChaCha20-Poly1305 + 256-bit CMT-4)."""

    _free_fn = staticmethod(_LIB.qrypton_aead_key_free)

    @classmethod
    def generate(cls, rng: Rng) -> AeadKey:
        ptr = c_void_p()
        _check(_LIB.qrypton_aead_key_generate(rng._raw(), byref(ptr)))
        return cls(ptr)

    @classmethod
    def from_bytes(cls, key_bytes: bytes) -> AeadKey:
        raw = _check_len(key_bytes, AEAD_KEY_LEN)
        ptr = c_void_p()
        _check(_LIB.qrypton_aead_key_from_bytes(raw, byref(ptr)))
        return cls(ptr)

    def encrypt(self, plaintext: bytes, aad: bytes, rng: Rng) -> bytes:
        pt_p, pt_n = _as_buf(plaintext)
        aad_p, aad_n = _as_buf(aad)
        out = _QryptonBuffer()
        _check(
            _LIB.qrypton_aead_encrypt(
                self._raw(), rng._raw(), pt_p, pt_n, aad_p, aad_n, byref(out)
            )
        )
        return _take_buffer(out)

    def decrypt(self, ciphertext: bytes, aad: bytes) -> bytes:
        ct_p, ct_n = _as_buf(ciphertext)
        aad_p, aad_n = _as_buf(aad)
        out = _QryptonBuffer()
        _check(_LIB.qrypton_aead_decrypt(self._raw(), ct_p, ct_n, aad_p, aad_n, byref(out)))
        return _take_buffer(out)

    def encrypt_file(
        self,
        input_path: PathLikeStr,
        output_path: PathLikeStr,
        aad: bytes,
        chunk_size: int,
        rng: Rng,
    ) -> int:
        aad_p, aad_n = _as_buf(aad)
        written = c_uint64(0)
        _check(
            _LIB.qrypton_aead_encrypt_file(
                self._raw(),
                _encode_path(input_path),
                _encode_path(output_path),
                aad_p,
                aad_n,
                chunk_size,
                rng._raw(),
                byref(written),
            )
        )
        return int(written.value)

    def decrypt_file(
        self, input_path: PathLikeStr, output_path: PathLikeStr, aad: bytes
    ) -> int:
        aad_p, aad_n = _as_buf(aad)
        written = c_uint64(0)
        _check(
            _LIB.qrypton_aead_decrypt_file(
                self._raw(),
                _encode_path(input_path),
                _encode_path(output_path),
                aad_p,
                aad_n,
                byref(written),
            )
        )
        return int(written.value)


def seal(recipient_pk: bytes, plaintext: bytes, aad: bytes, rng: Rng) -> bytes:
    """Seal an anonymous hybrid envelope (Suite 0x0001)."""
    pk = _check_len(recipient_pk, KEM_PUBLIC_KEY_LEN)
    pt_p, pt_n = _as_buf(plaintext)
    aad_p, aad_n = _as_buf(aad)
    out = _QryptonBuffer()
    _check(_LIB.qrypton_seal(pk, pt_p, pt_n, aad_p, aad_n, rng._raw(), byref(out)))
    return _take_buffer(out)


def open_envelope(recipient_sk: KemSecretKey, envelope: bytes, aad: bytes) -> bytes:
    """Open an anonymous hybrid envelope (Suite 0x0001)."""
    env_p, env_n = _as_buf(envelope)
    aad_p, aad_n = _as_buf(aad)
    out = _QryptonBuffer()
    _check(_LIB.qrypton_open(recipient_sk._raw(), env_p, env_n, aad_p, aad_n, byref(out)))
    return _take_buffer(out)


def seal_authenticated(
    sender_sk: SigningKey, recipient_pk: bytes, plaintext: bytes, aad: bytes, rng: Rng
) -> bytes:
    """Signcrypt an authenticated hybrid envelope (Suite 0x0002)."""
    pk = _check_len(recipient_pk, KEM_PUBLIC_KEY_LEN)
    pt_p, pt_n = _as_buf(plaintext)
    aad_p, aad_n = _as_buf(aad)
    out = _QryptonBuffer()
    _check(
        _LIB.qrypton_seal_authenticated(
            sender_sk._raw(), pk, pt_p, pt_n, aad_p, aad_n, rng._raw(), byref(out)
        )
    )
    return _take_buffer(out)


def open_authenticated(
    sender_vk: bytes, recipient_sk: KemSecretKey, envelope: bytes, aad: bytes
) -> bytes:
    """Verify-then-decrypt an authenticated hybrid envelope (Suite 0x0002)."""
    vk = _check_len(sender_vk, SIG_VERIFYING_KEY_LEN)
    env_p, env_n = _as_buf(envelope)
    aad_p, aad_n = _as_buf(aad)
    out = _QryptonBuffer()
    _check(
        _LIB.qrypton_open_authenticated(
            vk, recipient_sk._raw(), env_p, env_n, aad_p, aad_n, byref(out)
        )
    )
    return _take_buffer(out)


def seal_stream(
    recipient_pk: bytes,
    plaintext: bytes,
    aad: bytes,
    chunk_size: int,
    rng: Rng,
) -> bytes:
    """Seal an anonymous chunked STREAM envelope (Suite 0x0003)."""
    pk = _check_len(recipient_pk, KEM_PUBLIC_KEY_LEN)
    pt_p, pt_n = _as_buf(plaintext)
    aad_p, aad_n = _as_buf(aad)
    out = _QryptonBuffer()
    _check(
        _LIB.qrypton_seal_stream(pk, pt_p, pt_n, aad_p, aad_n, chunk_size, rng._raw(), byref(out))
    )
    return _take_buffer(out)


def open_stream(recipient_sk: KemSecretKey, stream: bytes, aad: bytes) -> bytes:
    """Open an anonymous chunked STREAM envelope (Suite 0x0003)."""
    st_p, st_n = _as_buf(stream)
    aad_p, aad_n = _as_buf(aad)
    out = _QryptonBuffer()
    _check(_LIB.qrypton_open_stream(recipient_sk._raw(), st_p, st_n, aad_p, aad_n, byref(out)))
    return _take_buffer(out)


def seal_stream_authenticated(
    sender_sk: SigningKey,
    recipient_pk: bytes,
    plaintext: bytes,
    aad: bytes,
    chunk_size: int,
    rng: Rng,
) -> bytes:
    """Signcrypt a chunked STREAM envelope (Suite 0x0005)."""
    pk = _check_len(recipient_pk, KEM_PUBLIC_KEY_LEN)
    pt_p, pt_n = _as_buf(plaintext)
    aad_p, aad_n = _as_buf(aad)
    out = _QryptonBuffer()
    _check(
        _LIB.qrypton_seal_stream_authenticated(
            sender_sk._raw(), pk, pt_p, pt_n, aad_p, aad_n, chunk_size, rng._raw(), byref(out)
        )
    )
    return _take_buffer(out)


def open_stream_authenticated(
    sender_vk: bytes, recipient_sk: KemSecretKey, stream: bytes, aad: bytes
) -> bytes:
    """Verify-before-Decrypt an authenticated hybrid STREAM envelope (Suite 0x0005)."""
    vk = _check_len(sender_vk, SIG_VERIFYING_KEY_LEN)
    st_p, st_n = _as_buf(stream)
    aad_p, aad_n = _as_buf(aad)
    out = _QryptonBuffer()
    _check(
        _LIB.qrypton_open_stream_authenticated(
            vk, recipient_sk._raw(), st_p, st_n, aad_p, aad_n, byref(out)
        )
    )
    return _take_buffer(out)


def seal_file(
    recipient_pk: bytes,
    input_path: PathLikeStr,
    output_path: PathLikeStr,
    aad: bytes,
    chunk_size: int,
    rng: Rng,
) -> int:
    """Seal a file in constant O(chunk_size) RAM (Suite 0x0003)."""
    pk = _check_len(recipient_pk, KEM_PUBLIC_KEY_LEN)
    aad_p, aad_n = _as_buf(aad)
    written = c_uint64(0)
    _check(
        _LIB.qrypton_seal_file(
            pk,
            _encode_path(input_path),
            _encode_path(output_path),
            aad_p,
            aad_n,
            chunk_size,
            rng._raw(),
            byref(written),
        )
    )
    return int(written.value)


def open_file(
    recipient_sk: KemSecretKey,
    input_path: PathLikeStr,
    output_path: PathLikeStr,
    aad: bytes,
) -> int:
    """Open an anonymous streaming file in constant O(chunk_size) RAM (Suite 0x0003)."""
    aad_p, aad_n = _as_buf(aad)
    written = c_uint64(0)
    _check(
        _LIB.qrypton_open_file(
            recipient_sk._raw(),
            _encode_path(input_path),
            _encode_path(output_path),
            aad_p,
            aad_n,
            byref(written),
        )
    )
    return int(written.value)


def seal_file_authenticated(
    sender_sk: SigningKey,
    recipient_pk: bytes,
    input_path: PathLikeStr,
    output_path: PathLikeStr,
    aad: bytes,
    chunk_size: int,
    rng: Rng,
) -> int:
    """Signcrypt a file in constant O(chunk_size) RAM (Suite 0x0005)."""
    pk = _check_len(recipient_pk, KEM_PUBLIC_KEY_LEN)
    aad_p, aad_n = _as_buf(aad)
    written = c_uint64(0)
    _check(
        _LIB.qrypton_seal_file_authenticated(
            sender_sk._raw(),
            pk,
            _encode_path(input_path),
            _encode_path(output_path),
            aad_p,
            aad_n,
            chunk_size,
            rng._raw(),
            byref(written),
        )
    )
    return int(written.value)


def open_file_authenticated(
    sender_vk: bytes,
    recipient_sk: KemSecretKey,
    input_path: PathLikeStr,
    output_path: PathLikeStr,
    aad: bytes,
) -> int:
    """Verify-before-Decrypt an authenticated streaming file in constant RAM (Suite 0x0005)."""
    vk = _check_len(sender_vk, SIG_VERIFYING_KEY_LEN)
    aad_p, aad_n = _as_buf(aad)
    written = c_uint64(0)
    _check(
        _LIB.qrypton_open_file_authenticated(
            vk,
            recipient_sk._raw(),
            _encode_path(input_path),
            _encode_path(output_path),
            aad_p,
            aad_n,
            byref(written),
        )
    )
    return int(written.value)


class PendingSession(_OpaqueHandle):
    """Single-use initiator state awaiting Responder's HandshakeResponse."""

    _free_fn = staticmethod(_LIB.qrypton_session_pending_free)

    def finish(self, response: bytes) -> Session:
        resp = _check_len(response, HANDSHAKE_RESPONSE_LEN)
        raw = self._raw()
        pending_slot = c_void_p(raw.value)
        self._ptr = None
        sess_ptr = c_void_p()
        _check(_LIB.qrypton_session_pending_finish(byref(pending_slot), resp, byref(sess_ptr)))
        return Session(sess_ptr)


class PendingAuthenticatedSession(_OpaqueHandle):
    """Single-use initiator state for a mutually authenticated PQ Double Ratchet handshake."""

    _free_fn = staticmethod(_LIB.qrypton_session_pending_auth_free)

    def finish(self, response: bytes) -> Session:
        resp = _check_len(response, AUTH_HANDSHAKE_RESPONSE_LEN)
        raw = self._raw()
        pending_slot = c_void_p(raw.value)
        self._ptr = None
        sess_ptr = c_void_p()
        _check(
            _LIB.qrypton_session_pending_auth_finish(byref(pending_slot), resp, byref(sess_ptr))
        )
        return Session(sess_ptr)


class Session(_OpaqueHandle):
    """Established PQ Double Ratchet Session (PFS + PCS)."""

    _free_fn = staticmethod(_LIB.qrypton_session_free)

    @staticmethod
    def initiate(
        responder_pk: bytes, context: bytes, rng: Rng
    ) -> Tuple[PendingSession, bytes]:
        pk = _check_len(responder_pk, KEM_PUBLIC_KEY_LEN)
        ctx_p, ctx_n = _as_buf(context)
        pending_ptr = c_void_p()
        init_buf = (c_uint8 * HANDSHAKE_INIT_LEN)()
        _check(
            _LIB.qrypton_session_initiate(
                pk, ctx_p, ctx_n, rng._raw(), byref(pending_ptr), init_buf
            )
        )
        return PendingSession(pending_ptr), bytes(init_buf)

    @classmethod
    def respond(
        cls, responder_sk: KemSecretKey, init_msg: bytes, context: bytes, rng: Rng
    ) -> Tuple[Session, bytes]:
        init_b = _check_len(init_msg, HANDSHAKE_INIT_LEN)
        ctx_p, ctx_n = _as_buf(context)
        sess_ptr = c_void_p()
        resp_buf = (c_uint8 * HANDSHAKE_RESPONSE_LEN)()
        _check(
            _LIB.qrypton_session_respond(
                responder_sk._raw(),
                init_b,
                ctx_p,
                ctx_n,
                rng._raw(),
                byref(sess_ptr),
                resp_buf,
            )
        )
        return cls(sess_ptr), bytes(resp_buf)

    @staticmethod
    def initiate_authenticated(
        initiator_sig_sk: SigningKey,
        responder_vk: bytes,
        responder_pk: bytes,
        context: bytes,
        rng: Rng,
    ) -> Tuple[PendingAuthenticatedSession, bytes]:
        rvk = _check_len(responder_vk, SIG_VERIFYING_KEY_LEN)
        rpk = _check_len(responder_pk, KEM_PUBLIC_KEY_LEN)
        ctx_p, ctx_n = _as_buf(context)
        pending_ptr = c_void_p()
        init_buf = (c_uint8 * AUTH_HANDSHAKE_INIT_LEN)()
        _check(
            _LIB.qrypton_session_initiate_authenticated(
                initiator_sig_sk._raw(),
                rvk,
                rpk,
                ctx_p,
                ctx_n,
                rng._raw(),
                byref(pending_ptr),
                init_buf,
            )
        )
        return PendingAuthenticatedSession(pending_ptr), bytes(init_buf)

    @classmethod
    def respond_authenticated(
        cls,
        responder_sig_sk: SigningKey,
        responder_sk: KemSecretKey,
        initiator_vk: bytes,
        init_msg: bytes,
        context: bytes,
        rng: Rng,
    ) -> Tuple[Session, bytes]:
        ivk = _check_len(initiator_vk, SIG_VERIFYING_KEY_LEN)
        init_b = _check_len(init_msg, AUTH_HANDSHAKE_INIT_LEN)
        ctx_p, ctx_n = _as_buf(context)
        sess_ptr = c_void_p()
        resp_buf = (c_uint8 * AUTH_HANDSHAKE_RESPONSE_LEN)()
        _check(
            _LIB.qrypton_session_respond_authenticated(
                responder_sig_sk._raw(),
                responder_sk._raw(),
                ivk,
                init_b,
                ctx_p,
                ctx_n,
                rng._raw(),
                byref(sess_ptr),
                resp_buf,
            )
        )
        return cls(sess_ptr), bytes(resp_buf)

    @property
    def session_id(self) -> bytes:
        out = (c_uint8 * SESSION_ID_LEN)()
        _check(_LIB.qrypton_session_id(self._raw(), out))
        return bytes(out)

    @property
    def epoch(self) -> int:
        ep = c_uint64(0)
        _check(_LIB.qrypton_session_epoch(self._raw(), byref(ep)))
        return int(ep.value)

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        pt_p, pt_n = _as_buf(plaintext)
        aad_p, aad_n = _as_buf(aad)
        out = _QryptonBuffer()
        _check(
            _LIB.qrypton_session_encrypt(self._raw(), pt_p, pt_n, aad_p, aad_n, byref(out))
        )
        return _take_buffer(out)

    def ratchet_send(self, plaintext: bytes, aad: bytes, rng: Rng) -> bytes:
        pt_p, pt_n = _as_buf(plaintext)
        aad_p, aad_n = _as_buf(aad)
        out = _QryptonBuffer()
        _check(
            _LIB.qrypton_session_ratchet_send(
                self._raw(), pt_p, pt_n, aad_p, aad_n, rng._raw(), byref(out)
            )
        )
        return _take_buffer(out)

    def decrypt(self, wire: bytes, aad: bytes = b"") -> bytes:
        w_p, w_n = _as_buf(wire)
        aad_p, aad_n = _as_buf(aad)
        out = _QryptonBuffer()
        _check(_LIB.qrypton_session_decrypt(self._raw(), w_p, w_n, aad_p, aad_n, byref(out)))
        return _take_buffer(out)
