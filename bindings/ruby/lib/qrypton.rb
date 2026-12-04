# frozen_string_literal: true

require "fiddle"
require "fiddle/import"
require "fiddle/struct"

# Zero-dependency Ruby bindings for Qrypton Post-Quantum Cryptography using stdlib Fiddle.
module Qrypton
  KEM_PUBLIC_KEY_LEN     = 1600
  KEM_CIPHERTEXT_LEN     = 1600
  KEM_SECRET_SEED_LEN    = 96
  SHARED_SECRET_LEN      = 32
  SIG_VERIFYING_KEY_LEN  = 2624
  SIG_SIGNATURE_LEN      = 4691
  SIG_SECRET_SEED_LEN         = 64
  SLH_DSA_256F_VK_LEN         = 64
  SLH_DSA_256F_SK_LEN         = 128
  SLH_DSA_256F_SIG_LEN        = 49856
  SLH_DSA_256S_VK_LEN         = 64
  SLH_DSA_256S_SK_LEN         = 128
  SLH_DSA_256S_SIG_LEN        = 29792
  AEAD_KEY_LEN                = 32
  FINGERPRINT_LEN             = 32
  SESSION_ID_LEN              = 32
  DEFAULT_CHUNK_SIZE          = 65536
  HKDF_MAX_OUTPUT_LEN         = 16320
  HANDSHAKE_INIT_LEN          = 3200
  HANDSHAKE_RESPONSE_LEN      = 3200
  AUTH_HANDSHAKE_INIT_LEN     = 7891
  AUTH_HANDSHAKE_RESPONSE_LEN = 7891

  OK                         = 0
  ERR_INVALID_LENGTH         = 1
  ERR_INVALID_ENCODING       = 2
  ERR_UNSUPPORTED_VERSION    = 3
  ERR_UNSUPPORTED_SUITE      = 4
  ERR_AUTHENTICATION_FAILED  = 5
  ERR_VERIFICATION_FAILED    = 6
  ERR_INVALID_KEY_AGREEMENT  = 7
  ERR_ENTROPY_FAILURE        = 8
  ERR_CONTEXT_TOO_LONG       = 9
  ERR_LIMIT_EXCEEDED         = 10
  ERR_INVALID_STATE          = 11
  ERR_CRYPTO_FAILURE         = 12
  ERR_HARDENING_UNAVAILABLE  = 13
  ERR_IO                     = 14
  ERR_NULL_POINTER           = 15
  ERR_INTERNAL               = 99

  class Error < StandardError
    attr_reader :code

    def initialize(code, message)
      super(message)
      @code = code
    end
  end

  module Native
    extend Fiddle::Importer

    def self.locate_library
      return ENV["QRYPTON_LIB_PATH"] if ENV["QRYPTON_LIB_PATH"] && File.exist?(ENV["QRYPTON_LIB_PATH"])

      ext = case RbConfig::CONFIG["host_os"]
            when /darwin/ then "libqrypton_ffi.dylib"
            when /mswin|mingw/ then "qrypton_ffi.dll"
            else "libqrypton_ffi.so"
            end
      root = File.expand_path("../../..", __dir__)
      [
        File.join(root, "target", "release", ext),
        File.join(root, "target", "debug", ext),
        ext
      ].find { |p| File.exist?(p) } || ext
    end

    dlload locate_library

    QryptonBuffer = struct [
      "void *data",
      "size_t len",
      "size_t cap",
      "unsigned char is_secret"
    ]

    extern "const char *qrypton_version()"
    extern "const char *qrypton_status_message(int)"
    extern "int qrypton_harden_process()"
    extern "void qrypton_secure_zero(void *, size_t)"
    extern "void qrypton_buffer_free(void *)"

    extern "int qrypton_rng_new(void *)"
    extern "int qrypton_rng_fill(void *, void *, size_t)"
    extern "void qrypton_rng_free(void *)"

    extern "int qrypton_kem_keypair_generate(void *, void *, void *)"
    extern "int qrypton_kem_secret_from_seed(void *, void *, void *)"
    extern "int qrypton_kem_secret_export_seed(void *, void *)"
    extern "int qrypton_kem_public_key_fingerprint(void *, void *)"
    extern "int qrypton_kem_encapsulate(void *, void *, void *, void *)"
    extern "int qrypton_kem_decapsulate(void *, void *, void *)"
    extern "void qrypton_kem_secret_free(void *)"

    extern "int qrypton_sig_keypair_generate(void *, void *, void *)"
    extern "int qrypton_sig_secret_from_seed(void *, void *, void *)"
    extern "int qrypton_sig_secret_export_seed(void *, void *)"
    extern "int qrypton_sig_verifying_key_fingerprint(void *, void *)"
    extern "int qrypton_sig_sign(void *, void *, size_t, void *, size_t, void *, void *)"
    extern "int qrypton_sig_verify(void *, void *, size_t, void *, size_t, void *)"
    extern "void qrypton_sig_secret_free(void *)"

    extern "int qrypton_slh_dsa_256f_keypair_generate(void *, void *, void *)"
    extern "int qrypton_slh_dsa_256f_secret_from_bytes(void *, void *, void *)"
    extern "int qrypton_slh_dsa_256f_secret_export_bytes(void *, void *)"
    extern "int qrypton_slh_dsa_256f_verifying_key_fingerprint(void *, void *)"
    extern "int qrypton_slh_dsa_256f_sign(void *, void *, size_t, void *, size_t, void *, void *)"
    extern "int qrypton_slh_dsa_256f_verify(void *, void *, size_t, void *, size_t, void *, size_t)"
    extern "void qrypton_slh_dsa_256f_secret_free(void *)"

    extern "int qrypton_slh_dsa_256s_keypair_generate(void *, void *, void *)"
    extern "int qrypton_slh_dsa_256s_secret_from_bytes(void *, void *, void *)"
    extern "int qrypton_slh_dsa_256s_secret_export_bytes(void *, void *)"
    extern "int qrypton_slh_dsa_256s_verifying_key_fingerprint(void *, void *)"
    extern "int qrypton_slh_dsa_256s_sign(void *, void *, size_t, void *, size_t, void *, void *)"
    extern "int qrypton_slh_dsa_256s_verify(void *, void *, size_t, void *, size_t, void *, size_t)"
    extern "void qrypton_slh_dsa_256s_secret_free(void *)"

    extern "int qrypton_hkdf_sha3_512(void *, size_t, void *, size_t, void *, size_t, void *, size_t)"

    extern "int qrypton_aead_key_generate(void *, void *)"
    extern "int qrypton_aead_key_from_bytes(void *, void *)"
    extern "int qrypton_aead_encrypt(void *, void *, void *, size_t, void *, size_t, void *)"
    extern "int qrypton_aead_decrypt(void *, void *, size_t, void *, size_t, void *)"
    extern "int qrypton_aead_encrypt_file(void *, const char *, const char *, void *, size_t, unsigned int, void *, void *)"
    extern "int qrypton_aead_decrypt_file(void *, const char *, const char *, void *, size_t, void *)"
    extern "void qrypton_aead_key_free(void *)"

    extern "int qrypton_seal(void *, void *, size_t, void *, size_t, void *, void *)"
    extern "int qrypton_open(void *, void *, size_t, void *, size_t, void *)"
    extern "int qrypton_seal_authenticated(void *, void *, void *, size_t, void *, size_t, void *, void *)"
    extern "int qrypton_open_authenticated(void *, void *, void *, size_t, void *, size_t, void *)"
    extern "int qrypton_seal_stream(void *, void *, size_t, void *, size_t, unsigned int, void *, void *)"
    extern "int qrypton_open_stream(void *, void *, size_t, void *, size_t, void *)"
    extern "int qrypton_seal_stream_authenticated(void *, void *, void *, size_t, void *, size_t, unsigned int, void *, void *)"
    extern "int qrypton_open_stream_authenticated(void *, void *, void *, size_t, void *, size_t, void *)"
    extern "int qrypton_seal_file(void *, const char *, const char *, void *, size_t, unsigned int, void *, void *)"
    extern "int qrypton_open_file(void *, const char *, const char *, void *, size_t, void *)"
    extern "int qrypton_seal_file_authenticated(void *, void *, const char *, const char *, void *, size_t, unsigned int, void *, void *)"
    extern "int qrypton_open_file_authenticated(void *, void *, const char *, const char *, void *, size_t, void *)"

    extern "int qrypton_session_initiate(void *, void *, size_t, void *, void *, void *)"
    extern "int qrypton_session_respond(void *, void *, void *, size_t, void *, void *, void *)"
    extern "int qrypton_session_pending_finish(void *, void *, void *)"
    extern "void qrypton_session_pending_free(void *)"
    extern "int qrypton_session_initiate_authenticated(void *, void *, void *, void *, size_t, void *, void *, void *)"
    extern "int qrypton_session_respond_authenticated(void *, void *, void *, void *, void *, size_t, void *, void *, void *)"
    extern "int qrypton_session_pending_auth_finish(void *, void *, void *)"
    extern "void qrypton_session_pending_auth_free(void *)"
    extern "int qrypton_session_id(void *, void *)"
    extern "int qrypton_session_epoch(void *, void *)"
    extern "int qrypton_session_encrypt(void *, void *, size_t, void *, size_t, void *)"
    extern "int qrypton_session_ratchet_send(void *, void *, size_t, void *, size_t, void *, void *)"
    extern "int qrypton_session_decrypt(void *, void *, size_t, void *, size_t, void *)"
    extern "void qrypton_session_free(void *)"
  end

  def self.check!(status)
    return if status == OK

    msg = Native.qrypton_status_message(status).to_s
    raise Error.new(status, msg)
  end

  # Returns [pinned_binary_string, Fiddle::Pointer, byte_length] so callers keep
  # `pinned_binary_string` alive across the entire FFI call (preventing GC UAF).
  def self.pin_bytes(str)
    s = str.to_s
    s = s.b unless s.encoding == Encoding::BINARY
    return [s, Fiddle::NULL, 0] if s.bytesize.zero?

    [s, Fiddle::Pointer[s], s.bytesize]
  end

  def self.encode_path(path)
    s = path.to_s.encode(Encoding::UTF_8)
    raise Error.new(ERR_INVALID_ENCODING, "qrypton: invalid path") if s.empty? || s.include?("\0")

    s
  end

  def self.take_buffer(buf)
    if buf.len.zero? || buf.data.null?
      "".b
    else
      buf.data[0, buf.len].b
    end
  ensure
    Native.qrypton_buffer_free(buf.to_ptr)
  end

  def self.version
    Native.qrypton_version.to_s
  end

  def self.harden_process
    check!(Native.qrypton_harden_process)
  end

  def self.secure_zero(str)
    s = str.to_s
    return if s.bytesize.zero?

    Native.qrypton_secure_zero(Fiddle::Pointer[s], s.bytesize)
  end

  class Handle
    def initialize(ptr, free_sym)
      @ptr = ptr
      @free_sym = free_sym
      ObjectSpace.define_finalizer(self, self.class.finalizer_for(ptr, free_sym))
    end

    def self.finalizer_for(ptr, free_sym)
      proc { Native.public_send(free_sym, ptr) unless ptr.null? }
    end

    def raw_ptr
      raise Error.new(ERR_INVALID_STATE, "qrypton: handle closed") if @ptr.nil? || @ptr.null?

      @ptr
    end

    def close
      return if @ptr.nil? || @ptr.null?

      ptr = @ptr
      @ptr = Fiddle::NULL
      ObjectSpace.undefine_finalizer(self)
      Native.public_send(@free_sym, ptr)
    end

    def inspect
      "#{self.class.name}([REDACTED])"
    end
  end

  class Rng < Handle
    def self.new_handle
      out = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      Qrypton.check!(Native.qrypton_rng_new(out))
      new(out.ptr, :qrypton_rng_free)
    ensure
      Fiddle.free(out) if out
    end

    def self.open
      rng = new_handle
      return rng unless block_given?

      begin
        yield rng
      ensure
        rng.close
      end
    end

    def random_bytes(len)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") if len.negative?
      return "".b if len.zero?

      buf = "\0".b * len
      Qrypton.check!(Native.qrypton_rng_fill(raw_ptr, Fiddle::Pointer[buf], len))
      buf
    end
  end

  class KemSecretKey < Handle
    attr_reader :public_key

    def initialize(ptr, public_key)
      super(ptr, :qrypton_kem_secret_free)
      @public_key = public_key.b.freeze
    end

    def self.generate(rng)
      out_sk = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      pk_buf = "\0".b * KEM_PUBLIC_KEY_LEN
      Qrypton.check!(Native.qrypton_kem_keypair_generate(rng.raw_ptr, out_sk, Fiddle::Pointer[pk_buf]))
      new(out_sk.ptr, pk_buf)
    ensure
      Fiddle.free(out_sk) if out_sk
    end

    def self.from_seed(seed)
      seed_pin, seed_ptr, seed_len = Qrypton.pin_bytes(seed)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless seed_len == KEM_SECRET_SEED_LEN

      out_sk = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      pk_buf = "\0".b * KEM_PUBLIC_KEY_LEN
      Qrypton.check!(Native.qrypton_kem_secret_from_seed(seed_ptr, out_sk, Fiddle::Pointer[pk_buf]))
      new(out_sk.ptr, pk_buf)
    ensure
      _ = seed_pin
      Fiddle.free(out_sk) if out_sk
    end

    def export_seed
      seed_buf = "\0".b * KEM_SECRET_SEED_LEN
      Qrypton.check!(Native.qrypton_kem_secret_export_seed(raw_ptr, Fiddle::Pointer[seed_buf]))
      seed_buf
    end

    def decapsulate(ct)
      ct_pin, ct_ptr, ct_len = Qrypton.pin_bytes(ct)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless ct_len == KEM_CIPHERTEXT_LEN

      ss_buf = "\0".b * SHARED_SECRET_LEN
      Qrypton.check!(Native.qrypton_kem_decapsulate(raw_ptr, ct_ptr, Fiddle::Pointer[ss_buf]))
      ss_buf
    ensure
      _ = ct_pin
    end
  end

  def self.kem_public_key_fingerprint(pk)
    pk_pin, pk_ptr, pk_len = pin_bytes(pk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless pk_len == KEM_PUBLIC_KEY_LEN

    fp = "\0".b * FINGERPRINT_LEN
    check!(Native.qrypton_kem_public_key_fingerprint(pk_ptr, Fiddle::Pointer[fp]))
    fp
  ensure
    _ = pk_pin
  end

  def self.kem_encapsulate(recipient_pk, rng)
    pk_pin, pk_ptr, pk_len = pin_bytes(recipient_pk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless pk_len == KEM_PUBLIC_KEY_LEN

    ct = "\0".b * KEM_CIPHERTEXT_LEN
    ss = "\0".b * SHARED_SECRET_LEN
    check!(Native.qrypton_kem_encapsulate(pk_ptr, rng.raw_ptr, Fiddle::Pointer[ct], Fiddle::Pointer[ss]))
    [ct, ss]
  ensure
    _ = pk_pin
  end

  class SigningKey < Handle
    attr_reader :verifying_key

    def initialize(ptr, verifying_key)
      super(ptr, :qrypton_sig_secret_free)
      @verifying_key = verifying_key.b.freeze
    end

    def self.generate(rng)
      out_sk = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      vk_buf = "\0".b * SIG_VERIFYING_KEY_LEN
      Qrypton.check!(Native.qrypton_sig_keypair_generate(rng.raw_ptr, out_sk, Fiddle::Pointer[vk_buf]))
      new(out_sk.ptr, vk_buf)
    ensure
      Fiddle.free(out_sk) if out_sk
    end

    def self.from_seed(seed)
      seed_pin, seed_ptr, seed_len = Qrypton.pin_bytes(seed)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless seed_len == SIG_SECRET_SEED_LEN

      out_sk = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      vk_buf = "\0".b * SIG_VERIFYING_KEY_LEN
      Qrypton.check!(Native.qrypton_sig_secret_from_seed(seed_ptr, out_sk, Fiddle::Pointer[vk_buf]))
      new(out_sk.ptr, vk_buf)
    ensure
      _ = seed_pin
      Fiddle.free(out_sk) if out_sk
    end

    def export_seed
      seed_buf = "\0".b * SIG_SECRET_SEED_LEN
      Qrypton.check!(Native.qrypton_sig_secret_export_seed(raw_ptr, Fiddle::Pointer[seed_buf]))
      seed_buf
    end

    def sign(msg, ctx, rng)
      m_pin, mp, mn = Qrypton.pin_bytes(msg)
      c_pin, cp, cn = Qrypton.pin_bytes(ctx)
      sig = "\0".b * SIG_SIGNATURE_LEN
      Qrypton.check!(Native.qrypton_sig_sign(raw_ptr, mp, mn, cp, cn, rng.raw_ptr, Fiddle::Pointer[sig]))
      sig
    ensure
      _ = [m_pin, c_pin]
    end
  end

  def self.sig_verifying_key_fingerprint(vk)
    vk_pin, vk_ptr, vk_len = pin_bytes(vk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk_len == SIG_VERIFYING_KEY_LEN

    fp = "\0".b * FINGERPRINT_LEN
    check!(Native.qrypton_sig_verifying_key_fingerprint(vk_ptr, Fiddle::Pointer[fp]))
    fp
  ensure
    _ = vk_pin
  end

  def self.verify_signature(vk, msg, ctx, sig)
    vk_pin, vk_ptr, vk_len = pin_bytes(vk)
    s_pin, s_ptr, s_len = pin_bytes(sig)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk_len == SIG_VERIFYING_KEY_LEN && s_len == SIG_SIGNATURE_LEN

    m_pin, mp, mn = pin_bytes(msg)
    c_pin, cp, cn = pin_bytes(ctx)
    check!(Native.qrypton_sig_verify(vk_ptr, mp, mn, cp, cn, s_ptr))
  ensure
    _ = [vk_pin, s_pin, m_pin, c_pin]
  end

  class SlhDsa256fKey < Handle
    attr_reader :verifying_key

    def initialize(ptr, verifying_key)
      super(ptr, :qrypton_slh_dsa_256f_secret_free)
      @verifying_key = verifying_key.b.freeze
    end

    def self.generate(rng)
      out_sk = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      vk_buf = "\0".b * SLH_DSA_256F_VK_LEN
      Qrypton.check!(Native.qrypton_slh_dsa_256f_keypair_generate(rng.raw_ptr, out_sk, Fiddle::Pointer[vk_buf]))
      new(out_sk.ptr, vk_buf)
    ensure
      Fiddle.free(out_sk) if out_sk
    end

    def self.from_bytes(raw)
      r_pin, r_ptr, r_len = Qrypton.pin_bytes(raw)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless r_len == SLH_DSA_256F_SK_LEN

      out_sk = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      vk_buf = "\0".b * SLH_DSA_256F_VK_LEN
      Qrypton.check!(Native.qrypton_slh_dsa_256f_secret_from_bytes(r_ptr, out_sk, Fiddle::Pointer[vk_buf]))
      new(out_sk.ptr, vk_buf)
    ensure
      _ = r_pin
      Fiddle.free(out_sk) if out_sk
    end

    def export_bytes
      raw_buf = "\0".b * SLH_DSA_256F_SK_LEN
      Qrypton.check!(Native.qrypton_slh_dsa_256f_secret_export_bytes(raw_ptr, Fiddle::Pointer[raw_buf]))
      raw_buf
    end

    def sign(msg, ctx, rng)
      m_pin, mp, mn = Qrypton.pin_bytes(msg)
      c_pin, cp, cn = Qrypton.pin_bytes(ctx)
      buf = Native::QryptonBuffer.malloc
      Qrypton.check!(Native.qrypton_slh_dsa_256f_sign(raw_ptr, mp, mn, cp, cn, rng.raw_ptr, buf.to_ptr))
      Qrypton.take_buffer(buf)
    ensure
      _ = [m_pin, c_pin]
      Fiddle.free(buf.to_ptr) if buf
    end
  end

  def self.slh_dsa_256f_verifying_key_fingerprint(vk)
    vk_pin, vk_ptr, vk_len = pin_bytes(vk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk_len == SLH_DSA_256F_VK_LEN

    fp = "\0".b * FINGERPRINT_LEN
    check!(Native.qrypton_slh_dsa_256f_verifying_key_fingerprint(vk_ptr, Fiddle::Pointer[fp]))
    fp
  ensure
    _ = vk_pin
  end

  def self.slh_dsa_256f_verify(vk, msg, ctx, sig)
    vk_pin, vk_ptr, vk_len = pin_bytes(vk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk_len == SLH_DSA_256F_VK_LEN

    m_pin, mp, mn = pin_bytes(msg)
    c_pin, cp, cn = pin_bytes(ctx)
    s_pin, sp, sn = pin_bytes(sig)
    check!(Native.qrypton_slh_dsa_256f_verify(vk_ptr, mp, mn, cp, cn, sp, sn))
  ensure
    _ = [vk_pin, m_pin, c_pin, s_pin]
  end

  class SlhDsa256sKey < Handle
    attr_reader :verifying_key

    def initialize(ptr, verifying_key)
      super(ptr, :qrypton_slh_dsa_256s_secret_free)
      @verifying_key = verifying_key.b.freeze
    end

    def self.generate(rng)
      out_sk = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      vk_buf = "\0".b * SLH_DSA_256S_VK_LEN
      Qrypton.check!(Native.qrypton_slh_dsa_256s_keypair_generate(rng.raw_ptr, out_sk, Fiddle::Pointer[vk_buf]))
      new(out_sk.ptr, vk_buf)
    ensure
      Fiddle.free(out_sk) if out_sk
    end

    def self.from_bytes(raw)
      r_pin, r_ptr, r_len = Qrypton.pin_bytes(raw)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless r_len == SLH_DSA_256S_SK_LEN

      out_sk = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      vk_buf = "\0".b * SLH_DSA_256S_VK_LEN
      Qrypton.check!(Native.qrypton_slh_dsa_256s_secret_from_bytes(r_ptr, out_sk, Fiddle::Pointer[vk_buf]))
      new(out_sk.ptr, vk_buf)
    ensure
      _ = r_pin
      Fiddle.free(out_sk) if out_sk
    end

    def export_bytes
      raw_buf = "\0".b * SLH_DSA_256S_SK_LEN
      Qrypton.check!(Native.qrypton_slh_dsa_256s_secret_export_bytes(raw_ptr, Fiddle::Pointer[raw_buf]))
      raw_buf
    end

    def sign(msg, ctx, rng)
      m_pin, mp, mn = Qrypton.pin_bytes(msg)
      c_pin, cp, cn = Qrypton.pin_bytes(ctx)
      buf = Native::QryptonBuffer.malloc
      Qrypton.check!(Native.qrypton_slh_dsa_256s_sign(raw_ptr, mp, mn, cp, cn, rng.raw_ptr, buf.to_ptr))
      Qrypton.take_buffer(buf)
    ensure
      _ = [m_pin, c_pin]
      Fiddle.free(buf.to_ptr) if buf
    end
  end

  def self.slh_dsa_256s_verifying_key_fingerprint(vk)
    vk_pin, vk_ptr, vk_len = pin_bytes(vk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk_len == SLH_DSA_256S_VK_LEN

    fp = "\0".b * FINGERPRINT_LEN
    check!(Native.qrypton_slh_dsa_256s_verifying_key_fingerprint(vk_ptr, Fiddle::Pointer[fp]))
    fp
  ensure
    _ = vk_pin
  end

  def self.slh_dsa_256s_verify(vk, msg, ctx, sig)
    vk_pin, vk_ptr, vk_len = pin_bytes(vk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk_len == SLH_DSA_256S_VK_LEN

    m_pin, mp, mn = pin_bytes(msg)
    c_pin, cp, cn = pin_bytes(ctx)
    s_pin, sp, sn = pin_bytes(sig)
    check!(Native.qrypton_slh_dsa_256s_verify(vk_ptr, mp, mn, cp, cn, sp, sn))
  ensure
    _ = [vk_pin, m_pin, c_pin, s_pin]
  end

  def self.hkdf_sha3_512(salt, ikm, info, out_len)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") if out_len.negative?

    s_pin, sp, sn = pin_bytes(salt)
    i_pin, ip, inn = pin_bytes(ikm)
    inf_pin, infp, infn = pin_bytes(info)
    out = "\0".b * out_len
    out_ptr = out_len.zero? ? Fiddle::NULL : Fiddle::Pointer[out]
    check!(Native.qrypton_hkdf_sha3_512(sp, sn, ip, inn, infp, infn, out_ptr, out_len))
    out
  ensure
    _ = [s_pin, i_pin, inf_pin]
  end

  class AeadKey < Handle
    def initialize(ptr)
      super(ptr, :qrypton_aead_key_free)
    end

    def self.generate(rng)
      out = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      Qrypton.check!(Native.qrypton_aead_key_generate(rng.raw_ptr, out))
      new(out.ptr)
    ensure
      Fiddle.free(out) if out
    end

    def self.from_bytes(raw)
      k_pin, k_ptr, k_len = Qrypton.pin_bytes(raw)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless k_len == AEAD_KEY_LEN

      out = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      Qrypton.check!(Native.qrypton_aead_key_from_bytes(k_ptr, out))
      new(out.ptr)
    ensure
      _ = k_pin
      Fiddle.free(out) if out
    end

    def encrypt(plaintext, aad, rng)
      p_pin, pp, pn = Qrypton.pin_bytes(plaintext)
      a_pin, ap, an = Qrypton.pin_bytes(aad)
      buf = Native::QryptonBuffer.malloc
      Qrypton.check!(Native.qrypton_aead_encrypt(raw_ptr, rng.raw_ptr, pp, pn, ap, an, buf.to_ptr))
      Qrypton.take_buffer(buf)
    ensure
      _ = [p_pin, a_pin]
      Fiddle.free(buf.to_ptr) if buf
    end

    def decrypt(ciphertext, aad)
      c_pin, cp, cn = Qrypton.pin_bytes(ciphertext)
      a_pin, ap, an = Qrypton.pin_bytes(aad)
      buf = Native::QryptonBuffer.malloc
      Qrypton.check!(Native.qrypton_aead_decrypt(raw_ptr, cp, cn, ap, an, buf.to_ptr))
      Qrypton.take_buffer(buf)
    ensure
      _ = [c_pin, a_pin]
      Fiddle.free(buf.to_ptr) if buf
    end

    def encrypt_file(input_path, output_path, aad, chunk_size, rng)
      in_p = Qrypton.encode_path(input_path)
      out_p = Qrypton.encode_path(output_path)
      a_pin, ap, an = Qrypton.pin_bytes(aad)
      out_n = Fiddle::Pointer.malloc(8)
      Qrypton.check!(Native.qrypton_aead_encrypt_file(raw_ptr, in_p, out_p, ap, an, chunk_size, rng.raw_ptr, out_n))
      out_n[0, 8].unpack1("Q")
    ensure
      _ = [in_p, out_p, a_pin]
      Fiddle.free(out_n) if out_n
    end

    def decrypt_file(input_path, output_path, aad)
      in_p = Qrypton.encode_path(input_path)
      out_p = Qrypton.encode_path(output_path)
      a_pin, ap, an = Qrypton.pin_bytes(aad)
      out_n = Fiddle::Pointer.malloc(8)
      Qrypton.check!(Native.qrypton_aead_decrypt_file(raw_ptr, in_p, out_p, ap, an, out_n))
      out_n[0, 8].unpack1("Q")
    ensure
      _ = [in_p, out_p, a_pin]
      Fiddle.free(out_n) if out_n
    end
  end

  def self.seal(recipient_pk, plaintext, aad, rng)
    pk_pin, pk_ptr, pk_len = pin_bytes(recipient_pk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless pk_len == KEM_PUBLIC_KEY_LEN

    p_pin, pp, pn = pin_bytes(plaintext)
    a_pin, ap, an = pin_bytes(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_seal(pk_ptr, pp, pn, ap, an, rng.raw_ptr, buf.to_ptr))
    take_buffer(buf)
  ensure
    _ = [pk_pin, p_pin, a_pin]
    Fiddle.free(buf.to_ptr) if buf
  end

  def self.open_envelope(recipient_sk, envelope, aad)
    e_pin, ep, en = pin_bytes(envelope)
    a_pin, ap, an = pin_bytes(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_open(recipient_sk.raw_ptr, ep, en, ap, an, buf.to_ptr))
    take_buffer(buf)
  ensure
    _ = [e_pin, a_pin]
    Fiddle.free(buf.to_ptr) if buf
  end

  def self.seal_authenticated(sender_sk, recipient_pk, plaintext, aad, rng)
    pk_pin, pk_ptr, pk_len = pin_bytes(recipient_pk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless pk_len == KEM_PUBLIC_KEY_LEN

    p_pin, pp, pn = pin_bytes(plaintext)
    a_pin, ap, an = pin_bytes(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_seal_authenticated(sender_sk.raw_ptr, pk_ptr, pp, pn, ap, an, rng.raw_ptr, buf.to_ptr))
    take_buffer(buf)
  ensure
    _ = [pk_pin, p_pin, a_pin]
    Fiddle.free(buf.to_ptr) if buf
  end

  def self.open_authenticated(sender_vk, recipient_sk, envelope, aad)
    vk_pin, vk_ptr, vk_len = pin_bytes(sender_vk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk_len == SIG_VERIFYING_KEY_LEN

    e_pin, ep, en = pin_bytes(envelope)
    a_pin, ap, an = pin_bytes(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_open_authenticated(vk_ptr, recipient_sk.raw_ptr, ep, en, ap, an, buf.to_ptr))
    take_buffer(buf)
  ensure
    _ = [vk_pin, e_pin, a_pin]
    Fiddle.free(buf.to_ptr) if buf
  end

  def self.seal_stream(recipient_pk, plaintext, aad, chunk_size, rng)
    pk_pin, pk_ptr, pk_len = pin_bytes(recipient_pk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless pk_len == KEM_PUBLIC_KEY_LEN

    p_pin, pp, pn = pin_bytes(plaintext)
    a_pin, ap, an = pin_bytes(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_seal_stream(pk_ptr, pp, pn, ap, an, chunk_size, rng.raw_ptr, buf.to_ptr))
    take_buffer(buf)
  ensure
    _ = [pk_pin, p_pin, a_pin]
    Fiddle.free(buf.to_ptr) if buf
  end

  def self.open_stream(recipient_sk, stream, aad)
    s_pin, sp, sn = pin_bytes(stream)
    a_pin, ap, an = pin_bytes(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_open_stream(recipient_sk.raw_ptr, sp, sn, ap, an, buf.to_ptr))
    take_buffer(buf)
  ensure
    _ = [s_pin, a_pin]
    Fiddle.free(buf.to_ptr) if buf
  end

  def self.seal_stream_authenticated(sender_sk, recipient_pk, plaintext, aad, chunk_size, rng)
    pk_pin, pk_ptr, pk_len = pin_bytes(recipient_pk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless pk_len == KEM_PUBLIC_KEY_LEN

    p_pin, pp, pn = pin_bytes(plaintext)
    a_pin, ap, an = pin_bytes(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_seal_stream_authenticated(sender_sk.raw_ptr, pk_ptr, pp, pn, ap, an, chunk_size, rng.raw_ptr, buf.to_ptr))
    take_buffer(buf)
  ensure
    _ = [pk_pin, p_pin, a_pin]
    Fiddle.free(buf.to_ptr) if buf
  end

  def self.open_stream_authenticated(sender_vk, recipient_sk, stream, aad)
    vk_pin, vk_ptr, vk_len = pin_bytes(sender_vk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk_len == SIG_VERIFYING_KEY_LEN

    s_pin, sp, sn = pin_bytes(stream)
    a_pin, ap, an = pin_bytes(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_open_stream_authenticated(vk_ptr, recipient_sk.raw_ptr, sp, sn, ap, an, buf.to_ptr))
    take_buffer(buf)
  ensure
    _ = [vk_pin, s_pin, a_pin]
    Fiddle.free(buf.to_ptr) if buf
  end

  def self.seal_file(recipient_pk, input_path, output_path, aad, chunk_size, rng)
    pk_pin, pk_ptr, pk_len = pin_bytes(recipient_pk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless pk_len == KEM_PUBLIC_KEY_LEN

    in_p = encode_path(input_path)
    out_p = encode_path(output_path)
    a_pin, ap, an = pin_bytes(aad)
    out_n = Fiddle::Pointer.malloc(8)
    check!(Native.qrypton_seal_file(pk_ptr, in_p, out_p, ap, an, chunk_size, rng.raw_ptr, out_n))
    out_n[0, 8].unpack1("Q")
  ensure
    _ = [pk_pin, in_p, out_p, a_pin]
    Fiddle.free(out_n) if out_n
  end

  def self.open_file(recipient_sk, input_path, output_path, aad)
    in_p = encode_path(input_path)
    out_p = encode_path(output_path)
    a_pin, ap, an = pin_bytes(aad)
    out_n = Fiddle::Pointer.malloc(8)
    check!(Native.qrypton_open_file(recipient_sk.raw_ptr, in_p, out_p, ap, an, out_n))
    out_n[0, 8].unpack1("Q")
  ensure
    _ = [in_p, out_p, a_pin]
    Fiddle.free(out_n) if out_n
  end

  def self.seal_file_authenticated(sender_sk, recipient_pk, input_path, output_path, aad, chunk_size, rng)
    pk_pin, pk_ptr, pk_len = pin_bytes(recipient_pk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless pk_len == KEM_PUBLIC_KEY_LEN

    in_p = encode_path(input_path)
    out_p = encode_path(output_path)
    a_pin, ap, an = pin_bytes(aad)
    out_n = Fiddle::Pointer.malloc(8)
    check!(Native.qrypton_seal_file_authenticated(sender_sk.raw_ptr, pk_ptr, in_p, out_p, ap, an, chunk_size, rng.raw_ptr, out_n))
    out_n[0, 8].unpack1("Q")
  ensure
    _ = [pk_pin, in_p, out_p, a_pin]
    Fiddle.free(out_n) if out_n
  end

  def self.open_file_authenticated(sender_vk, recipient_sk, input_path, output_path, aad)
    vk_pin, vk_ptr, vk_len = pin_bytes(sender_vk)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk_len == SIG_VERIFYING_KEY_LEN

    in_p = encode_path(input_path)
    out_p = encode_path(output_path)
    a_pin, ap, an = pin_bytes(aad)
    out_n = Fiddle::Pointer.malloc(8)
    check!(Native.qrypton_open_file_authenticated(vk_ptr, recipient_sk.raw_ptr, in_p, out_p, ap, an, out_n))
    out_n[0, 8].unpack1("Q")
  ensure
    _ = [vk_pin, in_p, out_p, a_pin]
    Fiddle.free(out_n) if out_n
  end

  class PendingSession < Handle
    def initialize(ptr)
      super(ptr, :qrypton_session_pending_free)
    end

    def finish(response)
      r_pin, r_ptr, r_len = Qrypton.pin_bytes(response)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless r_len == HANDSHAKE_RESPONSE_LEN

      pending_slot = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      pending_slot[0, Fiddle::SIZEOF_VOIDP] = [raw_ptr.to_i].pack("J")
      # Invalidate Ruby wrapper handle immediately so close/finalizer cannot double-free.
      @ptr = Fiddle::NULL
      ObjectSpace.undefine_finalizer(self)

      out_sess = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      Qrypton.check!(Native.qrypton_session_pending_finish(pending_slot, r_ptr, out_sess))
      Session.new(out_sess.ptr)
    ensure
      _ = r_pin
      Fiddle.free(pending_slot) if pending_slot
      Fiddle.free(out_sess) if out_sess
    end
  end

  class PendingAuthenticatedSession < Handle
    def initialize(ptr)
      super(ptr, :qrypton_session_pending_auth_free)
    end

    def finish(response)
      r_pin, r_ptr, r_len = Qrypton.pin_bytes(response)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless r_len == AUTH_HANDSHAKE_RESPONSE_LEN

      pending_slot = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      pending_slot[0, Fiddle::SIZEOF_VOIDP] = [raw_ptr.to_i].pack("J")
      @ptr = Fiddle::NULL
      ObjectSpace.undefine_finalizer(self)

      out_sess = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      Qrypton.check!(Native.qrypton_session_pending_auth_finish(pending_slot, r_ptr, out_sess))
      Session.new(out_sess.ptr)
    ensure
      _ = r_pin
      Fiddle.free(pending_slot) if pending_slot
      Fiddle.free(out_sess) if out_sess
    end
  end

  class Session < Handle
    def initialize(ptr)
      super(ptr, :qrypton_session_free)
    end

    def self.initiate(responder_pk, context, rng)
      pk_pin, pk_ptr, pk_len = Qrypton.pin_bytes(responder_pk)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless pk_len == KEM_PUBLIC_KEY_LEN

      c_pin, cp, cn = Qrypton.pin_bytes(context)
      out_pending = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      init_buf = "\0".b * HANDSHAKE_INIT_LEN
      Qrypton.check!(Native.qrypton_session_initiate(pk_ptr, cp, cn, rng.raw_ptr, out_pending, Fiddle::Pointer[init_buf]))
      [PendingSession.new(out_pending.ptr), init_buf]
    ensure
      _ = [pk_pin, c_pin]
      Fiddle.free(out_pending) if out_pending
    end

    def self.respond(responder_sk, init_msg, context, rng)
      i_pin, i_ptr, i_len = Qrypton.pin_bytes(init_msg)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless i_len == HANDSHAKE_INIT_LEN

      c_pin, cp, cn = Qrypton.pin_bytes(context)
      out_sess = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      resp_buf = "\0".b * HANDSHAKE_RESPONSE_LEN
      Qrypton.check!(Native.qrypton_session_respond(responder_sk.raw_ptr, i_ptr, cp, cn, rng.raw_ptr, out_sess, Fiddle::Pointer[resp_buf]))
      [new(out_sess.ptr), resp_buf]
    ensure
      _ = [i_pin, c_pin]
      Fiddle.free(out_sess) if out_sess
    end

    def self.initiate_authenticated(initiator_sig_sk, responder_vk, responder_pk, context, rng)
      rvk_pin, rvk_ptr, rvk_len = Qrypton.pin_bytes(responder_vk)
      rpk_pin, rpk_ptr, rpk_len = Qrypton.pin_bytes(responder_pk)
      unless rvk_len == SIG_VERIFYING_KEY_LEN && rpk_len == KEM_PUBLIC_KEY_LEN
        raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length")
      end

      c_pin, cp, cn = Qrypton.pin_bytes(context)
      out_pending = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      init_buf = "\0".b * AUTH_HANDSHAKE_INIT_LEN
      Qrypton.check!(Native.qrypton_session_initiate_authenticated(
        initiator_sig_sk.raw_ptr, rvk_ptr, rpk_ptr, cp, cn, rng.raw_ptr, out_pending, Fiddle::Pointer[init_buf]
      ))
      [PendingAuthenticatedSession.new(out_pending.ptr), init_buf]
    ensure
      _ = [rvk_pin, rpk_pin, c_pin]
      Fiddle.free(out_pending) if out_pending
    end

    def self.respond_authenticated(responder_sig_sk, responder_sk, initiator_vk, init_msg, context, rng)
      ivk_pin, ivk_ptr, ivk_len = Qrypton.pin_bytes(initiator_vk)
      i_pin, i_ptr, i_len = Qrypton.pin_bytes(init_msg)
      unless ivk_len == SIG_VERIFYING_KEY_LEN && i_len == AUTH_HANDSHAKE_INIT_LEN
        raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length")
      end

      c_pin, cp, cn = Qrypton.pin_bytes(context)
      out_sess = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      resp_buf = "\0".b * AUTH_HANDSHAKE_RESPONSE_LEN
      Qrypton.check!(Native.qrypton_session_respond_authenticated(
        responder_sig_sk.raw_ptr, responder_sk.raw_ptr, ivk_ptr, i_ptr, cp, cn, rng.raw_ptr, out_sess, Fiddle::Pointer[resp_buf]
      ))
      [new(out_sess.ptr), resp_buf]
    ensure
      _ = [ivk_pin, i_pin, c_pin]
      Fiddle.free(out_sess) if out_sess
    end

    def session_id
      sid = "\0".b * SESSION_ID_LEN
      Qrypton.check!(Native.qrypton_session_id(raw_ptr, Fiddle::Pointer[sid]))
      sid
    end

    def epoch
      out = Fiddle::Pointer.malloc(8)
      Qrypton.check!(Native.qrypton_session_epoch(raw_ptr, out))
      out[0, 8].unpack1("Q")
    ensure
      Fiddle.free(out) if out
    end

    def encrypt(plaintext, aad = "".b)
      p_pin, pp, pn = Qrypton.pin_bytes(plaintext)
      a_pin, ap, an = Qrypton.pin_bytes(aad)
      buf = Native::QryptonBuffer.malloc
      Qrypton.check!(Native.qrypton_session_encrypt(raw_ptr, pp, pn, ap, an, buf.to_ptr))
      Qrypton.take_buffer(buf)
    ensure
      _ = [p_pin, a_pin]
      Fiddle.free(buf.to_ptr) if buf
    end

    def ratchet_send(plaintext, aad, rng)
      p_pin, pp, pn = Qrypton.pin_bytes(plaintext)
      a_pin, ap, an = Qrypton.pin_bytes(aad)
      buf = Native::QryptonBuffer.malloc
      Qrypton.check!(Native.qrypton_session_ratchet_send(raw_ptr, pp, pn, ap, an, rng.raw_ptr, buf.to_ptr))
      Qrypton.take_buffer(buf)
    ensure
      _ = [p_pin, a_pin]
      Fiddle.free(buf.to_ptr) if buf
    end

    def decrypt(wire, aad = "".b)
      w_pin, wp, wn = Qrypton.pin_bytes(wire)
      a_pin, ap, an = Qrypton.pin_bytes(aad)
      buf = Native::QryptonBuffer.malloc
      Qrypton.check!(Native.qrypton_session_decrypt(raw_ptr, wp, wn, ap, an, buf.to_ptr))
      Qrypton.take_buffer(buf)
    ensure
      _ = [w_pin, a_pin]
      Fiddle.free(buf.to_ptr) if buf
    end
  end
end
