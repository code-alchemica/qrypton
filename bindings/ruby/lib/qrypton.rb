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
  SIG_SECRET_SEED_LEN    = 64
  AEAD_KEY_LEN           = 32
  SESSION_ID_LEN         = 32
  HANDSHAKE_INIT_LEN     = 3200
  HANDSHAKE_RESPONSE_LEN = 3200

  OK                         = 0
  ERR_INVALID_LENGTH         = 1
  ERR_AUTHENTICATION_FAILED  = 5
  ERR_VERIFICATION_FAILED    = 6
  ERR_INVALID_STATE          = 11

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
    extern "void qrypton_rng_free(void *)"

    extern "int qrypton_kem_keypair_generate(void *, void *, void *)"
    extern "int qrypton_kem_secret_from_seed(void *, void *, void *)"
    extern "int qrypton_kem_secret_export_seed(void *, void *)"
    extern "int qrypton_kem_encapsulate(void *, void *, void *, void *)"
    extern "int qrypton_kem_decapsulate(void *, void *, void *)"
    extern "void qrypton_kem_secret_free(void *)"

    extern "int qrypton_sig_keypair_generate(void *, void *, void *)"
    extern "int qrypton_sig_secret_from_seed(void *, void *, void *)"
    extern "int qrypton_sig_sign(void *, void *, size_t, void *, size_t, void *, void *)"
    extern "int qrypton_sig_verify(void *, void *, size_t, void *, size_t, void *)"
    extern "void qrypton_sig_secret_free(void *)"

    extern "int qrypton_aead_key_generate(void *, void *)"
    extern "int qrypton_aead_encrypt(void *, void *, void *, size_t, void *, size_t, void *)"
    extern "int qrypton_aead_decrypt(void *, void *, size_t, void *, size_t, void *)"
    extern "void qrypton_aead_key_free(void *)"

    extern "int qrypton_seal(void *, void *, size_t, void *, size_t, void *, void *)"
    extern "int qrypton_open(void *, void *, size_t, void *, size_t, void *)"
    extern "int qrypton_seal_authenticated(void *, void *, void *, size_t, void *, size_t, void *, void *)"
    extern "int qrypton_open_authenticated(void *, void *, void *, size_t, void *, size_t, void *)"

    extern "int qrypton_session_initiate(void *, void *, size_t, void *, void *, void *)"
    extern "int qrypton_session_respond(void *, void *, void *, size_t, void *, void *, void *)"
    extern "int qrypton_session_pending_finish(void *, void *, void *)"
    extern "void qrypton_session_pending_free(void *)"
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

  def self.ptr_of(str)
    s = str.to_s.b
    return [Fiddle::NULL, 0] if s.bytesize.zero?

    [Fiddle::Pointer[s], s.bytesize]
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
      Qrypton.check!(Native.qrypton_kem_keypair_generate(rng.raw_ptr, out_sk, pk_buf))
      new(out_sk.ptr, pk_buf)
    ensure
      Fiddle.free(out_sk) if out_sk
    end

    def self.from_seed(seed)
      raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless seed.bytesize == KEM_SECRET_SEED_LEN

      out_sk = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
      pk_buf = "\0".b * KEM_PUBLIC_KEY_LEN
      Qrypton.check!(Native.qrypton_kem_secret_from_seed(Fiddle::Pointer[seed.b], out_sk, pk_buf))
      new(out_sk.ptr, pk_buf)
    ensure
      Fiddle.free(out_sk) if out_sk
    end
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
      Qrypton.check!(Native.qrypton_sig_keypair_generate(rng.raw_ptr, out_sk, vk_buf))
      new(out_sk.ptr, vk_buf)
    ensure
      Fiddle.free(out_sk) if out_sk
    end

    def sign(msg, ctx, rng)
      mp, mn = Qrypton.ptr_of(msg)
      cp, cn = Qrypton.ptr_of(ctx)
      sig = "\0".b * SIG_SIGNATURE_LEN
      Qrypton.check!(Native.qrypton_sig_sign(raw_ptr, mp, mn, cp, cn, rng.raw_ptr, sig))
      sig
    end
  end

  def self.verify_signature(vk, msg, ctx, sig)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless vk.bytesize == SIG_VERIFYING_KEY_LEN && sig.bytesize == SIG_SIGNATURE_LEN

    mp, mn = ptr_of(msg)
    cp, cn = ptr_of(ctx)
    check!(Native.qrypton_sig_verify(Fiddle::Pointer[vk.b], mp, mn, cp, cn, Fiddle::Pointer[sig.b]))
  end

  def self.seal_authenticated(sender_sk, recipient_pk, plaintext, aad, rng)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless recipient_pk.bytesize == KEM_PUBLIC_KEY_LEN

    pp, pn = ptr_of(plaintext)
    ap, an = ptr_of(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_seal_authenticated(sender_sk.raw_ptr, Fiddle::Pointer[recipient_pk.b], pp, pn, ap, an, rng.raw_ptr, buf.to_ptr))
    take_buffer(buf)
  ensure
    Fiddle.free(buf.to_ptr) if buf
  end

  def self.open_authenticated(sender_vk, recipient_sk, envelope, aad)
    raise Error.new(ERR_INVALID_LENGTH, "qrypton: invalid length") unless sender_vk.bytesize == SIG_VERIFYING_KEY_LEN

    ep, en = ptr_of(envelope)
    ap, an = ptr_of(aad)
    buf = Native::QryptonBuffer.malloc
    check!(Native.qrypton_open_authenticated(Fiddle::Pointer[sender_vk.b], recipient_sk.raw_ptr, ep, en, ap, an, buf.to_ptr))
    take_buffer(buf)
  ensure
    Fiddle.free(buf.to_ptr) if buf
  end
end
