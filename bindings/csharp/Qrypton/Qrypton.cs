using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Qrypton;

public enum QryptonStatus : int
{
    Ok = 0,
    InvalidLength = 1,
    InvalidEncoding = 2,
    UnsupportedVersion = 3,
    UnsupportedSuite = 4,
    AuthenticationFailed = 5,
    VerificationFailed = 6,
    InvalidKeyAgreement = 7,
    EntropyFailure = 8,
    ContextTooLong = 9,
    LimitExceeded = 10,
    InvalidState = 11,
    CryptoFailure = 12,
    HardeningUnavailable = 13,
    Io = 14,
    NullPointer = 15,
    Internal = 99,
}

public sealed class QryptonException : Exception
{
    public QryptonStatus Status { get; }

    public QryptonException(QryptonStatus status, string message) : base(message)
    {
        Status = status;
    }
}

[StructLayout(LayoutKind.Sequential)]
internal struct QryptonBuffer
{
    public IntPtr Data;
    public nuint Len;
    public nuint Cap;
    public byte IsSecret;
}

internal struct SafeHandleLease : IDisposable
{
    private readonly SafeHandle _handle;
    private bool _added;

    public IntPtr Ptr { get; }

    public SafeHandleLease(SafeHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        _handle = handle;
        _added = false;
        if (handle.IsInvalid || handle.IsClosed)
        {
            throw new QryptonException(QryptonStatus.InvalidState, "qrypton: handle closed");
        }
        try
        {
            handle.DangerousAddRef(ref _added);
        }
        catch (ObjectDisposedException)
        {
            throw new QryptonException(QryptonStatus.InvalidState, "qrypton: handle closed");
        }
        Ptr = handle.DangerousGetHandle();
        if (Ptr == IntPtr.Zero)
        {
            Dispose();
            throw new QryptonException(QryptonStatus.InvalidState, "qrypton: handle closed");
        }
    }

    public void Dispose()
    {
        if (_added)
        {
            _added = false;
            _handle.DangerousRelease();
        }
    }
}

internal static partial class Native
{
    private const string LibName = "qrypton_ffi";

    static Native()
    {
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, ResolveLibrary);
    }

    private static IntPtr ResolveLibrary(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName != LibName) return IntPtr.Zero;

        string? env = Environment.GetEnvironmentVariable("QRYPTON_LIB_PATH");
        if (!string.IsNullOrEmpty(env) && NativeLibrary.TryLoad(env, out var handle))
            return handle;

        string fileName = OperatingSystem.IsMacOS()
            ? "libqrypton_ffi.dylib"
            : OperatingSystem.IsWindows() ? "qrypton_ffi.dll" : "libqrypton_ffi.so";

        string? dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8 && dir is not null; i++)
        {
            string candidate = Path.Combine(dir, "target", "release", fileName);
            if (File.Exists(candidate) && NativeLibrary.TryLoad(candidate, out handle))
                return handle;
            dir = Directory.GetParent(dir)?.FullName;
        }
        return NativeLibrary.TryLoad(libraryName, assembly, searchPath, out handle) ? handle : IntPtr.Zero;
    }

    [DllImport(LibName)] internal static extern IntPtr qrypton_version();
    [DllImport(LibName)] internal static extern IntPtr qrypton_status_message(int status);
    [DllImport(LibName)] internal static extern int qrypton_harden_process();
    [DllImport(LibName)] internal static extern void qrypton_secure_zero(byte[] ptr, nuint len);
    [DllImport(LibName)] internal static extern void qrypton_buffer_free(ref QryptonBuffer buf);

    [DllImport(LibName)] internal static extern int qrypton_rng_new(out IntPtr outRng);
    [DllImport(LibName)] internal static extern int qrypton_rng_fill(IntPtr rng, byte[] outBuf, nuint len);
    [DllImport(LibName)] internal static extern void qrypton_rng_free(IntPtr rng);

    [DllImport(LibName)] internal static extern int qrypton_kem_keypair_generate(IntPtr rng, out IntPtr outSk, byte[] outPk);
    [DllImport(LibName)] internal static extern int qrypton_kem_secret_from_seed(byte[] seed, out IntPtr outSk, byte[] outPk);
    [DllImport(LibName)] internal static extern int qrypton_kem_secret_export_seed(IntPtr sk, byte[] outSeed);
    [DllImport(LibName)] internal static extern int qrypton_kem_public_key_fingerprint(byte[] pk, byte[] outFp);
    [DllImport(LibName)] internal static extern int qrypton_kem_encapsulate(byte[] pk, IntPtr rng, byte[] outCt, byte[] outSs);
    [DllImport(LibName)] internal static extern int qrypton_kem_decapsulate(IntPtr sk, byte[] ct, byte[] outSs);
    [DllImport(LibName)] internal static extern void qrypton_kem_secret_free(IntPtr sk);

    [DllImport(LibName)] internal static extern int qrypton_sig_keypair_generate(IntPtr rng, out IntPtr outSk, byte[] outVk);
    [DllImport(LibName)] internal static extern int qrypton_sig_secret_from_seed(byte[] seed, out IntPtr outSk, byte[] outVk);
    [DllImport(LibName)] internal static extern int qrypton_sig_secret_export_seed(IntPtr sk, byte[] outSeed);
    [DllImport(LibName)] internal static extern int qrypton_sig_verifying_key_fingerprint(byte[] vk, byte[] outFp);
    [DllImport(LibName)] internal static extern int qrypton_sig_sign(IntPtr sk, byte[]? msg, nuint msgLen, byte[]? ctx, nuint ctxLen, IntPtr rng, byte[] outSig);
    [DllImport(LibName)] internal static extern int qrypton_sig_verify(byte[] vk, byte[]? msg, nuint msgLen, byte[]? ctx, nuint ctxLen, byte[] sig);
    [DllImport(LibName)] internal static extern void qrypton_sig_secret_free(IntPtr sk);

    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256f_keypair_generate(IntPtr rng, out IntPtr outSk, byte[] outVk);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256f_secret_from_bytes(byte[] raw, out IntPtr outSk, byte[] outVk);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256f_secret_export_bytes(IntPtr sk, byte[] outRaw);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256f_verifying_key_fingerprint(byte[] vk, byte[] outFp);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256f_sign(IntPtr sk, byte[]? msg, nuint msgLen, byte[]? ctx, nuint ctxLen, IntPtr rng, out QryptonBuffer outSig);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256f_verify(byte[] vk, byte[]? msg, nuint msgLen, byte[]? ctx, nuint ctxLen, byte[]? sig, nuint sigLen);
    [DllImport(LibName)] internal static extern void qrypton_slh_dsa_256f_secret_free(IntPtr sk);

    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256s_keypair_generate(IntPtr rng, out IntPtr outSk, byte[] outVk);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256s_secret_from_bytes(byte[] raw, out IntPtr outSk, byte[] outVk);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256s_secret_export_bytes(IntPtr sk, byte[] outRaw);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256s_verifying_key_fingerprint(byte[] vk, byte[] outFp);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256s_sign(IntPtr sk, byte[]? msg, nuint msgLen, byte[]? ctx, nuint ctxLen, IntPtr rng, out QryptonBuffer outSig);
    [DllImport(LibName)] internal static extern int qrypton_slh_dsa_256s_verify(byte[] vk, byte[]? msg, nuint msgLen, byte[]? ctx, nuint ctxLen, byte[]? sig, nuint sigLen);
    [DllImport(LibName)] internal static extern void qrypton_slh_dsa_256s_secret_free(IntPtr sk);

    [DllImport(LibName)] internal static extern int qrypton_hkdf_sha3_512(byte[]? salt, nuint saltLen, byte[]? ikm, nuint ikmLen, byte[]? info, nuint infoLen, byte[]? outKey, nuint outKeyLen);

    [DllImport(LibName)] internal static extern int qrypton_aead_key_generate(IntPtr rng, out IntPtr outKey);
    [DllImport(LibName)] internal static extern int qrypton_aead_key_from_bytes(byte[] keyBytes, out IntPtr outKey);
    [DllImport(LibName)] internal static extern int qrypton_aead_encrypt(IntPtr key, IntPtr rng, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, out QryptonBuffer outCt);
    [DllImport(LibName)] internal static extern int qrypton_aead_decrypt(IntPtr key, byte[]? ct, nuint ctLen, byte[]? aad, nuint aadLen, out QryptonBuffer outPt);
    [DllImport(LibName)] internal static extern int qrypton_aead_encrypt_file(IntPtr key, [MarshalAs(UnmanagedType.LPUTF8Str)] string inPath, [MarshalAs(UnmanagedType.LPUTF8Str)] string outPath, byte[]? aad, nuint aadLen, uint chunkSize, IntPtr rng, out ulong outBytes);
    [DllImport(LibName)] internal static extern int qrypton_aead_decrypt_file(IntPtr key, [MarshalAs(UnmanagedType.LPUTF8Str)] string inPath, [MarshalAs(UnmanagedType.LPUTF8Str)] string outPath, byte[]? aad, nuint aadLen, out ulong outBytes);
    [DllImport(LibName)] internal static extern void qrypton_aead_key_free(IntPtr key);

    [DllImport(LibName)] internal static extern int qrypton_seal(byte[] pk, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, IntPtr rng, out QryptonBuffer outEnv);
    [DllImport(LibName)] internal static extern int qrypton_open(IntPtr sk, byte[]? env, nuint envLen, byte[]? aad, nuint aadLen, out QryptonBuffer outPt);
    [DllImport(LibName)] internal static extern int qrypton_seal_authenticated(IntPtr senderSk, byte[] pk, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, IntPtr rng, out QryptonBuffer outEnv);
    [DllImport(LibName)] internal static extern int qrypton_open_authenticated(byte[] senderVk, IntPtr recipientSk, byte[]? env, nuint envLen, byte[]? aad, nuint aadLen, out QryptonBuffer outPt);
    [DllImport(LibName)] internal static extern int qrypton_seal_stream(byte[] pk, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, uint chunkSize, IntPtr rng, out QryptonBuffer outStream);
    [DllImport(LibName)] internal static extern int qrypton_open_stream(IntPtr recipientSk, byte[]? stream, nuint streamLen, byte[]? aad, nuint aadLen, out QryptonBuffer outPt);
    [DllImport(LibName)] internal static extern int qrypton_seal_stream_authenticated(IntPtr senderSk, byte[] pk, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, uint chunkSize, IntPtr rng, out QryptonBuffer outStream);
    [DllImport(LibName)] internal static extern int qrypton_open_stream_authenticated(byte[] senderVk, IntPtr recipientSk, byte[]? stream, nuint streamLen, byte[]? aad, nuint aadLen, out QryptonBuffer outPt);
    [DllImport(LibName)] internal static extern int qrypton_seal_file(byte[] pk, [MarshalAs(UnmanagedType.LPUTF8Str)] string inPath, [MarshalAs(UnmanagedType.LPUTF8Str)] string outPath, byte[]? aad, nuint aadLen, uint chunkSize, IntPtr rng, out ulong outBytes);
    [DllImport(LibName)] internal static extern int qrypton_open_file(IntPtr recipientSk, [MarshalAs(UnmanagedType.LPUTF8Str)] string inPath, [MarshalAs(UnmanagedType.LPUTF8Str)] string outPath, byte[]? aad, nuint aadLen, out ulong outBytes);
    [DllImport(LibName)] internal static extern int qrypton_seal_file_authenticated(IntPtr senderSk, byte[] pk, [MarshalAs(UnmanagedType.LPUTF8Str)] string inPath, [MarshalAs(UnmanagedType.LPUTF8Str)] string outPath, byte[]? aad, nuint aadLen, uint chunkSize, IntPtr rng, out ulong outBytes);
    [DllImport(LibName)] internal static extern int qrypton_open_file_authenticated(byte[] senderVk, IntPtr recipientSk, [MarshalAs(UnmanagedType.LPUTF8Str)] string inPath, [MarshalAs(UnmanagedType.LPUTF8Str)] string outPath, byte[]? aad, nuint aadLen, out ulong outBytes);

    [DllImport(LibName)] internal static extern int qrypton_session_initiate(byte[] pk, byte[]? ctx, nuint ctxLen, IntPtr rng, out IntPtr outPending, byte[] outInit);
    [DllImport(LibName)] internal static extern int qrypton_session_respond(IntPtr sk, byte[] init, byte[]? ctx, nuint ctxLen, IntPtr rng, out IntPtr outSess, byte[] outResp);
    [DllImport(LibName)] internal static extern int qrypton_session_pending_finish(ref IntPtr pendingPtr, byte[] resp, out IntPtr outSess);
    [DllImport(LibName)] internal static extern void qrypton_session_pending_free(IntPtr pending);
    [DllImport(LibName)] internal static extern int qrypton_session_initiate_authenticated(IntPtr initiatorSigSk, byte[] responderVk, byte[] responderPk, byte[]? ctx, nuint ctxLen, IntPtr rng, out IntPtr outPending, byte[] outInit);
    [DllImport(LibName)] internal static extern int qrypton_session_respond_authenticated(IntPtr responderSigSk, IntPtr responderSk, byte[] initiatorVk, byte[] init, byte[]? ctx, nuint ctxLen, IntPtr rng, out IntPtr outSess, byte[] outResp);
    [DllImport(LibName)] internal static extern int qrypton_session_pending_auth_finish(ref IntPtr pendingPtr, byte[] resp, out IntPtr outSess);
    [DllImport(LibName)] internal static extern void qrypton_session_pending_auth_free(IntPtr pending);
    [DllImport(LibName)] internal static extern int qrypton_session_id(IntPtr sess, byte[] outSid);
    [DllImport(LibName)] internal static extern int qrypton_session_epoch(IntPtr sess, out ulong outEpoch);
    [DllImport(LibName)] internal static extern int qrypton_session_encrypt(IntPtr sess, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, out QryptonBuffer outWire);
    [DllImport(LibName)] internal static extern int qrypton_session_ratchet_send(IntPtr sess, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, IntPtr rng, out QryptonBuffer outWire);
    [DllImport(LibName)] internal static extern int qrypton_session_decrypt(IntPtr sess, byte[]? wire, nuint wireLen, byte[]? aad, nuint aadLen, out QryptonBuffer outPt);
    [DllImport(LibName)] internal static extern void qrypton_session_free(IntPtr sess);

    internal static void Check(int code)
    {
        if (code != 0)
        {
            string msg = Marshal.PtrToStringUTF8(qrypton_status_message(code)) ?? "qrypton: error";
            throw new QryptonException((QryptonStatus)code, msg);
        }
    }

    internal static byte[] TakeBuffer(ref QryptonBuffer buf)
    {
        try
        {
            if (buf.Len == 0 || buf.Data == IntPtr.Zero) return Array.Empty<byte>();
            byte[] res = new byte[(int)buf.Len];
            Marshal.Copy(buf.Data, res, 0, res.Length);
            return res;
        }
        finally
        {
            qrypton_buffer_free(ref buf);
        }
    }
}

public static class QryptonCrypto
{
    public const int KemPublicKeyLen = 1600;
    public const int KemCiphertextLen = 1600;
    public const int KemSecretSeedLen = 96;
    public const int SharedSecretLen = 32;
    public const int VerifyingKeyLen = 2624;
    public const int SignatureLen = 4691;
    public const int SigSecretSeedLen = 64;
    public const int SlhDsa256fVkLen = 64;
    public const int SlhDsa256fSkLen = 128;
    public const int SlhDsa256fSigLen = 49856;
    public const int SlhDsa256sVkLen = 64;
    public const int SlhDsa256sSkLen = 128;
    public const int SlhDsa256sSigLen = 29792;
    public const int AeadKeyLen = 32;
    public const int FingerprintLen = 32;
    public const int SessionIdLen = 32;
    public const uint DefaultChunkSize = 65536;
    public const int HkdfMaxOutputLen = 16320;
    public const int HandshakeInitLen = 3200;
    public const int HandshakeResponseLen = 3200;
    public const int AuthHandshakeInitLen = 7891;
    public const int AuthHandshakeResponseLen = 7891;

    public static string Version => Marshal.PtrToStringUTF8(Native.qrypton_version()) ?? "";

    public static void HardenProcess() => Native.Check(Native.qrypton_harden_process());

    public static void SecureZero(byte[] buffer)
    {
        if (buffer.Length > 0) Native.qrypton_secure_zero(buffer, (nuint)buffer.Length);
    }

    public static byte[] KemPublicKeyFingerprint(byte[] pk)
    {
        if (pk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] fp = new byte[FingerprintLen];
        Native.Check(Native.qrypton_kem_public_key_fingerprint(pk, fp));
        return fp;
    }

    public static (byte[] Ciphertext, byte[] SharedSecret) KemEncapsulate(byte[] recipientPk, Rng rng)
    {
        if (recipientPk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var rngLease = new SafeHandleLease(rng);
        byte[] ct = new byte[KemCiphertextLen];
        byte[] ss = new byte[SharedSecretLen];
        Native.Check(Native.qrypton_kem_encapsulate(recipientPk, rngLease.Ptr, ct, ss));
        return (ct, ss);
    }

    public static byte[] SigVerifyingKeyFingerprint(byte[] vk)
    {
        if (vk.Length != VerifyingKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] fp = new byte[FingerprintLen];
        Native.Check(Native.qrypton_sig_verifying_key_fingerprint(vk, fp));
        return fp;
    }

    public static void VerifySignature(byte[] vk, byte[] msg, byte[] ctx, byte[] sig)
    {
        if (vk.Length != VerifyingKeyLen || sig.Length != SignatureLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        Native.Check(Native.qrypton_sig_verify(vk, msg, (nuint)msg.Length, ctx, (nuint)ctx.Length, sig));
    }

    public static byte[] SlhDsa256fVerifyingKeyFingerprint(byte[] vk)
    {
        if (vk.Length != SlhDsa256fVkLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] fp = new byte[FingerprintLen];
        Native.Check(Native.qrypton_slh_dsa_256f_verifying_key_fingerprint(vk, fp));
        return fp;
    }

    public static void SlhDsa256fVerify(byte[] vk, byte[] msg, byte[] ctx, byte[] sig)
    {
        if (vk.Length != SlhDsa256fVkLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        Native.Check(Native.qrypton_slh_dsa_256f_verify(vk, msg, (nuint)msg.Length, ctx, (nuint)ctx.Length, sig, (nuint)sig.Length));
    }

    public static byte[] SlhDsa256sVerifyingKeyFingerprint(byte[] vk)
    {
        if (vk.Length != SlhDsa256sVkLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] fp = new byte[FingerprintLen];
        Native.Check(Native.qrypton_slh_dsa_256s_verifying_key_fingerprint(vk, fp));
        return fp;
    }

    public static void SlhDsa256sVerify(byte[] vk, byte[] msg, byte[] ctx, byte[] sig)
    {
        if (vk.Length != SlhDsa256sVkLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        Native.Check(Native.qrypton_slh_dsa_256s_verify(vk, msg, (nuint)msg.Length, ctx, (nuint)ctx.Length, sig, (nuint)sig.Length));
    }

    public static byte[] HkdfSha3512(byte[] salt, byte[] ikm, byte[] info, int outLen)
    {
        if (outLen < 0)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] outKey = new byte[outLen];
        Native.Check(Native.qrypton_hkdf_sha3_512(salt, (nuint)salt.Length, ikm, (nuint)ikm.Length, info, (nuint)info.Length, outKey, (nuint)outLen));
        return outKey;
    }

    public static byte[] Seal(byte[] recipientPk, byte[] plaintext, byte[] aad, Rng rng)
    {
        if (recipientPk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_seal(
            recipientPk, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, rngLease.Ptr, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] Open(KemSecretKey recipientSk, byte[] envelope, byte[] aad)
    {
        using var skLease = new SafeHandleLease(recipientSk);
        Native.Check(Native.qrypton_open(
            skLease.Ptr, envelope, (nuint)envelope.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] SealAuthenticated(SigningKey senderSk, byte[] recipientPk, byte[] plaintext, byte[] aad, Rng rng)
    {
        if (recipientPk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var skLease = new SafeHandleLease(senderSk);
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_seal_authenticated(
            skLease.Ptr, recipientPk, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, rngLease.Ptr, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] OpenAuthenticated(byte[] senderVk, KemSecretKey recipientSk, byte[] envelope, byte[] aad)
    {
        if (senderVk.Length != VerifyingKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var skLease = new SafeHandleLease(recipientSk);
        Native.Check(Native.qrypton_open_authenticated(
            senderVk, skLease.Ptr, envelope, (nuint)envelope.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] SealStream(byte[] recipientPk, byte[] plaintext, byte[] aad, uint chunkSize, Rng rng)
    {
        if (recipientPk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_seal_stream(
            recipientPk, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, chunkSize, rngLease.Ptr, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] OpenStream(KemSecretKey recipientSk, byte[] stream, byte[] aad)
    {
        using var skLease = new SafeHandleLease(recipientSk);
        Native.Check(Native.qrypton_open_stream(
            skLease.Ptr, stream, (nuint)stream.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] SealStreamAuthenticated(SigningKey senderSk, byte[] recipientPk, byte[] plaintext, byte[] aad, uint chunkSize, Rng rng)
    {
        if (recipientPk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var skLease = new SafeHandleLease(senderSk);
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_seal_stream_authenticated(
            skLease.Ptr, recipientPk, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, chunkSize, rngLease.Ptr, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] OpenStreamAuthenticated(byte[] senderVk, KemSecretKey recipientSk, byte[] stream, byte[] aad)
    {
        if (senderVk.Length != VerifyingKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var skLease = new SafeHandleLease(recipientSk);
        Native.Check(Native.qrypton_open_stream_authenticated(
            senderVk, skLease.Ptr, stream, (nuint)stream.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static ulong SealFile(byte[] recipientPk, string inputPath, string outputPath, byte[] aad, uint chunkSize, Rng rng)
    {
        if (recipientPk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_seal_file(
            recipientPk, inputPath, outputPath, aad, (nuint)aad.Length, chunkSize, rngLease.Ptr, out ulong processed));
        return processed;
    }

    public static ulong OpenFile(KemSecretKey recipientSk, string inputPath, string outputPath, byte[] aad)
    {
        using var skLease = new SafeHandleLease(recipientSk);
        Native.Check(Native.qrypton_open_file(
            skLease.Ptr, inputPath, outputPath, aad, (nuint)aad.Length, out ulong processed));
        return processed;
    }

    public static ulong SealFileAuthenticated(SigningKey senderSk, byte[] recipientPk, string inputPath, string outputPath, byte[] aad, uint chunkSize, Rng rng)
    {
        if (recipientPk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var skLease = new SafeHandleLease(senderSk);
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_seal_file_authenticated(
            skLease.Ptr, recipientPk, inputPath, outputPath, aad, (nuint)aad.Length, chunkSize, rngLease.Ptr, out ulong processed));
        return processed;
    }

    public static ulong OpenFileAuthenticated(byte[] senderVk, KemSecretKey recipientSk, string inputPath, string outputPath, byte[] aad)
    {
        if (senderVk.Length != VerifyingKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var skLease = new SafeHandleLease(recipientSk);
        Native.Check(Native.qrypton_open_file_authenticated(
            senderVk, skLease.Ptr, inputPath, outputPath, aad, (nuint)aad.Length, out ulong processed));
        return processed;
    }
}

public sealed class Rng : SafeHandleZeroOrMinusOneIsInvalid
{
    public Rng() : base(true)
    {
        Native.Check(Native.qrypton_rng_new(out IntPtr h));
        SetHandle(h);
    }

    public byte[] RandomBytes(int length)
    {
        if (length < 0)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] outBuf = new byte[length];
        if (length == 0) return outBuf;
        using var lease = new SafeHandleLease(this);
        Native.Check(Native.qrypton_rng_fill(lease.Ptr, outBuf, (nuint)length));
        return outBuf;
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_rng_free(handle);
        return true;
    }

    public override string ToString() => "QryptonRng([REDACTED])";
}

public sealed class KemSecretKey : SafeHandleZeroOrMinusOneIsInvalid
{
    private readonly byte[] _publicKey;
    public byte[] PublicKey => (byte[])_publicKey.Clone();

    private KemSecretKey(IntPtr h, byte[] pk) : base(true)
    {
        SetHandle(h);
        _publicKey = pk;
    }

    public static KemSecretKey Generate(Rng rng)
    {
        using var rngLease = new SafeHandleLease(rng);
        byte[] pk = new byte[QryptonCrypto.KemPublicKeyLen];
        Native.Check(Native.qrypton_kem_keypair_generate(rngLease.Ptr, out IntPtr h, pk));
        return new KemSecretKey(h, pk);
    }

    public static KemSecretKey FromSeed(byte[] seed)
    {
        if (seed.Length != QryptonCrypto.KemSecretSeedLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] pk = new byte[QryptonCrypto.KemPublicKeyLen];
        Native.Check(Native.qrypton_kem_secret_from_seed(seed, out IntPtr h, pk));
        return new KemSecretKey(h, pk);
    }

    public byte[] ExportSeed()
    {
        using var lease = new SafeHandleLease(this);
        byte[] seed = new byte[QryptonCrypto.KemSecretSeedLen];
        Native.Check(Native.qrypton_kem_secret_export_seed(lease.Ptr, seed));
        return seed;
    }

    public byte[] Decapsulate(byte[] ciphertext)
    {
        if (ciphertext.Length != QryptonCrypto.KemCiphertextLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var lease = new SafeHandleLease(this);
        byte[] ss = new byte[QryptonCrypto.SharedSecretLen];
        Native.Check(Native.qrypton_kem_decapsulate(lease.Ptr, ciphertext, ss));
        return ss;
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_kem_secret_free(handle);
        return true;
    }

    public override string ToString() => "QryptonKemSecretKey([REDACTED])";
}

public sealed class SigningKey : SafeHandleZeroOrMinusOneIsInvalid
{
    private readonly byte[] _verifyingKey;
    public byte[] VerifyingKey => (byte[])_verifyingKey.Clone();

    private SigningKey(IntPtr h, byte[] vk) : base(true)
    {
        SetHandle(h);
        _verifyingKey = vk;
    }

    public static SigningKey Generate(Rng rng)
    {
        using var rngLease = new SafeHandleLease(rng);
        byte[] vk = new byte[QryptonCrypto.VerifyingKeyLen];
        Native.Check(Native.qrypton_sig_keypair_generate(rngLease.Ptr, out IntPtr h, vk));
        return new SigningKey(h, vk);
    }

    public static SigningKey FromSeed(byte[] seed)
    {
        if (seed.Length != QryptonCrypto.SigSecretSeedLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] vk = new byte[QryptonCrypto.VerifyingKeyLen];
        Native.Check(Native.qrypton_sig_secret_from_seed(seed, out IntPtr h, vk));
        return new SigningKey(h, vk);
    }

    public byte[] ExportSeed()
    {
        using var lease = new SafeHandleLease(this);
        byte[] seed = new byte[QryptonCrypto.SigSecretSeedLen];
        Native.Check(Native.qrypton_sig_secret_export_seed(lease.Ptr, seed));
        return seed;
    }

    public byte[] Sign(byte[] msg, byte[] ctx, Rng rng)
    {
        using var skLease = new SafeHandleLease(this);
        using var rngLease = new SafeHandleLease(rng);
        byte[] sig = new byte[QryptonCrypto.SignatureLen];
        Native.Check(Native.qrypton_sig_sign(skLease.Ptr, msg, (nuint)msg.Length, ctx, (nuint)ctx.Length, rngLease.Ptr, sig));
        return sig;
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_sig_secret_free(handle);
        return true;
    }

    public override string ToString() => "QryptonSigningKey([REDACTED])";
}

public sealed class SlhDsa256fKey : SafeHandleZeroOrMinusOneIsInvalid
{
    private readonly byte[] _verifyingKey;
    public byte[] VerifyingKey => (byte[])_verifyingKey.Clone();

    private SlhDsa256fKey(IntPtr h, byte[] vk) : base(true)
    {
        SetHandle(h);
        _verifyingKey = vk;
    }

    public static SlhDsa256fKey Generate(Rng rng)
    {
        using var rngLease = new SafeHandleLease(rng);
        byte[] vk = new byte[QryptonCrypto.SlhDsa256fVkLen];
        Native.Check(Native.qrypton_slh_dsa_256f_keypair_generate(rngLease.Ptr, out IntPtr h, vk));
        return new SlhDsa256fKey(h, vk);
    }

    public static SlhDsa256fKey FromBytes(byte[] raw)
    {
        if (raw.Length != QryptonCrypto.SlhDsa256fSkLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] vk = new byte[QryptonCrypto.SlhDsa256fVkLen];
        Native.Check(Native.qrypton_slh_dsa_256f_secret_from_bytes(raw, out IntPtr h, vk));
        return new SlhDsa256fKey(h, vk);
    }

    public byte[] ExportBytes()
    {
        using var lease = new SafeHandleLease(this);
        byte[] raw = new byte[QryptonCrypto.SlhDsa256fSkLen];
        Native.Check(Native.qrypton_slh_dsa_256f_secret_export_bytes(lease.Ptr, raw));
        return raw;
    }

    public byte[] Sign(byte[] msg, byte[] ctx, Rng rng)
    {
        using var skLease = new SafeHandleLease(this);
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_slh_dsa_256f_sign(skLease.Ptr, msg, (nuint)msg.Length, ctx, (nuint)ctx.Length, rngLease.Ptr, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_slh_dsa_256f_secret_free(handle);
        return true;
    }

    public override string ToString() => "QryptonSlhDsa256fKey([REDACTED])";
}

public sealed class SlhDsa256sKey : SafeHandleZeroOrMinusOneIsInvalid
{
    private readonly byte[] _verifyingKey;
    public byte[] VerifyingKey => (byte[])_verifyingKey.Clone();

    private SlhDsa256sKey(IntPtr h, byte[] vk) : base(true)
    {
        SetHandle(h);
        _verifyingKey = vk;
    }

    public static SlhDsa256sKey Generate(Rng rng)
    {
        using var rngLease = new SafeHandleLease(rng);
        byte[] vk = new byte[QryptonCrypto.SlhDsa256sVkLen];
        Native.Check(Native.qrypton_slh_dsa_256s_keypair_generate(rngLease.Ptr, out IntPtr h, vk));
        return new SlhDsa256sKey(h, vk);
    }

    public static SlhDsa256sKey FromBytes(byte[] raw)
    {
        if (raw.Length != QryptonCrypto.SlhDsa256sSkLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] vk = new byte[QryptonCrypto.SlhDsa256sVkLen];
        Native.Check(Native.qrypton_slh_dsa_256s_secret_from_bytes(raw, out IntPtr h, vk));
        return new SlhDsa256sKey(h, vk);
    }

    public byte[] ExportBytes()
    {
        using var lease = new SafeHandleLease(this);
        byte[] raw = new byte[QryptonCrypto.SlhDsa256sSkLen];
        Native.Check(Native.qrypton_slh_dsa_256s_secret_export_bytes(lease.Ptr, raw));
        return raw;
    }

    public byte[] Sign(byte[] msg, byte[] ctx, Rng rng)
    {
        using var skLease = new SafeHandleLease(this);
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_slh_dsa_256s_sign(skLease.Ptr, msg, (nuint)msg.Length, ctx, (nuint)ctx.Length, rngLease.Ptr, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_slh_dsa_256s_secret_free(handle);
        return true;
    }

    public override string ToString() => "QryptonSlhDsa256sKey([REDACTED])";
}

public sealed class AeadKey : SafeHandleZeroOrMinusOneIsInvalid
{
    private AeadKey(IntPtr h) : base(true) => SetHandle(h);

    public static AeadKey Generate(Rng rng)
    {
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_aead_key_generate(rngLease.Ptr, out IntPtr h));
        return new AeadKey(h);
    }

    public static AeadKey FromBytes(byte[] keyBytes)
    {
        if (keyBytes.Length != QryptonCrypto.AeadKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        Native.Check(Native.qrypton_aead_key_from_bytes(keyBytes, out IntPtr h));
        return new AeadKey(h);
    }

    public byte[] Encrypt(byte[] plaintext, byte[] aad, Rng rng)
    {
        using var keyLease = new SafeHandleLease(this);
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_aead_encrypt(keyLease.Ptr, rngLease.Ptr, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public byte[] Decrypt(byte[] ciphertext, byte[] aad)
    {
        using var keyLease = new SafeHandleLease(this);
        Native.Check(Native.qrypton_aead_decrypt(keyLease.Ptr, ciphertext, (nuint)ciphertext.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public ulong EncryptFile(string inputPath, string outputPath, byte[] aad, uint chunkSize, Rng rng)
    {
        using var keyLease = new SafeHandleLease(this);
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_aead_encrypt_file(keyLease.Ptr, inputPath, outputPath, aad, (nuint)aad.Length, chunkSize, rngLease.Ptr, out ulong processed));
        return processed;
    }

    public ulong DecryptFile(string inputPath, string outputPath, byte[] aad)
    {
        using var keyLease = new SafeHandleLease(this);
        Native.Check(Native.qrypton_aead_decrypt_file(keyLease.Ptr, inputPath, outputPath, aad, (nuint)aad.Length, out ulong processed));
        return processed;
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_aead_key_free(handle);
        return true;
    }

    public override string ToString() => "QryptonAeadKey([REDACTED])";
}

public sealed class PendingSession : SafeHandleZeroOrMinusOneIsInvalid
{
    internal PendingSession(IntPtr h) : base(true) => SetHandle(h);

    public Session Finish(byte[] response)
    {
        if (response.Length != QryptonCrypto.HandshakeResponseLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        IntPtr raw;
        using (var lease = new SafeHandleLease(this))
        {
            raw = lease.Ptr;
        }
        SetHandleAsInvalid();
        Native.Check(Native.qrypton_session_pending_finish(ref raw, response, out IntPtr sess));
        return new Session(sess);
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_session_pending_free(handle);
        return true;
    }
}

public sealed class PendingAuthenticatedSession : SafeHandleZeroOrMinusOneIsInvalid
{
    internal PendingAuthenticatedSession(IntPtr h) : base(true) => SetHandle(h);

    public Session Finish(byte[] response)
    {
        if (response.Length != QryptonCrypto.AuthHandshakeResponseLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        IntPtr raw;
        using (var lease = new SafeHandleLease(this))
        {
            raw = lease.Ptr;
        }
        SetHandleAsInvalid();
        Native.Check(Native.qrypton_session_pending_auth_finish(ref raw, response, out IntPtr sess));
        return new Session(sess);
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_session_pending_auth_free(handle);
        return true;
    }
}

public sealed class Session : SafeHandleZeroOrMinusOneIsInvalid
{
    internal Session(IntPtr h) : base(true) => SetHandle(h);

    public static (PendingSession Pending, byte[] Init) Initiate(byte[] responderPk, byte[] context, Rng rng)
    {
        if (responderPk.Length != QryptonCrypto.KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var rngLease = new SafeHandleLease(rng);
        byte[] init = new byte[QryptonCrypto.HandshakeInitLen];
        Native.Check(Native.qrypton_session_initiate(responderPk, context, (nuint)context.Length, rngLease.Ptr, out IntPtr p, init));
        return (new PendingSession(p), init);
    }

    public static (Session Session, byte[] Response) Respond(KemSecretKey responderSk, byte[] init, byte[] context, Rng rng)
    {
        if (init.Length != QryptonCrypto.HandshakeInitLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var skLease = new SafeHandleLease(responderSk);
        using var rngLease = new SafeHandleLease(rng);
        byte[] resp = new byte[QryptonCrypto.HandshakeResponseLen];
        Native.Check(Native.qrypton_session_respond(skLease.Ptr, init, context, (nuint)context.Length, rngLease.Ptr, out IntPtr s, resp));
        return (new Session(s), resp);
    }

    public static (PendingAuthenticatedSession Pending, byte[] Init) InitiateAuthenticated(
        SigningKey initiatorSigSk, byte[] responderVk, byte[] responderPk, byte[] context, Rng rng)
    {
        if (responderVk.Length != QryptonCrypto.VerifyingKeyLen || responderPk.Length != QryptonCrypto.KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var sigLease = new SafeHandleLease(initiatorSigSk);
        using var rngLease = new SafeHandleLease(rng);
        byte[] init = new byte[QryptonCrypto.AuthHandshakeInitLen];
        Native.Check(Native.qrypton_session_initiate_authenticated(
            sigLease.Ptr, responderVk, responderPk, context, (nuint)context.Length, rngLease.Ptr, out IntPtr p, init));
        return (new PendingAuthenticatedSession(p), init);
    }

    public static (Session Session, byte[] Response) RespondAuthenticated(
        SigningKey responderSigSk, KemSecretKey responderSk, byte[] initiatorVk, byte[] init, byte[] context, Rng rng)
    {
        if (initiatorVk.Length != QryptonCrypto.VerifyingKeyLen || init.Length != QryptonCrypto.AuthHandshakeInitLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        using var sigLease = new SafeHandleLease(responderSigSk);
        using var skLease = new SafeHandleLease(responderSk);
        using var rngLease = new SafeHandleLease(rng);
        byte[] resp = new byte[QryptonCrypto.AuthHandshakeResponseLen];
        Native.Check(Native.qrypton_session_respond_authenticated(
            sigLease.Ptr, skLease.Ptr, initiatorVk, init, context, (nuint)context.Length, rngLease.Ptr, out IntPtr s, resp));
        return (new Session(s), resp);
    }

    public byte[] SessionId
    {
        get
        {
            using var lease = new SafeHandleLease(this);
            byte[] sid = new byte[QryptonCrypto.SessionIdLen];
            Native.Check(Native.qrypton_session_id(lease.Ptr, sid));
            return sid;
        }
    }

    public ulong Epoch
    {
        get
        {
            using var lease = new SafeHandleLease(this);
            Native.Check(Native.qrypton_session_epoch(lease.Ptr, out ulong ep));
            return ep;
        }
    }

    public byte[] Encrypt(byte[] plaintext, byte[] aad)
    {
        using var lease = new SafeHandleLease(this);
        Native.Check(Native.qrypton_session_encrypt(lease.Ptr, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public byte[] RatchetSend(byte[] plaintext, byte[] aad, Rng rng)
    {
        using var sessLease = new SafeHandleLease(this);
        using var rngLease = new SafeHandleLease(rng);
        Native.Check(Native.qrypton_session_ratchet_send(sessLease.Ptr, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, rngLease.Ptr, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public byte[] Decrypt(byte[] wire, byte[] aad)
    {
        using var lease = new SafeHandleLease(this);
        Native.Check(Native.qrypton_session_decrypt(lease.Ptr, wire, (nuint)wire.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_session_free(handle);
        return true;
    }

    public override string ToString() => "QryptonSession([REDACTED])";
}
