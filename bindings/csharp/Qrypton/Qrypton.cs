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
    [DllImport(LibName)] internal static extern void qrypton_rng_free(IntPtr rng);

    [DllImport(LibName)] internal static extern int qrypton_kem_keypair_generate(IntPtr rng, out IntPtr outSk, byte[] outPk);
    [DllImport(LibName)] internal static extern int qrypton_kem_secret_from_seed(byte[] seed, out IntPtr outSk, byte[] outPk);
    [DllImport(LibName)] internal static extern void qrypton_kem_secret_free(IntPtr sk);

    [DllImport(LibName)] internal static extern int qrypton_sig_keypair_generate(IntPtr rng, out IntPtr outSk, byte[] outVk);
    [DllImport(LibName)] internal static extern int qrypton_sig_sign(IntPtr sk, byte[]? msg, nuint msgLen, byte[]? ctx, nuint ctxLen, IntPtr rng, byte[] outSig);
    [DllImport(LibName)] internal static extern int qrypton_sig_verify(byte[] vk, byte[]? msg, nuint msgLen, byte[]? ctx, nuint ctxLen, byte[] sig);
    [DllImport(LibName)] internal static extern void qrypton_sig_secret_free(IntPtr sk);

    [DllImport(LibName)] internal static extern int qrypton_aead_key_generate(IntPtr rng, out IntPtr outKey);
    [DllImport(LibName)] internal static extern int qrypton_aead_encrypt(IntPtr key, IntPtr rng, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, out QryptonBuffer outCt);
    [DllImport(LibName)] internal static extern int qrypton_aead_decrypt(IntPtr key, byte[]? ct, nuint ctLen, byte[]? aad, nuint aadLen, out QryptonBuffer outPt);
    [DllImport(LibName)] internal static extern void qrypton_aead_key_free(IntPtr key);

    [DllImport(LibName)] internal static extern int qrypton_seal(byte[] pk, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, IntPtr rng, out QryptonBuffer outEnv);
    [DllImport(LibName)] internal static extern int qrypton_open(IntPtr sk, byte[]? env, nuint envLen, byte[]? aad, nuint aadLen, out QryptonBuffer outPt);
    [DllImport(LibName)] internal static extern int qrypton_seal_authenticated(IntPtr senderSk, byte[] pk, byte[]? pt, nuint ptLen, byte[]? aad, nuint aadLen, IntPtr rng, out QryptonBuffer outEnv);
    [DllImport(LibName)] internal static extern int qrypton_open_authenticated(byte[] senderVk, IntPtr recipientSk, byte[]? env, nuint envLen, byte[]? aad, nuint aadLen, out QryptonBuffer outPt);

    [DllImport(LibName)] internal static extern int qrypton_session_initiate(byte[] pk, byte[]? ctx, nuint ctxLen, IntPtr rng, out IntPtr outPending, byte[] outInit);
    [DllImport(LibName)] internal static extern int qrypton_session_respond(IntPtr sk, byte[] init, byte[]? ctx, nuint ctxLen, IntPtr rng, out IntPtr outSess, byte[] outResp);
    [DllImport(LibName)] internal static extern int qrypton_session_pending_finish(ref IntPtr pendingPtr, byte[] resp, out IntPtr outSess);
    [DllImport(LibName)] internal static extern void qrypton_session_pending_free(IntPtr pending);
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
    public const int KemSecretSeedLen = 96;
    public const int VerifyingKeyLen = 2624;
    public const int SignatureLen = 4691;
    public const int HandshakeInitLen = 3200;
    public const int HandshakeResponseLen = 3200;

    public static string Version => Marshal.PtrToStringUTF8(Native.qrypton_version()) ?? "";

    public static void HardenProcess() => Native.Check(Native.qrypton_harden_process());

    public static void SecureZero(byte[] buffer)
    {
        if (buffer.Length > 0) Native.qrypton_secure_zero(buffer, (nuint)buffer.Length);
    }

    public static void VerifySignature(byte[] vk, byte[] msg, byte[] ctx, byte[] sig)
    {
        if (vk.Length != VerifyingKeyLen || sig.Length != SignatureLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        Native.Check(Native.qrypton_sig_verify(vk, msg, (nuint)msg.Length, ctx, (nuint)ctx.Length, sig));
    }

    public static byte[] Seal(byte[] recipientPk, byte[] plaintext, byte[] aad, Rng rng)
    {
        if (recipientPk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        Native.Check(Native.qrypton_seal(
            recipientPk, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, rng.DangerousGetHandle(), out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] Open(KemSecretKey recipientSk, byte[] envelope, byte[] aad)
    {
        Native.Check(Native.qrypton_open(
            recipientSk.DangerousGetHandle(), envelope, (nuint)envelope.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] SealAuthenticated(SigningKey senderSk, byte[] recipientPk, byte[] plaintext, byte[] aad, Rng rng)
    {
        if (recipientPk.Length != KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        Native.Check(Native.qrypton_seal_authenticated(
            senderSk.DangerousGetHandle(), recipientPk, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, rng.DangerousGetHandle(), out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public static byte[] OpenAuthenticated(byte[] senderVk, KemSecretKey recipientSk, byte[] envelope, byte[] aad)
    {
        if (senderVk.Length != VerifyingKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        Native.Check(Native.qrypton_open_authenticated(
            senderVk, recipientSk.DangerousGetHandle(), envelope, (nuint)envelope.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }
}

public sealed class Rng : SafeHandleZeroOrMinusOneIsInvalid
{
    public Rng() : base(true)
    {
        Native.Check(Native.qrypton_rng_new(out IntPtr h));
        SetHandle(h);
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
    public byte[] PublicKey { get; }

    private KemSecretKey(IntPtr h, byte[] pk) : base(true)
    {
        SetHandle(h);
        PublicKey = pk;
    }

    public static KemSecretKey Generate(Rng rng)
    {
        byte[] pk = new byte[QryptonCrypto.KemPublicKeyLen];
        Native.Check(Native.qrypton_kem_keypair_generate(rng.DangerousGetHandle(), out IntPtr h, pk));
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

    protected override bool ReleaseHandle()
    {
        Native.qrypton_kem_secret_free(handle);
        return true;
    }

    public override string ToString() => "QryptonKemSecretKey([REDACTED])";
}

public sealed class SigningKey : SafeHandleZeroOrMinusOneIsInvalid
{
    public byte[] VerifyingKey { get; }

    private SigningKey(IntPtr h, byte[] vk) : base(true)
    {
        SetHandle(h);
        VerifyingKey = vk;
    }

    public static SigningKey Generate(Rng rng)
    {
        byte[] vk = new byte[QryptonCrypto.VerifyingKeyLen];
        Native.Check(Native.qrypton_sig_keypair_generate(rng.DangerousGetHandle(), out IntPtr h, vk));
        return new SigningKey(h, vk);
    }

    public byte[] Sign(byte[] msg, byte[] ctx, Rng rng)
    {
        byte[] sig = new byte[QryptonCrypto.SignatureLen];
        Native.Check(Native.qrypton_sig_sign(handle, msg, (nuint)msg.Length, ctx, (nuint)ctx.Length, rng.DangerousGetHandle(), sig));
        return sig;
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_sig_secret_free(handle);
        return true;
    }

    public override string ToString() => "QryptonSigningKey([REDACTED])";
}

public sealed class AeadKey : SafeHandleZeroOrMinusOneIsInvalid
{
    private AeadKey(IntPtr h) : base(true) => SetHandle(h);

    public static AeadKey Generate(Rng rng)
    {
        Native.Check(Native.qrypton_aead_key_generate(rng.DangerousGetHandle(), out IntPtr h));
        return new AeadKey(h);
    }

    public byte[] Encrypt(byte[] plaintext, byte[] aad, Rng rng)
    {
        Native.Check(Native.qrypton_aead_encrypt(handle, rng.DangerousGetHandle(), plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public byte[] Decrypt(byte[] ciphertext, byte[] aad)
    {
        Native.Check(Native.qrypton_aead_decrypt(handle, ciphertext, (nuint)ciphertext.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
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
        IntPtr raw = handle;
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

public sealed class Session : SafeHandleZeroOrMinusOneIsInvalid
{
    internal Session(IntPtr h) : base(true) => SetHandle(h);

    public static (PendingSession Pending, byte[] Init) Initiate(byte[] responderPk, byte[] context, Rng rng)
    {
        if (responderPk.Length != QryptonCrypto.KemPublicKeyLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] init = new byte[QryptonCrypto.HandshakeInitLen];
        Native.Check(Native.qrypton_session_initiate(responderPk, context, (nuint)context.Length, rng.DangerousGetHandle(), out IntPtr p, init));
        return (new PendingSession(p), init);
    }

    public static (Session Session, byte[] Response) Respond(KemSecretKey responderSk, byte[] init, byte[] context, Rng rng)
    {
        if (init.Length != QryptonCrypto.HandshakeInitLen)
            throw new QryptonException(QryptonStatus.InvalidLength, "qrypton: invalid length");
        byte[] resp = new byte[QryptonCrypto.HandshakeResponseLen];
        Native.Check(Native.qrypton_session_respond(responderSk.DangerousGetHandle(), init, context, (nuint)context.Length, rng.DangerousGetHandle(), out IntPtr s, resp));
        return (new Session(s), resp);
    }

    public ulong Epoch
    {
        get
        {
            Native.Check(Native.qrypton_session_epoch(handle, out ulong ep));
            return ep;
        }
    }

    public byte[] Encrypt(byte[] plaintext, byte[] aad)
    {
        Native.Check(Native.qrypton_session_encrypt(handle, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public byte[] RatchetSend(byte[] plaintext, byte[] aad, Rng rng)
    {
        Native.Check(Native.qrypton_session_ratchet_send(handle, plaintext, (nuint)plaintext.Length, aad, (nuint)aad.Length, rng.DangerousGetHandle(), out var buf));
        return Native.TakeBuffer(ref buf);
    }

    public byte[] Decrypt(byte[] wire, byte[] aad)
    {
        Native.Check(Native.qrypton_session_decrypt(handle, wire, (nuint)wire.Length, aad, (nuint)aad.Length, out var buf));
        return Native.TakeBuffer(ref buf);
    }

    protected override bool ReleaseHandle()
    {
        Native.qrypton_session_free(handle);
        return true;
    }

    public override string ToString() => "QryptonSession([REDACTED])";
}
