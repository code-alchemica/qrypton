using System.Text;
using Qrypton;

static void Check(bool cond, string msg)
{
    if (!cond) throw new Exception($"Assertion failed: {msg}");
}

Check(QryptonCrypto.Version == "0.1.0", "version mismatch");
QryptonCrypto.HardenProcess();

byte[] msg = Encoding.UTF8.GetBytes("C# .NET 10 zero-trust post-quantum message");
byte[] aad = Encoding.UTF8.GetBytes("csharp-aad");

using var rng = new Rng();
using var bobSk = KemSecretKey.Generate(rng);
using var aliceSk = SigningKey.Generate(rng);

Check(bobSk.ToString() == "QryptonKemSecretKey([REDACTED])", "redaction check");

byte[] env = QryptonCrypto.SealAuthenticated(aliceSk, bobSk.PublicKey, msg, aad, rng);
byte[] pt = QryptonCrypto.OpenAuthenticated(aliceSk.VerifyingKey, bobSk, env, aad);
Check(pt.SequenceEqual(msg), "envelope roundtrip mismatch");
QryptonCrypto.SecureZero(pt);
Check(pt.All(b => b == 0), "secure zero failed");

// Verify anonymous seal/open & authenticated STREAM roundtrip
byte[] anonEnv = QryptonCrypto.Seal(bobSk.PublicKey, msg, aad, rng);
Check(QryptonCrypto.Open(bobSk, anonEnv, aad).SequenceEqual(msg), "anon roundtrip mismatch");

byte[] streamWire = QryptonCrypto.SealStreamAuthenticated(aliceSk, bobSk.PublicKey, msg, aad, 1024, rng);
Check(QryptonCrypto.OpenStreamAuthenticated(aliceSk.VerifyingKey, bobSk, streamWire, aad).SequenceEqual(msg), "auth stream roundtrip mismatch");

// Verify Use-After-Dispose throws InvalidState instead of Use-After-Free
var tempKey = AeadKey.Generate(rng);
tempKey.Dispose();
bool closedThrew = false;
try { tempKey.Encrypt(msg, aad, rng); }
catch (QryptonException e) { Check(e.Status == QryptonStatus.InvalidState, "expected InvalidState after Dispose"); closedThrew = true; }
Check(closedThrew, "disposed handle must throw InvalidState");

env[^2] ^= 0x01;
bool threw = false;
try
{
    QryptonCrypto.OpenAuthenticated(aliceSk.VerifyingKey, bobSk, env, aad);
}
catch (QryptonException e)
{
    Check(e.Status == QryptonStatus.VerificationFailed, "expected VerificationFailed");
    threw = true;
}
Check(threw, "tampered envelope must fail");

using var k1 = AeadKey.Generate(rng);
using var k2 = AeadKey.Generate(rng);
byte[] ct = k1.Encrypt(msg, aad, rng);
Check(k1.Decrypt(ct, aad).SequenceEqual(msg), "aead roundtrip mismatch");
threw = false;
try { k2.Decrypt(ct, aad); }
catch (QryptonException e) { Check(e.Status == QryptonStatus.AuthenticationFailed, "expected AuthenticationFailed"); threw = true; }
Check(threw, "cross-key must fail");

var (pending, init) = Session.Initiate(bobSk.PublicKey, aad, rng);
using (pending)
{
    var (bob, resp) = Session.Respond(bobSk, init, aad, rng);
    using (bob)
    using (var alice = pending.Finish(resp))
    {
        byte[] w = alice.RatchetSend(msg, aad, rng);
        Check(bob.Decrypt(w, aad).SequenceEqual(msg), "ratchet roundtrip mismatch");
        Check(bob.Epoch == 1UL, "expected epoch 1");
    }
}

// Fingerprints, HKDF, Anonymous STREAM, Constant-RAM File Streaming, SLH-DSA, Mutual Auth Ratchet.
Check(!QryptonCrypto.KemPublicKeyFingerprint(bobSk.PublicKey).SequenceEqual(
    QryptonCrypto.SigVerifyingKeyFingerprint(aliceSk.VerifyingKey)), "fp check");
byte[] okm1 = QryptonCrypto.HkdfSha3512(Encoding.UTF8.GetBytes("salt"), Encoding.UTF8.GetBytes("ikm"), Encoding.UTF8.GetBytes("info-1"), 32);
byte[] okm2 = QryptonCrypto.HkdfSha3512(Encoding.UTF8.GetBytes("salt"), Encoding.UTF8.GetBytes("ikm"), Encoding.UTF8.GetBytes("info-2"), 32);
Check(okm1.Length == 32 && !okm1.SequenceEqual(okm2), "hkdf check");
QryptonCrypto.SecureZero(okm1);
QryptonCrypto.SecureZero(okm2);

byte[] anonSt = QryptonCrypto.SealStream(bobSk.PublicKey, msg, aad, 1024, rng);
Check(QryptonCrypto.OpenStream(bobSk, anonSt, aad).SequenceEqual(msg), "anon stream mismatch");

string tmpDir = Path.Combine(Path.GetTempPath(), $"qrypton-cs-{Guid.NewGuid():N}");
Directory.CreateDirectory(tmpDir);
try
{
    string pIn = Path.Combine(tmpDir, "in.bin");
    string pEnc = Path.Combine(tmpDir, "enc.qrypton");
    string pDec = Path.Combine(tmpDir, "dec.bin");
    File.WriteAllBytes(pIn, msg);
    Check(QryptonCrypto.SealFile(bobSk.PublicKey, pIn, pEnc, aad, 1024, rng) == (ulong)msg.Length, "sealFile");
    Check(QryptonCrypto.OpenFile(bobSk, pEnc, pDec, aad) == (ulong)msg.Length, "openFile");
    Check(File.ReadAllBytes(pDec).SequenceEqual(msg), "openFile content");
    Check(QryptonCrypto.SealFileAuthenticated(aliceSk, bobSk.PublicKey, pIn, pEnc, aad, 1024, rng) == (ulong)msg.Length, "sealFileAuth");
    Check(QryptonCrypto.OpenFileAuthenticated(aliceSk.VerifyingKey, bobSk, pEnc, pDec, aad) == (ulong)msg.Length, "openFileAuth");
    Check(File.ReadAllBytes(pDec).SequenceEqual(msg), "openFileAuth content");
    Check(k1.EncryptFile(pIn, pEnc, aad, 1024, rng) == (ulong)msg.Length, "aead encFile");
    Check(k1.DecryptFile(pEnc, pDec, aad) == (ulong)msg.Length, "aead decFile");
    Check(File.ReadAllBytes(pDec).SequenceEqual(msg), "aead decFile content");
}
finally
{
    Directory.Delete(tmpDir, true);
}

using (var slhF = SlhDsa256fKey.Generate(rng))
{
    byte[] rawF = slhF.ExportBytes();
    using var slhFRt = SlhDsa256fKey.FromBytes(rawF);
    QryptonCrypto.SecureZero(rawF);
    Check(slhFRt.VerifyingKey.SequenceEqual(slhF.VerifyingKey), "slh256f vk");
    Check(QryptonCrypto.SlhDsa256fVerifyingKeyFingerprint(slhF.VerifyingKey).Length == 32, "slh256f fp");
    byte[] sigF = slhFRt.Sign(msg, Encoding.UTF8.GetBytes("cs-slh-f"), rng);
    Check(sigF.Length == QryptonCrypto.SlhDsa256fSigLen, "slh256f sig len");
    QryptonCrypto.SlhDsa256fVerify(slhF.VerifyingKey, msg, Encoding.UTF8.GetBytes("cs-slh-f"), sigF);
}

using (var slhS = SlhDsa256sKey.Generate(rng))
{
    byte[] rawS = slhS.ExportBytes();
    using var slhSRt = SlhDsa256sKey.FromBytes(rawS);
    QryptonCrypto.SecureZero(rawS);
    Check(slhSRt.VerifyingKey.SequenceEqual(slhS.VerifyingKey), "slh256s vk");
    Check(QryptonCrypto.SlhDsa256sVerifyingKeyFingerprint(slhS.VerifyingKey).Length == 32, "slh256s fp");
    byte[] sigS = slhSRt.Sign(msg, Encoding.UTF8.GetBytes("cs-slh-s"), rng);
    Check(sigS.Length == QryptonCrypto.SlhDsa256sSigLen, "slh256s sig len");
    QryptonCrypto.SlhDsa256sVerify(slhS.VerifyingKey, msg, Encoding.UTF8.GetBytes("cs-slh-s"), sigS);
}

using (var bobSig = SigningKey.Generate(rng))
{
    var (apend, ainit) = Session.InitiateAuthenticated(aliceSk, bobSig.VerifyingKey, bobSk.PublicKey, aad, rng);
    using (apend)
    {
        var (abob, aresp) = Session.RespondAuthenticated(bobSig, bobSk, aliceSk.VerifyingKey, ainit, aad, rng);
        using (abob)
        using (var aalice = apend.Finish(aresp))
        {
            Check(aalice.SessionId.SequenceEqual(abob.SessionId), "auth session id");
            byte[] aw = aalice.Encrypt(msg, aad);
            Check(abob.Decrypt(aw, aad).SequenceEqual(msg), "auth session roundtrip");
        }
    }
}

Console.WriteLine("[C#/.NET] All Qrypton P/Invoke checks passed!");
