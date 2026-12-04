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

Console.WriteLine("[C#/.NET] All Qrypton P/Invoke checks passed!");
