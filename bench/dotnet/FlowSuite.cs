namespace CipherBirdBench;

/// <summary>Checks one IFlowStack, then times every flow-* operation it can run.</summary>
public sealed class FlowSuite(string lib, string version, string notes, IFlowStack stack)
{
    private const int Backup = 16 * Sizes.Mib;
    private const int Token = 256;
    private const int Leaves = 1024 * 64;
    private const int WarmupRequests = 32 * Flows.Threads;

    /// <summary>The tree root of 1024 leaves of 64 zero bytes (bench/README.md).</summary>
    private const string MerkleZeroRoot = "6cf04127db05441cd833107a52be852868890e4317e6a02ab47683aa75964220";

    /// <summary>Aborts unless every part of the stack gives a correct answer and refuses altered input.</summary>
    public void Check()
    {
        byte[] key = Bench.Random(32);
        byte[] msg = Bench.Random(Sizes.Kib);
        byte[] box = stack.Seal(key, msg);
        Checks.Require(box.Length == msg.Length + Flows.Overhead, lib + " flow sealed size");
        Checks.Require(stack.Open(key, box).SequenceEqual(msg), lib + " flow seal and open");
        Checks.Require(!stack.Seal(key, msg).SequenceEqual(box), lib + " flow nonce is fresh");
        Checks.Require(Refuses(key, Altered(box)), lib + " flow open refuses an altered message");
        byte[] sig = stack.Sign(msg);
        Checks.Require(stack.Verify(msg, sig) && !stack.Verify(Altered(msg), sig), lib + " flow sign and verify");
        var (ciphertext, shared) = stack.Encaps();
        Checks.Require(shared.Length == 32 && stack.Decaps(ciphertext).SequenceEqual(shared), lib + " flow KEM sides agree");
        byte[] password = Bench.Random(32);
        byte[] salt = Bench.Random(16);
        Checks.Require(stack.Derive(password, salt).SequenceEqual(BouncySymmetric.Argon2id(password, salt)),
            lib + " flow Argon2id");
        string root = Convert.ToHexString(Flows.MerkleRoot(stack, new byte[Leaves])).ToLowerInvariant();
        Checks.Require(root == MerkleZeroRoot, lib + " flow merkle root");
        byte[] data = Bench.Random(Sizes.Mib);
        Checks.Require(Flows.EncryptedBackup(stack, key, data).SequenceEqual(data), lib + " flow backup restores");
        if (stack.HasP256)
        {
            byte[] es256 = stack.SignP256(msg);
            Checks.Require(es256.Length == 64 && stack.VerifyP256(msg, es256) && !stack.VerifyP256(Altered(msg), es256),
                lib + " flow ES256");
        }
    }

    private static byte[] Altered(byte[] b)
    {
        byte[] copy = [.. b];
        copy[^1] ^= 1;
        return copy;
    }

    private bool Refuses(byte[] key, byte[] box)
    {
        try
        {
            stack.Open(key, box);
            return false;
        }
        catch (Exception)
        {
            return true;
        }
    }

    /// <summary>Times the flows.</summary>
    public void Run(Bench b)
    {
        byte[] key = Bench.Random(32);
        byte[] msg = Bench.Random(Sizes.Kib);
        byte[] password = Bench.Random(32);
        byte[] salt = Bench.Random(16);
        byte[] file = Bench.Random(Sizes.Mib);
        byte[] data = Bench.Random(Backup);
        byte[] leaves = Bench.Random(Leaves);
        Measure(b, "flow-password-file", Sizes.Mib, () => Flows.PasswordFile(stack, password, salt, file));
        Measure(b, "flow-signed-message", Sizes.Kib, () => Flows.SignedMessage(stack, key, msg));
        Measure(b, "flow-pq-message", Sizes.Kib, () => Flows.PqMessage(stack, msg));
        Measure(b, "flow-encrypted-backup", Backup, () => Flows.EncryptedBackup(stack, key, data)[0]);
        Measure(b, "flow-merkle-tree", Leaves, () => Flows.MerkleRoot(stack, leaves)[0]);
        if (stack.HasP256)
        {
            byte[] token = Bench.Random(Token);
            Measure(b, "flow-token-es256", Token, () => Flows.TokenEs256(stack, token));
        }
        byte[] request = stack.Seal(key, msg);
        b.MeasureBatch(lib, version, "flow-parallel-api", Sizes.Kib, notes, WarmupRequests,
            n => Flows.ParallelApi(stack, key, request, n));
    }

    private void Measure(Bench b, string op, int size, Func<long> body) => b.Measure(lib, version, op, size, notes, body);
}
