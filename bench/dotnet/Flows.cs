namespace CipherBirdBench;

/// <summary>
/// The flow-* operations of bench/README.md, written once over an IFlowStack,
/// so each library does the same work in the same order.
/// </summary>
public static class Flows
{
    /// <summary>The threads of flow-parallel-api.</summary>
    public const int Threads = 8;

    /// <summary>The bytes <see cref="IFlowStack.Seal"/> adds: a 12-byte nonce and a 16-byte tag.</summary>
    public const int Overhead = 28;

    private const int Chunk = 65536;
    private const int SealedChunk = Chunk + Overhead;
    private const int Node = 64;
    private const int Digest = 32;

    /// <summary>Derives a key from a password and encrypts the file; derives it again and decrypts.</summary>
    public static long PasswordFile(IFlowStack s, byte[] password, byte[] salt, byte[] file)
    {
        byte[] box = s.Seal(s.Derive(password, salt), file);
        byte[] back = s.Open(s.Derive(password, salt), box);
        Checks.Require(back.Length == file.Length, "flow-password-file");
        return back[0];
    }

    /// <summary>Encrypts and signs a message; verifies and decrypts it.</summary>
    public static long SignedMessage(IFlowStack s, byte[] key, byte[] msg)
    {
        byte[] box = s.Seal(key, msg);
        byte[] sig = s.Sign(box);
        Checks.Require(s.Verify(box, sig), "flow-signed-message verifies");
        byte[] back = s.Open(key, box);
        Checks.Require(back.Length == msg.Length, "flow-signed-message opens");
        return back[0];
    }

    /// <summary>The same message under a fresh key from a hybrid post-quantum KEM.</summary>
    public static long PqMessage(IFlowStack s, byte[] msg)
    {
        var (ciphertext, key) = s.Encaps();
        byte[] box = s.Seal(key, msg);
        byte[] sig = s.Sign(box);
        Checks.Require(s.Verify(box, sig), "flow-pq-message verifies");
        byte[] back = s.Open(s.Decaps(ciphertext), box);
        Checks.Require(back.Length == msg.Length, "flow-pq-message opens");
        return back[0];
    }

    /// <summary>Signs a token and verifies it.</summary>
    public static long TokenEs256(IFlowStack s, byte[] token)
    {
        byte[] sig = s.SignP256(token);
        Checks.Require(s.VerifyP256(token, sig), "flow-token-es256");
        return sig[0];
    }

    /// <summary>Encrypts in chunks, hashes and signs the result; then checks and restores it.</summary>
    public static byte[] EncryptedBackup(IFlowStack s, byte[] key, byte[] data)
    {
        int chunks = data.Length / Chunk;
        byte[] archive = new byte[chunks * SealedChunk];
        for (int i = 0; i < chunks; i++)
        {
            byte[] box = s.Seal(key, data.AsSpan(i * Chunk, Chunk));
            Checks.Require(box.Length == SealedChunk, "flow-encrypted-backup seals");
            box.CopyTo(archive, i * SealedChunk);
        }
        byte[] sig = s.Sign(s.Sha256(archive));
        Checks.Require(s.Verify(s.Sha256(archive), sig), "flow-encrypted-backup verifies");
        byte[] restored = new byte[data.Length];
        for (int i = 0; i < chunks; i++)
        {
            byte[] opened = s.Open(key, archive.AsSpan(i * SealedChunk, SealedChunk));
            Checks.Require(opened.Length == Chunk, "flow-encrypted-backup opens");
            opened.CopyTo(restored, i * Chunk);
        }
        return restored;
    }

    /// <summary>The root of a binary SHA-256 tree over 64-byte leaves.</summary>
    public static byte[] MerkleRoot(IFlowStack s, byte[] leaves)
    {
        byte[] level = leaves;
        while (level.Length > Digest)
        {
            byte[] next = new byte[level.Length / 2];
            for (int i = 0; i < level.Length; i += Node)
            {
                s.Sha256(level.AsSpan(i, Node)).CopyTo(next, i / 2);
            }
            level = next;
        }
        return level;
    }

    /// <summary>
    /// <paramref name="n"/> requests shared by <see cref="Threads"/> threads; an error in any of them is thrown here.
    /// </summary>
    public static long ParallelApi(IFlowStack s, byte[] key, byte[] request, long n)
    {
        var threads = new Thread[Threads];
        long[] sinks = new long[Threads];
        Exception? failure = null;
        for (int t = 0; t < Threads; t++)
        {
            int id = t;
            long mine = n / Threads + (t < n % Threads ? 1 : 0);
            threads[t] = new Thread(() =>
            {
                try
                {
                    sinks[id] = Requests(s, key, request, mine);
                }
                catch (Exception e)
                {
                    Interlocked.CompareExchange(ref failure, e, null);
                }
            });
            threads[t].Start();
        }
        foreach (var thread in threads)
        {
            thread.Join();
        }
        if (failure is not null)
        {
            throw new InvalidOperationException("flow-parallel-api", failure);
        }
        return sinks.Sum();
    }

    /// <summary>API requests one after another: decrypt, hash, encrypt and sign the answer.</summary>
    private static long Requests(IFlowStack s, byte[] key, byte[] request, long n)
    {
        long sum = 0;
        for (long i = 0; i < n; i++)
        {
            byte[] body = s.Open(key, request);
            byte[] digest = s.Sha256(body);
            byte[] sig = s.Sign(s.Seal(key, body));
            sum += digest[0] ^ sig[0];
        }
        return sum;
    }
}
