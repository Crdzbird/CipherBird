namespace CipherBirdNet.Demo;

internal static class BlsAggregation
{
    internal static void Run()
    {
        KeyPair[] validators = { CipherBird.BlsKeygen(), CipherBird.BlsKeygen(), CipherBird.BlsKeygen() };
        byte[][] votes = { "block 1 by v0"u8.ToArray(), "block 1 by v1"u8.ToArray(), "block 1 by v2"u8.ToArray() };
        byte[][] signatures = validators.Select((v, i) => CipherBird.BlsSign(votes[i], v.SecretKey)).ToArray();
        byte[] aggregate = CipherBird.BlsAggregate(signatures);
        byte[][] publicKeys = validators.Select(v => v.PublicKey).ToArray();
        Console.WriteLine(CipherBird.BlsAggregateVerify(votes, publicKeys, aggregate));
    }
}
