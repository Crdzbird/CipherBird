using CipherBirdBench;

/*
 * The .NET harness: checks every library, then times CipherBird,
 * System.Security.Cryptography and BouncyCastle.Cryptography.
 * Arguments: quick|full and the output path.
 */
bool quick = args[0] == "quick";
using var bench = new Bench(quick, args[1]);
var cipherbird = new CipherBirdSuite();
var extended = new CipherBirdExtended(cipherbird.Version);
var bcl = new BclSuite();
var bcSymmetric = new BouncySymmetric();
var bcAsymmetric = new BouncyAsymmetric();
var bcPq = new BouncyPq();
FlowSuite[] flows =
[
    new("cipherbird", cipherbird.Version, CipherBirdStack.Notes, new CipherBirdStack()),
    new("System.Security.Cryptography + BouncyCastle", Environment.Version + " + " + BouncySymmetric.Version,
        BclStack.Notes, new BclStack()),
    new(BouncySymmetric.Lib, BouncySymmetric.Version, BouncyStack.Notes, new BouncyStack()),
];
cipherbird.Check();
CipherBirdExtended.Check();
bcl.Check();
bcSymmetric.Check();
bcAsymmetric.Check();
bcPq.Check();
byte[] salt = Bench.Random(16);
Checks.Require(CipherBirdSuite.Argon2id(salt).SequenceEqual(BouncySymmetric.Argon2id(salt)),
    "cipherbird and BouncyCastle.Cryptography Argon2id agree");
foreach (var flow in flows)
{
    flow.Check();
}
Console.Error.WriteLine("correctness checks passed");
cipherbird.Run(bench);
extended.Run(bench);
bcl.Run(bench);
bcSymmetric.Run(bench);
bcAsymmetric.Run(bench);
bcPq.Run(bench);
foreach (var flow in flows)
{
    flow.Run(bench);
}
Console.Error.WriteLine("sink " + bench.Sink);
