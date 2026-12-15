using CipherBirdBench;

/*
 * The .NET harness: checks every library, then times CipherBird,
 * System.Security.Cryptography and BouncyCastle.Cryptography.
 * Arguments: quick|full and the output path.
 */
bool quick = args[0] == "quick";
using var bench = new Bench(quick, args[1]);
var cipherbird = new CipherBirdSuite();
var bcl = new BclSuite();
var bcSymmetric = new BouncySymmetric();
var bcAsymmetric = new BouncyAsymmetric();
var bcPq = new BouncyPq();
cipherbird.Check();
bcl.Check();
bcSymmetric.Check();
bcAsymmetric.Check();
bcPq.Check();
byte[] salt = Bench.Random(16);
Checks.Require(CipherBirdSuite.Argon2id(salt).SequenceEqual(BouncySymmetric.Argon2id(salt)),
    "cipherbird and BouncyCastle.Cryptography Argon2id agree");
Console.Error.WriteLine("correctness checks passed");
cipherbird.Run(bench);
bcl.Run(bench);
bcSymmetric.Run(bench);
bcAsymmetric.Run(bench);
bcPq.Run(bench);
Console.Error.WriteLine("sink " + bench.Sink);
