using CipherBirdNet;
using CipherBirdNet.Demo;

CipherBird.Init();

if (args.Length >= 2 && args[0] is "seal" or "open")
    return InteropHarness.Run(args[0], args[1]);

Console.WriteLine($"CipherBird engine {CipherBird.Version()}, C ABI {CipherBird.AbiVersion() >> 16}.{CipherBird.AbiVersion() & 0xFFFF}");
foreach (var (name, example) in Examples.All)
{
    Console.WriteLine($"== {name}");
    example();
}
Console.WriteLine("cipherbird .NET demo: OK");
return 0;
