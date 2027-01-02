# TrueRandom: random bytes from measured noise

`crypto::entropy::TrueRandom` returns random bytes that come from a physical
process measured during the call. The operating system's generator, which
every other key in the library uses, is seeded once and then computes its
output. TrueRandom measures again for every 32 bytes it returns.

It is an addition, not a replacement. The system generator is sound and stays
the default everywhere. TrueRandom is for a caller who wants a second,
independent source behind a long-lived key or a seed, and who can spend a
millisecond on it.

```cpp
#include <cipherbird/cipherbird.hpp>

auto made = crypto::entropy::TrueRandom::create();
if (made.is_err()) return fail(made.error().message);
auto seed = made.value().generate(32);
if (seed.is_err()) return fail(seed.error().message);
```

## From other languages

Every binding has the same two calls. The first returns 1 to 65536 bytes and
fails, returning nothing, where the platform cannot measure noise or the noise
does not pass its tests. The second says whether the platform can.

| Language | Bytes | Available |
|---|---|---|
| C | `cipherbird_true_random_bytes(n, &out)` | `cipherbird_true_random_available()` |
| Dart, Flutter | `lib.trueRandomBytes(n)`, `lib.rng.trueBytes(n)` | `lib.trueRandomAvailable` |
| Node.js | `trueRandomBytes(n)`, `rng.trueBytes(n)` | `trueRandomAvailable()` |
| Go | `cipherbird.TrueRandomBytes(n)` | `cipherbird.TrueRandomAvailable()` |
| Python | `cipherbird.true_random_bytes(n)` | `cipherbird.true_random_available()` |
| Ruby | `CipherBird.true_random_bytes(n)` | `CipherBird.true_random_available?` |
| Rust | `cipherbird::true_random_bytes(n)` | `cipherbird::true_random_available()` |
| Java, Kotlin, Android | `cb.trueRandomBytes(n)` | `cb.trueRandomAvailable()` |
| .NET | `CipherBird.TrueRandomBytes(n)` | `CipherBird.TrueRandomAvailable` |
| Swift | `CipherBird.trueRandomBytes(n)` | `CipherBird.trueRandomAvailable` |

Each call measures the processor again from the start, which costs about
2 ms before the first byte. The C++ class keeps its measurement between
calls.

## What "true" means here

No program can turn a computation into randomness. What a program can do is
measure something physical, show how much of the measurement is
unpredictable, and then remove the bias without adding anything. TrueRandom
does those three things and keeps them apart, so each can be checked:

1. **Measure.** Raw samples of a physical process.
2. **Assess.** Statistical estimates of how much entropy the samples hold,
   and a credit far below the estimate.
3. **Extract.** A Toeplitz matrix, the method used behind quantum random
   number generators. If the credit is right, the output is uniform by a
   mathematical proof that assumes nothing about hash functions or about the
   computing power of an observer.

The weak link is step 2, and it cannot be removed: no test proves that a
physical process is unpredictable. Everything else in the design exists to
make a wrong estimate harmless.

## Where the noise comes from

The default source is the processor's timing (`JitterSource`, in
`entropy_noise.hpp`). One core walks a block of memory larger than its
first-level cache while a second core increments a counter as fast as it can.
A sample is how far the counter got during one walk. The two cores are not
synchronised at the scale of one count, each read of the counter moves its
cache line between them, and the walk is moved by cache and TLB state,
interrupts and frequency changes.

The counter is needed because hardware clocks are too coarse. Apple silicon
ticks every 41.67 ns. Measured against that clock on an M3 Max, a walk on a
quiet core took the same number of ticks more than half the time, and the
generator refused the source in 33 of 60 attempts. Measured against the
counter, which resolves about a third of a nanosecond, the same machine passed
300 of 300.

On Intel and AMD processors the chip's own hardware generator (RDSEED, a
thermal-noise circuit) is read as well. It cannot be inspected from outside,
so it is mixed in and credited nothing.

Any other source can be used by implementing `NoiseSource` and passing it to
`TrueRandom::with_source`: a hardware generator on a serial port, a sensor, a
radio.

## How a block is made

1. Harvest one chunk of 2048 samples.
2. Assess their low bytes with three SP 800-90B estimators in
   `entropy_health.hpp` and take the lowest: most-common-value (how often the
   likeliest value comes up), Markov (how much a bit depends on the one
   before), and lag prediction (whether a sample repeats one from up to 128
   places back, which catches a sequence that replays or leans on its past).
   The repetition-count and adaptive-proportion tests run as well. A chunk
   that measures under 2 bits of min-entropy per sample, or fails a test, is
   dropped and another is harvested.
3. Credit the chunk a quarter of a bit per sample, an eighth of what it had to
   measure: 512 bits, twice what the block carries.
4. Extract 256 bits with the Toeplitz matrix (`entropy_extract.hpp`). By the
   leftover hash lemma they are within 2^-129 of perfectly uniform if the
   chunk holds the 512 bits it was credited with.
5. XOR them with 32 bytes from an SP 800-90A HMAC-DRBG (SHA-512) that has not
   seen this chunk. It holds every earlier chunk, and it is given 32 fresh
   bytes from the operating system and 32 from the processor's hardware
   generator where there is one.
6. Afterwards, hash every sample of the chunk, and of the chunks that were
   dropped, with BLAKE2b-512 and reseed the DRBG for later blocks.

Two independent arguments cover each block:

- **If the noise is as good as credited,** step 4 alone makes the block
  uniform. No hash function, no operating system and no hardware generator
  has to be trusted.
- **If it is not,** step 5 alone makes the block as unpredictable as the
  system generator, the hardware generator and all the noise gathered before
  it, whichever of those is sound.

An attacker has to defeat both. Because the DRBG output in step 5 does not
depend on the chunk being extracted, the XOR cannot cancel anything.

When the generator is created it measures the source first and makes each
sample longer until the source clears the floor with half to spare. A source
that cannot is measured once more under the patient policy described under
Platforms, so that it is judged by that policy's floor and health-test
cutoffs, and refused with the reason in the error if it fails that too. If a chunk later
measures under the floor, it is dropped and samples are made longer again.

## Evidence

The system generator hides the quality of the noise, so these runs leave it
out: processor noise through the extractor and nothing else, on an M3 Max.

| Test over 1 MiB of extracted output | Result | Expected of a uniform source |
|---|---|---|
| Share of one bits | 0.50018 (z = +1.03) | 0.5 |
| Byte chi-square, 255 degrees of freedom | 266.5 (z = +0.51) | 255 |
| Shannon entropy | 7.999817 bits per byte | 7.9998 for this size |
| Serial correlation of bytes | -0.00034 | 0 |
| Runs test | z = -1.15 | within 3 |
| Worst bit autocorrelation, 72 lags including the block length | z = -2.47 at lag 58 | about 2.5 for 72 lags |
| zlib, bzip2, xz | each made it larger | no compression |

The raw samples the megabyte was made from do not look like that, which is
the point of extracting: serial correlation +0.117, chi-square 88337, and xz
shrinks them. Across the 32768 chunks in that run none was rejected; the
lowest estimate of any chunk was 2.79 bits per sample, against a credit of
0.25.

What the generator refuses, each covered by a test:

| Source | Why it is refused |
|---|---|
| A counter that stopped | 0 bits measured |
| A fixed duration read on a coarse clock, 16 or 17 ticks | 0.03 bits: it varies and carries no entropy |
| A hundred random values played in a loop | every value equally common, caught by lag prediction |
| A source that dies after start-up | eight chunks fail, `generate` returns an error and no bytes |

These tests show the output is statistically clean and the checks catch the
failures they were built for. They do not prove the noise is unpredictable;
nothing can.

## What it guarantees and what it does not

- **No output without measured noise.** If eight chunks in a row fail,
  `generate` returns an error and no bytes. It never falls back.
- **A copy of the process cannot repeat a block.** After `fork`, or when a
  virtual machine snapshot is resumed twice, each copy harvests its own noise
  before it returns anything.
- **Never weaker than the system generator.** Its bytes are in every block.
- **The estimate is a measurement, not a proof.** Three of the SP 800-90B
  estimators look at the low byte of each sample. Timing noise in a processor
  is partly physical and partly the result of state nobody can observe, and no
  test separates the two. That is why the credit is an eighth of the floor.
- **The extractor's proof has two conditions.** The chunk must hold the
  entropy it is credited with, and the matrix must be independent of the
  noise. The matrix is public and fixed, derived from a hash of a label before
  any noise is measured.
- **Not a validated entropy source.** It has not been through SP 800-90B
  validation and must not be described as one. The `fips` profile does not
  use it.
- **Not thread-safe.** One generator per thread, or a lock around it.

## Cost

Measured on an Apple M3 Max, release build:

| Step | Time |
|---|---|
| `create()` | about 2 ms |
| 32 bytes | about 1.1 ms |
| 1024 bytes | about 30 ms |

A second core is busy for that long and idle otherwise. On a machine with one
core the two threads take turns, a sample spans a scheduler time slice, and a
block takes seconds. A request is limited to 65536 bytes.

## Platforms

| Platform | Sources |
|---|---|
| macOS, iOS, Android, Linux arm64 | processor timing |
| Linux, Windows and macOS on Intel or AMD | processor timing, and RDSEED mixed in |
| Web | none: browsers round their timers and add noise of their own, so `create()` fails and says why |

`tests/noise_probe.cpp` is a standalone run for machines the test suite does
not reach; CI runs it on Linux x86-64, where RDSEED must answer, and on Linux
arm64. The test suite and the thread, address and undefined-behaviour
sanitizers run on macOS arm64. For Windows the code compiles with MinGW and
has not been run.

How much noise there is depends on the machine, which is why it is measured
on every call instead of assumed:

| Machine | Accesses per sample | Lowest estimate of a chunk | Chunks dropped |
|---|---|---|---|
| Apple M3 Max, macOS | 256 | 2.79 bits over 32768 chunks | 0 |
| GitHub runner, Linux x86-64 (RDSEED answered) | 256 | 5.97 bits, last chunk | 0 of 66 |
| GitHub runner, Linux arm64, first run | 2048 | 2.77 bits, last chunk | 15 of 81 |
| GitHub runner, Linux arm64, second run | 16384 | 1.90 bits at start-up | refused by the standard policy |
| GitHub runner, Linux arm64, third run | 16384 | 0.96 bits at start-up | refused by both policies |

The arm64 runners are virtual machines on quiet, dedicated cores, and how
much timing noise they have changes from one machine to the next. On such a
machine TrueRandom may refuse to start. That is the intended outcome: the
noise is not there, and no amount of processing would put it there. Callers
on cloud servers should be ready for the refusal and fall back to the system
generator, which is what they were using before.

A machine like that now gets the patient policy: a floor of 1 bit per sample
instead of 2, a credit of an eighth of a bit instead of a quarter, and a chunk
of 4096 samples instead of 2048. The credit is still an eighth of the floor
and a block still carries 512 credited bits, so the margin is the same and
the price is time. A machine whose noise stays under 1.5 bits at start-up,
or fails a health test there, is refused, and `create` says what it measured.
A machine near the limit can pass one call and be refused by the next.

## Policy

`TrueRandomPolicy` holds three numbers: the floor (`min_bits_per_sample`, 2),
the credit (`credited_bits_per_sample`, 0.25) and how many chunks may fail in
a row (`max_failed_chunks`, 8). `TrueRandomPolicy::standard()` is those
values and `TrueRandomPolicy::patient()` is a floor of 1 and a credit of
0.125. `create()` and `with_source(source)` start with the standard policy
and fall back to the patient one; given a policy, they use exactly that one. The credit can be set from 0.01 to a quarter
of the floor, and the floor from 1 to 8. A lower credit makes each chunk
longer, so that one chunk still carries 512 credited bits: at 0.05 a chunk is
10240 samples. `status()` reports the source, the hardware generator in use,
how long a sample and a chunk are, how many chunks passed and failed, and the
last assessment in full.
