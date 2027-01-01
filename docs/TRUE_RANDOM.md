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

Any other source can be used instead by implementing `NoiseSource` and passing
it to `TrueRandom::with_source`: a hardware generator on a serial port, a
sensor, a radio.

## How a block is made

1. Harvest 2048 samples.
2. Assess their low bytes with the SP 800-90B tests in `entropy_health.hpp`:
   the most-common-value and Markov estimates, the repetition-count test and
   the adaptive-proportion test. A chunk that measures under 2 bits of
   min-entropy per sample, or fails either test, earns nothing and another is
   harvested.
3. Credit a chunk that passed a quarter of a bit per sample, an eighth of what
   it had to measure. Harvest until 320 bits are credited: the 256 the block
   carries and 64 more.
4. Hash every sample of every chunk with BLAKE2b-512, reseed an SP 800-90A
   HMAC-DRBG (SHA-512) with the digest and with 32 bytes from the operating
   system, and take the 32 bytes from it.

The system's bytes are in every block and are credited nothing. The output is
therefore never weaker than the system generator, and it stays unpredictable
if either source is sound.

When the generator is created it measures the source first and makes each
sample longer until the source clears the floor with a quarter to spare. A
source that cannot is refused with the measurement in the error.

## What it guarantees and what it does not

- **No output without measured noise.** If eight chunks in a row fail,
  `generate` returns an error and no bytes. It never falls back.
- **A copy of the process cannot repeat a block.** After `fork`, or when a
  virtual machine snapshot is resumed twice, each copy harvests its own noise
  before it returns anything.
- **The estimate is a measurement, not a proof.** Two of the SP 800-90B
  estimators look at the low byte of each sample. Timing noise in a processor
  is partly physical and partly the result of state nobody can observe, and no
  test separates the two. That is why the credit is an eighth of the floor and
  why the system generator is always mixed in.
- **Not a validated entropy source.** It has not been through SP 800-90B
  validation and must not be described as one. The `fips` profile does not
  use it.
- **Not thread-safe.** One generator per thread, or a lock around it.

## Cost

Measured on an Apple M3 Max, release build:

| Step | Time |
|---|---|
| `create()` | about 2 ms |
| 32 bytes | about 1 ms |
| 1024 bytes | about 25 ms |

A second core is busy for that long and idle otherwise. On a machine with one
core the two threads take turns, a sample spans a scheduler time slice, and a
block takes seconds. A request is limited to 65536 bytes.

## Platforms

| Platform | Source |
|---|---|
| macOS, iOS, Linux, Android, Windows | processor timing |
| Web | none: browsers round their timers and add noise of their own, so `create()` fails and says why |

Run so far: the test suite and the thread, address and undefined-behaviour
sanitizers on macOS arm64, and the noise source alone on Linux arm64 and on
x86-64 under Rosetta. For Windows it compiles with MinGW and has not been run.
The processors' own hardware generators (RDSEED on Intel and AMD, RNDR on Arm)
are not read yet; they can be added as further sources once they can be tested
on real machines.

## Policy

`TrueRandomPolicy` holds the three numbers above: the floor
(`min_bits_per_sample`, 2), the credit (`credited_bits_per_sample`, 0.25) and
how many chunks may fail in a row (`max_failed_chunks`, 8). The credit cannot
be set above a quarter of the floor, and the floor cannot be set below one
bit. `status()` reports the source, how long a sample was made, how many
chunks passed and failed, and the last assessment in full.
