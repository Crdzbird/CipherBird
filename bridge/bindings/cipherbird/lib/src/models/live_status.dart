part of '../cipher_bird.dart';

/// Where a [LiveEntropy] source stands.
final class LiveStatus {
  /// Holds the counters of a live source.
  const LiveStatus({
    required this.chunksFed,
    required this.chunksAccepted,
    required this.chunksRejected,
    required this.bytesFed,
    required this.reseeds,
    required this.creditedBitsTotal,
    required this.creditedBitsSinceReseed,
    required this.minCreditedBits,
    required this.ready,
    required this.lastMinEntropyPerByte,
    required this.lastLongestRun,
    required this.lastRctCutoff,
    required this.lastReason,
  });

  /// Chunks passed to [LiveEntropy.feed].
  final int chunksFed;

  /// Chunks that passed the policy and were credited.
  final int chunksAccepted;

  /// Chunks the policy refused.
  final int chunksRejected;

  /// Bytes passed to [LiveEntropy.feed].
  final int bytesFed;

  /// How many times the generator was seeded or reseeded.
  final int reseeds;

  /// Credited bits since the source was created.
  final double creditedBitsTotal;

  /// Credited bits since the last seed or reseed.
  final double creditedBitsSinceReseed;

  /// Credit needed for the first seed and for each reseed.
  final double minCreditedBits;

  /// [LiveEntropy.generate] would succeed now.
  final bool ready;

  /// The last chunk's min-entropy estimate, bits per byte.
  final double lastMinEntropyPerByte;

  /// The longest run of one byte in the last chunk.
  final int lastLongestRun;

  /// The repetition-count cutoff applied to the last chunk.
  final int lastRctCutoff;

  /// Why the last chunk was not credited; empty when it was.
  final String lastReason;
}
