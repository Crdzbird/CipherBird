/// How an engine call job's entry point returns, under C ABI v4.
enum JobReturn {
  /// A status, with the bytes in a trailing `CryptoBuffer*` out-parameter;
  /// a failed status is thrown as a `CipherBirdException`.
  buffer,

  /// A status, with both keys in a trailing `CryptoKeyPair*`
  /// out-parameter; a failed status is thrown as a `CipherBirdException`.
  keypair,

  /// A status only: true, or the failure thrown as a `CipherBirdException`.
  result,

  /// A plain integer from a function that cannot fail.
  int32,

  /// Nothing.
  none,
}
