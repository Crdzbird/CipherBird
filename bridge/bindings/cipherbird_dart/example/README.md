# cipherbird_dart example

`cipherbird_dart_example.dart` exercises the easy-mode classes and a
maximum-profile recipe from a plain Dart program: a symmetric key with text
round-trips, a post-quantum hybrid signature, one-call public-key encryption
with the hybrid KEM, Argon2id password hashing, and a sealed recipe envelope.

```bash
dart run example/cipherbird_dart_example.dart
```

On Apple silicon the bundled engine is found automatically. On Linux, Windows
and Intel Macs, run `dart run cipherbird_dart:install_engine` once first; it
downloads the engine and checks its SHA-256.
