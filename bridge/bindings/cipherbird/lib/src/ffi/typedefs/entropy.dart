part of '../../cipher_bird.dart';

typedef _EntropyFromFileC =
    Int32 Function(Pointer<Utf8> path, Pointer<Pointer<Void>> out);
typedef _EntropyFromFileDart =
    int Function(Pointer<Utf8> path, Pointer<Pointer<Void>> out);
typedef _EntropyFromFilesC =
    Int32 Function(
      Pointer<Pointer<Utf8>> paths,
      Size count,
      Pointer<Pointer<Void>> out,
    );
typedef _EntropyFromFilesDart =
    int Function(
      Pointer<Pointer<Utf8>> paths,
      int count,
      Pointer<Pointer<Void>> out,
    );
typedef _EntropyDeriveAllC =
    Int32 Function(Pointer<Void> h, Pointer<CipherBirdDerivedKeys> out);
typedef _EntropyDeriveAllDart =
    int Function(Pointer<Void> h, Pointer<CipherBirdDerivedKeys> out);
typedef _EntropySymKeyC =
    Int32 Function(Pointer<Void> h, Pointer<CipherBirdBuffer> out);
typedef _EntropySymKeyDart =
    int Function(Pointer<Void> h, Pointer<CipherBirdBuffer> out);
typedef _EntropyRawC =
    Int32 Function(Pointer<Void> h, Pointer<CipherBirdBuffer> out);
typedef _EntropyRawDart =
    int Function(Pointer<Void> h, Pointer<CipherBirdBuffer> out);
typedef _EntropyBoostC =
    Int32 Function(Pointer<Void> h, Pointer<CipherBirdBuffer> out);
typedef _EntropyBoostDart =
    int Function(Pointer<Void> h, Pointer<CipherBirdBuffer> out);
typedef _EntropyInfoC =
    Int32 Function(Pointer<Void> h, Pointer<CipherBirdEntropyInfo> out);
typedef _EntropyInfoDart =
    int Function(Pointer<Void> h, Pointer<CipherBirdEntropyInfo> out);
typedef _EntropyAsymBundleC =
    Int32 Function(Pointer<Void> h, Pointer<CipherBirdAsymBundle> out);
typedef _EntropyAsymBundleDart =
    int Function(Pointer<Void> h, Pointer<CipherBirdAsymBundle> out);
typedef _EntropyRefreshC = Int32 Function(Pointer<Void> h);
typedef _EntropyRefreshDart = int Function(Pointer<Void> h);
typedef _EntropyFreeC = Void Function(Pointer<Void> h);
typedef _EntropyFreeDart = void Function(Pointer<Void> h);
