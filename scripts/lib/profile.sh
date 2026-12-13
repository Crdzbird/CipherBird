# The engine profile a platform build produces, from CIPHERBIRD_PROFILE:
#
#   full  (default) every family, steganography and media entropy included
#   core  full without steganography and media entropy: a smaller engine
#         that still exports every function of the header; the ones it
#         compiles out fail with "not available in the core profile"
#
# Sets FEATURE_DEFS (the -D flags of the C ABI translation unit, for scripts
# that compile it directly) and PROFILE_SUFFIX ("" or "-core", appended to
# output directories so the two profiles never overwrite each other). The
# CMake builds take -DCIPHERBIRD_PROFILE="$CIPHERBIRD_PROFILE" instead.
CIPHERBIRD_PROFILE="${CIPHERBIRD_PROFILE:-full}"
FEATURE_DEFS="-DCIPHERBIRD_HAS_BLAKE3=1 -DCIPHERBIRD_HAS_PQ=1 -DCIPHERBIRD_HAS_SODIUM_CRYPTO=1 -DCIPHERBIRD_HAS_NATIVE_COMBINERS=1 -DCIPHERBIRD_HAS_BLS=1 -DCIPHERBIRD_HAS_OPENSSL=1 -DCIPHERBIRD_HAS_SECP256K1=1"
case "$CIPHERBIRD_PROFILE" in
    full) PROFILE_SUFFIX=""
          FEATURE_DEFS="$FEATURE_DEFS -DCIPHERBIRD_HAS_STEGO=1 -DCIPHERBIRD_HAS_MEDIA_ENTROPY=1" ;;
    core) PROFILE_SUFFIX="-core"
          FEATURE_DEFS="$FEATURE_DEFS -DCIPHERBIRD_PROFILE_CORE=1" ;;
    *) echo "ERROR: CIPHERBIRD_PROFILE must be full or core for a platform engine (got $CIPHERBIRD_PROFILE)" >&2
       exit 2 ;;
esac
