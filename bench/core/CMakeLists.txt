# The core benchmark: CipherBird's header-only C++ API against OpenSSL,
# libsodium, liboqs, BLAKE3, blst and libsecp256k1 called directly. A
# separate project: it pulls the repository in with add_subdirectory, so
# dependency discovery (pkg-config, or CIPHERBIRD_DEPS_ROOT) and the build
# profile are exactly the top-level CMakeLists.txt's, and links the same
# libraries for both sides. Build it through bench/core/run.sh.
cmake_minimum_required(VERSION 4.1)
project(cipherbird_bench_core LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

get_filename_component(CIPHERBIRD_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

set(BENCH_BLST_VERSION "unknown" CACHE STRING "The blst release linked; blst cannot report it at run time")
set(BENCH_SECP_VERSION_TEXT "unknown")
if(NOT DEFINED CIPHERBIRD_DEPS_ROOT)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(BENCH_LIBCRYPTO REQUIRED libcrypto)
    if(BENCH_LIBCRYPTO_VERSION VERSION_LESS 3.5 OR BENCH_LIBCRYPTO_VERSION VERSION_GREATER_EQUAL 4)
        message(FATAL_ERROR "bench/core measures OpenSSL 3.5 but pkg-config found libcrypto "
                "${BENCH_LIBCRYPTO_VERSION}; put the lib/pkgconfig directory of OpenSSL 3.5 "
                "(brew --prefix openssl@3) first in PKG_CONFIG_PATH, as bench/core/run.sh does")
    endif()
    pkg_check_modules(BENCH_SECP libsecp256k1)
    if(BENCH_SECP_FOUND)
        set(BENCH_SECP_VERSION_TEXT "${BENCH_SECP_VERSION}")
    endif()
endif()

set(CIPHERBIRD_BUILD_TESTS OFF)
set(CIPHERBIRD_BUILD_EXAMPLE OFF)
set(CIPHERBIRD_BUILD_SHOWCASES OFF)
set(CIPHERBIRD_BUILD_BRIDGE OFF)
add_subdirectory("${CIPHERBIRD_ROOT}" cipherbird EXCLUDE_FROM_ALL)

add_executable(bench_core
        src/bench.c
        src/suite.cpp
        src/main.cpp
        src/cipherbird_symmetric.cpp
        src/cipherbird_asymmetric.cpp
        src/openssl.cpp
        src/openssl_aead.cpp
        src/openssl_public.cpp
        src/openssl_exchange.cpp
        src/libsodium.cpp
        src/libsodium_public.cpp
        src/liboqs.cpp
        src/blake3.cpp
        src/blst.cpp
        src/secp256k1.cpp
        src/flows_cipherbird.cpp
        src/flows_openssl.cpp
        src/flows_libsodium.cpp)
target_include_directories(bench_core PRIVATE src "${CIPHERBIRD_ROOT}/bridge")
target_compile_definitions(bench_core PRIVATE
        BENCH_BLST_VERSION="${BENCH_BLST_VERSION}"
        BENCH_SECP256K1_VERSION="${BENCH_SECP_VERSION_TEXT}")
target_link_libraries(bench_core PRIVATE crypto::cipherbird)
