# Minimal iOS toolchain for cipherbird.
#
# Usage:
#   cmake -B build/ios \
#     -DCMAKE_TOOLCHAIN_FILE=cmake/ios.toolchain.cmake \
#     -DIOS_PLATFORM=OS               # OS | SIMULATOR | MAC
#
# IOS_PLATFORM values:
#   OS         — iOS device      (iphoneos SDK, arm64)
#   SIMULATOR  — iOS simulator   (iphonesimulator SDK, arm64+x86_64 fat)
#   MAC        - macOS           (macosx SDK, one arch per configure)
#   WATCHOS        watchOS device    (watchos SDK, one arch per configure)
#   WATCHSIMULATOR watchOS simulator (watchsimulator SDK, arm64)
#
# The macOS and watchOS platforms build one architecture per configure,
# chosen with -DIOS_ARCH (macOS: arm64 or x86_64; watchOS: arm64_32 or arm64;
# default arm64); for watchOS the build scripts lipo the results into one fat
# archive. -DIOS_SYSTEM_PROCESSOR overrides the
# CMAKE_SYSTEM_PROCESSOR a dependency sees (default: IOS_ARCH).

set(CMAKE_SYSTEM_NAME iOS)
# iOS CMake by default builds static libs unless told otherwise — we want that.
set(CMAKE_SYSTEM_VERSION 15.0)

if(NOT DEFINED IOS_PLATFORM)
    set(IOS_PLATFORM OS)
endif()

if(IOS_PLATFORM STREQUAL "OS")
    set(CMAKE_OSX_SYSROOT iphoneos)
    set(CMAKE_OSX_ARCHITECTURES "arm64")
    set(CMAKE_OSX_DEPLOYMENT_TARGET 15.0)
    set(CMAKE_SYSTEM_PROCESSOR arm64)
elseif(IOS_PLATFORM STREQUAL "SIMULATOR")
    # Apple Silicon Macs only — the simulator runs arm64 natively.
    # x86_64 simulator support would require per-arch builds + lipo, which
    # liboqs doesn't cleanly support in a single CMake invocation. Rosetta
    # handles any x86_64-only app binaries, so this is a non-issue in practice.
    set(CMAKE_OSX_SYSROOT iphonesimulator)
    set(CMAKE_OSX_ARCHITECTURES "arm64")
    set(CMAKE_OSX_DEPLOYMENT_TARGET 15.0)
    set(CMAKE_SYSTEM_PROCESSOR arm64)
elseif(IOS_PLATFORM STREQUAL "MAC")
    # Cache entries for the reason the watchOS branch gives. The deployment
    # target is the one the macOS engine links with (slice_min_version in
    # scripts/ios/lib/common.sh), so no dependency object asks for a newer
    # macOS than the dylib declares.
    set(CMAKE_SYSTEM_NAME Darwin)
    set(CMAKE_OSX_SYSROOT macosx CACHE STRING "" FORCE)
    if(NOT DEFINED IOS_ARCH)
        set(IOS_ARCH arm64)
    endif()
    set(CMAKE_OSX_ARCHITECTURES "${IOS_ARCH}" CACHE STRING "" FORCE)
    set(CMAKE_OSX_DEPLOYMENT_TARGET 12.0 CACHE STRING "" FORCE)
    set(CMAKE_SYSTEM_PROCESSOR "${IOS_ARCH}")
    list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES IOS_PLATFORM IOS_ARCH)
elseif(IOS_PLATFORM STREQUAL "WATCHOS" OR IOS_PLATFORM STREQUAL "WATCHSIMULATOR")
    # The OSX variables are cache entries here: a project that declares an old
    # cmake_minimum_required (BLAKE3, liboqs) runs with policy CMP0126 OLD,
    # where the Darwin platform module's own set(... CACHE) drops a plain
    # variable, and arm64_32 would silently build as the default arm64.
    set(CMAKE_SYSTEM_NAME watchOS)
    set(CMAKE_SYSTEM_VERSION 10.0)
    if(IOS_PLATFORM STREQUAL "WATCHOS")
        set(CMAKE_OSX_SYSROOT watchos CACHE STRING "" FORCE)
    else()
        set(CMAKE_OSX_SYSROOT watchsimulator CACHE STRING "" FORCE)
    endif()
    if(NOT DEFINED IOS_ARCH)
        set(IOS_ARCH arm64)
    endif()
    set(CMAKE_OSX_ARCHITECTURES "${IOS_ARCH}" CACHE STRING "" FORCE)
    set(CMAKE_OSX_DEPLOYMENT_TARGET 10.0 CACHE STRING "" FORCE)
    if(DEFINED IOS_SYSTEM_PROCESSOR)
        set(CMAKE_SYSTEM_PROCESSOR "${IOS_SYSTEM_PROCESSOR}")
    else()
        set(CMAKE_SYSTEM_PROCESSOR "${IOS_ARCH}")
    endif()
    # try_compile projects re-read this file; hand them the same platform.
    list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES IOS_PLATFORM IOS_ARCH IOS_SYSTEM_PROCESSOR)
else()
    message(FATAL_ERROR "IOS_PLATFORM must be OS, SIMULATOR, MAC, WATCHOS or WATCHSIMULATOR (got '${IOS_PLATFORM}')")
endif()

# Disable bitcode (Apple deprecated it)
set(CMAKE_XCODE_ATTRIBUTE_ENABLE_BITCODE NO)

# Always build position-independent for static libs that get linked into
# executables, frameworks, or extensions.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Keep internal symbols hidden so only CRYPTO_API-marked functions export.
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

# When cross-compiling, only search target sysroot for libs/includes, host
# tools for programs (so cmake itself, ninja, xcrun still work).
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

message(STATUS "iOS toolchain: platform=${IOS_PLATFORM} sdk=${CMAKE_OSX_SYSROOT} archs=${CMAKE_OSX_ARCHITECTURES}")
