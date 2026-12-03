# The Linux engine, handed to the Flutter tool (ffiPlugin), which copies it
# into the app bundle's lib/ directory; Dart opens it as libcipherbird.so.
# Where it comes from (built from the repository's sources, or the release
# asset pinned by SHA-256) is decided in ../cmake/cipherbird_engine.cmake.
cmake_minimum_required(VERSION 3.19)
project(cipherbird_library NONE)
include("${CMAKE_CURRENT_LIST_DIR}/../cmake/cipherbird_engine.cmake")

if(FLUTTER_TARGET_PLATFORM STREQUAL "linux-arm64" OR (NOT FLUTTER_TARGET_PLATFORM AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$"))
  set(CIPHERBIRD_LINUX_SLOT arm64)
else()
  set(CIPHERBIRD_LINUX_SLOT x64)
endif()
cmake_host_system_information(RESULT host_arch QUERY OS_PLATFORM)
if(host_arch MATCHES "^(aarch64|arm64)$")
  set(host_slot arm64)
else()
  set(host_slot x64)
endif()
get_filename_component(repository "${CIPHERBIRD_PLUGIN_ROOT}/../../.." ABSOLUTE)
cipherbird_engine_mode(mode "${repository}")
if(mode STREQUAL "source" AND NOT host_slot STREQUAL CIPHERBIRD_LINUX_SLOT)
  message(FATAL_ERROR
    "cipherbird: the engine is built from source for the host (${host_slot}), not for ${CIPHERBIRD_LINUX_SLOT}; "
    "build on a ${CIPHERBIRD_LINUX_SLOT} host or set CIPHERBIRD_ENGINE=download")
endif()

cipherbird_resolve_engine(linux "libcipherbird-linux-${CIPHERBIRD_LINUX_SLOT}.so" libcipherbird.so engine)
set(cipherbird_bundled_libraries "${engine}" PARENT_SCOPE)
