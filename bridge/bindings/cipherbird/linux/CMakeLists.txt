# The prebuilt Linux engine, bundled into the app's lib/ directory by the
# Flutter tool (ffiPlugin). The Dart side opens it as libcipherbird.so.
cmake_minimum_required(VERSION 3.14)
project(cipherbird_library NONE)

if(FLUTTER_TARGET_PLATFORM STREQUAL "linux-arm64" OR (NOT FLUTTER_TARGET_PLATFORM AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$"))
  set(cipherbird_slot arm64)
else()
  set(cipherbird_slot x64)
endif()
set(cipherbird_engine "${CMAKE_CURRENT_SOURCE_DIR}/${cipherbird_slot}/libcipherbird.so")
if(NOT EXISTS "${cipherbird_engine}")
  message(FATAL_ERROR "cipherbird: no Linux ${cipherbird_slot} engine at ${cipherbird_engine}")
endif()

set(cipherbird_bundled_libraries "${cipherbird_engine}" PARENT_SCOPE)
