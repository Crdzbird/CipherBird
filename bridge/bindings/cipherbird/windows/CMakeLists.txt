# The prebuilt Windows engine, copied next to the app's executable by the
# Flutter tool (ffiPlugin). The Dart side opens it as cipherbird.dll.
cmake_minimum_required(VERSION 3.14)
project(cipherbird_library NONE)

if(CMAKE_GENERATOR_PLATFORM MATCHES "^(ARM64|arm64)$")
  message(FATAL_ERROR "cipherbird: no Windows arm64 engine is shipped; build the app for x64")
endif()
set(cipherbird_engine "${CMAKE_CURRENT_SOURCE_DIR}/x64/cipherbird.dll")
if(NOT EXISTS "${cipherbird_engine}")
  message(FATAL_ERROR "cipherbird: no Windows x64 engine at ${cipherbird_engine}")
endif()

set(cipherbird_bundled_libraries "${cipherbird_engine}" PARENT_SCOPE)
