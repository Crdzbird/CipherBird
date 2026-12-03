# The Windows engine, handed to the Flutter tool (ffiPlugin), which copies it
# next to the app's executable; Dart opens it as cipherbird.dll. Where it
# comes from (built from the repository's sources, or the release asset
# pinned by SHA-256) is decided in ../cmake/cipherbird_engine.cmake.
cmake_minimum_required(VERSION 3.19)
project(cipherbird_library NONE)
include("${CMAKE_CURRENT_LIST_DIR}/../cmake/cipherbird_engine.cmake")

if(CMAKE_GENERATOR_PLATFORM MATCHES "^(ARM64|arm64)$")
  message(FATAL_ERROR "cipherbird: there is no Windows arm64 engine; build the app for x64")
endif()

cipherbird_resolve_engine(windows "cipherbird-windows-x64.dll" cipherbird.dll engine)
set(cipherbird_bundled_libraries "${engine}" PARENT_SCOPE)
