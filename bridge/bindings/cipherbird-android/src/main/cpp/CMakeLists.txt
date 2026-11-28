cmake_minimum_required(VERSION 3.22.1)
project(cipherbird_jni LANGUAGES CXX)

# libcipherbird_jni.so: the JNI glue between cipherbird.Jni and the C ABI of
# the unchanged engine, libcipherbird_c.so, which it links dynamically. The
# engine comes prebuilt per ABI from scripts/android/build_aar.sh.

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CIPHERBIRD_BRIDGE_DIR "${CMAKE_CURRENT_LIST_DIR}/../../../../..")
if(NOT CIPHERBIRD_ENGINE_DIR)
    message(FATAL_ERROR "CIPHERBIRD_ENGINE_DIR is not set")
endif()
set(_engine "${CIPHERBIRD_ENGINE_DIR}/${ANDROID_ABI}/libcipherbird_c.so")
if(NOT EXISTS "${_engine}")
    message(FATAL_ERROR "No engine at ${_engine}. Run scripts/android/build_aar.sh first.")
endif()

add_library(cipherbird_c SHARED IMPORTED)
set_target_properties(cipherbird_c PROPERTIES IMPORTED_LOCATION "${_engine}")

add_library(cipherbird_jni SHARED
    jni_onload.cpp
    jni_support.cpp
    jni_hash.cpp
    jni_aead.cpp
    jni_sign.cpp
    jni_kem.cpp
    jni_zstd.cpp
)
target_include_directories(cipherbird_jni PRIVATE "${CIPHERBIRD_BRIDGE_DIR}")
target_link_libraries(cipherbird_jni PRIVATE cipherbird_c)
target_compile_options(cipherbird_jni PRIVATE
    -Wall -Wextra -Werror -O2
    -fvisibility=hidden -fvisibility-inlines-hidden
    -fstack-protector-strong
    -fno-exceptions -fno-rtti
)
target_link_options(cipherbird_jni PRIVATE
    "-Wl,--version-script,${CMAKE_CURRENT_LIST_DIR}/cipherbird_jni.map"
    -Wl,--no-undefined
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
    -Wl,-z,max-page-size=16384
)
