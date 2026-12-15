# The c-abi benchmark: CipherBird through its C ABI, against the engine
# CIPHERBIRD_LIBRARY names, loaded with dlopen. Only the header
# bridge/cipherbird_c.h is needed at build time. Build it through
# bench/c-abi/run.sh.
cmake_minimum_required(VERSION 4.1)
project(cipherbird_bench_c_abi LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

get_filename_component(CIPHERBIRD_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

add_executable(bench_c_abi
        ../core/src/bench.c
        src/engine.c
        src/main.c
        src/symmetric.c
        src/asymmetric.c
        src/post_quantum.c
        src/flows.c)
target_include_directories(bench_c_abi PRIVATE src ../core/src "${CIPHERBIRD_ROOT}/bridge")
target_link_libraries(bench_c_abi PRIVATE ${CMAKE_DL_LIBS})
