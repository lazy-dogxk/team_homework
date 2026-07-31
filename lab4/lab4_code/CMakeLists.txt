cmake_minimum_required(VERSION 3.16)
project(sm3_lab4 C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(sm3 STATIC
    src/sm3.c
    src/sm3_dispatch.c
    src/sm3_neon.c
    src/sm3_avx2.c
    src/sm3_avx512.c
)
target_include_directories(sm3 PUBLIC include PRIVATE src)
target_compile_options(sm3 PRIVATE -O3 -Wall -Wextra -Wpedantic)

add_executable(test_sm3 test/test_sm3.c)
target_link_libraries(test_sm3 PRIVATE sm3)

add_executable(bench_sm3 benchmark/bench_sm3.c)
target_link_libraries(bench_sm3 PRIVATE sm3)

enable_testing()
add_test(NAME sm3_correctness COMMAND test_sm3)
