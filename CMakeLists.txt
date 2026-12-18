cmake_minimum_required(VERSION 3.14)
project(huffman_compression_engine VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  set(WARN_FLAGS /W4)
else()
  set(WARN_FLAGS -Wall -Wextra -Wpedantic)
endif()

# Core library: min-heap, code table, crypto layer, encoder, decoder
add_library(huffman STATIC
  src/code_table.cpp
  src/crypto_handler.cpp
  src/encoder.cpp
  src/decoder.cpp)
target_include_directories(huffman PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(huffman PRIVATE ${WARN_FLAGS})

# Command line tool
add_executable(huff src/main.cpp)
target_link_libraries(huff PRIVATE huffman)
target_compile_options(huff PRIVATE ${WARN_FLAGS})

# Tests
enable_testing()
add_executable(huffman_tests tests/test_huffman.cpp)
target_link_libraries(huffman_tests PRIVATE huffman)
target_compile_options(huffman_tests PRIVATE ${WARN_FLAGS})
add_test(NAME unit_tests COMMAND huffman_tests)

find_program(BASH_EXECUTABLE bash)
if(BASH_EXECUTABLE)
  add_test(NAME file_format_roundtrip
           COMMAND ${BASH_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_formats.sh $<TARGET_FILE:huff>
           WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
endif()
