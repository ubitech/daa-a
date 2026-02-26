# SPDX-License-Identifier: Apache-2.0
#
# Copyright 2025-2026 UBITECH Ltd (https://ubitech.eu)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
cmake_policy(SET CMP0135 NEW)
cmake_minimum_required(VERSION 3.16)
project(daa-a C)

set(CMAKE_C_STANDARD 99)

# Compiler options and definitions
add_compile_options(
    -Wall
    -Wno-sign-compare
    -Wno-comment
    -Wno-unused-function
    -Wno-write-strings
    -O3
    -v
    -fexceptions
)

# Build options
option(BUILD_LIBRARY_ONLY "Build only the library without the executable" OFF)

# AddressSanitizer and UndefinedBehaviorSanitizer options
option(DAA_A_ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(DAA-A_ENABLE_UBSAN "Enable UBSanitizer" OFF)

if(DAA-A_ENABLE_ASAN)
    add_compile_options(-fsanitize=address)
    add_link_options(-fsanitize=address)
endif()
if(DAA-A_ENABLE_UBSAN)
    add_compile_options(-fsanitize=undefined)
    add_link_options(-fsanitize=undefined)
endif()

# Prefer stricter warnings in development
add_compile_options(
    -Wall -Wextra -Wpedantic
    -Wshadow -Wpointer-arith -Wcast-qual -Wvla
)



# mbedTLS setup
if(NOT (MBEDTLS_INCLUDE_PATH AND MBEDTLS_LIB_PATH))
    include(cmake/mbedTLS.cmake)
    list(APPEND DEPENDENCY_LIST "MBEDTLS")
endif()

message(STATUS "MBEDTLS_INCLUDE_PATH: ${MBEDTLS_INCLUDE_PATH}")
message(STATUS "MBEDTLS_LIB_PATH: ${MBEDTLS_LIB_PATH}")

# MIRACL Core setup
if(NOT (MIRACL_INCLUDE_PATH AND MIRACL_LIB_PATH))
    include(cmake/core.cmake)
    list(APPEND DEPENDENCY_LIST "MIRACL")
endif()

message(STATUS "MIRACL_INCLUDE_PATH: ${MIRACL_INCLUDE_PATH}")
message(STATUS "MIRACL_LIB_PATH: ${MIRACL_LIB_PATH}")

# Include and link directories
include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${MBEDTLS_INCLUDE_PATH}
    ${MIRACL_INCLUDE_PATH}
)

link_directories(
    ${MBEDTLS_LIB_PATH}
    ${MIRACL_LIB_PATH}
)

# Library source files
set(DAA_LIB_SOURCES
    src/daa-a.c
    src/vc_issuer.c
    src/cryptoutils.c
    src/serialization.c
)

# Static library target
add_library(daa-a-lib STATIC ${DAA_LIB_SOURCES})
set_target_properties(daa-a-lib PROPERTIES OUTPUT_NAME daa-a)
target_include_directories(daa-a-lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)


# Ensure external dependencies are built before compiling library sources
if(DEPENDENCY_LIST)
    foreach(dep ${DEPENDENCY_LIST})
        if(dep STREQUAL "MBEDTLS")
            add_dependencies(daa-a-lib MBEDTLS)
            # add_dependencies(daa-a-shared MBEDTLS)
        elseif(dep STREQUAL "MIRACL")
            add_dependencies(daa-a-lib MIRACL_CORE_PROJECT)
            # add_dependencies(daa-a-shared MIRACL_CORE_PROJECT)
        endif()
    endforeach()
endif()

# Executable targets (optional)
if(NOT BUILD_LIBRARY_ONLY)
    # Original demo executable
    add_executable(daa-a app/main.c)
    target_link_libraries(daa-a
        daa-a-lib
        ${MIRACL_LIB_PATH}/core.a
        mbedtls
        mbedcrypto
        Threads::Threads
    )
    
    # Test executable for serialization
    add_executable(test_serialization app/test_serialization.c)
    target_link_libraries(test_serialization
        daa-a-lib
        ${MIRACL_LIB_PATH}/core.a
        mbedtls
        mbedcrypto
        Threads::Threads
    )
    
    # Issuer server (HTTP-based)
    add_executable(issuer_server app/issuer_server.c)
    target_link_libraries(issuer_server
        daa-a-lib
        ${MIRACL_LIB_PATH}/core.a
        mbedtls
        mbedcrypto
        Threads::Threads
    )
    
    # Wallet/Holder server (HTTP-based)
    add_executable(holder_server app/wallet.c)
    target_link_libraries(holder_server
        daa-a-lib
        ${MIRACL_LIB_PATH}/core.a
        mbedtls
        mbedcrypto
        Threads::Threads
    )
    
    # Verifier server (HTTP-based)
    add_executable(verifier_server app/verifier_server.c)
    target_link_libraries(verifier_server
        daa-a-lib
        ${MIRACL_LIB_PATH}/core.a
        mbedtls
        mbedcrypto
        Threads::Threads
    )
endif()

# Detect Mbed TLS version to guard MBEDTLS_PRIVATE usage
include(CheckIncludeFile)
check_include_file("mbedtls/version.h" HAVE_MBEDTLS_VERSION_H)
if(HAVE_MBEDTLS_VERSION_H)
    add_compile_definitions(HAVE_MBEDTLS_VERSION_H)
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)
