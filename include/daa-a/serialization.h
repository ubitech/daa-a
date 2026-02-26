// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright 2025-2026 UBITECH Ltd (https://ubitech.eu)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
/**
 * @file serialization.h
 * @brief Serialization and deserialization functions for DAA-A structures.
 *
 * Provides functions to serialize and deserialize all major DAA-A data
 * structures for storage, transmission, or inter-process communication.
 *
 * Serialization format:
 *   - All multi-byte integers are in big-endian (network byte order)
 *   - Variable-length arrays are prefixed with a 4-byte length field
 *   - Fixed-size fields are written sequentially without padding
 */
#ifndef __SERIALIZATION_H__
#define __SERIALIZATION_H__

#include <stdint.h>
#include <stddef.h>
#include "daa-a/defines.h"

// ============================================================================
// ISSUER KEY SERIALIZATION
// ============================================================================

/**
 * @brief Serializes an issuer_key structure to a byte buffer.
 *
 * Format:
 *   [private_key1: 32 bytes]
 *   [public_key1: 129 bytes]
 *   [private_key2: 32 bytes]
 *   [public_key2: 129 bytes]
 *   [generator: 129 bytes]
 *
 * Total size: 451 bytes
 *
 * @param key      Pointer to the issuer_key to serialize.
 * @param buffer   Output buffer (must be at least 451 bytes).
 * @param buf_len  Size of the output buffer.
 * @return Number of bytes written, or -1 on error.
 */
int serialize_issuer_key(const issuer_key *key, uint8_t *buffer, size_t buf_len);

/**
 * @brief Deserializes an issuer_key structure from a byte buffer.
 *
 * @param buffer   Input buffer containing serialized issuer_key.
 * @param buf_len  Size of the input buffer.
 * @param key      Output issuer_key structure (caller-allocated).
 * @return Number of bytes read, or -1 on error.
 */
int deserialize_issuer_key(const uint8_t *buffer, size_t buf_len, issuer_key *key);

// ============================================================================
// DAA KEY SERIALIZATION
// ============================================================================

/**
 * @brief Serializes a daa_key structure to a byte buffer.
 *
 * Format:
 *   [secret_key: 32 bytes]
 *   [public_key: 65 bytes]
 *
 * Total size: 97 bytes
 *
 * @param key      Pointer to the daa_key to serialize.
 * @param buffer   Output buffer (must be at least 97 bytes).
 * @param buf_len  Size of the output buffer.
 * @return Number of bytes written, or -1 on error.
 */
int serialize_daa_key(const daa_key *key, uint8_t *buffer, size_t buf_len);

/**
 * @brief Deserializes a daa_key structure from a byte buffer.
 *
 * @param buffer   Input buffer containing serialized daa_key.
 * @param buf_len  Size of the input buffer.
 * @param key      Output daa_key structure (caller-allocated).
 * @return Number of bytes read, or -1 on error.
 */
int deserialize_daa_key(const uint8_t *buffer, size_t buf_len, daa_key *key);

// ============================================================================
// ATTRIBUTE KEYS SERIALIZATION
// ============================================================================

/**
 * @brief Serializes an attribute_keys structure to a byte buffer.
 *
 * Format:
 *   [num_attributes: 4 bytes]
 *   For each attribute:
 *     [secret_attribute_key: 32 bytes]
 *     [public_attribute_key: 65 bytes]
 *     [attribute_generator: 65 bytes]
 *     [attribute_value_len: 4 bytes]
 *     [attribute_value: variable]
 *
 * @param keys             Pointer to the attribute_keys to serialize.
 * @param num_attributes   Number of attributes.
 * @param buffer           Output buffer (allocated by this function).
 * @param buffer_len       Output: size of the allocated buffer.
 * @return Number of bytes written, or -1 on error.
 */
int serialize_attribute_keys(const attribute_keys *keys, size_t num_attributes, uint8_t **buffer, size_t *buffer_len);

/**
 * @brief Deserializes an attribute_keys structure from a byte buffer.
 *
 * @param buffer           Input buffer containing serialized attribute_keys.
 * @param buf_len          Size of the input buffer.
 * @param keys             Output: heap-allocated attribute_keys structure.
 * @param num_attributes   Output: number of attributes deserialized.
 * @return Number of bytes read, or -1 on error.
 */
int deserialize_attribute_keys(const uint8_t *buffer, size_t buf_len, attribute_keys **keys, size_t *num_attributes);

// ============================================================================
// DAA VC SERIALIZATION
// ============================================================================

/**
 * @brief Serializes a daa_vc structure to a byte buffer.
 *
 * Format:
 *   [Aw: 65 bytes]
 *   [Bw: 65 bytes]
 *   [Cw: 65 bytes]
 *   [Dw: 65 bytes]
 *   [num_attributes: 4 bytes]
 *   For each attribute:
 *     [Ew_k: 65 bytes]
 *   [cw_hat: 32 bytes]
 *   [sigmaw_hat: 32 bytes]
 *
 * @param vc               Pointer to the daa_vc to serialize.
 * @param num_attributes   Number of attributes.
 * @param buffer           Output buffer (allocated by this function).
 * @param buffer_len       Output: size of the allocated buffer.
 * @return Number of bytes written, or -1 on error.
 */
int serialize_daa_vc(const daa_vc *vc, size_t num_attributes, uint8_t **buffer, size_t *buffer_len);

/**
 * @brief Deserializes a daa_vc structure from a byte buffer.
 *
 * @param buffer           Input buffer containing serialized daa_vc.
 * @param buf_len          Size of the input buffer.
 * @param vc               Output: heap-allocated daa_vc structure.
 * @param num_attributes   Output: number of attributes deserialized.
 * @return Number of bytes read, or -1 on error.
 */
int deserialize_daa_vc(const uint8_t *buffer, size_t buf_len, daa_vc **vc, size_t *num_attributes);

// ============================================================================
// DAA VP SERIALIZATION
// ============================================================================

/**
 * @brief Serializes a daa_vp structure to a byte buffer.
 *
 * Format:
 *   [Aw_prime: 65 bytes]
 *   [Bw_prime: 65 bytes]
 *   [Cw_prime: 65 bytes]
 *   [Dw_prime: 65 bytes]
 *   [num_attributes: 4 bytes]
 *   For each attribute:
 *     [Ew_n_prime: 65 bytes]
 *   [s_0: 32 bytes]
 *   For each attribute:
 *     [disclosed_flag: 1 byte]
 *     If hidden (flag=0):
 *       [s_k: 32 bytes]
 *     If disclosed (flag=1):
 *       [x_k_len: 4 bytes]
 *       [x_k: variable]
 *   [c: 32 bytes]
 *
 * @param vp               Pointer to the daa_vp to serialize.
 * @param num_attributes   Number of attributes.
 * @param disclosed        Array of disclosure flags (0=hidden, 1=disclosed).
 * @param buffer           Output buffer (allocated by this function).
 * @param buffer_len       Output: size of the allocated buffer.
 * @return Number of bytes written, or -1 on error.
 */
int serialize_daa_vp(const daa_vp *vp, size_t num_attributes, const int *disclosed, uint8_t **buffer, size_t *buffer_len);

/**
 * @brief Deserializes a daa_vp structure from a byte buffer.
 *
 * @param buffer           Input buffer containing serialized daa_vp.
 * @param buf_len          Size of the input buffer.
 * @param vp               Output: heap-allocated daa_vp structure.
 * @param num_attributes   Output: number of attributes deserialized.
 * @param disclosed        Output: heap-allocated disclosure flags array.
 * @return Number of bytes read, or -1 on error.
 */
int deserialize_daa_vp(const uint8_t *buffer, size_t buf_len, daa_vp **vp, size_t *num_attributes, int **disclosed);

#endif // __SERIALIZATION_H__
