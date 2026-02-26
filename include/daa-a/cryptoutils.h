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
 * @file cryptoutils.h
 * @brief Low-level cryptographic utility functions for the DAA-A library.
 *
 * Provides thread-safe random number generation (CTR_DRBG backed by
 * OS entropy via Mbed TLS), custom BN-P256 elliptic curve group
 * construction, random group element generation, and point negation.
 */
#ifndef __CRYPTOUTILS_H__
#define __CRYPTOUTILS_H__

#include <stdint.h>
#include <stddef.h>
#include <mbedtls/ecp.h>
#include "daa-a/defines.h"

/**
 * @brief Generates cryptographically secure random bytes.
 *
 * Uses a long-lived, thread-safe CTR_DRBG instance (lazily initialized
 * on first call, cleaned up via atexit). Conforms to the mbedtls RNG
 * callback signature so it can be passed directly to mbedtls_ecp_mul().
 *
 * @param p_rng     Optional RNG context (unused, may be NULL).
 * @param output    Buffer to fill with random bytes.
 * @param bytes_num Number of bytes to generate.
 * @return 0 on success, -1 on failure.
 */
int random_bytes(void* p_rng, unsigned char* output, size_t bytes_num);


/**
 * @brief Hashes input data to produce a scalar suitable for use in the BN-P256 curve.
 *
 * Implements the expand_message_xmd logic (RFC 9380) using 48-byte over-sampling 
 * to ensure a uniform distribution modulo the curve order.
 *
 * @param ctx        Pointer to initialized DAA context containing curve order.
 * @param msg        Input message/data to hash.
 * @param msg_len    Length of the input message.
 * @param dst        Domain Separation Tag (DST).
 * @param dst_len    Length of the DST.
 * @param out_scalar Output buffer (must be BIG256BN_LENGTH bytes).
 * @return 0 on success, nonzero on failure.
 */
int hash_to_field_bnp256(daa_context *ctx, const uint8_t *msg, size_t msg_len, 
                         const uint8_t *dst, size_t dst_len, uint8_t *out_scalar);
/**
 * @brief Generates a uniformly random integer in [0, mod) as big-endian bytes.
 *
 * @param out     Output buffer (must be at least modlen bytes).
 * @param outlen  Receives the actual number of bytes written.
 * @param mod     Modulus value as big-endian byte array.
 * @param modlen  Length of the modulus in bytes.
 * @return 0 on success, -1 on failure.
 */
int random_bytes_mod(uint8_t* out, size_t* outlen, const uint8_t* mod, size_t modlen);

/**
 * @brief Constructs an mbedtls_ecp_group for the custom BN-P256 curve.
 *
 * Allocates and populates an ECP group from the parameters stored in the
 * DAA context. Uses MBEDTLS_PRIVATE() accessors (requires Mbed TLS 3.x).
 *
 * @param ctx  DAA context holding curve parameters.
 * @param grp  Output: heap-allocated group. Caller must free with
 *             free_ec_group_bnp256().
 * @return 0 on success, nonzero on failure.
 */
int get_ec_group_bnp256(daa_context* ctx, mbedtls_ecp_group** grp);

/**
 * @brief Frees an ECP group previously allocated by get_ec_group_bnp256().
 *
 * Releases all MPI fields, the generator point, and the group struct itself.
 * Safe to call with NULL (no-op).
 *
 * @param grp Pointer to the group to free, or NULL.
 */
void free_ec_group_bnp256(mbedtls_ecp_group* grp);

/**
 * @brief Generates a random G1 point by scalar-multiplying the base generator.
 *
 * Produces a point P = G * r where r is a random scalar mod curve order.
 *
 * @param ctx        DAA context with curve parameters.
 * @param generator  Output: heap-allocated ECP_FP256BN_LENGTH-byte buffer.
 *                   Caller must free().
 * @return 0 on success, nonzero on failure.
 */
int get_group_generator(daa_context *ctx, uint8_t **generator);


/**
 * @brief Computes elliptic curve point negation: R = -P.
 *
 * Negation over the prime field: Y_R = p - Y_P.
 * If P is the point at infinity, R is set to infinity.
 *
 * @param grp  Elliptic curve group providing the field modulus.
 * @param R    Output point (may alias P for in-place negation).
 * @param P    Input point to negate.
 * @return 0 on success, nonzero on failure.
 */
int ecp_negate(const mbedtls_ecp_group* grp, mbedtls_ecp_point* R, mbedtls_ecp_point* P);

#endif // __CRYPTOUTILS_H__
