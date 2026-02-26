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
 * @file defines.h
 * @brief Core data structure definitions for the DAA-A (Direct Anonymous
 *        Attestation - variant A) cryptographic scheme.
 *
 * All structures use fixed-size byte arrays for portability and to avoid
 * exposing library-specific types (mbedtls, MIRACL) in the public API.
 *
 * Curve: BN-P256 (Barreto-Naehrig 256-bit pairing-friendly curve)
 *   - G1 points serialized as 65-byte uncompressed (0x04 || X || Y)
 *   - G2 points serialized as 129 bytes (MIRACL Core octet format)
 *   - Scalars serialized as 32-byte big-endian integers
 */
#ifndef __DEFINES_H__
#define __DEFINES_H__

#include <stdint.h>

/** Serialized length of a G2 point on FP256BN (uncompressed, MIRACL format). */
#define ECP2_FP256BN_LENGTH 129

/** Serialized length of a G1 point on FP256BN (uncompressed: 0x04 || X || Y). */
#define ECP_FP256BN_LENGTH 65

/** Byte length of a 256-bit scalar (curve order / field element). */
#define BIG256BN_LENGTH 32

/**
 * @brief Issuer key pair for DAA credential issuance.
 *
 * The issuer holds two independent key pairs (u, U_hat) and (v, V_hat) in G2,
 * plus the G2 generator used to derive them.
 *   - private_key1 (u): first issuer secret scalar
 *   - public_key1 (U_hat = G0_hat * u): first issuer public key in G2
 *   - private_key2 (v): second issuer secret scalar
 *   - public_key2 (V_hat = G0_hat * v): second issuer public key in G2
 *   - generator (G0_hat): G2 generator point
 */
typedef struct issuer_key {
    uint8_t private_key1[BIG256BN_LENGTH];
    uint8_t public_key1[ECP2_FP256BN_LENGTH];
    uint8_t private_key2[BIG256BN_LENGTH];
    uint8_t public_key2[ECP2_FP256BN_LENGTH];
    uint8_t generator[ECP2_FP256BN_LENGTH];
} issuer_key;

/**
 * @brief DAA context holding BN-P256 elliptic curve parameters.
 *
 * Initialized once via new_daa_context() and shared across all operations.
 * Contains the field prime p, the subgroup order, Weierstrass coefficients
 * (a, b), and the base-point coordinates (gX, gY).
 */
typedef struct daa_context {
    uint8_t       bnp256_p[BIG256BN_LENGTH];       /**< Field prime p */
    uint8_t       BNP256_ORDER[BIG256BN_LENGTH];    /**< Subgroup order n */
    unsigned char bnp256_a[1];  /**< Weierstrass coefficient a (= 0x00) */
    unsigned char bnp256_b[1];  /**< Weierstrass coefficient b (= 0x03) */
    unsigned char bnp256_gX[1]; /**< Generator X coordinate */
    unsigned char bnp256_gY[1]; /**< Generator Y coordinate */
    int           signature_len;/**< Signature/scalar length in bytes (32) */
} daa_context;

/**
 * @brief User DAA key pair in G1.
 *
 *   - secret_key (x): random scalar mod order
 *   - public_key (X = G * x): corresponding G1 point
 */
typedef struct daa_key {
    uint8_t secret_key[BIG256BN_LENGTH];
    uint8_t public_key[ECP_FP256BN_LENGTH];
} daa_key;

/**
 * @brief Per-attribute key material.
 *
 * For each of num_attributes attributes:
 *   - secret_attribute_keys[k]: attribute secret scalar x_k
 *   - public_attribute_keys[k]: attribute public key (G_k * x_k) in G1
 *   - attribute_generators[k]:  per-attribute generator G_k in G1
 *
 * All inner arrays are heap-allocated; free with free_attribute_keys().
 */
typedef struct attribute_keys{
    uint8_t **secret_attribute_keys;
    uint8_t **public_attribute_keys;
    uint8_t **attribute_generators;
    char **attribute_values;
} attribute_keys;

/**
 * @brief DAA Verifiable Credential issued by the issuer.
 *
 * Contains the credential body (Aw, Bw, Cw, Dw), per-attribute
 * commitments Ew_k, and a Schnorr proof-of-knowledge (cw_hat, sigmaw_hat)
 * binding the credential to the issuer's secret.
 *
 *   Aw  = G * t            (random base)
 *   Bw  = Aw * v           (blinded by issuer secret v)
 *   Cw  = Aw * u + Dw * u  (bound by issuer secret u)
 *   Dw  = GAMMA * (v*t)    (blinded combined public key)
 *   Ew_k[k] = G_k * (v*t)  (per-attribute commitment)
 */
typedef struct daa_vc
{
    uint8_t Aw[ECP_FP256BN_LENGTH];
    uint8_t Bw[ECP_FP256BN_LENGTH];
    uint8_t Cw[ECP_FP256BN_LENGTH];
    uint8_t Dw[ECP_FP256BN_LENGTH];
    uint8_t **Ew_k;                     /**< Array of num_attributes G1 points */
    uint8_t cw_hat[BIG256BN_LENGTH];    /**< Schnorr challenge hash */
    uint8_t sigmaw_hat[BIG256BN_LENGTH];/**< Schnorr response scalar */
} daa_vc;

/**
 * @brief DAA Verification Proof (presentation token).
 *
 * Produced by the holder to prove possession of a valid credential while
 * selectively disclosing or hiding individual attributes.
 *
 * The prime (') components are the original credential elements re-randomized
 * by a fresh blinding factor alpha:
 *   Xw' = Xw * alpha   (for X in {A, B, C, D, E_k})
 *
 * For each attribute k:
 *   - Hidden  (disclosed[k]==0): s_k[k] = omega_k - c * x_k mod order
 *   - Disclosed (disclosed[k]==1): x_k[k] = attribute secret (plaintext)
 *
 *   s_0  = omega_0 - c * x mod order  (user secret key response)
 *   c    = H(Aw'||Bw'||Cw'||Dw'||Ew_k'||R0||challenge)
 */
typedef struct daa_vp
{
    uint8_t Aw_prime[ECP_FP256BN_LENGTH];
    uint8_t Bw_prime[ECP_FP256BN_LENGTH];
    uint8_t Cw_prime[ECP_FP256BN_LENGTH];
    uint8_t Dw_prime[ECP_FP256BN_LENGTH];
    uint8_t **Ew_n_prime;               /**< Re-randomized per-attribute points */
    uint8_t s_0[BIG256BN_LENGTH];       /**< User key Schnorr response */
    uint8_t **s_k;                      /**< Per-attribute Schnorr responses (hidden) */
    char **x_k;                      /**< Per-attribute value (disclosed) */
    uint8_t c[BIG256BN_LENGTH];         /**< Fiat-Shamir challenge hash */
} daa_vp;

#endif // __DEFINES_H__
