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
 * @file daa-a.c
 * @brief Core implementation of DAA-A (Direct Anonymous Attestation - Variant A) operations.
 */

#include "daa-a/daa-a.h"
#include "daa-a/cryptoutils.h"
#include "daa-a/defines.h"

#include <ecp2_FP256BN.h>
#include <ecp_FP256BN.h>
#include <fp12_FP256BN.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/ecp.h>
#include <mbedtls/sha256.h>
#include <pair_FP256BN.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stddef.h>
#include <mbedtls/error.h>
#include <mbedtls/platform_util.h>

/* ---------------------------------------------------------------------------
 * DAA Context Lifecycle
 * --------------------------------------------------------------------------- */

/**
 * @brief Allocate and initialise a new DAA context.
 *
 * Populates the context with BNP256 curve parameters (order, prime, generator
 * coordinates, curve coefficients) and sets the signature length.
 *
 * @return Pointer to a newly allocated daa_context, or NULL on allocation failure.
 *         The caller must free it with free_daa_context().
 */
daa_context* new_daa_context(void) {
    daa_context* ctx = (daa_context*)malloc(sizeof(daa_context));
    if (ctx == NULL) {
        return NULL;
    }

    const uint8_t BNP256_ORDER[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFC, 0xF0, 0xCD, 0x46, 0xE5, 0xF2, 0x5E, 0xEE, 0x71, 0xA4, 0x9E,
        0x0C, 0xDC, 0x65, 0xFB, 0x12, 0x99, 0x92, 0x1A, 0xF6, 0x2D, 0x53, 0x6C, 0xD1, 0x0B, 0x50, 0x0D
    };

    const uint8_t bnp256_p[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFC, 0xF0, 0xCD, 0x46, 0xE5, 0xF2, 0x5E, 0xEE, 0x71, 0xA4, 0x9F,
        0x0C, 0xDC, 0x65, 0xFB, 0x12, 0x98, 0x0A, 0x82, 0xD3, 0x29, 0x2D, 0xDB, 0xAE, 0xD3, 0x30, 0x13
    };

    memcpy(ctx->BNP256_ORDER, BNP256_ORDER, 32);
    memcpy(ctx->bnp256_p, bnp256_p, 32);
    ctx->signature_len = 32;
    ctx->bnp256_a[0]   = 0x00;
    ctx->bnp256_b[0]   = 0x03;
    ctx->bnp256_gX[0]  = 0x01;
    ctx->bnp256_gY[0]  = 0x02;

    return ctx;
}

/**
 * @brief Free a DAA context and securely clear its contents.
 *
 * @param ctx Context to free. Safe to pass NULL.
 */
void free_daa_context(daa_context* ctx) {
    if (ctx != NULL) {
        // Clear curve parameters although they are public
        mbedtls_platform_zeroize(ctx, sizeof(daa_context));
        free(ctx);
    }
}

/* ---------------------------------------------------------------------------
 * Key Generation
 * --------------------------------------------------------------------------- */

/**
 * @brief Generate a DAA key pair (secret key + public key) on BNP256.
 *
 * Samples a random scalar modulo the curve order as the secret key, then
 * computes the public key Q = d * G.
 *
 * @param ctx DAA context with curve parameters.
 * @param out Output key pair (secret_key and public_key fields are filled).
 * @return 0 on success, non-zero mbedTLS error code on failure.
 */
int create_daa_key(daa_context* ctx, daa_key* out) {
    int ret = 0;
    size_t olen;
    mbedtls_ecp_group* grp = NULL;
    mbedtls_ecp_point Q;
    mbedtls_mpi d;

    if (ctx == NULL || out == NULL) {
        return -1;
    }

    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);

    ret = get_ec_group_bnp256(ctx, &grp);
    if (ret != 0) {
        goto cleanup;
    }

    // Generate secret key: random bytes mod curve order
    ret = random_bytes_mod(out->secret_key, &olen, ctx->BNP256_ORDER, sizeof(out->secret_key));
    if (ret != 0) {
        goto cleanup;
    }

    ret = mbedtls_mpi_read_binary(&d, out->secret_key, sizeof(out->secret_key));
    if (ret != 0) {
        goto cleanup;
    }

    // Public Key Q = d * G
    ret = mbedtls_ecp_mul(grp, &Q, &d, &grp->G, random_bytes, NULL);
    if (ret != 0) {
        goto cleanup;
    }

    ret = mbedtls_ecp_point_write_binary(grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out->public_key, sizeof(out->public_key));
    if (ret != 0) {
        goto cleanup;
    }

cleanup:
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    free_ec_group_bnp256(grp);
    if (ret != 0) {
        mbedtls_platform_zeroize(out, sizeof(daa_key));
    }
    return ret;
}

/**
 * @brief Generate per-attribute cryptographic keys and generators.
 *
 * For each attribute:
 *   1. Generates a random generator G_i = G * r_i.
 *   2. Derives a secret attribute scalar x_i = hash_to_field(attribute_value).
 *   3. Computes the public attribute key X_i = G_i * x_i.
 *
 * @param ctx              DAA context with curve parameters.
 * @param num_attributes   Number of attributes.
 * @param attribute_values Array of human-readable attribute strings.
 * @param out              Output: pointer to a newly allocated attribute_keys struct.
 *                         Caller must free with free_attribute_keys().
 * @return 0 on success, non-zero on failure.
 */
int create_attribute_keys(daa_context* ctx, size_t num_attributes, char **attribute_values, attribute_keys** out) {
    int ret = 0;
    mbedtls_ecp_group* grp = NULL;
    mbedtls_mpi secret_attr_mpi;
    mbedtls_ecp_point ecp;
    attribute_keys* keys = NULL;
    const uint8_t ATTR_DST[] = "DAA-BNP256-ATTR-DERIVATION-V1";

    if (ctx == NULL || out == NULL || num_attributes == 0 || attribute_values == NULL) {
        return -1;
    }

    mbedtls_mpi_init(&secret_attr_mpi);
    mbedtls_ecp_point_init(&ecp);

    ret = get_ec_group_bnp256(ctx, &grp);
    if (ret != 0) {
        goto cleanup;
    }

    keys = (attribute_keys*)malloc(sizeof(attribute_keys));
    if (keys == NULL) {
        ret = -1;
        goto cleanup;
    }
    memset(keys, 0, sizeof(attribute_keys));

    keys->secret_attribute_keys = (uint8_t**)calloc(num_attributes, sizeof(uint8_t*));
    keys->public_attribute_keys = (uint8_t**)calloc(num_attributes, sizeof(uint8_t*));
    keys->attribute_generators  = (uint8_t**)calloc(num_attributes, sizeof(uint8_t*));
    keys->attribute_values      = (char**)calloc(num_attributes, sizeof(char*));

    if (!keys->secret_attribute_keys || !keys->public_attribute_keys || !keys->attribute_generators || !keys->attribute_values) {
        ret = -1;
        goto cleanup;
    }

    for (size_t i = 0; i < num_attributes; i++) {
        keys->secret_attribute_keys[i] = (uint8_t*)malloc(MODBYTES_256_56);
        keys->public_attribute_keys[i] = (uint8_t*)malloc(ECP_FP256BN_LENGTH);
        keys->attribute_generators[i]  = (uint8_t*)malloc(ECP_FP256BN_LENGTH);

        if (!keys->secret_attribute_keys[i] || !keys->public_attribute_keys[i] || !keys->attribute_generators[i]) {
            ret = -1;
            goto cleanup;
        }

        // Copy attribute value
        if (attribute_values && attribute_values[i]) {
            keys->attribute_values[i] = (char*)malloc(strlen(attribute_values[i]) + 1);
            if (!keys->attribute_values[i]) {
                ret = -1;
                goto cleanup;
            }
            strcpy(keys->attribute_values[i], attribute_values[i]);
        } else {
            keys->attribute_values[i] = NULL;
        }

        size_t olen = 0;
        // 1. Generate attribute generator random scalar
        ret = random_bytes_mod(keys->secret_attribute_keys[i], &olen, ctx->BNP256_ORDER, MODBYTES_256_56);
        if (ret != 0) goto cleanup;

        ret = mbedtls_mpi_read_binary(&secret_attr_mpi, keys->secret_attribute_keys[i], MODBYTES_256_56);
        if (ret != 0) goto cleanup;

        // Generator G_i = G * random
        ret = mbedtls_ecp_mul(grp, &ecp, &secret_attr_mpi, &grp->G, random_bytes, NULL);
        if (ret != 0) goto cleanup;

        ret = mbedtls_ecp_point_write_binary(grp, &ecp, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, keys->attribute_generators[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;

        // 2. Generate actual secret attribute key x_i
        ret = hash_to_field_bnp256(ctx, 
                               (const uint8_t *)attribute_values[i], 
                               strlen(attribute_values[i]), 
                               ATTR_DST, 
                               sizeof(ATTR_DST) - 1, 
                               keys->secret_attribute_keys[i]);
        if (ret != 0) goto cleanup;

        ret = mbedtls_mpi_read_binary(&secret_attr_mpi, keys->secret_attribute_keys[i], MODBYTES_256_56);
        if (ret != 0) goto cleanup;

        // Public attribute key X_i = G_i * x_i
        ret = mbedtls_ecp_mul(grp, &ecp, &secret_attr_mpi, &ecp, random_bytes, NULL);
        if (ret != 0) goto cleanup;

        ret = mbedtls_ecp_point_write_binary(grp, &ecp, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, keys->public_attribute_keys[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
    }

    *out = keys;
    keys = NULL; // Prevent cleanup from freeing on success

cleanup:
    if (keys != NULL) {
        free_attribute_keys(keys, num_attributes);
    }
    mbedtls_mpi_free(&secret_attr_mpi);
    mbedtls_ecp_point_free(&ecp);
    free_ec_group_bnp256(grp);
    return ret;
}

/**
 * @brief Free an attribute_keys structure and all its dynamically allocated members.
 *
 * Secret attribute keys are securely zeroed before freeing.
 *
 * @param keys           The attribute_keys structure to free. Safe to pass NULL.
 * @param num_attributes Number of attributes stored in the structure.
 * @return 0.
 */
int free_attribute_keys(attribute_keys* keys, size_t num_attributes) {
    if (keys == NULL) {
        return 0;
    }

    if (keys->secret_attribute_keys != NULL) {
        for (size_t i = 0; i < num_attributes; i++) {
            if (keys->secret_attribute_keys[i] != NULL) {
                mbedtls_platform_zeroize(keys->secret_attribute_keys[i], MODBYTES_256_56);
                free(keys->secret_attribute_keys[i]);
            }
        }
        free(keys->secret_attribute_keys);
    }
    if (keys->attribute_values != NULL) {
        for (size_t i = 0; i < num_attributes; i++) {
            if (keys->attribute_values[i] != NULL) {
                free(keys->attribute_values[i]);
            }
        }
        free(keys->attribute_values);
    }

    if (keys->public_attribute_keys != NULL) {
        for (size_t i = 0; i < num_attributes; i++) {
            free(keys->public_attribute_keys[i]);
        }
        free(keys->public_attribute_keys);
    }

    if (keys->attribute_generators != NULL) {
        for (size_t i = 0; i < num_attributes; i++) {
            free(keys->attribute_generators[i]);
        }
        free(keys->attribute_generators);
    }

    free(keys);
    return 0;
}

/* ---------------------------------------------------------------------------
 * Proof Operations
 * --------------------------------------------------------------------------- */

/**
 * @brief Compute the combined public key GAMMA.
 *
 * GAMMA = user_public_key + Σ(attribute_public_key_i) for i in [0..n).
 * This aggregated key is used during credential issuance and verification.
 *
 * @param ctx            DAA context.
 * @param daa_keypair    User's DAA key pair (public key used).
 * @param attr_keys      Attribute keys (public attribute keys summed).
 * @param num_attributes Number of attributes.
 * @param GAMMA_out      Output: newly allocated ECP_FP256BN_LENGTH-byte buffer
 *                       holding the serialised GAMMA point.  Caller must free().
 * @return 0 on success, non-zero on failure.
 */
int compute_GAMMA(daa_context *ctx, daa_key *daa_keypair, attribute_keys *attr_keys, size_t num_attributes, uint8_t **GAMMA_out) {
    int ret = 0;
    size_t olen = 0;
    mbedtls_ecp_group* grp = NULL;
    mbedtls_ecp_point GAMMA, attr_pk;
    mbedtls_mpi one;

    if (ctx == NULL || daa_keypair == NULL || attr_keys == NULL || GAMMA_out == NULL) {
        return -1;
    }

    mbedtls_ecp_point_init(&GAMMA);
    mbedtls_ecp_point_init(&attr_pk);
    mbedtls_mpi_init(&one);

    ret = mbedtls_mpi_lset(&one, 1);
    if (ret != 0) goto cleanup;

    ret = get_ec_group_bnp256(ctx, &grp);
    if (ret != 0) goto cleanup;

    // GAMMA = user_pk + sum(attribute_pk_i)
    ret = mbedtls_ecp_point_read_binary(grp, &GAMMA, daa_keypair->public_key, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    for (size_t i = 0; i < num_attributes; i++) {
        ret = mbedtls_ecp_point_read_binary(grp, &attr_pk, attr_keys->public_attribute_keys[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;

        ret = mbedtls_ecp_muladd(grp, &GAMMA, &one, &GAMMA, &one, &attr_pk);
        if (ret != 0) goto cleanup;
    }

    *GAMMA_out = (uint8_t *)malloc(ECP_FP256BN_LENGTH);
    if (*GAMMA_out == NULL) {
        ret = -1;
        goto cleanup;
    }

    ret = mbedtls_ecp_point_write_binary(grp, &GAMMA, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, *GAMMA_out, ECP_FP256BN_LENGTH);
    if (ret != 0) {
        free(*GAMMA_out);
        *GAMMA_out = NULL;
    }

cleanup:
    mbedtls_ecp_point_free(&GAMMA);
    mbedtls_ecp_point_free(&attr_pk);
    mbedtls_mpi_free(&one);
    free_ec_group_bnp256(grp);
    return ret;
}

/**
 * @brief Verify the Schnorr proof embedded in a Verifiable Credential.
 *
 * Reconstructs the Fiat-Shamir commitment hash from the credential's
 * Schnorr response (sigmaw_hat) and challenge (cw_hat), then checks
 * that the recomputed hash matches cw_hat.
 *
 * @param ctx                  DAA context.
 * @param GAMMA                Serialised combined public key point.
 * @param attribute_generators Array of per-attribute generator points.
 * @param num_attributes       Number of attributes.
 * @param vc                   The verifiable credential containing the proof.
 * @return 0 if the proof is valid, -1 otherwise.
 */
int verify_schnorr_proof(daa_context *ctx, uint8_t *GAMMA, uint8_t **attribute_generators, size_t num_attributes, daa_vc *vc) {
    int ret = 0;
    size_t olen = 0;
    uint8_t tmp_point[ECP_FP256BN_LENGTH], cw_hat_prime[BIG256BN_LENGTH];
    mbedtls_ecp_group* grp = NULL;
    mbedtls_mpi cw_hat, sigmaw_hat;
    mbedtls_ecp_point GAMMA_point, G_k, Ek, Bw, Dw, tmp_point_ecp;
    mbedtls_sha256_context sha_ctx;

    if (ctx == NULL || GAMMA == NULL || attribute_generators == NULL || vc == NULL) {
        return -1;
    }

    mbedtls_mpi_init(&cw_hat);
    mbedtls_mpi_init(&sigmaw_hat);
    mbedtls_ecp_point_init(&GAMMA_point);
    mbedtls_ecp_point_init(&G_k);
    mbedtls_ecp_point_init(&Ek);
    mbedtls_ecp_point_init(&Bw);
    mbedtls_ecp_point_init(&Dw);
    mbedtls_ecp_point_init(&tmp_point_ecp);
    mbedtls_sha256_init(&sha_ctx);

    ret = mbedtls_sha256_starts(&sha_ctx, 0);
    if (ret != 0) goto cleanup;

    ret = get_ec_group_bnp256(ctx, &grp);
    if (ret != 0) goto cleanup;

    ret = mbedtls_ecp_point_read_binary(grp, &GAMMA_point, GAMMA, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_mpi_read_binary(&cw_hat, vc->cw_hat, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_mpi_read_binary(&sigmaw_hat, vc->sigmaw_hat, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_ecp_point_read_binary(grp, &Bw, vc->Bw, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_ecp_point_read_binary(grp, &Dw, vc->Dw, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    // Reconstruct Commitment 1: T1 = cw_hat * Bw + sigmaw_hat * G
    ret = mbedtls_ecp_muladd(grp, &tmp_point_ecp, &cw_hat, &Bw, &sigmaw_hat, &grp->G);
    if (ret != 0) goto cleanup;

    ret = mbedtls_ecp_point_write_binary(grp, &tmp_point_ecp, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_sha256_update(&sha_ctx, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    for (size_t i = 0; i < num_attributes; i++) {
        ret = mbedtls_ecp_point_read_binary(grp, &G_k, attribute_generators[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;

        ret = mbedtls_ecp_point_read_binary(grp, &Ek, vc->Ew_k[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;

        // Reconstruct Commitment i: Ti = cw_hat * Ek_i + sigmaw_hat * G_i
        ret = mbedtls_ecp_muladd(grp, &tmp_point_ecp, &cw_hat, &Ek, &sigmaw_hat, &G_k);
        if (ret != 0) goto cleanup;

        ret = mbedtls_ecp_point_write_binary(grp, &tmp_point_ecp, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, tmp_point, ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;

        ret = mbedtls_sha256_update(&sha_ctx, tmp_point, ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
    }

    // Reconstruct Commitment Last: TL = cw_hat * Dw + sigmaw_hat * GAMMA
    ret = mbedtls_ecp_muladd(grp, &tmp_point_ecp, &cw_hat, &Dw, &sigmaw_hat, &GAMMA_point);
    if (ret != 0) goto cleanup;

    ret = mbedtls_ecp_point_write_binary(grp, &tmp_point_ecp, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_sha256_update(&sha_ctx, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_sha256_finish(&sha_ctx, cw_hat_prime);
    if (ret != 0) goto cleanup;

    // Verify Fiat-Shamir challenge
    if (mbedtls_ct_memcmp(cw_hat_prime, vc->cw_hat, BIG256BN_LENGTH) != 0) {
        ret = -1;
    }

cleanup:
    mbedtls_mpi_free(&cw_hat);
    mbedtls_mpi_free(&sigmaw_hat);
    mbedtls_ecp_point_free(&GAMMA_point);
    mbedtls_ecp_point_free(&G_k);
    mbedtls_ecp_point_free(&Ek);
    mbedtls_ecp_point_free(&Bw);
    mbedtls_ecp_point_free(&Dw);
    mbedtls_ecp_point_free(&tmp_point_ecp);
    mbedtls_sha256_free(&sha_ctx);
    free_ec_group_bnp256(grp);
    return ret;
}

/**
 * @brief Create a Verifiable Presentation (VP) with selective disclosure.
 *
 * Re-randomises the credential points with a blinding factor α, constructs
 * a Schnorr zero-knowledge proof over the holder's secret key and all
 * undisclosed attribute secret keys, and includes plaintext values for
 * disclosed attributes.
 *
 * @param ctx            DAA context.
 * @param vc             The verifiable credential to present.
 * @param key            Holder's DAA key pair (secret key used for proof).
 * @param attr_keys      Attribute keys (secret + values used per attribute).
 * @param num_attributes Number of attributes.
 * @param disclosed      Array of flags (1 = disclose, 0 = hide) per attribute.
 * @param challenge      32-byte verifier challenge (nonce).
 * @param vp_out         Output: newly allocated daa_vp.  Caller frees via free_daa_vp().
 * @return 0 on success, non-zero on failure.
 */
int create_daa_vp(daa_context *ctx, daa_vc *vc, daa_key *key, attribute_keys *attr_keys, size_t num_attributes, int *disclosed, uint8_t *challenge, daa_vp **vp_out) {
    int ret = 0;
    size_t olen = 0;
    uint8_t tmp[BIG256BN_LENGTH], tmp_point[ECP_FP256BN_LENGTH];
    mbedtls_ecp_group* grp = NULL;
    mbedtls_mpi alpha, wmega_0, s_0, s_k_mpi, order, one, c, x;
    mbedtls_mpi** wmega_k = NULL;
    mbedtls_ecp_point Aw_prime, Bw_prime, Cw_prime, Dw_prime, Ek_prime, R0, Rw;
    mbedtls_sha256_context sha_ctx;
    daa_vp* vp = NULL;

    if (ctx == NULL || vc == NULL || key == NULL || attr_keys == NULL || challenge == NULL || vp_out == NULL) {
        return -1;
    }

    mbedtls_mpi_init(&alpha); mbedtls_mpi_init(&wmega_0); mbedtls_mpi_init(&s_0);
    mbedtls_mpi_init(&s_k_mpi); mbedtls_mpi_init(&order); mbedtls_mpi_init(&one);
    mbedtls_mpi_init(&c); mbedtls_mpi_init(&x);
    mbedtls_ecp_point_init(&Aw_prime); mbedtls_ecp_point_init(&Bw_prime);
    mbedtls_ecp_point_init(&Cw_prime); mbedtls_ecp_point_init(&Dw_prime);
    mbedtls_ecp_point_init(&Ek_prime); mbedtls_ecp_point_init(&R0);
    mbedtls_ecp_point_init(&Rw);
    mbedtls_sha256_init(&sha_ctx);

    wmega_k = (mbedtls_mpi**)calloc(num_attributes, sizeof(mbedtls_mpi*));
    if (wmega_k == NULL) { ret = -1; goto cleanup; }

    vp = (daa_vp *)calloc(1, sizeof(daa_vp));
    if (vp == NULL) { ret = -1; goto cleanup; }

    ret = mbedtls_mpi_lset(&one, 1);
    if (ret != 0) goto cleanup;

    ret = mbedtls_sha256_starts(&sha_ctx, 0);
    if (ret != 0) goto cleanup;

    ret = get_ec_group_bnp256(ctx, &grp);
    if (ret != 0) goto cleanup;

    // 1. Blinding Factor alpha
    ret = random_bytes_mod(tmp, &olen, ctx->BNP256_ORDER, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_read_binary(&alpha, tmp, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    // 2. Re-randomize credential points
    uint8_t* pts_in[] = {vc->Aw, vc->Bw, vc->Cw, vc->Dw};
    mbedtls_ecp_point* pts_out[] = {&Aw_prime, &Bw_prime, &Cw_prime, &Dw_prime};
    uint8_t* pts_vp[] = {vp->Aw_prime, vp->Bw_prime, vp->Cw_prime, vp->Dw_prime};

    for (int i = 0; i < 4; i++) {
        ret = mbedtls_ecp_point_read_binary(grp, pts_out[i], pts_in[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
        ret = mbedtls_ecp_mul(grp, pts_out[i], &alpha, pts_out[i], random_bytes, NULL);
        if (ret != 0) goto cleanup;
        ret = mbedtls_ecp_point_write_binary(grp, pts_out[i], MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, pts_vp[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
        ret = mbedtls_sha256_update(&sha_ctx, pts_vp[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
    }

    // 3. Commitments for Schnorr proof
    ret = random_bytes_mod(tmp, &olen, ctx->BNP256_ORDER, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_read_binary(&wmega_0, tmp, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    // R0 = wmega_0 * Bw_prime
    ret = mbedtls_ecp_mul(grp, &R0, &wmega_0, &Bw_prime, random_bytes, NULL);
    if (ret != 0) goto cleanup;

    vp->Ew_n_prime = (uint8_t **)calloc(num_attributes, sizeof(uint8_t *));
    for (size_t i = 0; i < num_attributes; i++) {
        ret = mbedtls_ecp_point_read_binary(grp, &Ek_prime, vc->Ew_k[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
        ret = mbedtls_ecp_mul(grp, &Ek_prime, &alpha, &Ek_prime, random_bytes, NULL);
        if (ret != 0) goto cleanup;
        vp->Ew_n_prime[i] = (uint8_t *)calloc(1, ECP_FP256BN_LENGTH);
        ret = mbedtls_ecp_point_write_binary(grp, &Ek_prime, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, vp->Ew_n_prime[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;

        if (disclosed[i] == 0) {
            ret = random_bytes_mod(tmp, &olen, ctx->BNP256_ORDER, BIG256BN_LENGTH);
            if (ret != 0) goto cleanup;
            wmega_k[i] = (mbedtls_mpi *)malloc(sizeof(mbedtls_mpi));
            mbedtls_mpi_init(wmega_k[i]);
            ret = mbedtls_mpi_read_binary(wmega_k[i], tmp, BIG256BN_LENGTH);
            if (ret != 0) goto cleanup;

            // Rw = wmega_k * Ek_prime
            ret = mbedtls_ecp_mul(grp, &Rw, wmega_k[i], &Ek_prime, random_bytes, NULL);
            if (ret != 0) goto cleanup;
            // R0 = R0 + Rw
            ret = mbedtls_ecp_muladd(grp, &R0, &one, &R0, &one, &Rw);
            if (ret != 0) goto cleanup;
        }
        ret = mbedtls_sha256_update(&sha_ctx, vp->Ew_n_prime[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
    }

    ret = mbedtls_ecp_point_write_binary(grp, &R0, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_sha256_update(&sha_ctx, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_sha256_update(&sha_ctx, challenge, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_sha256_finish(&sha_ctx, vp->c);
    if (ret != 0) goto cleanup;

    // 4. Schnorr Responses
    ret = mbedtls_mpi_read_binary(&c, vp->c, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_read_binary(&x, key->secret_key, sizeof(key->secret_key));
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_read_binary(&order, ctx->BNP256_ORDER, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    // s_0 = wmega_0 - c * x mod order
    ret = mbedtls_mpi_mul_mpi(&s_0, &c, &x);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_sub_mpi(&s_0, &wmega_0, &s_0);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_mod_mpi(&s_0, &s_0, &order);
    if (ret != 0) goto cleanup;
    while (mbedtls_mpi_cmp_int(&s_0, 0) < 0) {
        mbedtls_mpi_add_mpi(&s_0, &s_0, &order);
    }
    ret = mbedtls_mpi_write_binary(&s_0, vp->s_0, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    vp->s_k = (uint8_t **)calloc(num_attributes, sizeof(uint8_t *));
    vp->x_k = (char **)calloc(num_attributes, sizeof(char *));
    for (size_t i = 0; i < num_attributes; i++) {
        if (disclosed[i] == 0) {
            // s_k = wmega_k - c * attr_sk mod order
            ret = mbedtls_mpi_read_binary(&x, attr_keys->secret_attribute_keys[i], BIG256BN_LENGTH);
            if (ret != 0) goto cleanup;
            ret = mbedtls_mpi_mul_mpi(&s_k_mpi, &c, &x);
            if (ret != 0) goto cleanup;
            ret = mbedtls_mpi_sub_mpi(&s_k_mpi, wmega_k[i], &s_k_mpi);
            if (ret != 0) goto cleanup;
            ret = mbedtls_mpi_mod_mpi(&s_k_mpi, &s_k_mpi, &order);
            if (ret != 0) goto cleanup;
            while (mbedtls_mpi_cmp_int(&s_k_mpi, 0) < 0) {
                mbedtls_mpi_add_mpi(&s_k_mpi, &s_k_mpi, &order);
            }
            vp->s_k[i] = (uint8_t *)calloc(1, BIG256BN_LENGTH);
            ret = mbedtls_mpi_write_binary(&s_k_mpi, vp->s_k[i], BIG256BN_LENGTH);
            if (ret != 0) goto cleanup;
        } else {
            if (attr_keys->attribute_values && attr_keys->attribute_values[i]) {
                vp->x_k[i] = (char *)calloc(1, strlen(attr_keys->attribute_values[i]) + 1);
                if (vp->x_k[i] == NULL) {
                    ret = -1;
                    goto cleanup;
                }
                memcpy(vp->x_k[i], attr_keys->attribute_values[i], strlen(attr_keys->attribute_values[i]));
            } else {
                vp->x_k[i] = NULL;
            }
        }
    }

    *vp_out = vp;
    vp = NULL;

cleanup:
    if (vp != NULL) free_daa_vp(vp, num_attributes);
    if (wmega_k != NULL) {
        for (size_t i = 0; i < num_attributes; i++) {
            if (wmega_k[i] != NULL) {
                mbedtls_mpi_free(wmega_k[i]);
                free(wmega_k[i]);
            }
        }
        free(wmega_k);
    }
    mbedtls_platform_zeroize(tmp, sizeof(tmp));
    mbedtls_mpi_free(&alpha); mbedtls_mpi_free(&wmega_0); mbedtls_mpi_free(&s_0);
    mbedtls_mpi_free(&s_k_mpi); mbedtls_mpi_free(&order); mbedtls_mpi_free(&one);
    mbedtls_mpi_free(&c); mbedtls_mpi_free(&x);
    mbedtls_ecp_point_free(&Aw_prime); mbedtls_ecp_point_free(&Bw_prime);
    mbedtls_ecp_point_free(&Cw_prime); mbedtls_ecp_point_free(&Dw_prime);
    mbedtls_ecp_point_free(&Ek_prime); mbedtls_ecp_point_free(&R0);
    mbedtls_ecp_point_free(&Rw);
    mbedtls_sha256_free(&sha_ctx);
    free_ec_group_bnp256(grp);
    return ret;
}

/**
 * @brief Verify a Verifiable Presentation (VP).
 *
 * Performs two bilinear-pairing structural checks on the re-randomised
 * credential, then delegates to verify_attribute_schnorr_proof() for the
 * selective-disclosure Schnorr proof.
 *
 * @param ctx             DAA context.
 * @param vc_issuer_key   Issuer's public key (G2 components).
 * @param vp              The verifiable presentation to verify.
 * @param challenge       32-byte verifier challenge used during creation.
 * @param num_attributes  Number of attributes.
 * @param disclosed       Array of disclosure flags matching those used in creation.
 * @return 0 if the presentation is valid, -1 otherwise.
 */
int verify_daa_vp(daa_context *ctx, issuer_key *vc_issuer_key, daa_vp *vp, uint8_t *challenge, size_t num_attributes, int *disclosed) {
    int ret = 0;
    ECP2_FP256BN V_hat, U_hat, G0_hat;
    ECP_FP256BN Aw_prime, Bw_prime, Cw_prime, ADw_prime;
    octet V_hat_oct, U_hat_oct, G0_hat_oct, Aw_prime_oct, Bw_prime_oct, Cw_prime_oct, Dw_prime_oct;
    FP12_FP256BN lhs, rhs;

    if (ctx == NULL || vc_issuer_key == NULL || vp == NULL || challenge == NULL) {
        return -1;
    }

    V_hat_oct.len = ECP2_FP256BN_LENGTH; V_hat_oct.val = (char *)vc_issuer_key->public_key2;
    U_hat_oct.len = ECP2_FP256BN_LENGTH; U_hat_oct.val = (char *)vc_issuer_key->public_key1;
    G0_hat_oct.len = ECP2_FP256BN_LENGTH; G0_hat_oct.val = (char *)vc_issuer_key->generator;
    Aw_prime_oct.len = ECP_FP256BN_LENGTH; Aw_prime_oct.val = (char *)vp->Aw_prime;
    Bw_prime_oct.len = ECP_FP256BN_LENGTH; Bw_prime_oct.val = (char *)vp->Bw_prime;
    Cw_prime_oct.len = ECP_FP256BN_LENGTH; Cw_prime_oct.val = (char *)vp->Cw_prime;
    Dw_prime_oct.len = ECP_FP256BN_LENGTH; Dw_prime_oct.val = (char *)vp->Dw_prime;

    ECP2_FP256BN_fromOctet(&V_hat, &V_hat_oct);
    ECP2_FP256BN_fromOctet(&U_hat, &U_hat_oct);
    ECP2_FP256BN_fromOctet(&G0_hat, &G0_hat_oct);
    ECP_FP256BN_fromOctet(&Aw_prime, &Aw_prime_oct);
    ECP_FP256BN_fromOctet(&Bw_prime, &Bw_prime_oct);
    ECP_FP256BN_fromOctet(&Cw_prime, &Cw_prime_oct);
    ECP_FP256BN_fromOctet(&ADw_prime, &Dw_prime_oct);

    // 1. Bilinear Pairing Check: e(V_hat, Aw') == e(G0_hat, Bw')
    PAIR_FP256BN_ate(&lhs, &V_hat, &Aw_prime);
    PAIR_FP256BN_fexp(&lhs);
    PAIR_FP256BN_ate(&rhs, &G0_hat, &Bw_prime);
    PAIR_FP256BN_fexp(&rhs);
    if (FP12_FP256BN_equals(&lhs, &rhs) == 0) { ret = -1; goto cleanup; }

    // 2. Bilinear Pairing Check: e(G0_hat, Cw') == e(U_hat, Aw' + Dw')
    ECP_FP256BN_add(&ADw_prime, &Aw_prime);
    PAIR_FP256BN_ate(&lhs, &G0_hat, &Cw_prime);
    PAIR_FP256BN_fexp(&lhs);
    PAIR_FP256BN_ate(&rhs, &U_hat, &ADw_prime);
    PAIR_FP256BN_fexp(&rhs);
    if (FP12_FP256BN_equals(&lhs, &rhs) == 0) { ret = -1; goto cleanup; }

    // 3. Selective Disclosure Proof Check
    ret = verify_attribute_schnorr_proof(ctx, challenge, num_attributes, vp, disclosed);

cleanup:
    return ret;
}

/**
 * @brief Verify the Schnorr proof within a Verifiable Presentation.
 *
 * Reconstructs the commitment R0' = s_0·Bw' + Σ(s_k·Ek') + c·(Dw' − Σ(x_k·Ek'))
 * from the VP's proof components and re-derives the Fiat-Shamir challenge c'.
 * Disclosed attribute scalars are derived from their plaintext values via
 * hash_to_field_bnp256() using the same DST as during issuance.
 *
 * @param ctx            DAA context.
 * @param challenge      32-byte verifier challenge.
 * @param num_attributes Number of attributes.
 * @param vp             The verifiable presentation containing the proof.
 * @param disclosed      Array of disclosure flags (1 = disclosed, 0 = hidden).
 * @return 0 if the proof is valid, -1 otherwise.
 */
int verify_attribute_schnorr_proof(daa_context *ctx, uint8_t *challenge, size_t num_attributes, daa_vp *vp, int *disclosed) {
    int ret = 0;
    uint8_t c_prime[BIG256BN_LENGTH], tmp_point[ECP_FP256BN_LENGTH];
    size_t olen = 0;
    mbedtls_ecp_group* grp = NULL;
    mbedtls_mpi s_0, c, x_k, one;
    mbedtls_ecp_point Bw_prime, Dw_prime, Ek_prime, muw, Ew_k_scalar, sumEw_k_x_k, sumEw_k_s_k;
    mbedtls_sha256_context sha_ctx;
    const uint8_t ATTR_DST[] = "DAA-BNP256-ATTR-DERIVATION-V1";

    if (ctx == NULL || challenge == NULL || vp == NULL || disclosed == NULL) {
        return -1;
    }

    mbedtls_mpi_init(&s_0); mbedtls_mpi_init(&c); mbedtls_mpi_init(&x_k); mbedtls_mpi_init(&one);
    mbedtls_ecp_point_init(&Bw_prime); mbedtls_ecp_point_init(&Dw_prime);
    mbedtls_ecp_point_init(&Ek_prime); mbedtls_ecp_point_init(&muw);
    mbedtls_ecp_point_init(&Ew_k_scalar); mbedtls_ecp_point_init(&sumEw_k_x_k);
    mbedtls_ecp_point_init(&sumEw_k_s_k);
    mbedtls_sha256_init(&sha_ctx);

    ret = mbedtls_mpi_lset(&one, 1);
    if (ret != 0) goto cleanup;

    ret = mbedtls_sha256_starts(&sha_ctx, 0);
    if (ret != 0) goto cleanup;

    ret = get_ec_group_bnp256(ctx, &grp);
    if (ret != 0) goto cleanup;

    ret = mbedtls_mpi_read_binary(&c, vp->c, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_mpi_read_binary(&s_0, vp->s_0, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_ecp_point_read_binary(grp, &Bw_prime, vp->Bw_prime, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_ecp_point_read_binary(grp, &Dw_prime, vp->Dw_prime, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    mbedtls_sha256_update(&sha_ctx, vp->Aw_prime, ECP_FP256BN_LENGTH);
    mbedtls_sha256_update(&sha_ctx, vp->Bw_prime, ECP_FP256BN_LENGTH);
    mbedtls_sha256_update(&sha_ctx, vp->Cw_prime, ECP_FP256BN_LENGTH);
    mbedtls_sha256_update(&sha_ctx, vp->Dw_prime, ECP_FP256BN_LENGTH);

    mbedtls_ecp_set_zero(&sumEw_k_x_k);
    mbedtls_ecp_set_zero(&sumEw_k_s_k);

    for (size_t i = 0; i < num_attributes; i++) {
        ret = mbedtls_ecp_point_read_binary(grp, &Ek_prime, vp->Ew_n_prime[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
        mbedtls_ecp_point *target_sum;
        uint8_t scalar_src[BIG256BN_LENGTH];

        if (disclosed[i] == 0) {
            target_sum = &sumEw_k_s_k;
            memcpy(scalar_src, vp->s_k[i], BIG256BN_LENGTH);
        } else {
            target_sum = &sumEw_k_x_k;
            ret = hash_to_field_bnp256(ctx, 
                    (const uint8_t *)vp->x_k[i], 
                    strlen(vp->x_k[i]), 
                    ATTR_DST, 
                    sizeof(ATTR_DST) - 1, 
                    scalar_src);
            if (ret != 0) goto cleanup;
        }

        ret = mbedtls_mpi_read_binary(&x_k, scalar_src, BIG256BN_LENGTH);
        if (ret != 0) goto cleanup;

        ret = mbedtls_ecp_mul(grp, &Ew_k_scalar, &x_k, &Ek_prime, random_bytes, NULL);
        if (ret != 0) goto cleanup;

        if (mbedtls_ecp_is_zero(target_sum)) {
            ret = mbedtls_ecp_copy(target_sum, &Ew_k_scalar);
        } else {
            ret = mbedtls_ecp_muladd(grp, target_sum, &one, target_sum, &one, &Ew_k_scalar);
        }
        if (ret != 0) goto cleanup;

        mbedtls_sha256_update(&sha_ctx, vp->Ew_n_prime[i], ECP_FP256BN_LENGTH);
    }
    // Reconstruct Commitment R0'
    // muw = s_0 * Bw' + sum(s_k * Ek') + c * (Dw' - sum(x_k * Ek'))
    ret = ecp_negate(grp, &sumEw_k_x_k, &sumEw_k_x_k);
    if (ret != 0) goto cleanup;

    if (mbedtls_ecp_is_zero(&sumEw_k_x_k)) {
        ret = mbedtls_ecp_mul(grp, &sumEw_k_x_k, &c, &Dw_prime, random_bytes, NULL);
    } else {
        ret = mbedtls_ecp_muladd(grp, &sumEw_k_x_k, &c, &Dw_prime, &c, &sumEw_k_x_k);
    }
    if (ret != 0) goto cleanup;

    if (mbedtls_ecp_is_zero(&sumEw_k_s_k)) {
        ret = mbedtls_ecp_mul(grp, &muw, &s_0, &Bw_prime, random_bytes, NULL);
    } else {
        ret = mbedtls_ecp_muladd(grp, &muw, &s_0, &Bw_prime, &one, &sumEw_k_s_k);
    }
    if (ret != 0) goto cleanup;

    if (!mbedtls_ecp_is_zero(&sumEw_k_x_k)) {
        ret = mbedtls_ecp_muladd(grp, &muw, &one, &muw, &one, &sumEw_k_x_k);
        if (ret != 0) goto cleanup;
    }
    ret = mbedtls_ecp_point_write_binary(grp, &muw, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_sha256_update(&sha_ctx, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_sha256_update(&sha_ctx, challenge, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_sha256_finish(&sha_ctx, c_prime);
    if (ret != 0) goto cleanup;

    if (mbedtls_ct_memcmp(c_prime, vp->c, BIG256BN_LENGTH) != 0) {
        ret = -1;
    }

cleanup:
    mbedtls_mpi_free(&s_0); mbedtls_mpi_free(&c); mbedtls_mpi_free(&x_k); mbedtls_mpi_free(&one);
    mbedtls_ecp_point_free(&Bw_prime); mbedtls_ecp_point_free(&Dw_prime);
    mbedtls_ecp_point_free(&Ek_prime); mbedtls_ecp_point_free(&muw);
    mbedtls_ecp_point_free(&Ew_k_scalar); mbedtls_ecp_point_free(&sumEw_k_x_k);
    mbedtls_ecp_point_free(&sumEw_k_s_k);
    mbedtls_sha256_free(&sha_ctx);
    free_ec_group_bnp256(grp);
    return ret;
}

/**
 * @brief Free a Verifiable Credential and all its dynamically allocated members.
 *
 * Securely zeroes the structure before freeing.
 *
 * @param vc             The daa_vc to free. Safe to pass NULL.
 * @param num_attributes Number of per-attribute commitment entries (Ew_k).
 */
void free_daa_vc(daa_vc *vc, int num_attributes) {
    if (vc != NULL) {
        if (num_attributes > 0 && vc->Ew_k != NULL) {
            for (size_t i = 0; i < (size_t)num_attributes; i++) {
                if (vc->Ew_k[i] != NULL) {
                    free(vc->Ew_k[i]);
                }
            }
            free(vc->Ew_k);
        }
        mbedtls_platform_zeroize(vc, sizeof(daa_vc));
        free(vc);
    }
}

/**
 * @brief Free a Verifiable Presentation and all its dynamically allocated members.
 *
 * Securely zeroes Schnorr response scalars (s_k) before freeing.
 *
 * @param vp             The daa_vp to free. Safe to pass NULL.
 * @param num_attributes Number of per-attribute entries.
 */
void free_daa_vp(daa_vp *vp, int num_attributes) {
    if (vp != NULL) {
        if (num_attributes < 0) num_attributes = 0;
        if (vp->Ew_n_prime != NULL) {
            for (size_t i = 0; i < (size_t)num_attributes; i++) {
                if (vp->Ew_n_prime[i] != NULL) {
                    free(vp->Ew_n_prime[i]);
                }
            }
            free(vp->Ew_n_prime);
        }
        if (vp->s_k != NULL) {
            for (size_t i = 0; i < (size_t)num_attributes; i++) {
                if (vp->s_k[i] != NULL) {
                    mbedtls_platform_zeroize(vp->s_k[i], BIG256BN_LENGTH);
                    free(vp->s_k[i]);
                }
            }
            free(vp->s_k);
        }
        if (vp->x_k != NULL) {
            for (size_t i = 0; i < (size_t)num_attributes; i++) {
                if (vp->x_k[i] != NULL) {
                    free(vp->x_k[i]);
                }
            }
            free(vp->x_k);
        }
        mbedtls_platform_zeroize(vp, sizeof(daa_vp));
        free(vp);
    }
}