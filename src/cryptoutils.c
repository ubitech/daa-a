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

#include "daa-a/cryptoutils.h"


#include <mbedtls/bignum.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/private_access.h>
#include <mbedtls/version.h>
#include <mbedtls/sha256.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------------
 * Mbed TLS 3.x version gate – we rely on MBEDTLS_PRIVATE() and the
 * mbedtls_mpi_random() API which only exist in Mbed TLS 3.x.
 * --------------------------------------------------------------------------- */
#if !defined(MBEDTLS_VERSION_NUMBER) || (MBEDTLS_VERSION_NUMBER < 0x03000000)
#error "Mbed TLS 3.x is required (MBEDTLS_VERSION_NUMBER >= 0x03000000)"
#endif

// Thread-safe, long-lived DRBG state
static mbedtls_entropy_context  g_entropy;
static mbedtls_ctr_drbg_context g_ctr_drbg;
static pthread_once_t           g_drbg_once  = PTHREAD_ONCE_INIT;
static pthread_mutex_t          g_drbg_mutex = PTHREAD_MUTEX_INITIALIZER;

/**
 * @brief atexit() callback to free the global DRBG and entropy contexts.
 */
static void drbg_cleanup(void) {
    mbedtls_ctr_drbg_free(&g_ctr_drbg);
    mbedtls_entropy_free(&g_entropy);
}

/**
 * @brief One-time initialiser for the global CTR-DRBG random number generator.
 *
 * Seeds the DRBG from the system entropy source with a fixed personalisation
 * string and registers drbg_cleanup() via atexit().  Called exactly once via
 * pthread_once().
 */
static int g_drbg_seeded = 0;

static void drbg_init_once(void) {
    static const char personalization[] = "daa_tcg_rng";
    mbedtls_entropy_init(&g_entropy);
    mbedtls_ctr_drbg_init(&g_ctr_drbg);
    int ret = mbedtls_ctr_drbg_seed(&g_ctr_drbg, mbedtls_entropy_func, &g_entropy,
                                    (const unsigned char*)personalization, sizeof(personalization) - 1);
    if (ret == 0) {
        g_drbg_seeded = 1;
    }
    atexit(drbg_cleanup);
}

/**
 * @brief Generate cryptographically secure random bytes using a long-lived CTR_DRBG.
 *
 * Thread-safe: uses pthread_mutex to serialise access to the shared DRBG.
 *
 * @param p_rng  Unused (present for mbedTLS callback compatibility).
 * @param output Destination buffer.
 * @param bytes_num Number of random bytes to generate.
 * @return 0 on success, -1 on failure.
 */
int random_bytes(void* p_rng, unsigned char* output, size_t bytes_num) {
    (void)p_rng;
    int ret = 0;

    pthread_once(&g_drbg_once, drbg_init_once);
    if (!g_drbg_seeded)
        return -1;
    if (pthread_mutex_lock(&g_drbg_mutex) != 0)
        return -1;
    if (mbedtls_ctr_drbg_random(&g_ctr_drbg, output, bytes_num) != 0) {
        ret = -1;
    }
    pthread_mutex_unlock(&g_drbg_mutex);

    return ret;
}

/**
 * @brief Hash a message to a BNP256 field element (hash-to-field).
 *
 * Implements a simplified hash_to_field based on expand_message_xmd
 * (RFC 9380-style) with SHA-256.  Produces a 48-byte uniform buffer
 * from two SHA-256 rounds, then reduces modulo the curve order.
 *
 * @param ctx        DAA context (provides BNP256_ORDER).
 * @param msg        Input message bytes.
 * @param msg_len    Length of msg.
 * @param dst        Domain separation tag.
 * @param dst_len    Length of dst.
 * @param out_scalar Output: 32-byte big-endian scalar in [0, order).
 * @return 0 on success, non-zero mbedTLS error code on failure.
 */
int hash_to_field_bnp256(daa_context *ctx, const uint8_t *msg, size_t msg_len, 
                         const uint8_t *dst, size_t dst_len, uint8_t *out_scalar) {
    int ret = 0;
    mbedtls_sha256_context sha_ctx;
    mbedtls_mpi r, res_mpi;
    
    // Parameters from your request
    const size_t len_in_bytes = 48;
    const size_t s_in_bytes = 64; // Block size for SHA256
    
    uint8_t b0[32];
    uint8_t b1[32];
    uint8_t uniform_bytes[64]; // b0 || b1
    uint8_t z_pad[64] = {0};
    
    mbedtls_sha256_init(&sha_ctx);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&res_mpi);

    // 1. Prepare DST_prime: DST || I2OSP(len(DST), 1)
    uint8_t dst_len_byte = (uint8_t)(dst_len & 0xFF);

    // 2. Compute b_0 = H(Z_pad || msg || l_i_b_str || 0 || DST_prime)
    mbedtls_sha256_starts(&sha_ctx, 0);
    mbedtls_sha256_update(&sha_ctx, z_pad, s_in_bytes);
    mbedtls_sha256_update(&sha_ctx, msg, msg_len);
    
    uint8_t lib_str[2] = { (uint8_t)(len_in_bytes >> 8), (uint8_t)(len_in_bytes & 0xFF) };
    mbedtls_sha256_update(&sha_ctx, lib_str, 2);
    
    uint8_t zero_byte = 0;
    mbedtls_sha256_update(&sha_ctx, &zero_byte, 1);
    mbedtls_sha256_update(&sha_ctx, dst, dst_len);
    mbedtls_sha256_update(&sha_ctx, &dst_len_byte, 1);
    mbedtls_sha256_finish(&sha_ctx, b0);

    // 3. Compute b_1 = H(b_0 || 1 || DST_prime)
    mbedtls_sha256_starts(&sha_ctx, 0);
    mbedtls_sha256_update(&sha_ctx, b0, 32);
    uint8_t one_byte = 1;
    mbedtls_sha256_update(&sha_ctx, &one_byte, 1);
    mbedtls_sha256_update(&sha_ctx, dst, dst_len);
    mbedtls_sha256_update(&sha_ctx, &dst_len_byte, 1);
    mbedtls_sha256_finish(&sha_ctx, b1);

    // 4. uniform_bytes = b_0 || b_1
    memcpy(uniform_bytes, b0, 32);
    memcpy(uniform_bytes + 32, b1, 32);

    // 5. Result = uniform_bytes[0..48] mod r
    if ((ret = mbedtls_mpi_read_binary(&res_mpi, uniform_bytes, len_in_bytes)) != 0) goto cleanup;
    if ((ret = mbedtls_mpi_read_binary(&r, ctx->BNP256_ORDER, 32)) != 0) goto cleanup;
    
    if ((ret = mbedtls_mpi_mod_mpi(&res_mpi, &res_mpi, &r)) != 0) goto cleanup;
    
    // Write out the fixed-size 32-byte scalar
    ret = mbedtls_mpi_write_binary(&res_mpi, out_scalar, 32);

cleanup:
    mbedtls_platform_zeroize(b0, sizeof(b0));
    mbedtls_platform_zeroize(b1, sizeof(b1));
    mbedtls_platform_zeroize(uniform_bytes, sizeof(uniform_bytes));
    mbedtls_sha256_free(&sha_ctx);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&res_mpi);
    return ret;
}



/* ---------------------------------------------------------------------------
 * Modular random sampling
 * --------------------------------------------------------------------------- */
/**
 * @brief Draw a uniform random integer in [0, N) and export as big-endian bytes.
 *
 * Thread-safe: uses the global CTR-DRBG under a mutex.
 *
 * @param out    Output buffer (must be at least modlen bytes).
 * @param outlen Output: actual number of bytes written.
 * @param mod    Big-endian modulus N.
 * @param modlen Byte-length of mod.
 * @return 0 on success, -1 on failure.
 */
int random_bytes_mod(uint8_t* out, size_t* outlen, const uint8_t* mod, size_t modlen) {
    int         ret = 0;
    mbedtls_mpi rand_mpi;
    mbedtls_mpi N;

    mbedtls_mpi_init(&rand_mpi);
    mbedtls_mpi_init(&N);

    if (mbedtls_mpi_read_binary(&N, mod, modlen) != 0) {
        ret = -1;
        goto cleanup;
    }

    pthread_once(&g_drbg_once, drbg_init_once);
    if (!g_drbg_seeded) {
        ret = -1;
        goto cleanup;
    }
    if (pthread_mutex_lock(&g_drbg_mutex) != 0) {
        ret = -1;
        goto cleanup;
    }
    ret = mbedtls_mpi_random(&rand_mpi, 0, &N, mbedtls_ctr_drbg_random, &g_ctr_drbg);
    pthread_mutex_unlock(&g_drbg_mutex);
    if (ret != 0) {
        ret = -1;
        goto cleanup;
    }

    *outlen = modlen;
    if (mbedtls_mpi_write_binary(&rand_mpi, out, modlen) != 0) {
        ret = -1;
        goto cleanup;
    }

cleanup:
    // Zeroize and free sensitive data
    mbedtls_mpi_free(&rand_mpi);
    mbedtls_mpi_free(&N);
    return ret;
}


/* ---------------------------------------------------------------------------
 * Custom BN-P256 curve group construction
 * --------------------------------------------------------------------------- */
/**
 * Construct an mbedtls_ecp_group structure for the custom BNP256 curve using
 * parameters stored in the provided DAA context.
 *
 * Parameters:
 * - ctx: DAA context containing p, a, b, Gx, Gy and the subgroup order.
 * - grp: Output. On success, set to a newly allocated and initialized group.
 *
 * Returns:
 * - 0 on success; -1 on failure.
 *
 * Ownership:
 * - The caller is responsible for freeing the returned group with
 *   free_ec_group_bnp256().
 *
 * Notes:
 * - Uses MBEDTLS_PRIVATE fields and assumes Mbed TLS 3.x layout.
 */
int get_ec_group_bnp256(daa_context* ctx, mbedtls_ecp_group** grp) {
    int ret = 0;

    mbedtls_mpi* P = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi* A = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi* B = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi* Gx = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi* Gy = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    mbedtls_mpi* N = (mbedtls_mpi*)calloc(1, sizeof(mbedtls_mpi));
    *grp = (mbedtls_ecp_group*)calloc(1, sizeof(mbedtls_ecp_group));

    if (!P || !A || !B || !Gx || !Gy || !N || !*grp) {
        free(P); free(A); free(B); free(Gx); free(Gy); free(N);
        free(*grp); *grp = NULL;
        return -1;
    }

    mbedtls_mpi_init(P);
    mbedtls_mpi_init(A);
    mbedtls_mpi_init(B);
    mbedtls_mpi_init(Gx);
    mbedtls_mpi_init(Gy);
    mbedtls_mpi_init(N);
    mbedtls_ecp_group_init(*grp);

    if ((ret = mbedtls_mpi_read_binary(P, ctx->bnp256_p, sizeof(ctx->bnp256_p))) != 0 ||
        (ret = mbedtls_mpi_read_binary(A, ctx->bnp256_a, sizeof(ctx->bnp256_a))) != 0 ||
        (ret = mbedtls_mpi_read_binary(B, ctx->bnp256_b, sizeof(ctx->bnp256_b))) != 0 ||
        (ret = mbedtls_mpi_read_binary(Gx, ctx->bnp256_gX, sizeof(ctx->bnp256_gX))) != 0 ||
        (ret = mbedtls_mpi_read_binary(Gy, ctx->bnp256_gY, sizeof(ctx->bnp256_gY))) != 0 ||
        (ret = mbedtls_mpi_read_binary(N, ctx->BNP256_ORDER, sizeof(ctx->BNP256_ORDER))) != 0) {
        ret = -1;
        goto cleanup;
    }

    if ((ret = mbedtls_mpi_copy(&(**grp).P, P)) != 0 ||
        (ret = mbedtls_mpi_copy(&(**grp).A, A)) != 0 ||
        (ret = mbedtls_mpi_copy(&(**grp).B, B)) != 0 ||
        (ret = mbedtls_mpi_copy(&(**grp).N, N)) != 0) {
        ret = -1;
        goto cleanup;
    }

    (**grp).MBEDTLS_PRIVATE(h) = 1;
    (**grp).pbits              = mbedtls_mpi_bitlen(P);
    (**grp).nbits              = mbedtls_mpi_bitlen(N);

    mbedtls_ecp_point_init(&(**grp).G);

    if ((ret = mbedtls_mpi_copy(&(**grp).G.MBEDTLS_PRIVATE(X), Gx)) != 0 ||
        (ret = mbedtls_mpi_copy(&(**grp).G.MBEDTLS_PRIVATE(Y), Gy)) != 0 ||
        (ret = mbedtls_mpi_lset(&(**grp).G.MBEDTLS_PRIVATE(Z), 1)) != 0) {
        ret = -1;
        goto cleanup;
    }

cleanup:
    mbedtls_mpi_free(P);
    mbedtls_mpi_free(A);
    mbedtls_mpi_free(B);
    mbedtls_mpi_free(Gx);
    mbedtls_mpi_free(Gy);
    mbedtls_mpi_free(N);
    free(P);
    free(A);
    free(B);
    free(Gx);
    free(Gy);
    free(N);
    if (ret != 0) {
        free_ec_group_bnp256(*grp);
        *grp = NULL;
    }
    return ret;
}

/**
 * Free an EC group allocated by get_ec_group_bnp256(). Safe to call with NULL.
 *
 * Parameters:
 * - grp: Group to free. May be NULL.
 */
void free_ec_group_bnp256(mbedtls_ecp_group* grp) {
    if (grp == NULL) {
        return;
    }
    mbedtls_mpi_free(&grp->P);
    mbedtls_mpi_free(&grp->A);
    mbedtls_mpi_free(&grp->B);
    mbedtls_mpi_free(&grp->N);
    mbedtls_mpi_free(&grp->G.MBEDTLS_PRIVATE(X));
    mbedtls_mpi_free(&grp->G.MBEDTLS_PRIVATE(Y));
    mbedtls_mpi_free(&grp->G.MBEDTLS_PRIVATE(Z));
    mbedtls_ecp_point_free(&grp->G);
    mbedtls_ecp_group_free(grp);
    free(grp);
}


/* ---------------------------------------------------------------------------
 * Random group element generation
 * --------------------------------------------------------------------------- */
/**
 * @brief Generate a random group element on BNP256.
 *
 * Samples a random scalar r mod order and computes G_rand = G * r, returning
 * the serialised (uncompressed) point.
 *
 * @param ctx       DAA context.
 * @param generator Output: newly allocated ECP_FP256BN_LENGTH-byte buffer
 *                  holding the serialised point.  Caller must free().
 * @return 0 on success, non-zero on failure.
 */
int get_group_generator(daa_context *ctx, uint8_t **generator){
    int ret = 0;
    size_t olen = 0;
    uint8_t rand[BIG256BN_LENGTH];
    mbedtls_mpi *rand_mpi = (mbedtls_mpi *)calloc(1,sizeof(mbedtls_mpi));
    mbedtls_mpi_init(rand_mpi);

    mbedtls_ecp_group* grp = NULL;
    mbedtls_ecp_point *G = (mbedtls_ecp_point *)calloc(1,sizeof(mbedtls_ecp_point));
    mbedtls_ecp_point_init(G);

    if((ret = get_ec_group_bnp256(ctx, &grp)) != 0) {
        goto cleanup;
    }
    if((ret = random_bytes_mod(rand, &olen, ctx->BNP256_ORDER, sizeof(ctx->BNP256_ORDER))) != 0) {
        goto cleanup;
    }
    if((ret = mbedtls_mpi_read_binary(rand_mpi, rand, BIG256BN_LENGTH)) != 0) {
        goto cleanup;
    }
    if((ret = mbedtls_ecp_mul(grp, G, rand_mpi, &grp->G, random_bytes, NULL)) != 0) {
        goto cleanup;
    }


    *generator = (uint8_t *)calloc(1, ECP_FP256BN_LENGTH);
    if (*generator == NULL) {
        ret = -1;
        goto cleanup;
    }

    if ((ret = mbedtls_ecp_point_write_binary(grp, G, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, *generator, ECP_FP256BN_LENGTH)) != 0) {
        goto cleanup;
    }
cleanup:
    mbedtls_platform_zeroize(rand, sizeof(rand));
    mbedtls_mpi_free(rand_mpi); free(rand_mpi); rand_mpi = NULL;
    free_ec_group_bnp256(grp); grp = NULL;
    mbedtls_ecp_point_free(G); free(G); G = NULL;
    return ret;
}


/* ---------------------------------------------------------------------------
 * Point negation
 * --------------------------------------------------------------------------- */
/**
 * Compute elliptic-curve point negation R = -P over the prime field for 'grp'.
 * If P is the point at infinity, R is set to P.
 *
 * Parameters:
 * - grp: Elliptic-curve group providing the field modulus (grp->P).
 * - R: Output point.
 * - P: Input point to negate.
 *
 * Returns:
 * - 0 on success; -1 on failure.
 *
 * Notes:
 * - Operates by copying X and Z, and setting Y := (-Y) mod p. Works with affine
 *   or Jacobian representation as long as Z is preserved.
 */
int ecp_negate(const mbedtls_ecp_group *grp, mbedtls_ecp_point *R, mbedtls_ecp_point *P) {
    int ret = 0;

    // 1. Copy the point first
    if ((ret = mbedtls_ecp_copy(R, P)) != 0) return ret;

    if (mbedtls_ecp_is_zero(R)) return 0;

    // 2. Negate the Y coordinate: Y = P - Y
    // In Mbed TLS, R->Y is the MPI representing the Y coordinate
    if ((ret = mbedtls_mpi_sub_mpi(&R->MBEDTLS_PRIVATE(Y), &grp->P, &R->MBEDTLS_PRIVATE(Y))) != 0) {
        return ret;
    }

    // 3. Ensure Y is within [0, P-1]
    return mbedtls_mpi_mod_mpi(&R->MBEDTLS_PRIVATE(Y), &R->MBEDTLS_PRIVATE(Y), &grp->P);
}
