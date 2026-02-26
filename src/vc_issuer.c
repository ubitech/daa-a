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
 * @file vc_issuer.c
 * @brief Implementation of DAA-A Verifiable Credential Issuer operations.
 */

#include "daa-a/cryptoutils.h"
#include "daa-a/vc_issuer.h"
#include "daa-a/defines.h"
#include "daa-a/daa-a.h"

#include <big_256_56.h>
#include <ecp2_FP256BN.h>
#include <ecp_FP256BN.h>
#include <fp12_FP256BN.h>
#include <pair_FP256BN.h>
#include <mbedtls/ecp.h>
#include <mbedtls/sha256.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <mbedtls/platform_util.h>

/* ---------------------------------------------------------------------------
 * Issuer Key Management
 * --------------------------------------------------------------------------- */

/**
 * @brief Generate an issuer key pair in G2.
 *
 * Creates two independent key pairs (u, U=G0·u) and (v, V=G0·v) on the
 * BN-P256 curve's G2 group.  The G2 generator G0 is also stored.
 *
 * @param ctx DAA context with curve parameters.
 * @param out Output issuer key (private_key1/2, public_key1/2, generator).
 * @return 0 on success, non-zero on failure.
 */
int create_daa_issuer_key(daa_context* ctx, issuer_key* out) {
    int ret = 0;
    size_t outlen = 0;
    ECP2_FP256BN generator, pub1, pub2;
    BIG_256_56 secret1, secret2;
    octet oct;
    char oct_buf[ECP2_FP256BN_LENGTH];

    if (ctx == NULL || out == NULL) {
        return -1;
    }

    // 1. Setup G2 Generator
    if (!ECP2_FP256BN_generator(&generator)) {
        return -1;
    }

    oct.max = ECP2_FP256BN_LENGTH;
    oct.val = oct_buf;
    ECP2_FP256BN_toOctet(&oct, &generator, false);
    memcpy(out->generator, oct.val, oct.len);

    // 2. Keypair 1: (u, U = G0 * u)
    ret = random_bytes_mod(out->private_key1, &outlen, ctx->BNP256_ORDER, sizeof(out->private_key1));
    if (ret != 0) goto cleanup;

    BIG_256_56_fromBytes(secret1, (char*)out->private_key1);
    ECP2_FP256BN_copy(&pub1, &generator);
    ECP2_FP256BN_mul(&pub1, secret1);
    
    ECP2_FP256BN_toOctet(&oct, &pub1, false);
    memcpy(out->public_key1, oct.val, oct.len);

    // 3. Keypair 2: (v, V = G0 * v)
    ret = random_bytes_mod(out->private_key2, &outlen, ctx->BNP256_ORDER, sizeof(out->private_key2));
    if (ret != 0) goto cleanup;

    BIG_256_56_fromBytes(secret2, (char*)out->private_key2);
    ECP2_FP256BN_copy(&pub2, &generator);
    ECP2_FP256BN_mul(&pub2, secret2);

    ECP2_FP256BN_toOctet(&oct, &pub2, false);
    memcpy(out->public_key2, oct.val, oct.len);

cleanup:
    // Securely clear secret material
    mbedtls_platform_zeroize(&secret1, sizeof(BIG_256_56));
    mbedtls_platform_zeroize(&secret2, sizeof(BIG_256_56));
    mbedtls_platform_zeroize(oct_buf, sizeof(oct_buf));
    return ret;
}

/* ---------------------------------------------------------------------------
 * Credential Issuance
 * --------------------------------------------------------------------------- */

/**
 * @brief Issue a DAA Verifiable Credential (VC).
 *
 * The issuer computes the credential structure (Aw, Bw, Cw, Dw, Ew_k)
 * by blinding the combined public key GAMMA with a random factor t and
 * binding it to the issuer's secret keys (u, v).  A Schnorr proof of
 * knowledge of the blinding factor v·t is included (cw_hat, sigmaw_hat).
 *
 * @param ctx                  DAA context.
 * @param iss_key              Issuer's key pair (private keys u, v used).
 * @param attribute_generators Array of per-attribute generator points.
 * @param num_attributes       Number of attributes.
 * @param GAMMA                Serialised combined public key (user + attributes).
 * @param vc_out               Output: newly allocated daa_vc.  Caller frees via
 *                             free_daa_vc().
 * @return 0 on success, non-zero on failure.
 */
int create_daa_verifiable_credentials(daa_context *ctx, issuer_key *iss_key, uint8_t **attribute_generators, size_t num_attributes, uint8_t *GAMMA, daa_vc **vc_out) {
    int ret = 0;
    size_t olen = 0;
    uint8_t tmp[BIG256BN_LENGTH], tmp_point[ECP_FP256BN_LENGTH];
    
    mbedtls_mpi t_mpi, gamma_mpi, u, v, order, tv, cw_hat, sigmaw_hat;
    mbedtls_ecp_point GAMMA_point, Aw, Bw, Cw, Dw, Ew_k_pt, gammaG;
    mbedtls_ecp_group* grp = NULL;
    mbedtls_sha256_context sha_ctx;
    daa_vc* vc = NULL;

    if (ctx == NULL || iss_key == NULL || attribute_generators == NULL || GAMMA == NULL || vc_out == NULL) {
        return -1;
    }

    mbedtls_mpi_init(&t_mpi); mbedtls_mpi_init(&gamma_mpi); mbedtls_mpi_init(&u);
    mbedtls_mpi_init(&v); mbedtls_mpi_init(&order); mbedtls_mpi_init(&tv);
    mbedtls_mpi_init(&cw_hat); mbedtls_mpi_init(&sigmaw_hat);
    
    mbedtls_ecp_point_init(&GAMMA_point); mbedtls_ecp_point_init(&Aw);
    mbedtls_ecp_point_init(&Bw); mbedtls_ecp_point_init(&Cw);
    mbedtls_ecp_point_init(&Dw); mbedtls_ecp_point_init(&Ew_k_pt);
    mbedtls_ecp_point_init(&gammaG);
    
    mbedtls_sha256_init(&sha_ctx);

    ret = get_ec_group_bnp256(ctx, &grp);
    if (ret != 0) goto cleanup;

    ret = mbedtls_sha256_starts(&sha_ctx, 0);
    if (ret != 0) goto cleanup;

    // 1. Sample blinding t and proof randomizer gamma
    ret = random_bytes_mod(tmp, &olen, ctx->BNP256_ORDER, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_read_binary(&t_mpi, tmp, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = random_bytes_mod(tmp, &olen, ctx->BNP256_ORDER, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_read_binary(&gamma_mpi, tmp, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    // 2. Start Schnorr Proof Commitment: T_G = G * gamma
    ret = mbedtls_ecp_mul(grp, &gammaG, &gamma_mpi, &grp->G, random_bytes, NULL);
    if (ret != 0) goto cleanup;
    ret = mbedtls_ecp_point_write_binary(grp, &gammaG, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_sha256_update(&sha_ctx, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    // 3. Compute Credential Base: Aw = G * t
    ret = mbedtls_ecp_mul(grp, &Aw, &t_mpi, &grp->G, random_bytes, NULL);
    if (ret != 0) goto cleanup;

    // 4. Bind Issuer Secrets: u, v
    ret = mbedtls_mpi_read_binary(&u, iss_key->private_key1, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_read_binary(&v, iss_key->private_key2, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_read_binary(&order, ctx->BNP256_ORDER, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    // Bw = Aw * v
    ret = mbedtls_ecp_mul(grp, &Bw, &v, &Aw, random_bytes, NULL);
    if (ret != 0) goto cleanup;

    // 5. Blind Combined Public Key: Dw = GAMMA * (v * t)
    ret = mbedtls_ecp_point_read_binary(grp, &GAMMA_point, GAMMA, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_mpi_mul_mpi(&tv, &v, &t_mpi);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_mod_mpi(&tv, &tv, &order);
    if (ret != 0) goto cleanup;

    ret = mbedtls_ecp_mul(grp, &Dw, &tv, &GAMMA_point, random_bytes, NULL);
    if (ret != 0) goto cleanup;

    // 6. Final Structural Component: Cw = (Aw + Dw) * u
    ret = mbedtls_ecp_muladd(grp, &Cw, &u, &Aw, &u, &Dw);
    if (ret != 0) goto cleanup;

    // 7. Allocation and serialization of VC
    vc = (daa_vc *)calloc(1, sizeof(daa_vc));
    if (vc == NULL) { ret = -1; goto cleanup; }

    ret = mbedtls_ecp_point_write_binary(grp, &Aw, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, vc->Aw, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_ecp_point_write_binary(grp, &Bw, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, vc->Bw, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_ecp_point_write_binary(grp, &Cw, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, vc->Cw, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_ecp_point_write_binary(grp, &Dw, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, vc->Dw, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    // 8. Per-attribute Commitments: Ew_k = attribute_generator * (v * t)
    vc->Ew_k = (uint8_t **)calloc(num_attributes, sizeof(uint8_t *));
    if (vc->Ew_k == NULL) { ret = -1; goto cleanup; }

    for (size_t i = 0; i < num_attributes; i++) {
        ret = mbedtls_ecp_point_read_binary(grp, &Ew_k_pt, attribute_generators[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;

        // Add to Schnorr Commitment Hash: T_i = attribute_generator * gamma
        ret = mbedtls_ecp_mul(grp, &gammaG, &gamma_mpi, &Ew_k_pt, random_bytes, NULL);
        if (ret != 0) goto cleanup;
        ret = mbedtls_ecp_point_write_binary(grp, &gammaG, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, tmp_point, ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
        ret = mbedtls_sha256_update(&sha_ctx, tmp_point, ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;

        // Compute actual Ew_k
        ret = mbedtls_ecp_mul(grp, &Ew_k_pt, &tv, &Ew_k_pt, random_bytes, NULL);
        if (ret != 0) goto cleanup;

        vc->Ew_k[i] = (uint8_t *)calloc(1, ECP_FP256BN_LENGTH);
        if (vc->Ew_k[i] == NULL) { ret = -1; goto cleanup; }
        ret = mbedtls_ecp_point_write_binary(grp, &Ew_k_pt, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, vc->Ew_k[i], ECP_FP256BN_LENGTH);
        if (ret != 0) goto cleanup;
    }

    // 9. Finish Schnorr Proof
    // T_L = GAMMA * gamma
    ret = mbedtls_ecp_mul(grp, &gammaG, &gamma_mpi, &GAMMA_point, random_bytes, NULL);
    if (ret != 0) goto cleanup;
    ret = mbedtls_ecp_point_write_binary(grp, &gammaG, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_sha256_update(&sha_ctx, tmp_point, ECP_FP256BN_LENGTH);
    if (ret != 0) goto cleanup;

    ret = mbedtls_sha256_finish(&sha_ctx, vc->cw_hat);
    if (ret != 0) goto cleanup;

    // Response: sigma = gamma - c * (v * t) mod order
    ret = mbedtls_mpi_read_binary(&cw_hat, vc->cw_hat, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_mul_mpi(&cw_hat, &tv, &cw_hat);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_sub_mpi(&sigmaw_hat, &gamma_mpi, &cw_hat);
    if (ret != 0) goto cleanup;
    ret = mbedtls_mpi_mod_mpi(&sigmaw_hat, &sigmaw_hat, &order);
    if (ret != 0) goto cleanup;
    while (mbedtls_mpi_cmp_int(&sigmaw_hat, 0) < 0) {
        mbedtls_mpi_add_mpi(&sigmaw_hat, &sigmaw_hat, &order);
    }
    ret = mbedtls_mpi_write_binary(&sigmaw_hat, vc->sigmaw_hat, BIG256BN_LENGTH);
    if (ret != 0) goto cleanup;

    *vc_out = vc;
    vc = NULL;

cleanup:
    if (vc) free_daa_vc(vc, (int)num_attributes);
    mbedtls_platform_zeroize(tmp, sizeof(tmp));
    mbedtls_mpi_free(&t_mpi); mbedtls_mpi_free(&gamma_mpi); mbedtls_mpi_free(&u);
    mbedtls_mpi_free(&v); mbedtls_mpi_free(&order); mbedtls_mpi_free(&tv);
    mbedtls_mpi_free(&cw_hat); mbedtls_mpi_free(&sigmaw_hat);
    mbedtls_ecp_point_free(&GAMMA_point); mbedtls_ecp_point_free(&Aw);
    mbedtls_ecp_point_free(&Bw); mbedtls_ecp_point_free(&Cw);
    mbedtls_ecp_point_free(&Dw); mbedtls_ecp_point_free(&Ew_k_pt);
    mbedtls_ecp_point_free(&gammaG);
    mbedtls_sha256_free(&sha_ctx);
    free_ec_group_bnp256(grp);
    return ret;
}

/* ---------------------------------------------------------------------------
 * Credential Verification
 * --------------------------------------------------------------------------- */

/**
 * @brief Verify the structural integrity of a Verifiable Credential.
 *
 * Performs two bilinear-pairing checks to confirm the credential was correctly
 * formed by the issuer:
 *   1. e(V̂, Aw) == e(Ĝ0, Bw)  — confirms Bw = Aw · v.
 *   2. e(Ĝ0, Cw) == e(Û, Aw + Dw) — confirms Cw = (Aw + Dw) · u.
 *
 * Then delegates to verify_schnorr_proof() for the embedded Schnorr proof.
 *
 * @param ctx                  DAA context.
 * @param vc_issuer_key        Issuer's public key (G2 components).
 * @param GAMMA                Serialised combined public key.
 * @param attribute_generators Array of per-attribute generator points.
 * @param num_attributes       Number of attributes.
 * @param vc                   The verifiable credential to check.
 * @return 0 if all checks pass, -1 on any failure.
 */
int verify_daa_verifiable_credentials(daa_context *ctx, issuer_key *vc_issuer_key, uint8_t *GAMMA, uint8_t **attribute_generators, size_t num_attributes, daa_vc *vc) {
    int ret = 0;
    ECP2_FP256BN V_hat, U_hat, G0_hat;
    ECP_FP256BN Aw, Bw, Cw, ADw;
    octet V_hat_oct, U_hat_oct, G0_hat_oct, Aw_oct, Bw_oct, Dw_oct, Cw_oct;
    FP12_FP256BN lhs, rhs;

    if (ctx == NULL || vc_issuer_key == NULL || GAMMA == NULL || vc == NULL) {
        return -1;
    }

    // Octet Mapping
    V_hat_oct.len = ECP2_FP256BN_LENGTH; V_hat_oct.val = (char *)vc_issuer_key->public_key2;
    U_hat_oct.len = ECP2_FP256BN_LENGTH; U_hat_oct.val = (char *)vc_issuer_key->public_key1;
    G0_hat_oct.len = ECP2_FP256BN_LENGTH; G0_hat_oct.val = (char *)vc_issuer_key->generator;
    Aw_oct.len = ECP_FP256BN_LENGTH; Aw_oct.val = (char *)vc->Aw;
    Bw_oct.len = ECP_FP256BN_LENGTH; Bw_oct.val = (char *)vc->Bw;
    Dw_oct.len = ECP_FP256BN_LENGTH; Dw_oct.val = (char *)vc->Dw;
    Cw_oct.len = ECP_FP256BN_LENGTH; Cw_oct.val = (char *)vc->Cw;

    // Load points
    ECP2_FP256BN_fromOctet(&V_hat, &V_hat_oct);
    ECP2_FP256BN_fromOctet(&U_hat, &U_hat_oct);
    ECP2_FP256BN_fromOctet(&G0_hat, &G0_hat_oct);
    ECP_FP256BN_fromOctet(&Aw, &Aw_oct);
    ECP_FP256BN_fromOctet(&Bw, &Bw_oct);
    ECP_FP256BN_fromOctet(&Cw, &Cw_oct);
    ECP_FP256BN_fromOctet(&ADw, &Dw_oct);

    // 1. Structural Integrity Check (Pairing 1): e(V_hat, Aw) == e(G0_hat, Bw)
    PAIR_FP256BN_ate(&lhs, &V_hat, &Aw);
    PAIR_FP256BN_fexp(&lhs);
    PAIR_FP256BN_ate(&rhs, &G0_hat, &Bw);
    PAIR_FP256BN_fexp(&rhs);
    if (FP12_FP256BN_equals(&lhs, &rhs) == 0) { ret = -1; goto cleanup; }

    // 2. Structural Integrity Check (Pairing 2): e(G0_hat, Cw) == e(U_hat, Aw + Dw)
    ECP_FP256BN_add(&ADw, &Aw);
    PAIR_FP256BN_ate(&lhs, &G0_hat, &Cw);
    PAIR_FP256BN_fexp(&lhs);
    PAIR_FP256BN_ate(&rhs, &U_hat, &ADw);
    PAIR_FP256BN_fexp(&rhs);
    if (FP12_FP256BN_equals(&lhs, &rhs) == 0) { ret = -1; goto cleanup; }

    // 3. Delegation to Schnorr Proof Verification
    ret = verify_schnorr_proof(ctx, GAMMA, attribute_generators, num_attributes, vc);

cleanup:
    return ret;
}