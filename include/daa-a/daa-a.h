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
 * @file daa-a.h
 * @brief Public API for the DAA-A (Direct Anonymous Attestation - variant A)
 *        holder/verifier operations.
 *
 * This header declares functions for:
 *   - DAA context lifecycle (new/free)
 *   - User key generation
 *   - Attribute key generation
 *   - Computing the combined public value GAMMA
 *   - Schnorr proof verification on credentials
 *   - Verification proof creation and verification (selective disclosure)
 */
#ifndef __DAA_A_H__
#define __DAA_A_H__

#include <stdint.h>
#include <stddef.h>
#include "daa-a/defines.h"

/**
 * @brief Allocates and initializes a new daa_context with BN-P256 parameters.
 *
 * The returned context contains hardcoded curve parameters for the
 * Barreto-Naehrig 256-bit pairing-friendly curve.
 *
 * @return Pointer to the new context, or NULL on allocation failure.
 *         Caller must free with free_daa_context().
 */
daa_context* new_daa_context();


/**
 * @brief Frees a DAA context previously allocated with new_daa_context().
 *
 * Safe to call with NULL (no-op).
 *
 * @param ctx Pointer to the context to free.
 */
void free_daa_context(daa_context* ctx);


/**
 * @brief Generates a fresh DAA user key pair (x, X = G*x) in G1.
 *
 * @param ctx  Pointer to an initialized DAA context.
 * @param out  Pointer to a daa_key structure to receive the key pair.
 * @return 0 on success, nonzero on failure.
 */
int create_daa_key(daa_context* ctx, daa_key* out);


/**
 * @brief Generates per-attribute key material for num_attributes attributes.
 *
 * For each attribute k, generates:
 *   - A random generator G_k in G1
 *   - A random secret scalar x_k
 *   - The public key G_k * x_k
 *
 * @param ctx             Pointer to an initialized DAA context.
 * @param num_attributes  Number of attributes for which keys are generated.
 * @param attribute_values Array of attribute values as strings.
 * @param out             Output: heap-allocated attribute_keys structure.
 *                        Caller must free with free_attribute_keys().
 * @return 0 on success, nonzero on failure (*out set to NULL on error).
 */
int create_attribute_keys(daa_context* ctx, size_t num_attributes, char **attribute_values, attribute_keys** out);

/**
 * @brief Frees all memory in an attribute_keys structure.
 *
 * Safe to call with NULL (no-op).
 *
 * @param keys            Pointer to the attribute_keys structure to free.
 * @param num_attributes  Number of attributes that were allocated.
 * @return 0 on success.
 */
int free_attribute_keys(attribute_keys* keys, size_t num_attributes);


/**
 * @brief Computes GAMMA = user_public_key + SUM(attribute_public_keys[k]).
 *
 * GAMMA is the combined public value representing the user's identity and
 * all attribute commitments. It is used by the issuer during credential
 * issuance and by the verifier during proof verification.
 *
 * @param ctx             Pointer to an initialized DAA context.
 * @param daa_keypair     Pointer to the user's DAA key pair.
 * @param attr_keys       Pointer to the attribute key material.
 * @param num_attributes  Number of attributes.
 * @param GAMMA_out       Output: heap-allocated ECP_FP256BN_LENGTH-byte buffer.
 *                        Caller must free().
 * @return 0 on success, nonzero on failure.
 */
int compute_GAMMA(daa_context *ctx, daa_key *daa_keypair, attribute_keys *attr_keys, size_t num_attributes, uint8_t **GAMMA_out);


/**
 * @brief Verifies the Schnorr proof-of-knowledge embedded in a credential.
 *
 * Recomputes the challenge hash from the credential components and checks
 * it against the stored cw_hat using constant-time comparison.
 *
 * @param ctx                   Pointer to an initialized DAA context.
 * @param GAMMA                 Combined public value (ECP_FP256BN_LENGTH bytes).
 * @param attribute_generators  Array of per-attribute G1 generators.
 * @param num_attributes        Number of attributes.
 * @param vc                    Credential to verify.
 * @return 0 if the proof is valid, nonzero otherwise.
 */
int verify_schnorr_proof(daa_context *ctx, uint8_t *GAMMA, uint8_t **attribute_generators, size_t num_attributes, daa_vc *vc);


/**
 * @brief Creates a DAA verification proof with selective attribute disclosure.
 *
 * Re-randomizes the credential with a fresh blinding factor alpha and
 * produces Schnorr responses for each attribute:
 *   - Hidden attributes  (disclosed[k]==0): outputs s_k (masked)
 *   - Disclosed attributes (disclosed[k]==1): outputs x_k (plaintext secret)
 *
 * @param ctx             Pointer to an initialized DAA context.
 * @param vc              Credential to present.
 * @param key             User's DAA key pair.
 * @param attr_keys       Attribute key material.
 * @param num_attributes  Number of attributes.
 * @param disclosed       Array of num_attributes flags (0=hidden, 1=disclosed).
 * @param challenge       External challenge value (BIG256BN_LENGTH bytes).
 * @param vp_out          Output: heap-allocated daa_vp structure.
 * @return 0 on success, nonzero on failure.
 */
int create_daa_vp(daa_context *ctx, daa_vc *vc, daa_key *key,attribute_keys *attr_keys, size_t num_attributes, int *disclosed, uint8_t *challenge, daa_vp **vp_out);


/**
 * @brief Verifies a DAA verification proof using bilinear pairings.
 *
 * Checks two pairing equations:
 *   1. e(V_hat, Aw') == e(G0_hat, Bw')   (issuer binding)
 *   2. e(G0_hat, Cw') == e(U_hat, Aw' + Dw')  (structural integrity)
 *
 * Then delegates to verify_attribute_schnorr_proof() for the Schnorr check.
 *
 * @param ctx             Pointer to an initialized DAA context.
 * @param vc_issuer_key   Issuer's public key material.
 * @param vp              Verification proof to check.
 * @param challenge       External challenge (BIG256BN_LENGTH bytes).
 * @param num_attributes  Number of attributes.
 * @param disclosed       Disclosure flags array.
 * @return 0 if valid, nonzero otherwise.
 */
int verify_daa_vp(daa_context *ctx, issuer_key *vc_issuer_key, daa_vp *vp, uint8_t *challenge, size_t num_attributes, int *disclosed);

/**
 * @brief Verifies the attribute-level Schnorr proof within a verification proof.
 *
 * Reconstructs the commitment R0 from the proof responses and re-derives
 * the Fiat-Shamir challenge c'. Verification passes iff c' == vp->c
 * (constant-time comparison).
 *
 * @param ctx             Pointer to an initialized DAA context.
 * @param challenge       External challenge (BIG256BN_LENGTH bytes).
 * @param num_attributes  Number of attributes.
 * @param vp              Verification proof containing responses.
 * @param disclosed       Disclosure flags array.
 * @return 0 if valid, nonzero otherwise.
 */
int verify_attribute_schnorr_proof(daa_context *ctx, uint8_t *challenge, size_t num_attributes, daa_vp *vp, int *disclosed);

/**
 * @brief Frees all memory in a daa_vc structure.
 *
 * Safe to call with NULL (no-op).
 *
 * @param vc              Pointer to the daa_vc structure to free.
 * @param num_attributes  Number of attributes that were allocated.
 */
void free_daa_vc(daa_vc *vc, int num_attributes);

/**
 * @brief Frees all memory in a daa_vp structure.
 *
 * Safe to call with NULL (no-op).
 *
 * @param vp              Pointer to the daa_vp structure to free.
 * @param num_attributes  Number of attributes that were allocated.
 */
void free_daa_vp(daa_vp *vp, int num_attributes);

#endif // __DAA_A_H__
