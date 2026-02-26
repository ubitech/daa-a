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
 * @file vc_issuer.h
 * @brief Public API for the DAA-A credential issuer.
 *
 * The issuer generates its own key pair in G2 and issues verifiable
 * credentials to holders. Credential issuance involves:
 *   1. Sampling random blinding scalars
 *   2. Computing credential components (Aw, Bw, Cw, Dw, Ew_k)
 *   3. Generating a Schnorr proof-of-knowledge to bind the credential
 *
 * Credential verification uses bilinear pairings to check structural
 * integrity and then verifies the embedded Schnorr proof.
 */
#ifndef __VC_ISSUER_H__
#define __VC_ISSUER_H__

#include <stdint.h>
#include "daa-a/defines.h"


/**
 * @brief Generates a fresh issuer key pair in G2.
 *
 * Produces two independent secret/public key pairs and stores the G2
 * generator used for derivation:
 *   - (private_key1, public_key1) = (u, G0_hat * u)
 *   - (private_key2, public_key2) = (v, G0_hat * v)
 *
 * @param ctx  DAA context with curve parameters.
 * @param out  Output issuer_key structure (caller-allocated).
 * @return 0 on success, non-zero on failure.
 */
int create_daa_issuer_key(daa_context* ctx, issuer_key* out);


/**
 * @brief Issues a DAA verifiable credential to a holder.
 *
 * Computes the credential body using the issuer's secrets (u, v) and a
 * fresh random scalar t:
 *   Aw  = G * t
 *   Bw  = Aw * v
 *   Dw  = GAMMA * (v*t)
 *   Cw  = Aw * u + Dw * u
 *   Ew_k[k] = attribute_generators[k] * (v*t)
 *
 * Also computes a Schnorr proof (cw_hat, sigmaw_hat) binding the
 * credential to the blinding randomness.
 *
 * @param ctx                   DAA context.
 * @param issuer_key            Issuer's key pair.
 * @param attribute_generators  Per-attribute G1 generators.
 * @param num_attributes        Number of attributes.
 * @param GAMMA                 Combined user+attribute public value.
 * @param vc_out                Output: heap-allocated daa_vc credential.
 * @return 0 on success, non-zero on failure.
 */
int create_daa_verifiable_credentials(daa_context *ctx, issuer_key *issuer_key, uint8_t **attribute_generators, size_t num_attributes, uint8_t *GAMMA, daa_vc **vc_out);


/**
 * @brief Verifies a DAA verifiable credential using pairings and Schnorr proof.
 *
 * Checks two bilinear pairing equations for structural integrity, then
 * verifies the embedded Schnorr proof-of-knowledge.
 *
 * @param ctx                   DAA context.
 * @param vc_issuer_key         Issuer's public key material.
 * @param GAMMA                 Combined user+attribute public value.
 * @param attribute_generators  Per-attribute G1 generators.
 * @param num_attributes        Number of attributes.
 * @param vc                    Credential to verify.
 * @return 0 if valid, non-zero otherwise.
 */
int verify_daa_verifiable_credentials(daa_context *ctx, issuer_key *vc_issuer_key, uint8_t *GAMMA, uint8_t **attribute_generators, size_t num_attributes, daa_vc *vc);


#endif // __VC_ISSUER_H__
