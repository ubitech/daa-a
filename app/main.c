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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "daa-a/defines.h"
#include "daa-a/vc_issuer.h"
#include "daa-a/daa-a.h"
#include "daa-a/cryptoutils.h"

#define LOG_TAG "[UBI CRYPT]"

/**
 * @brief Helper to print attribute disclosure configuration for logging.
 *
 * Outputs a human-readable summary showing how many attributes are
 * present and which are marked as "Visible" or "Hidden".
 *
 * @param num_attributes Number of attributes.
 * @param disclosed      Array of disclosure flags (1 = Visible, 0 = Hidden).
 */
static void log_disclosure_status(int num_attributes, const int *disclosed) {
    printf("%s [INFO] Configuration: %d attributes (Disclosure: [", LOG_TAG, num_attributes);
    for (int i = 0; i < num_attributes; i++) {
        printf("%s", disclosed[i] ? "Visible" : "Hidden");
        if (i < num_attributes - 1) printf(", ");
    }
    printf("])\n");
}

/**
 * @brief CLI demo of the full DAA-A protocol lifecycle.
 *
 * Runs an end-to-end demonstration of Direct Anonymous Attestation
 * (Variant A): key generation, credential issuance, holder verification,
 * selective-disclosure presentation creation, and verifier acceptance.
 *
 * Usage: daa-a [num_attributes] [disclosure_flags] [attr1 attr2 ...]
 *   - num_attributes    Number of attributes (default 5).
 *   - disclosure_flags  Comma-separated 0/1 flags (e.g. "1,0,1").
 *   - attr1 attr2 ...   Attribute values passed as remaining arguments.
 *
 * @param argc Argument count.
 * @param argv Argument vector.
 * @return 0 on success, non-zero on failure.
 */
int main(int argc, char *argv[]) {
    int num_attributes = 5;
    int *disclosed = NULL;
    char **attribute_values = NULL;
    int ret = 0;
    
    // 1. Initial configuration and argument parsing
    if (argc > 1) {
        num_attributes = atoi(argv[1]);
        if (num_attributes <= 0) num_attributes = 5;
    }

    disclosed = (int*)calloc(num_attributes, sizeof(int));
    if (!disclosed) {
        fprintf(stderr, "%s [ERROR] Failed to allocate disclosure array\n", LOG_TAG);
        return -1;
    }

    if (argc > 2) {
        char *token;
        int idx = 0;
        char *arg_copy = strdup(argv[2]);
        token = strtok(arg_copy, ",");
        while (token != NULL && idx < num_attributes) {
            disclosed[idx] = atoi(token);
            token = strtok(NULL, ",");
            idx++;
        }
        free(arg_copy);
    }
    if(argc >3) {
        attribute_values = &argv[3];
    } else {
        attribute_values = (char**)calloc(num_attributes, sizeof(char*));
        if (!attribute_values) {
            fprintf(stderr, "%s [ERROR] Failed to allocate attribute_values array\n", LOG_TAG);
            free(disclosed);
            return -1;
        }
        for(int i =0; i < num_attributes; i++) {
            attribute_values[i] = "default_value";
        }
    }


    printf("%s [INFO] --- DAA-A Protocol Demonstration ---\n", LOG_TAG);
    log_disclosure_status(num_attributes, disclosed);

    // 2. Context and Key Setup
    printf("%s [INFO] Initializing DAA context...\n", LOG_TAG);
    daa_context* ctx = new_daa_context();
    if (ctx == NULL) {
        fprintf(stderr, "%s [ERROR] Failed to create DAA context\n", LOG_TAG);
        free(disclosed);
        return -1;
    }

    issuer_key daa_vc_issuer_key;
    ret = create_daa_issuer_key(ctx, &daa_vc_issuer_key);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to generate issuer keys\n", LOG_TAG);
        goto cleanup_early;
    }
    printf("%s [SUCCESS] Issuer keys generated\n", LOG_TAG);

    daa_key daa_keypair;
    ret = create_daa_key(ctx, &daa_keypair);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to generate user keypair\n", LOG_TAG);
        goto cleanup_early;
    }
    printf("%s [SUCCESS] User keypair generated\n", LOG_TAG);

    attribute_keys *attr_keys = NULL;
    ret = create_attribute_keys(ctx, (size_t)num_attributes, attribute_values, &attr_keys);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to generate attribute keys\n", LOG_TAG);
        goto cleanup_early;
    }
    printf("%s [SUCCESS] Attribute keys and generators generated\n", LOG_TAG);

    // 3. Credential Issuance
    printf("%s [INFO] Commencing credential issuance...\n", LOG_TAG);
    uint8_t *GAMMA = NULL;
    ret = compute_GAMMA(ctx, &daa_keypair, attr_keys, (size_t)num_attributes, &GAMMA);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to compute combined public key (GAMMA)\n", LOG_TAG);
        goto cleanup;
    }

    daa_vc *vc = NULL;
    ret = create_daa_verifiable_credentials(ctx, &daa_vc_issuer_key, attr_keys->attribute_generators, (size_t)num_attributes, GAMMA, &vc);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Issuer failed to sign credentials\n", LOG_TAG);
        free(GAMMA);
        goto cleanup;
    }
    printf("%s [SUCCESS] DAA Verifiable Credential (VC) issued\n", LOG_TAG);

    // 4. Credential Verification (Holder check)
    ret = verify_daa_verifiable_credentials(ctx, &daa_vc_issuer_key, GAMMA, attr_keys->attribute_generators, (size_t)num_attributes, vc);
    free(GAMMA); // No longer needed after verification
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Holder failed to verify issued VC integrity\n", LOG_TAG);
        goto cleanup;
    }
    printf("%s [SUCCESS] VC integrity verified by holder\n", LOG_TAG);

    // 5. Presentation Layer (Selective Disclosure)
    printf("%s [INFO] Creating Verifiable Presentation (VP)...\n", LOG_TAG);
    uint8_t challenge[32] = {0}; // Simulated verifier challenge
    daa_vp *vp = NULL;
    ret = create_daa_vp(ctx, vc, &daa_keypair, attr_keys, (size_t)num_attributes, disclosed, challenge, &vp);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to create selective disclosure proof\n", LOG_TAG);
        goto cleanup;
    }
    printf("%s [SUCCESS] VP created with randomized blinding\n", LOG_TAG);

    // 6. Verification Layer (Verifier)
    printf("%s [INFO] Verifier checking presentation...\n", LOG_TAG);
    ret = verify_daa_vp(ctx, &daa_vc_issuer_key, vp, challenge, (size_t)num_attributes, disclosed);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Verifier REJECTED the presentation\n", LOG_TAG);
    } else {
        printf("%s [SUCCESS] Verifier ACCEPTED the presentation\n", LOG_TAG);
    }

cleanup:
    if (attr_keys) free_attribute_keys(attr_keys, (size_t)num_attributes);
    if (vc) free_daa_vc(vc, (int)num_attributes);
    if (vp) free_daa_vp(vp, (int)num_attributes);

cleanup_early:
    if (ctx) free_daa_context(ctx);
    if (disclosed) free(disclosed);
    if (attribute_values && argc <= 3) free(attribute_values);
    
    printf("%s [INFO] Protocol teardown complete\n", LOG_TAG);
    return ret;
}
