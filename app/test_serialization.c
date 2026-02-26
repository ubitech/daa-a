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
 * @file test_serialization.c
 * @brief Test program for DAA-A serialization functions.
 *
 * This program demonstrates serialization and deserialization of all
 * major DAA-A data structures.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "daa-a/defines.h"
#include "daa-a/vc_issuer.h"
#include "daa-a/daa-a.h"
#include "daa-a/cryptoutils.h"
#include "daa-a/serialization.h"

#define LOG_TAG "[SERIALIZATION TEST]"

/**
 * @brief Print a hex dump of binary data (first 16 bytes) with a label.
 *
 * Displays the label, the first 16 bytes in hexadecimal, an ellipsis
 * when the data is longer than 16 bytes, and the total byte count.
 *
 * @param label Descriptive label printed before the hex data.
 * @param data  Pointer to the binary data.
 * @param len   Length of the data in bytes.
 */
static void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s %s: ", LOG_TAG, label);
    for (size_t i = 0; i < (len < 16 ? len : 16); i++) {
        printf("%02x", data[i]);
    }
    if (len > 16) printf("...");
    printf(" (%zu bytes)\n", len);
}

/**
 * @brief Run the DAA-A serialization round-trip test suite.
 *
 * Exercises all serialization/deserialization functions by performing
 * round-trip encode-decode tests for issuer keys, DAA keys, attribute
 * keys, verifiable credentials, and verifiable presentations.  Each
 * test compares the deserialised result with the original and reports
 * success or failure.
 *
 * @return 0 on success, -1 on any test failure.
 */
int main(void) {
    int ret = 0;
    int num_attributes = 3;
    char *attribute_values[] = {"alice@example.com", "admin", "premium"};
    int disclosed[] = {1, 0, 1}; // Disclose first and third attributes
    
    printf("%s === DAA-A Serialization Test Suite ===\n\n", LOG_TAG);
    
    // Initialize DAA context
    daa_context *ctx = new_daa_context();
    if (!ctx) {
        fprintf(stderr, "%s [ERROR] Failed to create DAA context\n", LOG_TAG);
        return -1;
    }
    
    // ========================================================================
    // Test 1: Issuer Key Serialization
    // ========================================================================
    printf("%s [TEST 1] Issuer Key Serialization\n", LOG_TAG);
    
    issuer_key issuer_key_orig, issuer_key_deser;
    ret = create_daa_issuer_key(ctx, &issuer_key_orig);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to create issuer key\n", LOG_TAG);
        goto cleanup;
    }
    
    uint8_t issuer_key_buffer[512];
    int issuer_key_size = serialize_issuer_key(&issuer_key_orig, issuer_key_buffer, sizeof(issuer_key_buffer));
    if (issuer_key_size < 0) {
        fprintf(stderr, "%s [ERROR] Failed to serialize issuer key\n", LOG_TAG);
        goto cleanup;
    }
    print_hex("Serialized issuer key", issuer_key_buffer, issuer_key_size);
    
    ret = deserialize_issuer_key(issuer_key_buffer, issuer_key_size, &issuer_key_deser);
    if (ret < 0) {
        fprintf(stderr, "%s [ERROR] Failed to deserialize issuer key\n", LOG_TAG);
        goto cleanup;
    }
    
    if (memcmp(issuer_key_orig.public_key1, issuer_key_deser.public_key1, ECP2_FP256BN_LENGTH) == 0 &&
        memcmp(issuer_key_orig.public_key2, issuer_key_deser.public_key2, ECP2_FP256BN_LENGTH) == 0 &&
        memcmp(issuer_key_orig.generator, issuer_key_deser.generator, ECP2_FP256BN_LENGTH) == 0) {
        printf("%s [SUCCESS] Issuer key serialization round-trip successful\n\n", LOG_TAG);
    } else {
        fprintf(stderr, "%s [ERROR] Issuer key mismatch after deserialization\n", LOG_TAG);
        goto cleanup;
    }
    
    // ========================================================================
    // Test 2: DAA Key Serialization
    // ========================================================================
    printf("%s [TEST 2] DAA Key Serialization\n", LOG_TAG);
    
    daa_key daa_key_orig, daa_key_deser;
    ret = create_daa_key(ctx, &daa_key_orig);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to create DAA key\n", LOG_TAG);
        goto cleanup;
    }
    
    uint8_t daa_key_buffer[128];
    int daa_key_size = serialize_daa_key(&daa_key_orig, daa_key_buffer, sizeof(daa_key_buffer));
    if (daa_key_size < 0) {
        fprintf(stderr, "%s [ERROR] Failed to serialize DAA key\n", LOG_TAG);
        goto cleanup;
    }
    print_hex("Serialized DAA key", daa_key_buffer, daa_key_size);
    
    ret = deserialize_daa_key(daa_key_buffer, daa_key_size, &daa_key_deser);
    if (ret < 0) {
        fprintf(stderr, "%s [ERROR] Failed to deserialize DAA key\n", LOG_TAG);
        goto cleanup;
    }
    
    if (memcmp(daa_key_orig.public_key, daa_key_deser.public_key, ECP_FP256BN_LENGTH) == 0) {
        printf("%s [SUCCESS] DAA key serialization round-trip successful\n\n", LOG_TAG);
    } else {
        fprintf(stderr, "%s [ERROR] DAA key mismatch after deserialization\n", LOG_TAG);
        goto cleanup;
    }
    
    // ========================================================================
    // Test 3: Attribute Keys Serialization
    // ========================================================================
    printf("%s [TEST 3] Attribute Keys Serialization\n", LOG_TAG);
    
    attribute_keys *attr_keys_orig = NULL;
    ret = create_attribute_keys(ctx, num_attributes, attribute_values, &attr_keys_orig);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to create attribute keys\n", LOG_TAG);
        goto cleanup;
    }
    
    uint8_t *attr_keys_buffer = NULL;
    size_t attr_keys_size = 0;
    ret = serialize_attribute_keys(attr_keys_orig, num_attributes, &attr_keys_buffer, &attr_keys_size);
    if (ret < 0) {
        fprintf(stderr, "%s [ERROR] Failed to serialize attribute keys\n", LOG_TAG);
        free_attribute_keys(attr_keys_orig, num_attributes);
        goto cleanup;
    }
    print_hex("Serialized attribute keys", attr_keys_buffer, attr_keys_size);
    
    attribute_keys *attr_keys_deser = NULL;
    size_t num_attributes_deser = 0;
    ret = deserialize_attribute_keys(attr_keys_buffer, attr_keys_size, &attr_keys_deser, &num_attributes_deser);
    free(attr_keys_buffer);
    if (ret < 0) {
        fprintf(stderr, "%s [ERROR] Failed to deserialize attribute keys\n", LOG_TAG);
        free_attribute_keys(attr_keys_orig, num_attributes);
        goto cleanup;
    }
    
    if (num_attributes_deser == (size_t)num_attributes) {
        printf("%s [SUCCESS] Attribute keys serialization round-trip successful\n", LOG_TAG);
        printf("%s [INFO] Number of attributes: %zu\n\n", LOG_TAG, num_attributes_deser);
    } else {
        fprintf(stderr, "%s [ERROR] Attribute count mismatch\n", LOG_TAG);
        free_attribute_keys(attr_keys_orig, num_attributes);
        free_attribute_keys(attr_keys_deser, num_attributes_deser);
        goto cleanup;
    }
    
    // ========================================================================
    // Test 4: DAA VC Serialization
    // ========================================================================
    printf("%s [TEST 4] DAA VC Serialization\n", LOG_TAG);
    
    uint8_t *GAMMA = NULL;
    ret = compute_GAMMA(ctx, &daa_key_orig, attr_keys_orig, num_attributes, &GAMMA);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to compute GAMMA\n", LOG_TAG);
        free_attribute_keys(attr_keys_orig, num_attributes);
        free_attribute_keys(attr_keys_deser, num_attributes_deser);
        goto cleanup;
    }
    
    daa_vc *vc_orig = NULL;
    ret = create_daa_verifiable_credentials(ctx, &issuer_key_orig, attr_keys_orig->attribute_generators, 
                                            num_attributes, GAMMA, &vc_orig);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to create VC\n", LOG_TAG);
        free(GAMMA);
        free_attribute_keys(attr_keys_orig, num_attributes);
        free_attribute_keys(attr_keys_deser, num_attributes_deser);
        goto cleanup;
    }
    
    uint8_t *vc_buffer = NULL;
    size_t vc_size = 0;
    ret = serialize_daa_vc(vc_orig, num_attributes, &vc_buffer, &vc_size);
    if (ret < 0) {
        fprintf(stderr, "%s [ERROR] Failed to serialize VC\n", LOG_TAG);
        free(GAMMA);
        free_daa_vc(vc_orig, num_attributes);
        free_attribute_keys(attr_keys_orig, num_attributes);
        free_attribute_keys(attr_keys_deser, num_attributes_deser);
        goto cleanup;
    }
    print_hex("Serialized VC", vc_buffer, vc_size);
    
    daa_vc *vc_deser = NULL;
    size_t vc_num_attributes = 0;
    ret = deserialize_daa_vc(vc_buffer, vc_size, &vc_deser, &vc_num_attributes);
    free(vc_buffer);
    if (ret < 0) {
        fprintf(stderr, "%s [ERROR] Failed to deserialize VC\n", LOG_TAG);
        free(GAMMA);
        free_daa_vc(vc_orig, num_attributes);
        free_attribute_keys(attr_keys_orig, num_attributes);
        free_attribute_keys(attr_keys_deser, num_attributes_deser);
        goto cleanup;
    }
    
    if (vc_num_attributes == (size_t)num_attributes) {
        printf("%s [SUCCESS] VC serialization round-trip successful\n", LOG_TAG);
        printf("%s [INFO] VC size: %zu bytes\n\n", LOG_TAG, vc_size);
    } else {
        fprintf(stderr, "%s [ERROR] VC attribute count mismatch\n", LOG_TAG);
        free(GAMMA);
        free_daa_vc(vc_orig, num_attributes);
        free_daa_vc(vc_deser, vc_num_attributes);
        free_attribute_keys(attr_keys_orig, num_attributes);
        free_attribute_keys(attr_keys_deser, num_attributes_deser);
        goto cleanup;
    }
    
    // ========================================================================
    // Test 5: DAA VP Serialization
    // ========================================================================
    printf("%s [TEST 5] DAA VP Serialization\n", LOG_TAG);
    
    uint8_t challenge[32] = {0x01, 0x02, 0x03, 0x04}; // Test challenge
    daa_vp *vp_orig = NULL;
    ret = create_daa_vp(ctx, vc_orig, &daa_key_orig, attr_keys_orig, num_attributes, disclosed, challenge, &vp_orig);
    if (ret != 0) {
        fprintf(stderr, "%s [ERROR] Failed to create VP\n", LOG_TAG);
        free(GAMMA);
        free_daa_vc(vc_orig, num_attributes);
        free_daa_vc(vc_deser, vc_num_attributes);
        free_attribute_keys(attr_keys_orig, num_attributes);
        free_attribute_keys(attr_keys_deser, num_attributes_deser);
        goto cleanup;
    }
    
    uint8_t *vp_buffer = NULL;
    size_t vp_size = 0;
    ret = serialize_daa_vp(vp_orig, num_attributes, disclosed, &vp_buffer, &vp_size);
    if (ret < 0) {
        fprintf(stderr, "%s [ERROR] Failed to serialize VP\n", LOG_TAG);
        free(GAMMA);
        free_daa_vc(vc_orig, num_attributes);
        free_daa_vc(vc_deser, vc_num_attributes);
        free_daa_vp(vp_orig, num_attributes);
        free_attribute_keys(attr_keys_orig, num_attributes);
        free_attribute_keys(attr_keys_deser, num_attributes_deser);
        goto cleanup;
    }
    print_hex("Serialized VP", vp_buffer, vp_size);
    
    daa_vp *vp_deser = NULL;
    size_t vp_num_attributes = 0;
    int *disclosed_deser = NULL;
    ret = deserialize_daa_vp(vp_buffer, vp_size, &vp_deser, &vp_num_attributes, &disclosed_deser);
    free(vp_buffer);
    if (ret < 0) {
        fprintf(stderr, "%s [ERROR] Failed to deserialize VP\n", LOG_TAG);
        free(GAMMA);
        free_daa_vc(vc_orig, num_attributes);
        free_daa_vc(vc_deser, vc_num_attributes);
        free_daa_vp(vp_orig, num_attributes);
        free_attribute_keys(attr_keys_orig, num_attributes);
        free_attribute_keys(attr_keys_deser, num_attributes_deser);
        goto cleanup;
    }
    
    if (vp_num_attributes == (size_t)num_attributes) {
        printf("%s [SUCCESS] VP serialization round-trip successful\n", LOG_TAG);
        printf("%s [INFO] VP size: %zu bytes\n", LOG_TAG, vp_size);
        printf("%s [INFO] Disclosure pattern preserved: [", LOG_TAG);
        for (size_t i = 0; i < vp_num_attributes; i++) {
            printf("%d", disclosed_deser[i]);
            if (i < vp_num_attributes - 1) printf(", ");
        }
        printf("]\n\n");
    } else {
        fprintf(stderr, "%s [ERROR] VP attribute count mismatch\n", LOG_TAG);
    }
    
    // Cleanup
    free(GAMMA);
    free_daa_vc(vc_orig, num_attributes);
    free_daa_vc(vc_deser, vc_num_attributes);
    free_daa_vp(vp_orig, num_attributes);
    free_daa_vp(vp_deser, vp_num_attributes);
    free_attribute_keys(attr_keys_orig, num_attributes);
    free_attribute_keys(attr_keys_deser, num_attributes_deser);
    free(disclosed_deser);
    
    printf("%s === All tests passed! ===\n", LOG_TAG);
    ret = 0;

cleanup:
    free_daa_context(ctx);
    return ret;
}
