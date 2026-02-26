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
 * @file serialization.c
 * @brief Implementation of serialization/deserialization functions for DAA-A structures.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>  // for htonl/ntohl (network byte order)

#include "daa-a/serialization.h"
#include "daa-a/defines.h"

// Helper macros for byte order conversion
#define WRITE_U32(buf, val) do { \
    uint32_t tmp = htonl((uint32_t)(val)); \
    memcpy((buf), &tmp, 4); \
} while(0)

static inline uint32_t read_u32(const uint8_t *buf) {
    uint32_t tmp;
    memcpy(&tmp, buf, 4);
    return ntohl(tmp);
}
#define READ_U32(buf) read_u32(buf)

// ============================================================================
// ISSUER KEY SERIALIZATION
// ============================================================================

/**
 * @brief Serialise an issuer public key into a byte buffer.
 *
 * Wire format: [public_key1 | public_key2 | generator] (all ECP2_FP256BN_LENGTH).
 * Private keys are NOT included.
 *
 * @param key     Issuer key to serialise.
 * @param buffer  Destination buffer (caller-allocated).
 * @param buf_len Available size in buffer.
 * @return Number of bytes written on success, -1 on failure.
 */
int serialize_issuer_key(const issuer_key *key, uint8_t *buffer, size_t buf_len) {
    if (!key || !buffer) return -1;
    
    const size_t required_size = 
        ECP2_FP256BN_LENGTH +      // public_key1
        ECP2_FP256BN_LENGTH +      // public_key2
        ECP2_FP256BN_LENGTH;       // generator
    
    if (buf_len < required_size) return -1;
    
    size_t offset = 0;
    
    
    
    memcpy(buffer + offset, key->public_key1, ECP2_FP256BN_LENGTH);
    offset += ECP2_FP256BN_LENGTH;
    
    
    memcpy(buffer + offset, key->public_key2, ECP2_FP256BN_LENGTH);
    offset += ECP2_FP256BN_LENGTH;
    
    memcpy(buffer + offset, key->generator, ECP2_FP256BN_LENGTH);
    offset += ECP2_FP256BN_LENGTH;
    
    return (int)offset;
}

/**
 * @brief Deserialise an issuer public key from a byte buffer.
 *
 * @param buffer  Source buffer produced by serialize_issuer_key().
 * @param buf_len Length of the source buffer.
 * @param key     Output issuer_key structure (public fields filled).
 * @return Number of bytes consumed on success, -1 on failure.
 */
int deserialize_issuer_key(const uint8_t *buffer, size_t buf_len, issuer_key *key) {
    if (!buffer || !key) return -1;
    
    const size_t required_size = 
        ECP2_FP256BN_LENGTH +
        ECP2_FP256BN_LENGTH +
        ECP2_FP256BN_LENGTH;
    
    if (buf_len < required_size) return -1;
    
    size_t offset = 0;
    
    
    
    memcpy(key->public_key1, buffer + offset, ECP2_FP256BN_LENGTH);
    offset += ECP2_FP256BN_LENGTH;
    
    
    memcpy(key->public_key2, buffer + offset, ECP2_FP256BN_LENGTH);
    offset += ECP2_FP256BN_LENGTH;
    
    memcpy(key->generator, buffer + offset, ECP2_FP256BN_LENGTH);
    offset += ECP2_FP256BN_LENGTH;
    
    return (int)offset;
}

// ============================================================================
// DAA KEY SERIALIZATION
// ============================================================================

/**
 * @brief Serialise a DAA key (public part) into a byte buffer.
 *
 * Writes the holder's public key (a compressed ECP point on BN-P256) into
 * the caller-supplied buffer.
 *
 * @param key     DAA key to serialise.
 * @param buffer  Destination buffer (must be at least ECP_FP256BN_LENGTH).
 * @param buf_len Size of the destination buffer.
 * @return Number of bytes written on success, -1 on failure.
 */
int serialize_daa_key(const daa_key *key, uint8_t *buffer, size_t buf_len) {
    if (!key || !buffer) return -1;
    
    const size_t required_size =  ECP_FP256BN_LENGTH;
    
    if (buf_len < required_size) return -1;
    
    size_t offset = 0;
    
    
    memcpy(buffer + offset, key->public_key, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    return (int)offset;
}

/**
 * @brief Deserialise a DAA key (public part) from a byte buffer.
 *
 * Reads a compressed ECP point (the holder's public key) from the buffer
 * into the supplied daa_key structure.
 *
 * @param buffer  Source buffer produced by serialize_daa_key().
 * @param buf_len Length of the source buffer.
 * @param key     Output daa_key structure (public_key field filled).
 * @return Number of bytes consumed on success, -1 on failure.
 */
int deserialize_daa_key(const uint8_t *buffer, size_t buf_len, daa_key *key) {
    if (!buffer || !key) return -1;
    
    const size_t required_size =  ECP_FP256BN_LENGTH;
    
    if (buf_len < required_size) return -1;
    
    size_t offset = 0;
    
    memcpy(key->public_key, buffer + offset, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    return (int)offset;
}

// ============================================================================
// ATTRIBUTE KEYS SERIALIZATION
// ============================================================================

/**
 * @brief Serialise attribute keys into a dynamically-allocated byte buffer.
 *
 * Encodes the full set of attribute keys (secret keys, public keys,
 * generators, and plaintext attribute values) into a contiguous buffer.
 * The buffer is allocated internally and must be freed by the caller.
 *
 * Wire format: [num_attributes (u32)]
 *   per attribute: [secret_key | public_key | generator | value_len (u32) | value]
 *
 * @param keys            Attribute keys structure to serialise.
 * @param num_attributes  Number of attributes in the structure.
 * @param[out] buffer     Receives a pointer to the allocated buffer.
 * @param[out] buffer_len Receives the total number of bytes written.
 * @return Number of bytes written on success, -1 on failure.
 */
int serialize_attribute_keys(const attribute_keys *keys, size_t num_attributes, uint8_t **buffer, size_t *buffer_len) {
    if (!keys || !buffer || !buffer_len || num_attributes == 0) return -1;
    
    // Sanity-check upper bound to prevent overflow in size calculation
    if (num_attributes > 10000) return -1;

    // Calculate required buffer size
    size_t required_size = 4; // num_attributes
    
    for (size_t i = 0; i < num_attributes; i++) {
        required_size += BIG256BN_LENGTH;      // secret_attribute_key
        required_size += ECP_FP256BN_LENGTH;   // public_attribute_key
        required_size += ECP_FP256BN_LENGTH;   // attribute_generator
        required_size += 4;                     // attribute_value length
        if (keys->attribute_values && keys->attribute_values[i]) {
            required_size += strlen(keys->attribute_values[i]);
        }
    }
    
    // Allocate buffer
    *buffer = (uint8_t*)malloc(required_size);
    if (!*buffer) return -1;
    
    size_t offset = 0;
    
    // Write number of attributes
    WRITE_U32(*buffer + offset, num_attributes);
    offset += 4;
    
    // Write each attribute
    for (size_t i = 0; i < num_attributes; i++) {
        memcpy(*buffer + offset, keys->secret_attribute_keys[i], BIG256BN_LENGTH);
        offset += BIG256BN_LENGTH;
        
        memcpy(*buffer + offset, keys->public_attribute_keys[i], ECP_FP256BN_LENGTH);
        offset += ECP_FP256BN_LENGTH;
        
        memcpy(*buffer + offset, keys->attribute_generators[i], ECP_FP256BN_LENGTH);
        offset += ECP_FP256BN_LENGTH;
        
        // Write attribute value
        if (keys->attribute_values && keys->attribute_values[i]) {
            uint32_t val_len = strlen(keys->attribute_values[i]);
            WRITE_U32(*buffer + offset, val_len);
            offset += 4;
            memcpy(*buffer + offset, keys->attribute_values[i], val_len);
            offset += val_len;
        } else {
            WRITE_U32(*buffer + offset, 0);
            offset += 4;
        }
    }
    
    *buffer_len = offset;
    return (int)offset;
}

/**
 * @brief Deserialise attribute keys from a byte buffer.
 *
 * Parses the wire format produced by serialize_attribute_keys() and
 * allocates the attribute_keys structure together with all per-attribute
 * arrays.  The caller must free the returned structure and its contents.
 *
 * @param buffer          Source buffer.
 * @param buf_len         Length of the source buffer.
 * @param[out] keys       Receives a pointer to the allocated attribute_keys.
 * @param[out] num_attributes Receives the number of attributes decoded.
 * @return Number of bytes consumed on success, -1 on failure (all
 *         partially-allocated memory is freed on error).
 */
int deserialize_attribute_keys(const uint8_t *buffer, size_t buf_len, attribute_keys **keys, size_t *num_attributes) {
    if (!buffer || !keys || !num_attributes || buf_len < 4) return -1;
    
    size_t offset = 0;
    
    // Read number of attributes
    *num_attributes = READ_U32(buffer + offset);
    offset += 4;
    
    if (*num_attributes == 0 || *num_attributes > 1000) return -1; // Sanity check
    
    // Allocate attribute_keys structure
    *keys = (attribute_keys*)calloc(1, sizeof(attribute_keys));
    if (!*keys) return -1;
    
    (*keys)->secret_attribute_keys = (uint8_t**)calloc(*num_attributes, sizeof(uint8_t*));
    (*keys)->public_attribute_keys = (uint8_t**)calloc(*num_attributes, sizeof(uint8_t*));
    (*keys)->attribute_generators = (uint8_t**)calloc(*num_attributes, sizeof(uint8_t*));
    (*keys)->attribute_values = (char**)calloc(*num_attributes, sizeof(char*));
    
    if (!(*keys)->secret_attribute_keys || !(*keys)->public_attribute_keys || 
        !(*keys)->attribute_generators || !(*keys)->attribute_values) {
        goto error;
    }
    
    // Read each attribute
    for (size_t i = 0; i < *num_attributes; i++) {
        if (offset + BIG256BN_LENGTH + ECP_FP256BN_LENGTH + ECP_FP256BN_LENGTH + 4 > buf_len) {
            goto error;
        }
        
        // Allocate and read secret key
        (*keys)->secret_attribute_keys[i] = (uint8_t*)malloc(BIG256BN_LENGTH);
        if (!(*keys)->secret_attribute_keys[i]) goto error;
        memcpy((*keys)->secret_attribute_keys[i], buffer + offset, BIG256BN_LENGTH);
        offset += BIG256BN_LENGTH;
        
        // Allocate and read public key
        (*keys)->public_attribute_keys[i] = (uint8_t*)malloc(ECP_FP256BN_LENGTH);
        if (!(*keys)->public_attribute_keys[i]) goto error;
        memcpy((*keys)->public_attribute_keys[i], buffer + offset, ECP_FP256BN_LENGTH);
        offset += ECP_FP256BN_LENGTH;
        
        // Allocate and read generator
        (*keys)->attribute_generators[i] = (uint8_t*)malloc(ECP_FP256BN_LENGTH);
        if (!(*keys)->attribute_generators[i]) goto error;
        memcpy((*keys)->attribute_generators[i], buffer + offset, ECP_FP256BN_LENGTH);
        offset += ECP_FP256BN_LENGTH;
        
        // Read attribute value
        uint32_t val_len = READ_U32(buffer + offset);
        offset += 4;
        
        if (val_len > 0) {
            if (offset + val_len > buf_len) goto error;
            (*keys)->attribute_values[i] = (char*)malloc(val_len + 1);
            if (!(*keys)->attribute_values[i]) goto error;
            memcpy((*keys)->attribute_values[i], buffer + offset, val_len);
            (*keys)->attribute_values[i][val_len] = '\0';
            offset += val_len;
        }
    }
    
    return (int)offset;

error:
    if (*keys) {
        if ((*keys)->secret_attribute_keys) {
            for (size_t i = 0; i < *num_attributes; i++) {
                if ((*keys)->secret_attribute_keys[i]) {
                    memset((*keys)->secret_attribute_keys[i], 0, BIG256BN_LENGTH);
                }
                free((*keys)->secret_attribute_keys[i]);
            }
            free((*keys)->secret_attribute_keys);
        }
        if ((*keys)->public_attribute_keys) {
            for (size_t i = 0; i < *num_attributes; i++) {
                free((*keys)->public_attribute_keys[i]);
            }
            free((*keys)->public_attribute_keys);
        }
        if ((*keys)->attribute_generators) {
            for (size_t i = 0; i < *num_attributes; i++) {
                free((*keys)->attribute_generators[i]);
            }
            free((*keys)->attribute_generators);
        }
        if ((*keys)->attribute_values) {
            for (size_t i = 0; i < *num_attributes; i++) {
                free((*keys)->attribute_values[i]);
            }
            free((*keys)->attribute_values);
        }
        free(*keys);
        *keys = NULL;
    }
    return -1;
}

// ============================================================================
// DAA VC SERIALIZATION
// ============================================================================

/**
 * @brief Serialise a DAA Verifiable Credential into a dynamically-allocated buffer.
 *
 * Encodes the credential components (Aw, Bw, Cw, Dw), the per-attribute
 * commitment array Ew_k, and the Schnorr proof (cw_hat, sigmaw_hat).
 * The buffer is allocated internally and must be freed by the caller.
 *
 * @param vc              Verifiable Credential to serialise.
 * @param num_attributes  Number of attribute commitments in Ew_k.
 * @param[out] buffer     Receives a pointer to the allocated buffer.
 * @param[out] buffer_len Receives the total number of bytes written.
 * @return Number of bytes written on success, -1 on failure.
 */
int serialize_daa_vc(const daa_vc *vc, size_t num_attributes, uint8_t **buffer, size_t *buffer_len) {
    if (!vc || !buffer || !buffer_len || num_attributes == 0) return -1;
    
    // Calculate required buffer size
    size_t required_size = 
        ECP_FP256BN_LENGTH +                           // Aw
        ECP_FP256BN_LENGTH +                           // Bw
        ECP_FP256BN_LENGTH +                           // Cw
        ECP_FP256BN_LENGTH +                           // Dw
        4 +                                            // num_attributes
        (ECP_FP256BN_LENGTH * num_attributes) +        // Ew_k array
        BIG256BN_LENGTH +                              // cw_hat
        BIG256BN_LENGTH;                               // sigmaw_hat
    
    // Allocate buffer
    *buffer = (uint8_t*)malloc(required_size);
    if (!*buffer) return -1;
    
    size_t offset = 0;
    
    // Write fixed components
    memcpy(*buffer + offset, vc->Aw, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy(*buffer + offset, vc->Bw, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy(*buffer + offset, vc->Cw, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy(*buffer + offset, vc->Dw, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    // Write number of attributes
    WRITE_U32(*buffer + offset, num_attributes);
    offset += 4;
    
    // Write Ew_k array
    for (size_t i = 0; i < num_attributes; i++) {
        memcpy(*buffer + offset, vc->Ew_k[i], ECP_FP256BN_LENGTH);
        offset += ECP_FP256BN_LENGTH;
    }
    
    // Write Schnorr proof components
    memcpy(*buffer + offset, vc->cw_hat, BIG256BN_LENGTH);
    offset += BIG256BN_LENGTH;
    
    memcpy(*buffer + offset, vc->sigmaw_hat, BIG256BN_LENGTH);
    offset += BIG256BN_LENGTH;
    
    *buffer_len = offset;
    return (int)offset;
}

/**
 * @brief Deserialise a DAA Verifiable Credential from a byte buffer.
 *
 * Parses the wire format produced by serialize_daa_vc() and allocates
 * the daa_vc structure, including the dynamic Ew_k array.  The caller
 * must free the returned structure with free_daa_vc() or equivalent.
 *
 * @param buffer              Source buffer.
 * @param buf_len             Length of the source buffer.
 * @param[out] vc             Receives a pointer to the allocated daa_vc.
 * @param[out] num_attributes Receives the number of attribute commitments.
 * @return Number of bytes consumed on success, -1 on failure (all
 *         partially-allocated memory is freed on error).
 */
int deserialize_daa_vc(const uint8_t *buffer, size_t buf_len, daa_vc **vc, size_t *num_attributes) {
    if (!buffer || !vc || !num_attributes) return -1;
    
    size_t offset = 0;
    
    // Check minimum size
    if (buf_len < ECP_FP256BN_LENGTH * 4 + 4 + BIG256BN_LENGTH * 2) return -1;
    
    // Allocate daa_vc structure
    *vc = (daa_vc*)calloc(1, sizeof(daa_vc));
    if (!*vc) return -1;
    
    // Read fixed components
    memcpy((*vc)->Aw, buffer + offset, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy((*vc)->Bw, buffer + offset, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy((*vc)->Cw, buffer + offset, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy((*vc)->Dw, buffer + offset, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    // Read number of attributes
    *num_attributes = READ_U32(buffer + offset);
    offset += 4;
    
    if (*num_attributes == 0 || *num_attributes > 1000) goto error; // Sanity check
    
    // Check remaining buffer size
    if (offset + (ECP_FP256BN_LENGTH * (*num_attributes)) + (BIG256BN_LENGTH * 2) > buf_len) {
        goto error;
    }
    
    // Allocate and read Ew_k array
    (*vc)->Ew_k = (uint8_t**)calloc(*num_attributes, sizeof(uint8_t*));
    if (!(*vc)->Ew_k) goto error;
    
    for (size_t i = 0; i < *num_attributes; i++) {
        (*vc)->Ew_k[i] = (uint8_t*)malloc(ECP_FP256BN_LENGTH);
        if (!(*vc)->Ew_k[i]) goto error;
        memcpy((*vc)->Ew_k[i], buffer + offset, ECP_FP256BN_LENGTH);
        offset += ECP_FP256BN_LENGTH;
    }
    
    // Read Schnorr proof components
    memcpy((*vc)->cw_hat, buffer + offset, BIG256BN_LENGTH);
    offset += BIG256BN_LENGTH;
    
    memcpy((*vc)->sigmaw_hat, buffer + offset, BIG256BN_LENGTH);
    offset += BIG256BN_LENGTH;
    
    return (int)offset;

error:
    if (*vc) {
        if ((*vc)->Ew_k) {
            for (size_t i = 0; i < *num_attributes; i++) {
                free((*vc)->Ew_k[i]);
            }
            free((*vc)->Ew_k);
        }
        free(*vc);
        *vc = NULL;
    }
    return -1;
}

// ============================================================================
// DAA VP SERIALIZATION
// ============================================================================

/**
 * @brief Serialise a DAA Verifiable Presentation into a dynamically-allocated buffer.
 *
 * Encodes the re-randomised credential components (Aw', Bw', Cw', Dw'),
 * the re-randomised commitment array Ew_n', the blinding factor s_0,
 * per-attribute disclosure flags with either the plaintext value (disclosed)
 * or the Schnorr response s_k (hidden), and the challenge c.
 * The buffer is allocated internally and must be freed by the caller.
 *
 * @param vp              Verifiable Presentation to serialise.
 * @param num_attributes  Number of attributes.
 * @param disclosed       Array of disclosure flags (1 = disclosed, 0 = hidden).
 * @param[out] buffer     Receives a pointer to the allocated buffer.
 * @param[out] buffer_len Receives the total number of bytes written.
 * @return Number of bytes written on success, -1 on failure.
 */
int serialize_daa_vp(const daa_vp *vp, size_t num_attributes, const int *disclosed, uint8_t **buffer, size_t *buffer_len) {
    if (!vp || !disclosed || !buffer || !buffer_len || num_attributes == 0) return -1;
    
    // Calculate required buffer size
    size_t required_size = 
        ECP_FP256BN_LENGTH +                           // Aw_prime
        ECP_FP256BN_LENGTH +                           // Bw_prime
        ECP_FP256BN_LENGTH +                           // Cw_prime
        ECP_FP256BN_LENGTH +                           // Dw_prime
        4 +                                            // num_attributes
        (ECP_FP256BN_LENGTH * num_attributes) +        // Ew_n_prime array
        BIG256BN_LENGTH;                               // s_0
    
    // Add size for each attribute (disclosure flag + data)
    for (size_t i = 0; i < num_attributes; i++) {
        required_size += 1; // disclosure flag
        if (disclosed[i]) {
            // Disclosed: x_k_len + x_k
            if (vp->x_k && vp->x_k[i]) {
                required_size += 4 + strlen(vp->x_k[i]);
            } else {
                required_size += 4; // Just length field (0)
            }
        } else {
            // Hidden: s_k
            required_size += BIG256BN_LENGTH;
        }
    }
    
    required_size += BIG256BN_LENGTH; // c
    
    // Allocate buffer
    *buffer = (uint8_t*)malloc(required_size);
    if (!*buffer) return -1;
    
    size_t offset = 0;
    
    // Write fixed components
    memcpy(*buffer + offset, vp->Aw_prime, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy(*buffer + offset, vp->Bw_prime, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy(*buffer + offset, vp->Cw_prime, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy(*buffer + offset, vp->Dw_prime, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    // Write number of attributes
    WRITE_U32(*buffer + offset, num_attributes);
    offset += 4;
    
    // Write Ew_n_prime array
    for (size_t i = 0; i < num_attributes; i++) {
        memcpy(*buffer + offset, vp->Ew_n_prime[i], ECP_FP256BN_LENGTH);
        offset += ECP_FP256BN_LENGTH;
    }
    
    // Write s_0
    memcpy(*buffer + offset, vp->s_0, BIG256BN_LENGTH);
    offset += BIG256BN_LENGTH;
    
    // Write per-attribute data
    for (size_t i = 0; i < num_attributes; i++) {
        // Write disclosure flag
        (*buffer)[offset] = disclosed[i] ? 1 : 0;
        offset += 1;
        
        if (disclosed[i]) {
            // Write disclosed attribute value
            if (vp->x_k && vp->x_k[i]) {
                uint32_t val_len = strlen(vp->x_k[i]);
                WRITE_U32(*buffer + offset, val_len);
                offset += 4;
                memcpy(*buffer + offset, vp->x_k[i], val_len);
                offset += val_len;
            } else {
                WRITE_U32(*buffer + offset, 0);
                offset += 4;
            }
        } else {
            // Write hidden attribute response
            memcpy(*buffer + offset, vp->s_k[i], BIG256BN_LENGTH);
            offset += BIG256BN_LENGTH;
        }
    }
    
    // Write c
    memcpy(*buffer + offset, vp->c, BIG256BN_LENGTH);
    offset += BIG256BN_LENGTH;
    
    *buffer_len = offset;
    return (int)offset;
}

/**
 * @brief Deserialise a DAA Verifiable Presentation from a byte buffer.
 *
 * Parses the wire format produced by serialize_daa_vp() and allocates
 * the daa_vp structure, per-attribute response/value arrays, and the
 * disclosure flag array.  Disclosed attributes have their plaintext value
 * stored in vp->x_k; hidden attributes have their Schnorr response in
 * vp->s_k.  The caller must free the returned structures.
 *
 * @param buffer              Source buffer.
 * @param buf_len             Length of the source buffer.
 * @param[out] vp             Receives a pointer to the allocated daa_vp.
 * @param[out] num_attributes Receives the number of attributes.
 * @param[out] disclosed      Receives a pointer to the allocated disclosure
 *                            flag array (1 = disclosed, 0 = hidden).
 * @return Number of bytes consumed on success, -1 on failure (all
 *         partially-allocated memory is freed on error).
 */
int deserialize_daa_vp(const uint8_t *buffer, size_t buf_len, daa_vp **vp, size_t *num_attributes, int **disclosed) {
    if (!buffer || !vp || !num_attributes || !disclosed) return -1;
    
    size_t offset = 0;
    
    // Check minimum size
    if (buf_len < ECP_FP256BN_LENGTH * 4 + 4 + BIG256BN_LENGTH + BIG256BN_LENGTH) return -1;
    
    // Allocate daa_vp structure
    *vp = (daa_vp*)calloc(1, sizeof(daa_vp));
    if (!*vp) return -1;
    
    // Read fixed components
    memcpy((*vp)->Aw_prime, buffer + offset, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy((*vp)->Bw_prime, buffer + offset, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy((*vp)->Cw_prime, buffer + offset, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    memcpy((*vp)->Dw_prime, buffer + offset, ECP_FP256BN_LENGTH);
    offset += ECP_FP256BN_LENGTH;
    
    // Read number of attributes
    *num_attributes = READ_U32(buffer + offset);
    offset += 4;
    
    if (*num_attributes == 0 || *num_attributes > 1000) goto error; // Sanity check
    
    // Allocate Ew_n_prime array
    (*vp)->Ew_n_prime = (uint8_t**)calloc(*num_attributes, sizeof(uint8_t*));
    if (!(*vp)->Ew_n_prime) goto error;
    
    // Check buffer size for Ew_n_prime
    if (offset + (ECP_FP256BN_LENGTH * (*num_attributes)) + BIG256BN_LENGTH > buf_len) {
        goto error;
    }
    
    // Read Ew_n_prime array
    for (size_t i = 0; i < *num_attributes; i++) {
        (*vp)->Ew_n_prime[i] = (uint8_t*)malloc(ECP_FP256BN_LENGTH);
        if (!(*vp)->Ew_n_prime[i]) goto error;
        memcpy((*vp)->Ew_n_prime[i], buffer + offset, ECP_FP256BN_LENGTH);
        offset += ECP_FP256BN_LENGTH;
    }
    
    // Read s_0
    memcpy((*vp)->s_0, buffer + offset, BIG256BN_LENGTH);
    offset += BIG256BN_LENGTH;
    
    // Allocate arrays for attributes
    (*vp)->s_k = (uint8_t**)calloc(*num_attributes, sizeof(uint8_t*));
    (*vp)->x_k = (char**)calloc(*num_attributes, sizeof(char*));
    *disclosed = (int*)calloc(*num_attributes, sizeof(int));
    
    if (!(*vp)->s_k || !(*vp)->x_k || !*disclosed) goto error;
    
    // Read per-attribute data
    for (size_t i = 0; i < *num_attributes; i++) {
        if (offset + 1 > buf_len) goto error;
        
        // Read disclosure flag
        uint8_t flag = buffer[offset];
        (*disclosed)[i] = (flag != 0) ? 1 : 0;
        offset += 1;
        
        if ((*disclosed)[i]) {
            // Read disclosed attribute value
            if (offset + 4 > buf_len) goto error;
            uint32_t val_len = READ_U32(buffer + offset);
            offset += 4;
            
            if (val_len > 0) {
                if (offset + val_len > buf_len) goto error;
                (*vp)->x_k[i] = (char*)malloc(val_len + 1);
                if (!(*vp)->x_k[i]) goto error;
                memcpy((*vp)->x_k[i], buffer + offset, val_len);
                (*vp)->x_k[i][val_len] = '\0';
                offset += val_len;
            } else {
                // Allocate empty string for NULL/empty attributes
                (*vp)->x_k[i] = (char*)malloc(1);
                if (!(*vp)->x_k[i]) goto error;
                (*vp)->x_k[i][0] = '\0';
            }
        } else {
            // Read hidden attribute response
            if (offset + BIG256BN_LENGTH > buf_len) goto error;
            (*vp)->s_k[i] = (uint8_t*)malloc(BIG256BN_LENGTH);
            if (!(*vp)->s_k[i]) goto error;
            memcpy((*vp)->s_k[i], buffer + offset, BIG256BN_LENGTH);
            offset += BIG256BN_LENGTH;
        }
    }
    
    // Read c
    if (offset + BIG256BN_LENGTH > buf_len) goto error;
    memcpy((*vp)->c, buffer + offset, BIG256BN_LENGTH);
    offset += BIG256BN_LENGTH;
    
    return (int)offset;

error:
    if (*vp) {
        if ((*vp)->Ew_n_prime) {
            for (size_t i = 0; i < *num_attributes; i++) {
                free((*vp)->Ew_n_prime[i]);
            }
            free((*vp)->Ew_n_prime);
        }
        if ((*vp)->s_k) {
            for (size_t i = 0; i < *num_attributes; i++) {
                free((*vp)->s_k[i]);
            }
            free((*vp)->s_k);
        }
        if ((*vp)->x_k) {
            for (size_t i = 0; i < *num_attributes; i++) {
                free((*vp)->x_k[i]);
            }
            free((*vp)->x_k);
        }
        free(*vp);
        *vp = NULL;
    }
    if (*disclosed) {
        free(*disclosed);
        *disclosed = NULL;
    }
    return -1;
}
