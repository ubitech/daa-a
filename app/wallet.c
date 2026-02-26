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
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netdb.h>
#include <signal.h>
#include <errno.h>

// Include your DAA library headers
#include "daa-a/defines.h"
#include "daa-a/vc_issuer.h"
#include "daa-a/daa-a.h"
#include "daa-a/cryptoutils.h"
#include "daa-a/serialization.h"

#define WALLET_PORT 9090
#define ISSUER_PORT 8080
#define BUFFER_SIZE 8192
#define STORAGE_FILE "wallet_storage.bin"
#define LOG_TAG "[WALLET SERVER]"

// --- Global Context Variables ---
daa_context *ctx;
daa_key wallet_key;
issuer_key issuer_pub_key;
char *issuer_ip = NULL;

// --- Serialization Helpers ---

/**
 * @brief Write a big-number (BIG256BN) value into a byte buffer.
 *
 * Copies exactly BIG256BN_LENGTH bytes from @p bn into *buffer at the
 * given offset, then advances the offset.
 *
 * @param buffer Pointer to the destination buffer pointer.
 * @param offset Current write offset into the buffer (updated on return).
 * @param bn     Pointer to the big-number value to write.
 */
void write_bn(uint8_t **buffer, size_t *offset, void *bn) {
    memcpy(*buffer + *offset, bn, BIG256BN_LENGTH);
    *offset += BIG256BN_LENGTH;
}

/**
 * @brief Write an elliptic-curve point (ECP) value into a byte buffer.
 *
 * Copies exactly ECP_FP256BN_LENGTH bytes from @p ecp into *buffer at the
 * given offset, then advances the offset.
 *
 * @param buffer Pointer to the destination buffer pointer.
 * @param offset Current write offset into the buffer (updated on return).
 * @param ecp    Pointer to the ECP value to write.
 */
void write_ecp(uint8_t **buffer, size_t *offset, void *ecp) {
    memcpy(*buffer + *offset, ecp, ECP_FP256BN_LENGTH);
    *offset += ECP_FP256BN_LENGTH;
}




// --- Storage Helpers (Persistence) ---

/**
 * @brief Persist wallet credential state to disk.
 *
 * Serialises the attribute keys and verifiable credential into a binary file
 * (STORAGE_FILE) so they survive server restarts.  The on-disk format is:
 *   [num_attributes (int)]
 *   per attribute:
 *     [secret_key (BIG256BN_LENGTH)]
 *     [public_key (ECP_FP256BN_LENGTH)]
 *     [generator  (ECP_FP256BN_LENGTH)]
 *     [value_len  (int)] [value (value_len bytes)]
 *   [Aw, Bw, Cw, Dw (each ECP_FP256BN_LENGTH)]
 *   [Ew_k per attribute (ECP_FP256BN_LENGTH)]
 *   [cw_hat (BIG256BN_LENGTH)] [sigmaw_hat (BIG256BN_LENGTH)]
 *
 * @param ak             Attribute keys to persist.
 * @param vc             Verifiable credential to persist.
 * @param num_attributes Number of attributes.
 */
void save_state(attribute_keys *ak, daa_vc *vc, int num_attributes) {
    FILE *f = fopen(STORAGE_FILE, "wb");
    int ok = 1;
    if (!f) return;
    
    // Write metadata
    ok = ok && (fwrite(&num_attributes, sizeof(int), 1, f) == 1);
    
    // Write Attribute Keys (all fields)
    for(int i=0; i<num_attributes && ok; i++) {
        // Secret attribute keys (needed for proof generation!)
        ok = ok && (fwrite(ak->secret_attribute_keys[i], BIG256BN_LENGTH, 1, f) == 1);
        // Public attribute keys
        ok = ok && (fwrite(ak->public_attribute_keys[i], ECP_FP256BN_LENGTH, 1, f) == 1);
        // Attribute generators
        ok = ok && (fwrite(ak->attribute_generators[i], ECP_FP256BN_LENGTH, 1, f) == 1);
        // Attribute values (needed for disclosed attributes in VP!)
        if (ak->attribute_values && ak->attribute_values[i]) {
            int val_len = strlen(ak->attribute_values[i]);
            ok = ok && (fwrite(&val_len, sizeof(int), 1, f) == 1);
            ok = ok && (fwrite(ak->attribute_values[i], val_len, 1, f) == 1);
        } else {
            int val_len = 0;
            ok = ok && (fwrite(&val_len, sizeof(int), 1, f) == 1);
        }
    }
    
    // Write VC components
    ok = ok && (fwrite(vc->Aw, ECP_FP256BN_LENGTH, 1, f) == 1);
    ok = ok && (fwrite(vc->Bw, ECP_FP256BN_LENGTH, 1, f) == 1);
    ok = ok && (fwrite(vc->Cw, ECP_FP256BN_LENGTH, 1, f) == 1);
    ok = ok && (fwrite(vc->Dw, ECP_FP256BN_LENGTH, 1, f) == 1);
    
    // Write Ew_k array
    for(int i=0; i<num_attributes && ok; i++) {
        ok = ok && (fwrite(vc->Ew_k[i], ECP_FP256BN_LENGTH, 1, f) == 1);
    }
    
    // Write Schnorr proof components
    ok = ok && (fwrite(vc->cw_hat, BIG256BN_LENGTH, 1, f) == 1);
    ok = ok && (fwrite(vc->sigmaw_hat, BIG256BN_LENGTH, 1, f) == 1);
    if(!ok) {
        printf("%s Error writing state to file: %s\n", LOG_TAG, strerror(errno));
    }
    
    fclose(f);
    printf("%s State saved to %s\n", LOG_TAG, STORAGE_FILE);
}

/**
 * @brief Load previously saved wallet credential state from disk.
 *
 * Reads the binary file written by save_state() and reconstructs the
 * attribute_keys and daa_vc structures.  Memory for both is allocated
 * and must be freed by the caller.
 *
 * @param ak Output: pointer to the restored attribute keys (caller frees).
 * @param vc Output: pointer to the restored verifiable credential (caller frees).
 * @return The number of attributes loaded, or 0 if no state file exists.
 */
int load_state(attribute_keys **ak, daa_vc **vc) {
    FILE *f = fopen(STORAGE_FILE, "rb");
    if (!f) return 0; // File doesn't exist yet
    
    int num_attributes = 0;
    if(fread(&num_attributes, sizeof(int), 1, f) != 1) { fclose(f); return 0; }
    if(num_attributes <= 0 || num_attributes > 1000) { fclose(f); return 0; }

    *ak = calloc(1, sizeof(attribute_keys));
    if (!*ak) { fclose(f); return 0; }
    (*ak)->secret_attribute_keys = calloc(num_attributes, sizeof(uint8_t*));
    (*ak)->public_attribute_keys = calloc(num_attributes, sizeof(uint8_t*));
    (*ak)->attribute_generators = calloc(num_attributes, sizeof(uint8_t*));
    (*ak)->attribute_values = calloc(num_attributes, sizeof(char*));
    
    if (!(*ak)->secret_attribute_keys || !(*ak)->public_attribute_keys ||
        !(*ak)->attribute_generators || !(*ak)->attribute_values) {
        goto load_error;
    }

    for(int i=0; i<num_attributes; i++) {
        // Load secret attribute keys
        (*ak)->secret_attribute_keys[i] = malloc(BIG256BN_LENGTH);
        if (!(*ak)->secret_attribute_keys[i]) goto load_error;
        if (fread((*ak)->secret_attribute_keys[i], BIG256BN_LENGTH, 1, f) != 1) goto load_error;
        // Load public attribute keys
        (*ak)->public_attribute_keys[i] = malloc(ECP_FP256BN_LENGTH);
        if (!(*ak)->public_attribute_keys[i]) goto load_error;
        if (fread((*ak)->public_attribute_keys[i], ECP_FP256BN_LENGTH, 1, f) != 1) goto load_error;
        // Load attribute generators
        (*ak)->attribute_generators[i] = malloc(ECP_FP256BN_LENGTH);
        if (!(*ak)->attribute_generators[i]) goto load_error;
        if (fread((*ak)->attribute_generators[i], ECP_FP256BN_LENGTH, 1, f) != 1) goto load_error;
        // Load attribute values
        int val_len = 0;
        if (fread(&val_len, sizeof(int), 1, f) != 1) goto load_error;
        if (val_len < 0 || val_len > 10000) goto load_error;
        if (val_len > 0) {
            (*ak)->attribute_values[i] = malloc(val_len + 1);
            if (!(*ak)->attribute_values[i]) goto load_error;
            if (fread((*ak)->attribute_values[i], val_len, 1, f) != 1) goto load_error;
            (*ak)->attribute_values[i][val_len] = '\0';
        } else {
            (*ak)->attribute_values[i] = NULL;
        }
    }
    
    *vc = calloc(1, sizeof(daa_vc));
    if (!*vc) goto load_error;
    
    // Read fixed VC components
    if (fread((*vc)->Aw, ECP_FP256BN_LENGTH, 1, f) != 1) goto load_error;
    if (fread((*vc)->Bw, ECP_FP256BN_LENGTH, 1, f) != 1) goto load_error;
    if (fread((*vc)->Cw, ECP_FP256BN_LENGTH, 1, f) != 1) goto load_error;
    if (fread((*vc)->Dw, ECP_FP256BN_LENGTH, 1, f) != 1) goto load_error;
    
    // Read Ew_k array
    (*vc)->Ew_k = calloc(num_attributes, sizeof(uint8_t*));
    if (!(*vc)->Ew_k) goto load_error;
    for(int i=0; i<num_attributes; i++) {
        (*vc)->Ew_k[i] = malloc(ECP_FP256BN_LENGTH);
        if (!(*vc)->Ew_k[i]) goto load_error;
        if (fread((*vc)->Ew_k[i], ECP_FP256BN_LENGTH, 1, f) != 1) goto load_error;
    }
    
    // Read Schnorr proof components
    if (fread((*vc)->cw_hat, BIG256BN_LENGTH, 1, f) != 1) goto load_error;
    if (fread((*vc)->sigmaw_hat, BIG256BN_LENGTH, 1, f) != 1) goto load_error;
    
    fclose(f);
    return num_attributes;

load_error:
    fclose(f);
    if (*ak) { free_attribute_keys(*ak, num_attributes); *ak = NULL; }
    if (*vc) { free_daa_vc(*vc, num_attributes); *vc = NULL; }
    return 0;
}

// --- Network Client Helper ---

/**
 * @brief Send an HTTP POST request to the issuer server and return the response body.
 *
 * Opens a TCP connection to the issuer (ISSUER_PORT on issuer_ip or 127.0.0.1),
 * sends a POST request with the given endpoint and payload, reads the full HTTP
 * response (using Content-Length to determine completeness), strips headers, and
 * copies the body into response_buf.
 *
 * @param endpoint     HTTP path (e.g. "/fetch-key", "/issue-credential").
 * @param payload      Request body bytes (may be NULL if payload_len is 0).
 * @param payload_len  Length of the request body.
 * @param response_buf Buffer to receive the response body (must be >= BUFFER_SIZE).
 * @return Number of body bytes written to response_buf, 0 on empty body, or -1 on error.
 */
int call_issuer(const char* endpoint, uint8_t* payload, size_t payload_len, uint8_t* response_buf) {
    int sock = 0; struct sockaddr_in serv_addr;
    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) return -1;
    
    serv_addr.sin_family = AF_INET; 
    serv_addr.sin_port = htons(ISSUER_PORT);
    inet_pton(AF_INET, issuer_ip ? issuer_ip : "127.0.0.1", &serv_addr.sin_addr);
    
    if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        close(sock);
        return -1;
    }

    // Send HTTP Headers + Body
    char header[256];
    snprintf(header, sizeof(header), "POST %s HTTP/1.1\r\nContent-Length: %lu\r\n\r\n", endpoint, payload_len);
    write(sock, header, strlen(header));
    if (payload_len > 0) write(sock, payload, payload_len);

    // Read full HTTP response (headers + body)
    int total_read = 0;
    int content_length = -1;
    int header_end = -1;

    while (total_read < BUFFER_SIZE - 1) {
        int n = read(sock, response_buf + total_read, BUFFER_SIZE - 1 - total_read);
        if (n <= 0) break;
        total_read += n;
        response_buf[total_read] = '\0';

        // Look for end of headers if not found yet
        if (header_end < 0) {
            uint8_t *hdr_end = (uint8_t*)strstr((char*)response_buf, "\r\n\r\n");
            if (hdr_end) {
                header_end = (int)(hdr_end - response_buf) + 4;
                // Parse Content-Length
                char *cl = strcasestr((char*)response_buf, "Content-Length:");
                if (cl) content_length = atoi(cl + 15);
            }
        }

        // Check if we have the full response
        if (header_end >= 0 && content_length >= 0) {
            if (total_read >= header_end + content_length) break;
        }
    }

    close(sock);

    // Strip headers to get body
    if (header_end >= 0 && total_read > header_end) {
        int body_len = total_read - header_end;
        memmove(response_buf, response_buf + header_end, body_len);
        return body_len;
    }

    return 0;
}

/**
 * @brief SIGCHLD signal handler to reap zombie child processes.
 *
 * @param s Signal number (unused).
 */
void sigchld_handler(int s) { (void)s; while(waitpid(-1, NULL, WNOHANG) > 0); }

/**
 * @brief Wallet (Holder) server entry point.
 *
 * Initialises the DAA context and wallet key pair, fetches the issuer's public
 * key at startup, then listens on WALLET_PORT (9090) for HTTP requests.  Each
 * connection is handled in a forked child process.
 *
 * Supported HTTP routes:
 *   - POST /request-credential — forwards a credential issuance request to
 *                                 the issuer, verifies the returned VC, and
 *                                 persists it to disk.
 *   - POST /prove-credential   — loads stored credentials and generates a
 *                                 Verifiable Presentation (VP) with selective
 *                                 disclosure based on the supplied challenge
 *                                 and disclosure flags.
 *
 * @param argc Argument count.  Optional: "issuer_ip <ip>" to override default.
 * @param argv Argument vector.
 * @return 0 on clean exit, -1 on initialisation failure.
 */
int main(int argc, char *argv[]) {
    int server_fd, new_socket;
    struct sockaddr_in address;
    int opt = 1;
    int addrlen = sizeof(address);
    if(argc > 1 && strcmp(argv[1], "issuer_ip") == 0 && argc > 2) {
        issuer_ip = argv[2];
    }


    // 1. Initialize Context & Wallet Keys
    printf("%s Initializing Wallet DAA Context...\n", LOG_TAG);
    ctx = new_daa_context();
    if (create_daa_key(ctx, &wallet_key) != 0) {
        fprintf(stderr, "%s [ERROR] Failed to generate wallet keys.\n", LOG_TAG); 
        return -1;
    }

    // 2. Bootstrap: Fetch Issuer Public Key (Automatic on startup)
    printf("%s Attempting to fetch Issuer Public Key...\n", LOG_TAG);
    uint8_t resp_buf[BUFFER_SIZE] = {0};
    int len = call_issuer("/fetch-key", NULL, 0, resp_buf);
    
    if (len <= 0) { 
        fprintf(stderr, "%s [ERROR] Issuer unreachable. Start issuer first.\n", LOG_TAG); 
        return -1; 
    }
    deserialize_issuer_key(resp_buf, len, &issuer_pub_key);
    printf("%s [SUCCESS] Issuer Key Fetched and Trusted.\n", LOG_TAG);

    // 3. Setup Server Socket
    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) exit(EXIT_FAILURE);
    
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))) {
        perror("setsockopt"); exit(EXIT_FAILURE);
    }
    
    address.sin_family = AF_INET; 
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(WALLET_PORT);
    
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("Bind failed"); exit(EXIT_FAILURE);
    }
    
    if (listen(server_fd, 5) < 0) {
        perror("Listen failed"); exit(EXIT_FAILURE);
    }
    
    signal(SIGCHLD, sigchld_handler);

    printf("%s Listening on port %d...\n", LOG_TAG, WALLET_PORT);

    while(1) {
        if ((new_socket = accept(server_fd, (struct sockaddr *)&address, (socklen_t*)&addrlen)) < 0) continue;

        // Fork to handle request
        if (fork() == 0) {
            close(server_fd); // Child closes listener
            uint8_t buffer[BUFFER_SIZE] = {0};
            
            int valread = read(new_socket, buffer, BUFFER_SIZE-1);
            if (valread <= 0) { close(new_socket); exit(0); }

            // Parse HTTP Request
            char method[8], path[64];
            sscanf((char*)buffer, "%7s %63s", method, path);
            
            // Extract Body Pointer
            uint8_t *body = (uint8_t*)strstr((char*)buffer, "\r\n\r\n");
            int body_len = 0;
            if (body) { 
                body += 4; 
                body_len = valread - (body - buffer); 
            }

            // --- ROUTE 1: REQUEST CREDENTIAL (ISSUANCE) ---
            if (strcmp(path, "/request-credential") == 0) {
                printf("%s [REQ] Processing Credential Issuance...\n", LOG_TAG);

                // A. Prepare Request for Issuer: [Wallet PubKey] + [Raw User Body (Attributes)]
                size_t req_size = ECP_FP256BN_LENGTH + body_len;
                uint8_t *issuer_req = malloc(req_size);
                
                // Add Wallet Public Key
                memcpy(issuer_req, wallet_key.public_key, ECP_FP256BN_LENGTH);
                // Add Attributes List
                memcpy(issuer_req + ECP_FP256BN_LENGTH, body, body_len);

                // B. Call Issuer
                uint8_t issuer_resp[BUFFER_SIZE] = {0};
                int resp_len = call_issuer("/issue-credential", issuer_req, req_size, issuer_resp);
                free(issuer_req);

                if (resp_len > 0) {
                    // C. Deserialize Response
                    attribute_keys *attr_keys = NULL;
                    daa_vc *vc = NULL;
                    size_t num_attributes = 0;

                    int offset = deserialize_attribute_keys(issuer_resp, resp_len, &attr_keys, &num_attributes);
                    deserialize_daa_vc(issuer_resp + offset, resp_len - offset, &vc, &num_attributes);

                    // D. Recompute GAMMA (Required for verification)
                    uint8_t *GAMMA = NULL;
                    compute_GAMMA(ctx, &wallet_key, attr_keys, num_attributes, &GAMMA);

                    // E. Verify Credential
                    printf("%s Verifying received credential...\n", LOG_TAG);
                    if (verify_daa_verifiable_credentials(ctx, &issuer_pub_key, GAMMA, attr_keys->attribute_generators, num_attributes, vc) == 0) {
                        
                        // F. Save to Disk
                        save_state(attr_keys, vc, num_attributes);
                        
                        char *msg = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nCredential Verified and Stored Successfully.";
                        write(new_socket, msg, strlen(msg));
                        printf("%s [SUCCESS] Credential acquired.\n", LOG_TAG);
                    } else {
                        char *msg = "HTTP/1.1 500 Internal Server Error\r\n\r\nVerification Failed.";
                        write(new_socket, msg, strlen(msg));
                        printf("%s [FAIL] Verification failed.\n", LOG_TAG);
                    }
                    free(GAMMA); 
                    free_attribute_keys(attr_keys, num_attributes);
                    free_daa_vc(vc, (int)num_attributes);
                } else {
                    char *msg = "HTTP/1.1 502 Bad Gateway\r\n\r\nIssuer returned no data.";
                    write(new_socket, msg, strlen(msg));
                }
            } 
            
            // --- ROUTE 2: PROVE CREDENTIAL (PRESENTATION) ---
            else if (strcmp(path, "/prove-credential") == 0) {
                printf("%s [REQ] Generating Presentation...\n", LOG_TAG);
                
                // NOTE: In forked child, we need to have a valid context
                // The global ctx should still be accessible
                if (!ctx) {
                    printf("%s [ERROR] Context is NULL in child process!\n", LOG_TAG);
                    char *msg = "HTTP/1.1 500 Internal Server Error\r\n\r\nContext not initialized.";
                    write(new_socket, msg, strlen(msg));
                    close(new_socket);
                    exit(1);
                }
                
                // A. Load State from Disk
                attribute_keys *stored_ak = NULL;
                daa_vc *stored_vc = NULL;
                int num_attrs = load_state(&stored_ak, &stored_vc);
                
                printf("%s Loaded %d attributes from storage\n", LOG_TAG, num_attrs);
                printf("%s Body length: %d bytes\n", LOG_TAG, body_len);

                // B. Parse Inputs: [Challenge (32)] + [Disclosure Array]
                size_t expected_size = 32 + (num_attrs * sizeof(int));
                
                printf("%s Expected body size: %zu, actual: %d\n", LOG_TAG, expected_size, body_len);
                
                if (num_attrs > 0 && body_len >= expected_size) {
                    printf("%s Parsing challenge and disclosure array...\n", LOG_TAG);
                    uint8_t challenge[32];
                    memcpy(challenge, body, 32);
                    
                    int *disclosed = malloc(num_attrs * sizeof(int));
                    memcpy(disclosed, body + 32, num_attrs * sizeof(int));
                    
                    printf("%s Challenge and disclosure parsed, checking pointers...\n", LOG_TAG);
                    printf("%s   ctx=%p, stored_vc=%p, wallet_key=%p, stored_ak=%p\n", 
                           LOG_TAG, (void*)ctx, (void*)stored_vc, (void*)&wallet_key, (void*)stored_ak);
                    fflush(stdout);

                    // C. Create VP
                    daa_vp *vp = NULL;
                    printf("%s Calling create_daa_vp...\n", LOG_TAG);
                    fflush(stdout);  // Ensure output is written before potential crash
                    int vp_result = create_daa_vp(ctx, stored_vc, &wallet_key, stored_ak, num_attrs, disclosed, challenge, &vp);
                    printf("%s create_daa_vp returned: %d\n", LOG_TAG, vp_result);
                    fflush(stdout);
                    
                    if (vp_result == 0 && vp != NULL) {
                        
                        printf("%s VP created successfully, serializing...\n", LOG_TAG);
                        // D. Serialize VP
                        uint8_t *vp_buf = NULL; 
                        size_t vp_len = 0;
                        serialize_daa_vp(vp, num_attrs, disclosed, &vp_buf, &vp_len);

                        // E. Send Response
                        char header[128];
                        snprintf(header, sizeof(header), "HTTP/1.1 200 OK\r\nContent-Length: %lu\r\n\r\n", vp_len);
                        write(new_socket, header, strlen(header));
                        write(new_socket, vp_buf, vp_len);
                        
                        free(vp_buf);
                        free_daa_vp(vp, num_attrs);
                        printf("%s [SUCCESS] Presentation sent.\n", LOG_TAG);
                    } else {
                        printf("%s [ERROR] VP creation failed\n", LOG_TAG);
                        char *msg = "HTTP/1.1 500 Internal Error\r\n\r\nProof generation failed.";
                        write(new_socket, msg, strlen(msg));
                    }
                    free(disclosed);
                } else {
                    printf("%s [ERROR] Invalid request: num_attrs=%d, body_len=%d, expected=%zu\n", LOG_TAG, num_attrs, body_len, expected_size);
                    char *msg = "HTTP/1.1 400 Bad Request\r\n\r\nNo credential found or invalid body format.";
                    write(new_socket, msg, strlen(msg));
                }
            } else {
                char *msg = "HTTP/1.1 404 Not Found\r\n\r\n";
                write(new_socket, msg, strlen(msg));
            }

            close(new_socket);
            exit(0);
        }
        close(new_socket);
    }
    return 0;
}