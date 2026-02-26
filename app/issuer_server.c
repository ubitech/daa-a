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
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <signal.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <errno.h>

#include "daa-a/defines.h"
#include "daa-a/vc_issuer.h"
#include "daa-a/daa-a.h"
#include "daa-a/cryptoutils.h"
#include "daa-a/serialization.h"

#define PORT 8080
#define BUFFER_SIZE 16384 // Increased buffer for payloads
#define LOG_TAG "[ISSUER SERVER]"

// --- Include the serialization functions defined above here ---

/**
 * @brief SIGCHLD signal handler to reap zombie child processes.
 *
 * Called automatically when a forked child process exits. Uses non-blocking
 * waitpid to collect all terminated children without blocking the parent.
 *
 * @param s Signal number (unused).
 */
void sigchld_handler(int s) {
    (void)s;
    while (waitpid(-1, NULL, WNOHANG) > 0);
}

/**
 * @brief Parse a length-prefixed list of strings from a raw binary buffer.
 *
 * Expected wire format:
 *   [Count: 4 bytes (little-endian)] [Len1: 4 bytes] [Str1: Len1 bytes] ...
 *
 * @param data     Pointer to the raw input buffer.
 * @param data_len Length of the input buffer in bytes.
 * @param count    Output: number of strings parsed.
 * @return An array of null-terminated strings on success, or NULL on failure.
 *         The caller is responsible for freeing each string and the array itself.
 */
char** parse_string_list(const uint8_t *data, size_t data_len, int *count) {
    if (data_len < 4) return NULL;
    
    size_t offset = 0;
    memcpy(count, data + offset, sizeof(int));
    offset += sizeof(int);

    if (*count <= 0 || *count > 100) return NULL; // Sanity check

    char **list = calloc(*count, sizeof(char*));
    
    for (int i = 0; i < *count; i++) {
        if (offset + 4 > data_len) break; // Error
        
        int len;
        memcpy(&len, data + offset, sizeof(int));
        offset += sizeof(int);

        if (offset + len > data_len) break; // Error

        list[i] = calloc(len + 1, sizeof(char));
        memcpy(list[i], data + offset, len);
        list[i][len] = '\0';
        
        offset += len;
    }
    return list;
}

/**
 * @brief Issuer server entry point.
 *
 * Initialises the DAA cryptographic context, generates issuer key material,
 * and listens on PORT (8080) for incoming HTTP requests.  Each connection is
 * handled in a forked child process.
 *
 * Supported HTTP routes:
 *   - POST /fetch-key         — returns the serialised issuer public key.
 *   - POST /issue-credential  — accepts a user public key + attribute list,
 *                                creates attribute keys, computes GAMMA,
 *                                issues a DAA Verifiable Credential and
 *                                returns serialised attribute keys + VC.
 *
 * @param argc Argument count (unused).
 * @param argv Argument vector (unused).
 * @return 0 on clean exit, -1 on initialisation failure.
 */
int main(int argc, char *argv[]) {
    int server_fd, new_socket;
    struct sockaddr_in address;
    int opt = 1;
    int addrlen = sizeof(address);

    // 1. Init Cryptography
    daa_context* ctx = new_daa_context();
    issuer_key daa_vc_issuer_key;
    if (create_daa_issuer_key(ctx, &daa_vc_issuer_key) != 0) {
        fprintf(stderr, "Key Init Failed\n"); return -1;
    }

    // 2. Setup Server
    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) exit(EXIT_FAILURE);
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("bind failed"); exit(EXIT_FAILURE);
    }
    if (listen(server_fd, 10) < 0) {
        perror("listen failed"); exit(EXIT_FAILURE);
    }
    signal(SIGCHLD, sigchld_handler);

    printf("%s Listening on %d...\n", LOG_TAG, PORT);

    while (1) {
        if ((new_socket = accept(server_fd, (struct sockaddr *)&address, (socklen_t*)&addrlen)) < 0) continue;

        if (fork() == 0) {
            close(server_fd);
            uint8_t buffer[BUFFER_SIZE] = {0};
            
            // Read HTTP Request
            int valread = read(new_socket, buffer, BUFFER_SIZE - 1);
            if (valread <= 0) { close(new_socket); exit(0); }

            // Simple Parsing of Method and Path
            char method[8], path[64];
            sscanf((char*)buffer, "%7s %63s", method, path);

            // Find Body (skip headers)
            uint8_t *body_ptr = (uint8_t*)strstr((char*)buffer, "\r\n\r\n");
            int body_len = 0;
            if (body_ptr) {
                body_ptr += 4;
                body_len = valread - (body_ptr - buffer);
            }

            // --- ROUTE 1: GET KEY ---
            if (strcmp(method, "POST") == 0 && strcmp(path, "/fetch-key") == 0) {
                uint8_t key_buf[1024];
                int len = serialize_issuer_key(&daa_vc_issuer_key, key_buf, 1024);
                
                char header[128];
                snprintf(header, sizeof(header), "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len);
                write(new_socket, header, strlen(header));
                write(new_socket, key_buf, len);
            }
            // --- ROUTE 2: ISSUE CREDENTIAL ---
            else if (strcmp(method, "POST") == 0 && strcmp(path, "/issue-credential") == 0) {
                printf("%s Processing issuance request...\n", LOG_TAG);

                // 1. Deserialize Inputs
                daa_key user_key;
                // Assuming User Key is fixed size at the start of body
                size_t key_size = ECP_FP256BN_LENGTH; // Adjust based on your key structure
                if (body_len < key_size) goto err;

                deserialize_daa_key(body_ptr, ECP_FP256BN_LENGTH, &user_key);
                
                // Parse Strings (Attributes)
                int num_attributes = 0;
                char **attributes = parse_string_list(body_ptr + key_size, body_len - key_size, &num_attributes);
                
                if (!attributes) goto err;

                // 2. Perform Logic
                attribute_keys *attr_keys = NULL;
                uint8_t *GAMMA = NULL;
                daa_vc *vc = NULL;

                // A. Create Attribute Keys
                if (create_attribute_keys(ctx, num_attributes, attributes, &attr_keys) != 0) goto err;

                // B. Compute GAMMA
                // NOTE: compute_GAMMA usually requires the User Private Key. 
                // Since this is the server, we assume 'user_key' passed in allows this 
                // or the server is acting as a trusted dealer.
                if (compute_GAMMA(ctx, &user_key, attr_keys, num_attributes, &GAMMA) != 0) goto err;

                // C. Create VC
                if (create_daa_verifiable_credentials(ctx, &daa_vc_issuer_key, attr_keys->attribute_generators, num_attributes, GAMMA, &vc) != 0) goto err;

                // 3. Serialize Responses
                uint8_t *buf_attr_keys = NULL, *buf_vc = NULL;
                size_t len_attr = 0, len_vc = 0;

                serialize_attribute_keys(attr_keys, num_attributes, &buf_attr_keys, &len_attr);
                serialize_daa_vc(vc, num_attributes, &buf_vc, &len_vc);

                // 4. Send Response (Concatenated)
                char header[128];
                snprintf(header, sizeof(header), "HTTP/1.1 200 OK\r\nContent-Length: %lu\r\n\r\n", len_attr + len_vc);
                write(new_socket, header, strlen(header));
                write(new_socket, buf_attr_keys, len_attr);
                write(new_socket, buf_vc, len_vc);

                // Cleanup
                free(buf_attr_keys);
                free(buf_vc);
                free_daa_vc(vc, num_attributes);
                free(GAMMA);
                free_attribute_keys(attr_keys, num_attributes);
                for(int i=0; i<num_attributes; i++) free(attributes[i]);
                free(attributes);

                printf("%s Credential Issued successfully.\n", LOG_TAG);

            } else {
                char *msg = "HTTP/1.1 404 Not Found\r\n\r\n";
                write(new_socket, msg, strlen(msg));
            }

            goto done;

        err:
            printf("%s [ERROR] processing request\n", LOG_TAG);
            char *emsg = "HTTP/1.1 400 Bad Request\r\n\r\n";
            write(new_socket, emsg, strlen(emsg));

        done:
            close(new_socket);
            exit(0);
        }
        close(new_socket);
    }
    return 0;
}