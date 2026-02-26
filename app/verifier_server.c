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
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <stdint.h>
#include <errno.h>

#include "daa-a/defines.h"
#include "daa-a/vc_issuer.h"
#include "daa-a/daa-a.h"
#include "daa-a/cryptoutils.h"
#include "daa-a/serialization.h"

#define VERIFIER_PORT 7070
#define ISSUER_PORT 8080
#define BUFFER_SIZE 16384
#define LOG_TAG "[VERIFIER SERVER]"

// --- Global Variables ---
daa_context *ctx;
issuer_key issuer_pub_key;
char *issuer_ip = NULL;


/**
 * @brief SIGCHLD signal handler to reap zombie child processes.
 *
 * @param s Signal number (unused).
 */
void sigchld_handler(int s) {
    (void)s;
    while (waitpid(-1, NULL, WNOHANG) > 0);
}

/**
 * @brief Fetch the issuer's public key via HTTP.
 *
 * Connects to the issuer server (ISSUER_PORT on issuer_ip or 127.0.0.1),
 * sends a POST /fetch-key request, reads the complete HTTP response using
 * Content-Length, strips headers, and deserialises the body into the global
 * issuer_pub_key structure.
 *
 * @return 0 on success, -1 on connection/parse failure.
 */
int fetch_issuer_key() {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    
    struct sockaddr_in serv_addr;
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(ISSUER_PORT);
    inet_pton(AF_INET, issuer_ip ? issuer_ip : "127.0.0.1", &serv_addr.sin_addr);
    
    if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        close(sock);
        return -1;
    }
    
    // Send HTTP request
    const char *request = "POST /fetch-key HTTP/1.1\r\nContent-Length: 0\r\n\r\n";
    write(sock, request, strlen(request));
    
    // Read full HTTP response (headers + body)
    uint8_t buffer[BUFFER_SIZE];
    int total_read = 0;
    int content_length = -1;
    int header_end = -1;

    while (total_read < BUFFER_SIZE - 1) {
        int n = read(sock, buffer + total_read, BUFFER_SIZE - 1 - total_read);
        if (n <= 0) break;
        total_read += n;
        buffer[total_read] = '\0';

        // Look for end of headers if not found yet
        if (header_end < 0) {
            uint8_t *hdr_end = (uint8_t*)strstr((char*)buffer, "\r\n\r\n");
            if (hdr_end) {
                header_end = (int)(hdr_end - buffer) + 4;
                char *cl = strcasestr((char*)buffer, "Content-Length:");
                if (cl) content_length = atoi(cl + 15);
            }
        }

        // Check if we have the full response
        if (header_end >= 0 && content_length >= 0) {
            if (total_read >= header_end + content_length) break;
        }
    }

    close(sock);
    
    if (header_end < 0 || total_read <= header_end) return -1;
    
    // Strip HTTP headers
    uint8_t *body = buffer + header_end;
    int body_len = total_read - header_end;
    
    // Deserialize issuer key
    if (deserialize_issuer_key(body, body_len, &issuer_pub_key) < 0) {
        return -1;
    }
    
    return 0;
}

/**
 * @brief Verifier server entry point.
 *
 * Initialises the DAA cryptographic context, fetches the issuer's public key
 * at startup, and listens on VERIFIER_PORT (7070) for incoming HTTP requests.
 * Each connection is handled in a forked child process with its own DAA context.
 *
 * Supported HTTP routes:
 *   - POST /verify-presentation — accepts a serialised VP + 32-byte challenge
 *                                  + disclosure array, deserialises the VP,
 *                                  runs bilinear-pairing and Schnorr proof
 *                                  verification, and returns a JSON result
 *                                  indicating success or failure.
 *
 * @param argc Argument count.  Optional: "issuer_ip <ip>" to override default.
 * @param argv Argument vector.
 * @return 0 on clean exit, -1 on initialisation failure.
 */
int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    
    int server_fd, new_socket;
    struct sockaddr_in address;
    int opt = 1;
    int addrlen = sizeof(address);
    if(argc > 1 && strcmp(argv[1], "issuer_ip") == 0 && argc > 2) {
        issuer_ip = argv[2];
    }

    // 1. Initialize DAA Context
    printf("%s Initializing DAA Context...\n", LOG_TAG);
    ctx = new_daa_context();
    if (!ctx) {
        fprintf(stderr, "%s Failed to create DAA context\n", LOG_TAG);
        return -1;
    }

    // 2. Fetch Issuer Public Key
    printf("%s Fetching Issuer Public Key from %s:%d...\n", LOG_TAG, issuer_ip ? issuer_ip : "127.0.0.1", ISSUER_PORT);
    if (fetch_issuer_key() != 0) {
        fprintf(stderr, "%s [ERROR] Could not fetch issuer key. Is issuer running?\n", LOG_TAG);
        return -1;
    }
    printf("%s [SUCCESS] Issuer Public Key fetched and loaded.\n", LOG_TAG);

    // 3. Setup Server Socket
    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) {
        perror("socket failed");
        exit(EXIT_FAILURE);
    }
    
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(VERIFIER_PORT);
    
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("bind failed");
        exit(EXIT_FAILURE);
    }
    
    if (listen(server_fd, 10) < 0) {
        perror("listen failed");
        exit(EXIT_FAILURE);
    }
    
    signal(SIGCHLD, sigchld_handler);

    printf("%s Listening on port %d...\n", LOG_TAG, VERIFIER_PORT);

    while (1) {
        if ((new_socket = accept(server_fd, (struct sockaddr *)&address, (socklen_t*)&addrlen)) < 0) {
            continue;
        }

        if (fork() == 0) {
            close(server_fd);
            
            // Re-initialize DAA context in child process (fork-safety)
            daa_context *child_ctx = new_daa_context();
            if (!child_ctx) {
                fprintf(stderr, "%s [CHILD] Failed to create DAA context\n", LOG_TAG);
                close(new_socket);
                exit(1);
            }
            
            uint8_t buffer[BUFFER_SIZE] = {0};
            
            // Read HTTP Request
            int valread = read(new_socket, buffer, BUFFER_SIZE - 1);
            if (valread <= 0) {
                close(new_socket);
                exit(0);
            }

            // Parse HTTP method and path
            char method[8], path[64];
            sscanf((char*)buffer, "%7s %63s", method, path);

            // Find body (skip headers)
            uint8_t *body_ptr = (uint8_t*)strstr((char*)buffer, "\r\n\r\n");
            int body_len = 0;
            if (body_ptr) {
                body_ptr += 4;
                body_len = valread - (body_ptr - buffer);
            }

            // --- ROUTE: VERIFY PRESENTATION ---
            if (strcmp(method, "POST") == 0 && strcmp(path, "/verify-presentation") == 0) {
                printf("%s Processing verification request (body_len=%d)...\n", LOG_TAG, body_len);
                fflush(stdout);

                if (body_len <= 0) {
                    char *msg = "HTTP/1.1 400 Bad Request\r\n\r\nNo presentation data provided.";
                    write(new_socket, msg, strlen(msg));
                    goto done;
                }

                // Deserialize the VP
                daa_vp *vp = NULL;
                size_t num_attributes = 0;
                int *disclosed_from_vp = NULL;
                
                printf("%s About to deserialize VP...\n", LOG_TAG);
                fflush(stdout);
                int offset = deserialize_daa_vp(body_ptr, body_len, &vp, &num_attributes, &disclosed_from_vp);
                printf("%s Deserialize returned: offset=%d, vp=%p, disclosed=%p\n", LOG_TAG, offset, vp, disclosed_from_vp);
                fflush(stdout);
                if (offset < 0 || !vp || !disclosed_from_vp) {
                    printf("%s [ERROR] Failed to deserialize VP\n", LOG_TAG);
                    char *msg = "HTTP/1.1 400 Bad Request\r\n\r\nInvalid VP format.";
                    write(new_socket, msg, strlen(msg));
                    goto done;
                }

                printf("%s VP deserialized successfully (%zu attributes)\n", LOG_TAG, num_attributes);
                fflush(stdout);

                // Parse: [VP data] + [challenge (32)] + [disclosed array (num_attributes * 4)]
                
                size_t vp_size = offset;
                uint8_t *extra_data = body_ptr + vp_size;
                int extra_len = body_len - vp_size;
                
                printf("%s VP size: %zu bytes, extra data: %d bytes\n", LOG_TAG, vp_size, extra_len);
                fflush(stdout);
                
                // Parse challenge
                if (extra_len < 32) {
                    printf("%s [ERROR] Missing challenge (need 32, have %d)\n", LOG_TAG, extra_len);
                    free(disclosed_from_vp);
                    free_daa_vp(vp, num_attributes);
                    char *msg = "HTTP/1.1 400 Bad Request\r\n\r\nMissing challenge.";
                    write(new_socket, msg, strlen(msg));
                    goto done;
                }
                
                uint8_t challenge[32];
                memcpy(challenge, extra_data, 32);
                extra_data += 32;
                extra_len -= 32;
                
                printf("%s Challenge (first 8 bytes): ", LOG_TAG);
                for (int i = 0; i < 8; i++) printf("%02x ", challenge[i]);
                printf("\n");
                fflush(stdout);
                
                // Parse disclosed array from request (little-endian 32-bit integers)
                size_t disclosed_array_size = num_attributes * sizeof(int);
                if (extra_len < (int)disclosed_array_size) {
                    printf("%s [ERROR] Missing disclosed array (need %zu, have %d)\n", LOG_TAG, disclosed_array_size, extra_len);
                    free(disclosed_from_vp);
                    free_daa_vp(vp, num_attributes);
                    char *msg = "HTTP/1.1 400 Bad Request\r\n\r\nMissing disclosed array.";
                    write(new_socket, msg, strlen(msg));
                    goto done;
                }
                
                int *disclosed = (int*)malloc(disclosed_array_size);
                if (!disclosed) {
                    free(disclosed_from_vp);
                    free_daa_vp(vp, num_attributes);
                    char *msg = "HTTP/1.1 500 Internal Server Error\r\n\r\n";
                    write(new_socket, msg, strlen(msg));
                    goto done;
                }
                
                // Read disclosed array
                for (size_t i = 0; i < num_attributes; i++) {
                    disclosed[i] = (int)(extra_data[i*4] | (extra_data[i*4+1] << 8) | 
                                        (extra_data[i*4+2] << 16) | (extra_data[i*4+3] << 24));
                }
                
                printf("%s Disclosed array from request: [", LOG_TAG);
                for (size_t i = 0; i < num_attributes; i++) {
                    printf("%d%s", disclosed[i], i < num_attributes - 1 ? ", " : "");
                }
                printf("]\n");
                fflush(stdout);
                
                // Free the disclosed array from VP deserialization
                free(disclosed_from_vp);

                // Verify the presentation
                printf("%s Calling verify_daa_vp(ctx=%p, issuer_key=%p, vp=%p, challenge=%p, num_attrs=%zu, disclosed=%p)\n", 
                       LOG_TAG, (void*)child_ctx, (void*)&issuer_pub_key, (void*)vp, (void*)challenge, num_attributes, (void*)disclosed);
                printf("%s About to call verify... (if this is the last message, verify crashed)\n", LOG_TAG);
                fflush(stdout);
                int verify_result = verify_daa_vp(child_ctx, &issuer_pub_key, vp, challenge, num_attributes, disclosed);
                printf("%s >>>>>> VERIFY RETURNED! Result: %d <<<<<<\n", LOG_TAG, verify_result);
                fflush(stdout);
                
                // Cleanup
                free(disclosed);
                free_daa_vp(vp, num_attributes);

                // Send response
                if (verify_result == 0) {
                    printf("%s [SUCCESS] Presentation verified!\n", LOG_TAG);
                    fflush(stdout);
                    
                    // Build success response with disclosed attributes
                    char response[1024];
                    int len = snprintf(response, sizeof(response),
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                        "{\"verified\":true,\"attributes\":%zu,\"message\":\"Presentation verified successfully\"}", 
                        num_attributes);
                    write(new_socket, response, len);
                    printf("%s Response sent (%d bytes)\n", LOG_TAG, len);
                    fflush(stdout);
                } else {
                    printf("%s [FAIL] Presentation verification failed (code: %d)\n", LOG_TAG, verify_result);
                    fflush(stdout);
                    char *msg = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n"
                               "{\"verified\":false,\"message\":\"Presentation verification failed\"}";
                    write(new_socket, msg, strlen(msg));
                }

            } else {
                // Unknown endpoint
                char *msg = "HTTP/1.1 404 Not Found\r\n\r\n";
                write(new_socket, msg, strlen(msg));
            }

        done:
            free_daa_context(child_ctx);
            close(new_socket);
            exit(0);
        }
        close(new_socket);
    }
    return 0;
}
