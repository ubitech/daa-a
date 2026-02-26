#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Copyright 2025-2026 UBITECH Ltd (https://ubitech.eu)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
End-to-end test for DAA-A complete flow:
Issuer → Wallet → Verifier
"""

import socket
import struct
import time
import sys

Colors = type('Colors', (), {
    'OKGREEN': '\033[92m',
    'WARNING': '\033[93m',
    'FAIL': '\033[91m',
    'ENDC': '\033[0m',
    'BOLD': '\033[1m',
    'OKCYAN': '\033[96m',
})()

def log(msg, color=''):
    print(f"{color}{msg}{Colors.ENDC}")

def send_http(host, port, method, path, body=b""):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect((host, port))
    
    request = f"{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Length: {len(body)}\r\n\r\n"
    sock.sendall(request.encode() + body)
    
    response = b""
    while True:
        chunk = sock.recv(8192)
        if not chunk:
            break
        response += chunk
        if b"\r\n\r\n" in response:
            header_end = response.find(b"\r\n\r\n")
            headers = response[:header_end].decode('latin-1')
            body_start = header_end + 4
            
            content_length = None
            for line in headers.split('\r\n'):
                if line.lower().startswith('content-length:'):
                    content_length = int(line.split(':', 1)[1].strip())
                    break
            
            if content_length is not None and len(response) >= body_start + content_length:
                break
            elif content_length is None:
                break
    
    sock.close()
    
    if b"\r\n\r\n" not in response:
        return (0, b"")
    
    header_end = response.find(b"\r\n\r\n")
    headers = response[:header_end].decode('latin-1')
    body = response[header_end + 4:]
    
    status_line = headers.split('\r\n')[0]
    status_code = int(status_line.split()[1])
    
    return (status_code, body)

def serialize_attributes(attributes):
    data = struct.pack('<I', len(attributes))
    for attr in attributes:
        attr_bytes = attr.encode('utf-8')
        data += struct.pack('<I', len(attr_bytes))
        data += attr_bytes
    return data

def main():
    log("\n" + "="*70, Colors.BOLD)
    log("DAA-A END-TO-END TEST: Issuer → Wallet → Verifier", Colors.BOLD)
    log("="*70 + "\n", Colors.BOLD)
    
    # Step 1: Issue credential via wallet
    log("STEP 1: Issue Credential", Colors.BOLD)
    attributes = ["Alice Smith", "alice@example.com", "1990-01-15", "USA"]
    log(f"  Requesting credential with attributes: {attributes}", Colors.OKCYAN)
    
    body = serialize_attributes(attributes)
    status, response = send_http("127.0.0.1", 9090, "POST", "/request-credential", body)
    
    if status != 200:
        log(f"  ✗ Failed (status: {status})", Colors.FAIL)
        return 1
    
    log(f"  ✓ Credential issued and stored", Colors.OKGREEN)
    time.sleep(1)
    
    # Step 2: Generate presentation from wallet
    log("\nSTEP 2: Generate Presentation", Colors.BOLD)
    log("  Creating presentation with selective disclosure...", Colors.OKCYAN)
    
    challenge = b"verifier_challenge_123456789"[:32].ljust(32, b'\x00')
    disclosed = struct.pack('<IIII', 1, 0, 1, 0)  # Disclose 1st and 3rd attributes
    body = challenge + disclosed
    
    status, vp_data = send_http("127.0.0.1", 9090, "POST", "/prove-credential", body)
    
    if status != 200 or len(vp_data) == 0:
        log(f"  ✗ Failed to generate presentation (status: {status})", Colors.FAIL)
        return 1
    
    log(f"  ✓ Presentation generated ({len(vp_data)} bytes)", Colors.OKGREEN)
    
    # Step 3: Verify presentation at verifier
    log("\nSTEP 3: Verify Presentation", Colors.BOLD)
    log("  Sending presentation to verifier...", Colors.OKCYAN)
    
    # Send VP + challenge + disclosed array to verifier
    verify_body = vp_data + challenge + disclosed
    status, verify_response = send_http("127.0.0.1", 7070, "POST", "/verify-presentation", verify_body)
    
    if status != 200:
        log(f"  ✗ Verification failed (status: {status})", Colors.FAIL)
        log(f"  Response: {verify_response[:200]}", Colors.WARNING)
        return 1
    
    log(f"  ✓ Presentation verified successfully!", Colors.OKGREEN)
    log(f"  Response: {verify_response.decode('latin-1', errors='ignore')}", Colors.OKCYAN)
    
    # Summary
    log("\n" + "="*70, Colors.BOLD)
    log("TEST SUMMARY", Colors.BOLD)
    log("="*70, Colors.BOLD)
    log("✓ Step 1: Credential Issuance - PASSED", Colors.OKGREEN)
    log("✓ Step 2: Presentation Generation - PASSED", Colors.OKGREEN)
    log("✓ Step 3: Presentation Verification - PASSED", Colors.OKGREEN)
    log("\n" + Colors.BOLD + "🎉 ALL TESTS PASSED!" + Colors.ENDC + "\n")
    
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log("\n\nTests interrupted by user\n", Colors.WARNING)
        sys.exit(130)
    except Exception as e:
        log(f"\n\nError: {e}\n", Colors.FAIL)
        import traceback
        traceback.print_exc()
        sys.exit(1)
