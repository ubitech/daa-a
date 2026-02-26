#!/bin/bash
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
#
# Complete DAA-A test script
# Starts all three servers and runs end-to-end test

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${PROJECT_DIR}"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}DAA-A Complete Test Suite${NC}"
echo -e "${GREEN}========================================${NC}"
echo

# Check if servers are running
check_port() {
    nc -z 127.0.0.1 $1 2>/dev/null
    return $?
}

# Wait until a port is accepting connections (up to 10 seconds)
wait_for_port() {
    local port=$1
    local max_wait=10
    local waited=0
    while ! nc -z 127.0.0.1 "$port" 2>/dev/null; do
        sleep 1
        waited=$((waited + 1))
        if [ $waited -ge $max_wait ]; then
            echo -e "${RED}✗ Timeout waiting for port $port${NC}"
            return 1
        fi
    done
    return 0
}

# Start issuer if not running
if ! check_port 8080; then
    echo -e "${YELLOW}Starting Issuer Server (port 8080)...${NC}"
    ./build/issuer_server > /tmp/issuer.log 2>&1 &
    ISSUER_PID=$!
    if ! wait_for_port 8080; then
        echo -e "${RED}Issuer Server failed to start. Check /tmp/issuer.log${NC}"
        exit 1
    fi
    echo -e "${GREEN}✓ Issuer Server started (PID: $ISSUER_PID)${NC}"
else
    echo -e "${GREEN}✓ Issuer Server already running${NC}"
fi

# Start wallet if not running
if ! check_port 9090; then
    echo -e "${YELLOW}Starting Wallet Server (port 9090)...${NC}"
    ./build/holder_server > /tmp/wallet.log 2>&1 &
    WALLET_PID=$!
    if ! wait_for_port 9090; then
        echo -e "${RED}Wallet Server failed to start. Check /tmp/wallet.log${NC}"
        exit 1
    fi
    echo -e "${GREEN}✓ Wallet Server started (PID: $WALLET_PID)${NC}"
else
    echo -e "${GREEN}✓ Wallet Server already running${NC}"
fi

# Start verifier if not running
if ! check_port 7070; then
    echo -e "${YELLOW}Starting Verifier Server (port 7070)...${NC}"
    ./build/verifier_server 127.0.0.1 8080 > /tmp/verifier.log 2>&1 &
    VERIFIER_PID=$!
    if ! wait_for_port 7070; then
        echo -e "${RED}Verifier Server failed to start. Check /tmp/verifier.log${NC}"
        exit 1
    fi
    echo -e "${GREEN}✓ Verifier Server started (PID: $VERIFIER_PID)${NC}"
else
    echo -e "${GREEN}✓ Verifier Server already running${NC}"
fi

echo
echo -e "${GREEN}All servers ready!${NC}"
echo

# Run the end-to-end test
echo -e "${GREEN}Running End-to-End Test...${NC}"
echo
python3 test_e2e.py
TEST_RESULT=$?

echo
if [ $TEST_RESULT -eq 0 ]; then
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}All Tests Passed Successfully!${NC}"
    echo -e "${GREEN}========================================${NC}"
else
    echo -e "${RED}========================================${NC}"
    echo -e "${RED}Tests Failed!${NC}"
    echo -e "${RED}========================================${NC}"
    echo
    echo "Check logs:"
    echo "  - Issuer: /tmp/issuer.log"
    echo "  - Wallet: /tmp/wallet.log"
    echo "  - Verifier: /tmp/verifier.log"
fi

exit $TEST_RESULT
