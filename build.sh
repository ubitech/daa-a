#!/usr/bin/env bash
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
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="${PROJECT_DIR}/build"

# ── Ensure build prerequisites are installed ──────────────────────────────
echo "Checking build prerequisites..."

# Required system tools
for tool in cmake make gcc g++ git python3; do
    if ! command -v "$tool" &>/dev/null; then
        echo "ERROR: '$tool' is not installed. Please install it and try again."
        exit 1
    fi
done

# Required Python packages (needed by MbedTLS build)
PYTHON_PACKAGES=("jsonschema" "jinja2")
MISSING_PACKAGES=()
for pkg in "${PYTHON_PACKAGES[@]}"; do
    if ! python3 -c "import ${pkg}" &>/dev/null; then
        MISSING_PACKAGES+=("$pkg")
    fi
done

if [ ${#MISSING_PACKAGES[@]} -gt 0 ]; then
    echo "Installing missing Python packages: ${MISSING_PACKAGES[*]}"
    if pip3 install --user "${MISSING_PACKAGES[@]}" 2>/dev/null; then
        echo "Python packages installed via pip (--user)."
    elif pip3 install --break-system-packages "${MISSING_PACKAGES[@]}" 2>/dev/null; then
        echo "Python packages installed via pip (--break-system-packages)."
    else
        echo "ERROR: Failed to install Python packages: ${MISSING_PACKAGES[*]}"
        echo "Please install them manually, e.g.:"
        echo "  pip3 install ${MISSING_PACKAGES[*]}"
        echo "  or: sudo apt install $(printf 'python3-%s ' "${MISSING_PACKAGES[@]}")"
        exit 1
    fi
fi

# Parse arguments to detect library-only mode
LIBRARY_ONLY=false
for arg in "$@"; do
    if [[ "$arg" == "--library-only" ]]; then
        LIBRARY_ONLY=true
        break
    fi
done

# Build with appropriate options
if [ "$LIBRARY_ONLY" = true ]; then
    echo "Building library only..."
    cmake -S "${PROJECT_DIR}" -B "${BUILD_DIR}" -DBUILD_LIBRARY_ONLY=ON "$@"
else
    cmake -S "${PROJECT_DIR}" -B "${BUILD_DIR}" "$@"
fi

cmake --build "${BUILD_DIR}" -j"$(nproc)"
