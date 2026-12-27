#!/usr/bin/env bash
set -e

# verify_t0.sh
# This script computes the deterministic SHA-256 hashes of all relevant files
# (ignoring T0.json, T0.json.bundle, verify_t0.sh and .git) and checks them against T0.json.

cd "$(dirname "$0")"

# Ensure jq is installed
if ! command -v jq &> /dev/null; then
    echo "jq is required but not installed. Please install jq."
    exit 1
fi

if [ ! -f "T0.json" ]; then
    echo "T0.json not found."
    exit 1
fi

echo "Verifying Arkhe T0 package..."

FAIL=0

is_empty_stub() {
    local file="$1"

    # Arquivo vazio ou apenas espaços em branco
    if ! grep -q '[^[:space:]]' "$file"; then
        return 0
    fi

    case "$file" in
        *.json)
            # JSON inválido ou estrutura vazia ({}, [], null, "") falha fechado
            if ! jq -e '
                if (type == "object" or type == "array") then length > 0
                elif type == "string" then (gsub("^\\s+|\\s+$"; "") | length > 0)
                else . != null
                end
            ' "$file" >/dev/null 2>&1; then
                return 0
            fi
            ;;
        *.md)
            # Markdown com apenas cabeçalhos e linhas em branco é stub vazio
            if ! tr -d '\r' < "$file" | grep -Eqv '^[[:space:]]*$|^[[:space:]]*#+([[:space:]]|$)'; then
                return 0
            fi
            ;;
    esac

    return 1
}

# Iterate over all files in the directory except T0.json, T0.json.bundle, verify_t0.sh
FILES=$(find . -type f -not -name "T0.json" -not -name "T0.json.bundle" -not -name "verify_t0.sh" -not -path "*/.git/*" | sed 's|^\./||' | sort)

while IFS= read -r file; do
    [ -n "$file" ] || continue

    # Calculate SHA256 hex lowercase
    actual_hash=$(sha256sum "$file" | awk '{print $1}')

    # Extract expected hash and tau classification from T0.json
    expected_hash=$(jq -r --arg path "$file" '.artifacts[] | select(.path == $path) | .sha256' T0.json)
    artifact_tau=$(jq -r --arg path "$file" '.artifacts[] | select(.path == $path) | .tau // ""' T0.json)

    file_failed=0

    if [ -z "$expected_hash" ] || [ "$expected_hash" == "null" ]; then
        echo "FAIL: $file is not listed in T0.json"
        FAIL=1
        file_failed=1
    elif [ "$actual_hash" != "$expected_hash" ]; then
        echo "FAIL: Hash mismatch for $file"
        echo "  Expected: $expected_hash"
        echo "  Actual:   $actual_hash"
        FAIL=1
        file_failed=1
    fi

    if [ "$artifact_tau" == "LEMMA" ] && is_empty_stub "$file"; then
        echo "FAIL: $file is marked tau=LEMMA in T0.json but is an empty stub (reclassify as PENDING)"
        FAIL=1
        file_failed=1
    fi

    if [ "$file_failed" -eq 0 ]; then
        echo "OK: $file"
    fi
done <<< "$FILES"

# Check if there are files in T0.json that don't exist
EXPECTED_FILES=$(jq -r ".artifacts[].path" T0.json)
while IFS= read -r file; do
    [ -n "$file" ] || continue
    if [ ! -f "$file" ]; then
        echo "FAIL: $file is listed in T0.json but does not exist"
        FAIL=1
    fi
done <<< "$EXPECTED_FILES"

if [ $FAIL -eq 0 ]; then
    echo "All hashes match successfully."
    exit 0
else
    echo "Verification failed."
    exit 1
fi
