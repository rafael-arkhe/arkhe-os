#!/usr/bin/env bash
set -euo pipefail

# verify_t0.sh
# Computes deterministic SHA-256 hashes of all relevant files in the T0 package
# (ignoring T0.json, T0.json.bundle, verify_t0.sh and .git), checks them
# against T0.json, and enforces fail-closed epistemic guards:
#   1. Rejects any artifact with normative=true and tau="LEMMA" whose file is
#      a stub (<= 30 bytes, empty JSON {}/[], or single-line Markdown title).
#   2. Rejects placeholder or invalid signatures.git_commit values (e.g. "<hash>").
#   3. Validates signatures.sigstore_bundle: must be null (unsigned) or a valid
#      relative path to an existing bundle file in TARGET_DIR.

TARGET_DIR="${1:-$(dirname "$0")}"
cd "$TARGET_DIR"

# Ensure jq is installed
if ! command -v jq &> /dev/null; then
    echo "jq is required but not installed. Please install jq."
    exit 1
fi

if [ ! -f "T0.json" ]; then
    echo "T0.json not found."
    exit 1
fi

if ! jq empty T0.json >/dev/null 2>&1; then
    echo "FAIL: T0.json is not valid JSON."
    exit 1
fi

echo "Verifying Arkhe T0 package..."

FAIL=0
MIN_LEMMA_BYTES=30

# Guard 1: Validate signatures.git_commit is not a placeholder or invalid hash
git_commit=$(jq -r '.signatures.git_commit // empty' T0.json)
if [ -z "$git_commit" ] || [ "$git_commit" = "<hash>" ] || [[ "$git_commit" == \<*\> ]] || ! [[ "$git_commit" =~ ^[0-9a-f]{7,40}$ ]]; then
    echo "FAIL: signatures.git_commit is missing, placeholder, or invalid: '${git_commit}'"
    FAIL=1
fi

# Guard 2: Validate signatures.sigstore_bundle (null if unsigned, or existing file if declared)
sigstore_bundle=""
sigstore_bundle_norm=""
sigstore_bundle_type=$(jq -r '.signatures.sigstore_bundle | type' T0.json)
if [ "$sigstore_bundle_type" = "null" ]; then
    :
elif [ "$sigstore_bundle_type" = "string" ]; then
    sigstore_bundle=$(jq -r '.signatures.sigstore_bundle' T0.json)
    if [ -z "$sigstore_bundle" ] || [[ "$sigstore_bundle" =~ ^[[:space:]]+$ ]] || [[ "$sigstore_bundle" == /* ]] || [[ "$sigstore_bundle" == *".."* ]]; then
        echo "FAIL: signatures.sigstore_bundle has invalid path: '${sigstore_bundle}'"
        FAIL=1
        sigstore_bundle=""
    elif [ ! -f "$sigstore_bundle" ]; then
        echo "FAIL: signatures.sigstore_bundle references missing file: '${sigstore_bundle}'"
        FAIL=1
    else
        sigstore_bundle_norm="${sigstore_bundle#./}"
    fi
else
    echo "FAIL: signatures.sigstore_bundle must be null or a file path string (got ${sigstore_bundle_type})"
    FAIL=1
fi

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
while IFS= read -r file; do
    [ -n "$file" ] || continue
    if [ -n "$sigstore_bundle_norm" ] && [ "$file" = "$sigstore_bundle_norm" ]; then
        continue
    fi

    # Calculate SHA256 hex lowercase
    actual_hash=$(sha256sum "$file" | awk '{print $1}')

    # Extract expected hash and tau classification from T0.json
    expected_hash=$(jq -r --arg path "$file" '.artifacts[] | select(.path == $path) | .sha256' T0.json)
    artifact_tau=$(jq -r --arg path "$file" '.artifacts[] | select(.path == $path) | .tau // ""' T0.json)

    file_failed=0

    if [ -z "$expected_hash" ] || [ "$expected_hash" = "null" ]; then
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

    if [ "$artifact_tau" = "LEMMA" ] && is_empty_stub "$file"; then
        echo "FAIL: $file is marked tau=LEMMA in T0.json but is an empty stub (reclassify as PENDING)"
        FAIL=1
        file_failed=1
    fi

    if [ "$file_failed" -eq 0 ]; then
        echo "OK: $file"
    fi
done < <(find . -type f -not -name "T0.json" -not -name "T0.json.bundle" -not -name "verify_t0.sh" -not -path "*/.git/*" | sed 's|^\./||' | sort)

# Check listed artifacts exist and enforce fail-closed non-stub guard for normative LEMMA
while IFS=$'\t' read -r file tau normative; do
    [ -n "$file" ] || continue

    if [ ! -f "$file" ]; then
        echo "FAIL: $file is listed in T0.json but does not exist"
        FAIL=1
        continue
    fi

    if [ "$normative" = "true" ] && [ "$tau" = "LEMMA" ]; then
        byte_size=$(wc -c < "$file" | tr -d '[:space:]')
        if [ "$byte_size" -le "$MIN_LEMMA_BYTES" ]; then
            echo "FAIL: Normative LEMMA artifact $file is a stub (${byte_size} bytes <= ${MIN_LEMMA_BYTES} bytes)"
            FAIL=1
            continue
        fi

        if [[ "$file" == *.md ]]; then
            non_empty_lines=$(awk 'NF {c++} END {print c+0}' "$file")
            if [ "$non_empty_lines" -le 1 ]; then
                echo "FAIL: Normative LEMMA Markdown artifact $file has only ${non_empty_lines} non-empty line(s) (title-only stub)"
                FAIL=1
            fi
        fi
    fi
done < <(jq -r '.artifacts[] | [.path, (.tau // ""), ((.normative // false) | tostring)] | @tsv' T0.json)

if [ $FAIL -eq 0 ]; then
    echo "All hashes match and epistemic guards passed successfully."
    exit 0
else
    echo "Verification failed."
    exit 1
fi
