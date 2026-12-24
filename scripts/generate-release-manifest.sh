#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

DIST_DIR="${1:-dist}"
BIN_DIR="${ARKHE_RELEASE_BIN_DIR:-target/release}"
TEMPLATE_DIR="${ARKHE_RELEASE_TEMPLATE_DIR:-$REPO_ROOT/release/template}"
BINDINGS_DIR="${ARKHE_RELEASE_BINDINGS_DIR:-$REPO_ROOT/bindings}"
MANIFEST_PATH="${ARKHE_CARGO_MANIFEST_PATH:-$REPO_ROOT/Cargo.toml}"
SIGNING_REQUIRED="${ARKHE_RELEASE_SIGNING_REQUIRED:-0}"
COSIGN_BIN="${ARKHE_COSIGN_BIN:-cosign}"

REQUIRED_BINS=(arkhe arkhe-os arkhe-mcp arkhe-verify)
REQUIRED_FFI_BINDINGS=(
    "bindings/c/arkhe_ffi.h"
    "bindings/python/arkhe_ffi.py"
)

echo "=========================================================="
echo " Arkhe Release Manifest Generator (Fail-Closed)"
echo "=========================================================="

echo "[1/5] Validando binários obrigatórios e artefatos de release..."
missing=0
for bin in "${REQUIRED_BINS[@]}"; do
    bin_path="$BIN_DIR/$bin"
    if [ ! -f "$bin_path" ] || [ ! -s "$bin_path" ]; then
        echo "ERRO: binário obrigatório ausente ou vazio: $bin_path" >&2
        missing=1
    fi
done

if [ "$missing" -ne 0 ]; then
    echo "ERRO: falha fechada — compile os binários de release antes de gerar o manifesto." >&2
    exit 1
fi

if [ ! -f "$TEMPLATE_DIR/arkverify.wasm" ] || [ ! -s "$TEMPLATE_DIR/arkverify.wasm" ]; then
    echo "ERRO: artefato obrigatório ausente ou vazio: $TEMPLATE_DIR/arkverify.wasm" >&2
    exit 1
fi

for rel_binding in "${REQUIRED_FFI_BINDINGS[@]}"; do
    src_binding="$BINDINGS_DIR/${rel_binding#bindings/}"
    if [ ! -f "$src_binding" ] || [ ! -s "$src_binding" ]; then
        echo "ERRO: binding FFI obrigatório ausente ou vazio: $src_binding" >&2
        exit 1
    fi
done

if ! command -v sha256sum >/dev/null 2>&1; then
    echo "ERRO: utilitário obrigatório 'sha256sum' não encontrado no PATH." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERRO: utilitário obrigatório 'python3' não encontrado no PATH." >&2
    exit 1
fi

if [ "$SIGNING_REQUIRED" = "1" ]; then
    if ! command -v "$COSIGN_BIN" >/dev/null 2>&1; then
        echo "ERRO: modo release exige assinatura, mas '$COSIGN_BIN' não está disponível." >&2
        exit 1
    fi
fi

mkdir -p "$DIST_DIR"
DIST_DIR_ABS="$(cd "$DIST_DIR" && pwd)"

echo "[2/5] Copiando templates, binários obrigatórios, WASM e bindings FFI..."
cp "$TEMPLATE_DIR"/* "$DIST_DIR_ABS/"

ARTIFACT_REL_PATHS=()
for bin in "${REQUIRED_BINS[@]}"; do
    cp "$BIN_DIR/$bin" "$DIST_DIR_ABS/$bin"
    ARTIFACT_REL_PATHS+=("$bin")
done

ARTIFACT_REL_PATHS+=("arkverify.wasm")

for rel_binding in "${REQUIRED_FFI_BINDINGS[@]}"; do
    src_binding="$BINDINGS_DIR/${rel_binding#bindings/}"
    dst_binding="$DIST_DIR_ABS/$rel_binding"
    mkdir -p "$(dirname "$dst_binding")"
    cp "$src_binding" "$dst_binding"
    ARTIFACT_REL_PATHS+=("$rel_binding")
done

for ffi_lib in libarkhe_ffi.so libarkhe_ffi.dylib arkhe_ffi.dll; do
    if [ -f "$BIN_DIR/$ffi_lib" ] && [ -s "$BIN_DIR/$ffi_lib" ]; then
        cp "$BIN_DIR/$ffi_lib" "$DIST_DIR_ABS/$ffi_lib"
        ARTIFACT_REL_PATHS+=("$ffi_lib")
    fi
done

echo "[3/5] Computando digests SHA-256 reais (SHA256SUMS e release-manifest.json)..."
(
    cd "$DIST_DIR_ABS"
    sha256sum "${ARTIFACT_REL_PATHS[@]}" > SHA256SUMS
    sha256sum -c SHA256SUMS >/dev/null
)

python3 - "$DIST_DIR_ABS" "${ARTIFACT_REL_PATHS[@]}" <<'PYEOF'
import hashlib
import json
import os
import sys

dist_dir = sys.argv[1]
rel_paths = sys.argv[2:]

def classify(rel_path: str) -> str:
    if rel_path.endswith(".wasm"):
        return "wasm"
    if rel_path.startswith("bindings/"):
        return "ffi-binding"
    if rel_path.startswith("libarkhe_ffi.") or rel_path == "arkhe_ffi.dll":
        return "ffi-library"
    return "binary"

artifacts = []
subjects = []
for rel_path in rel_paths:
    full_path = os.path.join(dist_dir, rel_path)
    with open(full_path, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    size_bytes = os.path.getsize(full_path)
    artifacts.append(
        {
            "name": os.path.basename(rel_path),
            "path": rel_path,
            "kind": classify(rel_path),
            "sha256": digest,
            "size_bytes": size_bytes,
        }
    )
    subjects.append(
        {
            "name": rel_path,
            "digest": {
                "sha256": digest,
            },
        }
    )

manifest = {
    "schema_version": "1.0.0",
    "generator": "scripts/generate-release-manifest.sh",
    "checksums_file": "SHA256SUMS",
    "provenance_file": "arkhe-node.provenance",
    "sbom_file": "arkhe-node.sbom",
    "artifacts": artifacts,
}

with open(os.path.join(dist_dir, "release-manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")

provenance = {
    "_type": "https://in-toto.io/Statement/v0.1",
    "predicateType": "https://slsa.dev/provenance/v0.2",
    "subject": subjects,
    "predicate": {
        "builder": {
            "id": "https://github.com/rafael-arkhe/arkhe-os/builder",
        },
        "buildType": "https://arkhe.os/release/v1",
    },
}

with open(os.path.join(dist_dir, "arkhe-node.provenance"), "w", encoding="utf-8") as f:
    json.dump(provenance, f, indent=2)
    f.write("\n")
PYEOF

echo "[4/5] Gerando SBOM CycloneDX 1.4 a partir de cargo metadata --locked..."
if ! command -v cargo >/dev/null 2>&1; then
    echo "ERRO: utilitário obrigatório 'cargo' não encontrado para gerar SBOM." >&2
    exit 1
fi

METADATA_JSON="$(mktemp)"
trap 'rm -f "$METADATA_JSON"' EXIT
cargo metadata --manifest-path "$MANIFEST_PATH" --format-version 1 --locked > "$METADATA_JSON"
python3 - "$METADATA_JSON" "$DIST_DIR_ABS/arkhe-node.sbom" <<'PYEOF'
import json
import sys

meta_path = sys.argv[1]
out_path = sys.argv[2]
with open(meta_path, "r", encoding="utf-8") as f:
    meta = json.load(f)
packages = meta.get("packages", [])
if not packages:
    raise SystemExit("ERRO: cargo metadata não retornou pacotes para gerar SBOM.")

components = []
seen = set()
for pkg in sorted(packages, key=lambda p: (p["name"], p["version"])):
    key = (pkg["name"], pkg["version"])
    if key in seen:
        continue
    seen.add(key)
    component = {
        "type": "library",
        "name": pkg["name"],
        "version": pkg["version"],
        "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
    }
    if pkg.get("license"):
        component["licenses"] = [{"license": {"id": pkg["license"]}}]
    components.append(component)

sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "version": 1,
    "metadata": {
        "component": {
            "name": "arkhe-os",
            "version": "0.1.0",
            "type": "application",
        }
    },
    "components": components,
}

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(sbom, f, indent=2)
    f.write("\n")
PYEOF

echo "[5/5] Verificando assinatura de release..."
if [ "$SIGNING_REQUIRED" = "1" ]; then
    "$COSIGN_BIN" sign-blob --yes \
        --bundle "$DIST_DIR_ABS/arkhe-node.sigstore" \
        "$DIST_DIR_ABS/release-manifest.json"
fi

echo "Manifesto de release gerado com sucesso (fail-closed) em $DIST_DIR_ABS:"
ls -lh "$DIST_DIR_ABS"
