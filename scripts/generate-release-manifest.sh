#!/usr/bin/env bash
set -euo pipefail

# Gerador canônico fail-closed do manifesto único de release OS-level (Loop 0tQjHiXVjmM)
# e wrapper fino fail-closed para `arkhe-verify release-manifest` quando
# `ARKHE_NODE_BINARY` é informado explicitamente.
# Falha fechado se qualquer receita OS-level, binário obrigatório, WASM, binding FFI,
# smoke test, SHA-256, SBOM CycloneDX ou assinatura obrigatória (cosign) falhar.

DIST_DIR="${1:-dist}"

if [ -n "${ARKHE_NODE_BINARY:-}" ]; then
    TEMPLATE_DIR="${ARKHE_RELEASE_TEMPLATE_DIR:-release/template}"

    if [ -n "${ARKHE_VERIFY_BIN:-}" ] && [ -x "${ARKHE_VERIFY_BIN}" ]; then
        VERIFY_CMD=("${ARKHE_VERIFY_BIN}")
    elif [ -x "target/release/arkhe-verify" ]; then
        VERIFY_CMD=("target/release/arkhe-verify")
    elif [ -x "target/debug/arkhe-verify" ]; then
        VERIFY_CMD=("target/debug/arkhe-verify")
    else
        VERIFY_CMD=("cargo" "run" "--locked" "-p" "arkhe-os-verify" "--bin" "arkhe-verify" "--")
    fi

    EXTRA_ARGS=("--binary" "${ARKHE_NODE_BINARY}")
    if [ -d "${TEMPLATE_DIR}" ]; then
        EXTRA_ARGS+=("--template-dir" "${TEMPLATE_DIR}")
    fi

    "${VERIFY_CMD[@]}" release-manifest generate \
        --dist-dir "${DIST_DIR}" \
        "${EXTRA_ARGS[@]}"

    "${VERIFY_CMD[@]}" release-manifest verify \
        --dist-dir "${DIST_DIR}"
    exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TEMPLATE_DIR="${ARKHE_RELEASE_TEMPLATE_DIR:-$REPO_ROOT/release/template}"
BINDINGS_DIR="${ARKHE_RELEASE_BINDINGS_DIR:-$REPO_ROOT/bindings}"
MANIFEST_PATH="${ARKHE_CARGO_MANIFEST_PATH:-$REPO_ROOT/Cargo.toml}"
SIGNING_REQUIRED="${ARKHE_RELEASE_SIGNING_REQUIRED:-0}"
COSIGN_BIN="${ARKHE_COSIGN_BIN:-cosign}"

REQUIRED_BINS=(arkhe arkhe-tui arkhe-mcp arkhe-os arkhe-verify arkhe-wormgraph)
REQUIRED_FFI_BINDINGS=(
    "bindings/c/arkhe_ffi.h"
    "bindings/python/arkhe_ffi.py"
)

resolve_bin_dir() {
    if [ -n "${ARKHE_BIN_DIR:-}" ]; then
        printf '%s\n' "$ARKHE_BIN_DIR"
        return 0
    fi
    if [ -n "${ARKHE_RELEASE_BIN_DIR:-}" ]; then
        printf '%s\n' "$ARKHE_RELEASE_BIN_DIR"
        return 0
    fi
    for candidate in "$REPO_ROOT/target/release" "$REPO_ROOT/target/debug"; do
        local all_present=1
        for bin in "${REQUIRED_BINS[@]}"; do
            if [ ! -f "$candidate/$bin" ] || [ ! -s "$candidate/$bin" ] || [ ! -x "$candidate/$bin" ]; then
                all_present=0
                break
            fi
        done
        if [ "$all_present" -eq 1 ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

echo "=========================================================="
echo " Arkhe OS — Gerador do Manifesto Único de Release (v1)"
echo "=========================================================="

echo "[1/6] Validando ferramentas, binários compilados, WASM e bindings FFI..."
for required_tool in sha256sum python3 cargo; do
    if ! command -v "$required_tool" >/dev/null 2>&1; then
        echo "ERRO: utilitário obrigatório '$required_tool' não encontrado no PATH." >&2
        exit 1
    fi
done

if [ "$SIGNING_REQUIRED" = "1" ]; then
    if ! command -v "$COSIGN_BIN" >/dev/null 2>&1; then
        echo "ERRO: modo release exige assinatura, mas '$COSIGN_BIN' não está disponível." >&2
        exit 1
    fi
fi

if ! BIN_DIR="$(resolve_bin_dir)"; then
    echo "ERRO: binários obrigatórios ausentes (${REQUIRED_BINS[*]})." >&2
    echo "Execute 'cargo build --workspace --release --locked' (ou defina ARKHE_BIN_DIR)." >&2
    exit 1
fi
for bin in "${REQUIRED_BINS[@]}"; do
    if [ ! -f "$BIN_DIR/$bin" ] || [ ! -s "$BIN_DIR/$bin" ] || [ ! -x "$BIN_DIR/$bin" ]; then
        echo "ERRO: binário obrigatório ausente, vazio ou não executável: $BIN_DIR/$bin" >&2
        exit 1
    fi
done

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
echo "Binários localizados em: $BIN_DIR"

echo "[2/6] Copiando templates, receitas OS-level, binários reais, WASM e bindings FFI..."
mkdir -p \
    "$DIST_DIR/packaging/alpine" \
    "$DIST_DIR/packaging/appimage" \
    "$DIST_DIR/packaging/arch" \
    "$DIST_DIR/packaging/systemd" \
    "$DIST_DIR/bindings/c" \
    "$DIST_DIR/bindings/python" \
    "$DIST_DIR/bin"
DIST_ABS="$(cd "$DIST_DIR" && pwd)"

cp "$TEMPLATE_DIR"/* "$DIST_ABS/"
if [ ! -s "$DIST_ABS/arkverify.wasm" ]; then
    echo "ERRO: artefato obrigatório ausente ou vazio: $DIST_ABS/arkverify.wasm" >&2
    exit 1
fi
install -Dm644 "$REPO_ROOT/packaging/alpine/APKBUILD" "$DIST_ABS/packaging/alpine/APKBUILD"
install -Dm644 "$REPO_ROOT/packaging/appimage/AppImageBuilder.yml" "$DIST_ABS/packaging/appimage/AppImageBuilder.yml"
install -Dm644 "$REPO_ROOT/packaging/arch/PKGBUILD" "$DIST_ABS/packaging/arch/PKGBUILD"

for unit in "$REPO_ROOT"/packaging/arkhe-os/etc/systemd/system/*; do
    install -Dm644 "$unit" "$DIST_ABS/packaging/systemd/$(basename "$unit")"
done

for bin in "${REQUIRED_BINS[@]}"; do
    install -Dm755 "$BIN_DIR/$bin" "$DIST_ABS/bin/$bin"
done

for rel_binding in "${REQUIRED_FFI_BINDINGS[@]}"; do
    src_binding="$BINDINGS_DIR/${rel_binding#bindings/}"
    install -Dm644 "$src_binding" "$DIST_ABS/$rel_binding"
done

EXTRA_FFI_LIBS=()
for ffi_lib in libarkhe_ffi.so libarkhe_ffi.dylib arkhe_ffi.dll; do
    if [ -f "$BIN_DIR/$ffi_lib" ] && [ -s "$BIN_DIR/$ffi_lib" ]; then
        install -Dm644 "$BIN_DIR/$ffi_lib" "$DIST_ABS/bin/$ffi_lib"
        EXTRA_FFI_LIBS+=("bin/$ffi_lib")
    fi
done

echo "[3/6] Executando smoke tests de contrato OS-level (fail-closed)..."

# Smoke test: APKBUILD
sh -n "$DIST_ABS/packaging/alpine/APKBUILD"
for token in 'pkgname=arkhe-os' 'license="AGPL-3.0-only"' '--locked' 'arkhe-tui' 'arkhe-mcp' 'arkhe-verify' 'systemd/system'; do
    if ! grep -Fq -- "$token" "$DIST_ABS/packaging/alpine/APKBUILD"; then
        echo "ERRO: smoke test APKBUILD falhou — token ausente: $token" >&2
        exit 1
    fi
done

# Smoke test: AppImageBuilder.yml
python3 - "$DIST_ABS/packaging/appimage/AppImageBuilder.yml" <<'PY'
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
if "exec_args: --demo" in text:
    raise SystemExit("ERRO: smoke test AppImageBuilder.yml falhou — proibido forçar 'exec_args: --demo'")
required = (
    "version: 1",
    "AppDir:",
    "exec: usr/bin/arkhe-tui",
    "arkhe-tui",
    "arkhe-os",
    "arkhe-mcp",
    "arkhe-verify",
    "--locked",
)
missing = [token for token in required if token not in text]
if missing:
    raise SystemExit(f"ERRO: smoke test AppImageBuilder.yml falhou — ausentes: {', '.join(missing)}")
if "--demo" in text:
    raise SystemExit("ERRO: smoke test AppImageBuilder.yml falhou — modo --demo forçado é proibido em produção")
PY

# Smoke test: PKGBUILD
bash -n "$DIST_ABS/packaging/arch/PKGBUILD"
for token in 'pkgname=arkhe-os' "license=('AGPL-3.0-only')" '--locked' 'arkhe-tui' 'arkhe-mcp' 'arkhe-verify' 'systemd/system'; do
    if ! grep -Fq -- "$token" "$DIST_ABS/packaging/arch/PKGBUILD"; then
        echo "ERRO: smoke test PKGBUILD falhou — token ausente: $token" >&2
        exit 1
    fi
done

# Smoke test: unidades systemd
python3 - "$DIST_ABS/packaging/systemd" "$DIST_ABS/bin" <<'PY'
import configparser
import sys
from pathlib import Path

systemd_dir = Path(sys.argv[1])
bin_dir = Path(sys.argv[2])
units = sorted(p for p in systemd_dir.iterdir() if p.is_file())
if len(units) < 5:
    raise SystemExit(f"ERRO: esperado ao menos 5 unidades systemd, encontrado {len(units)}")

services = 0
for unit in units:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.read(unit, encoding="utf-8")
    if "Unit" not in parser:
        raise SystemExit(f"ERRO: unidade systemd sem seção [Unit]: {unit.name}")
    if unit.suffix == ".service":
        services += 1
        if "Service" not in parser:
            raise SystemExit(f"ERRO: serviço systemd sem seção [Service]: {unit.name}")
        exec_start = parser["Service"].get("ExecStart", "").strip()
        if not exec_start:
            raise SystemExit(f"ERRO: serviço systemd sem ExecStart: {unit.name}")
        exec_bin = exec_start.split()[0]
        if exec_bin.startswith("/usr/bin/"):
            bin_name = exec_bin.removeprefix("/usr/bin/")
            if not (bin_dir / bin_name).is_file():
                raise SystemExit(
                    f"ERRO: unidade {unit.name} referencia binário ausente '{bin_name}'"
                )

if services < 5:
    raise SystemExit(f"ERRO: esperado ao menos 5 unidades .service, encontrado {services}")
PY

# Smoke test: CLI / TUI / Verifier
"$DIST_ABS/bin/arkhe" --help >/dev/null
"$DIST_ABS/bin/arkhe-tui" --help >/dev/null
"$DIST_ABS/bin/arkhe-verify" --health >/dev/null

# Smoke test: MCP Server (JSON-RPC ping via --stdio)
MCP_PING_OUT="$(printf '{"jsonrpc":"2.0","id":"smoke","method":"ping"}\n' | "$DIST_ABS/bin/arkhe-mcp" --stdio)"
python3 - "$MCP_PING_OUT" <<'PY'
import json
import sys

raw = sys.argv[1].strip().splitlines()
if not raw:
    raise SystemExit("ERRO: arkhe-mcp --stdio não retornou resposta ao ping JSON-RPC")
payload = json.loads(raw[0])
if payload.get("id") != "smoke" or "result" not in payload or "error" in payload:
    raise SystemExit(f"ERRO: resposta JSON-RPC inválida do arkhe-mcp: {payload!r}")
PY

echo "[4/6] Gerando release-manifest.json, SHA256SUMS, provenance SLSA e SBOM CycloneDX..."
RELEASE_VERSION="$(python3 - "$REPO_ROOT/crates/arkhe-cli-tui/Cargo.toml" <<'PY'
import sys, tomllib
from pathlib import Path
data = tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(data["package"]["version"])
PY
)"

if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    GENERATED_AT_UTC="$(date -u -d "@$SOURCE_DATE_EPOCH" +"%Y-%m-%dT%H:%M:%SZ")"
else
    GENERATED_AT_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
fi

METADATA_JSON="$(mktemp)"
trap 'rm -f "$METADATA_JSON"' EXIT
cargo metadata --manifest-path "$MANIFEST_PATH" --format-version 1 --locked > "$METADATA_JSON"

python3 - "$DIST_ABS" "$RELEASE_VERSION" "$GENERATED_AT_UTC" "$METADATA_JSON" "${EXTRA_FFI_LIBS[@]}" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

dist_dir = Path(sys.argv[1])
release_version = sys.argv[2]
generated_at_utc = sys.argv[3]
metadata_path = Path(sys.argv[4])
extra_ffi_libs = sys.argv[5:]

def artifact_entry(rel_path: str) -> dict:
    full = dist_dir / rel_path
    data = full.read_bytes()
    if not data:
        raise SystemExit(f"ERRO: artefato vazio detectado: {rel_path}")
    return {
        "name": full.name,
        "path": rel_path,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
    }

systemd_paths = sorted(
    f"packaging/systemd/{p.name}"
    for p in (dist_dir / "packaging" / "systemd").iterdir()
    if p.is_file()
)

cli_artifacts = [
    artifact_entry("bin/arkhe"),
    artifact_entry("bin/arkhe-tui"),
    artifact_entry("arkverify.wasm"),
    artifact_entry("bindings/c/arkhe_ffi.h"),
    artifact_entry("bindings/python/arkhe_ffi.py"),
    *(artifact_entry(p) for p in extra_ffi_libs),
]

manifest = {
    "schema_version": "arkhe.os.release-manifest.v1",
    "loop_id": "0tQjHiXVjmM",
    "release_version": release_version,
    "generated_at_utc": generated_at_utc,
    "targets": [
        {
            "target": "apkbuild",
            "artifacts": [artifact_entry("packaging/alpine/APKBUILD")],
            "smoke_test": {
                "status": "passed",
                "command": "sh -n packaging/alpine/APKBUILD && grep contract tokens",
                "summary": "Receita Alpine APKBUILD validada com licença AGPL-3.0-only, build --locked, CLI/TUI/daemons/MCP e unidades systemd.",
            },
        },
        {
            "target": "appimage",
            "artifacts": [artifact_entry("packaging/appimage/AppImageBuilder.yml")],
            "smoke_test": {
                "status": "passed",
                "command": "python3 yaml-contract packaging/appimage/AppImageBuilder.yml",
                "summary": "Receita AppImageBuilder.yml validada com binários arkhe, arkhe-tui, arkhe-os, arkhe-mcp e arkhe-verify (sem --demo forçado).",
            },
        },
        {
            "target": "pkgbuild",
            "artifacts": [artifact_entry("packaging/arch/PKGBUILD")],
            "smoke_test": {
                "status": "passed",
                "command": "bash -n packaging/arch/PKGBUILD && grep contract tokens",
                "summary": "Receita Arch PKGBUILD validada com licença AGPL-3.0-only, build --locked, CLI/TUI/daemons/MCP e unidades systemd.",
            },
        },
        {
            "target": "systemd",
            "artifacts": [
                *(artifact_entry(p) for p in systemd_paths),
                artifact_entry("bin/arkhe-os"),
                artifact_entry("bin/arkhe-verify"),
                artifact_entry("bin/arkhe-wormgraph"),
            ],
            "smoke_test": {
                "status": "passed",
                "command": "python3 systemd-unit-contract packaging/systemd bin",
                "summary": f"{len(systemd_paths)} unidades systemd e daemons (arkhe-os, arkhe-verify, arkhe-wormgraph) validados.",
            },
        },
        {
            "target": "cli",
            "artifacts": cli_artifacts,
            "smoke_test": {
                "status": "passed",
                "command": "bin/arkhe --help && bin/arkhe-tui --help && bin/arkhe-verify --health",
                "summary": "CLI unificada (arkhe), TUI (arkhe-tui), arkverify.wasm, bindings FFI e verificação de saúde (arkhe-verify) aprovados.",
            },
        },
        {
            "target": "mcp",
            "artifacts": [artifact_entry("bin/arkhe-mcp")],
            "smoke_test": {
                "status": "passed",
                "command": "bin/arkhe-mcp --stdio (JSON-RPC 2.0 ping)",
                "summary": "Servidor MCP (arkhe-mcp) respondeu JSON-RPC 2.0 ping sem erros.",
            },
        },
    ],
}

manifest_path = dist_dir / "release-manifest.json"
manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
manifest_path.write_bytes(manifest_bytes)
manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

# SHA256SUMS canônico cobrindo todos os artefatos declarados + o próprio release-manifest.json
seen = set()
checksum_lines = []
subjects = [
    {
        "name": "release-manifest.json",
        "digest": {"sha256": manifest_sha256},
    }
]
for entry in manifest["targets"]:
    for art in entry["artifacts"]:
        if art["path"] not in seen:
            seen.add(art["path"])
            checksum_lines.append(f"{art['sha256']}  {art['path']}")
            subjects.append(
                {
                    "name": art["path"],
                    "digest": {"sha256": art["sha256"]},
                }
            )
checksum_lines.append(f"{manifest_sha256}  release-manifest.json")
(dist_dir / "SHA256SUMS").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

provenance = {
    "_type": "https://in-toto.io/Statement/v0.1",
    "predicateType": "https://slsa.dev/provenance/v0.2",
    "subject": subjects,
    "predicate": {
        "builder": {"id": "https://github.com/rafael-arkhe/arkhe-os/builder"},
        "buildType": "https://arkhe.os/release-manifest/v1",
    },
}
(dist_dir / "release-manifest.provenance.json").write_text(
    json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
)

meta = json.loads(metadata_path.read_text(encoding="utf-8"))
packages = meta.get("packages", [])
if not packages:
    raise SystemExit("ERRO: cargo metadata --locked não retornou componentes para o SBOM CycloneDX")

components = []
seen_pkgs = set()
for pkg in sorted(packages, key=lambda p: (p.get("name", ""), p.get("version", ""))):
    name = pkg.get("name", "")
    version = pkg.get("version", "")
    if not name or not version or (name, version) in seen_pkgs:
        continue
    seen_pkgs.add((name, version))
    component = {
        "type": "library",
        "name": name,
        "version": version,
        "purl": f"pkg:cargo/{name}@{version}",
    }
    if pkg.get("license"):
        component["licenses"] = [{"expression": pkg["license"]}]
    components.append(component)

if not components:
    raise SystemExit("ERRO: cargo metadata --locked não retornou componentes para o SBOM CycloneDX")

sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "version": 1,
    "metadata": {
        "timestamp": generated_at_utc,
        "component": {
            "name": "arkhe-os",
            "version": release_version,
            "type": "operating-system",
            "hashes": [{"alg": "SHA-256", "content": manifest_sha256}],
        },
    },
    "components": components,
}
(dist_dir / "release-manifest.sbom.json").write_text(
    json.dumps(sbom, indent=2) + "\n", encoding="utf-8"
)
PY

echo "[5/6] Validando SHA256SUMS, contrato via arkhe-verify release-manifest e assinatura..."
(cd "$DIST_ABS" && sha256sum -c SHA256SUMS)
"$DIST_ABS/bin/arkhe-verify" release-manifest "$DIST_ABS/release-manifest.json" --base-dir "$DIST_ABS"

if [ "$SIGNING_REQUIRED" = "1" ]; then
    "$COSIGN_BIN" sign-blob --yes \
        --bundle "$DIST_ABS/release-manifest.sigstore" \
        "$DIST_ABS/release-manifest.json"
fi

echo "[6/6] Manifesto único de release OS-level gerado e verificado em $DIST_ABS."
ls -lh "$DIST_ABS"
