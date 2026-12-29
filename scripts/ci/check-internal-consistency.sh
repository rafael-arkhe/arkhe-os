#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="${ARKHE_CONSISTENCY_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"

echo "Verificando consistência interna do repositório..."

# 1. Confirmar se todos os crates listados em Cargo.toml existem no disco
echo "1. Verificando crates declarados no Cargo.toml..."
for crate in $(grep -o 'crates/[^"]*' "$REPO_ROOT/Cargo.toml"); do
    if [ ! -d "$REPO_ROOT/$crate" ]; then
        echo "Erro: Crate '$crate' listado no Cargo.toml mas não existe no disco!"
        exit 1
    fi
done

# 2. Confirmar se todas as pastas em crates/ estão registradas no Cargo.toml
echo "2. Verificando se existem crates órfãos em crates/..."
for crate_dir in "$REPO_ROOT"/crates/*; do
    if [ -d "$crate_dir" ]; then
        rel_crate="${crate_dir#"$REPO_ROOT/"}"
        if ! grep -q "\"$rel_crate\"" "$REPO_ROOT/Cargo.toml"; then
            echo "Erro: Crate '$rel_crate' existe no disco mas não está listado no Cargo.toml!"
            exit 1
        fi
    fi
done

# 3. Confirmar que a versão Rust de rust-toolchain.toml aparece no README.md
echo "3. Verificando alinhamento da versão Rust entre rust-toolchain.toml e README.md..."
RUST_CHANNEL="$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$REPO_ROOT/rust-toolchain.toml" | head -n 1)"
if [ -z "$RUST_CHANNEL" ]; then
    echo "Erro: Não foi possível extrair 'channel' de rust-toolchain.toml!"
    exit 1
fi
if ! grep -Fq "$RUST_CHANNEL" "$REPO_ROOT/README.md"; then
    echo "Erro: Versão Rust '$RUST_CHANNEL' (de rust-toolchain.toml) não encontrada em README.md!"
    exit 1
fi

# 4. Confirmar que todos os links relativos em README.md apontam para arquivos existentes
echo "4. Verificando links relativos em README.md..."
broken_links=0
while IFS= read -r raw_link; do
    [ -z "$raw_link" ] && continue
    case "$raw_link" in
        http://*|https://*|mailto:*|\#*)
            continue
            ;;
    esac
    target="${raw_link%%#*}"
    target="${target%%\?*}"
    [ -z "$target" ] && continue
    if [ ! -e "$REPO_ROOT/$target" ]; then
        echo "Erro: Link relativo quebrado em README.md -> '$raw_link' (caminho '$target' não existe)!"
        broken_links=1
    fi
done < <(
    awk '
        /^[[:space:]]*(`{3,}|~{3,})/ { in_fence = !in_fence; next }
        !in_fence {
            gsub(/`[^`]*`/, "")
            print
        }
    ' "$REPO_ROOT/README.md" \
    | grep -oE '\]\([^)[:space:]]+' \
    | sed 's/^\](\(.*\)$/\1/' || true
)

if [ "$broken_links" -ne 0 ]; then
    exit 1
fi

# 5. Bloquear URL legada de repositório em README.md e docs/**/*.md
echo "5. Verificando ausência de URLs legadas (github.com/arkhe-os/arkhe.git) em README.md e docs/..."
LEGACY_REPO_URL="github.com/arkhe-os/arkhe.git"
legacy_url_found=0

check_legacy_url_file() {
    local target_file="$1"
    local rel_path="${target_file#"$REPO_ROOT/"}"
    local matches=""
    if matches="$(grep -Fn "$LEGACY_REPO_URL" "$target_file")"; then
        echo "Erro: URL legada '$LEGACY_REPO_URL' encontrada em '$rel_path' (use 'github.com/rafael-arkhe/arkhe-os.git'):"
        echo "$matches"
        legacy_url_found=1
    fi
}

if [ -f "$REPO_ROOT/README.md" ]; then
    check_legacy_url_file "$REPO_ROOT/README.md"
fi

if [ -d "$REPO_ROOT/docs" ]; then
    while IFS= read -r -d '' doc_file; do
        check_legacy_url_file "$doc_file"
    done < <(find "$REPO_ROOT/docs" -type f -name '*.md' -print0)
fi

if [ "$legacy_url_found" -ne 0 ]; then
    exit 1
fi

# 6. Confirmar varredura Trivy fail-closed pinada em SHA-40 em security.yml e no fluxo unificado pré-push de container
echo "6. Verificando Trivy fail-closed (SHA-40 + exit-code: '1') em security.yml e fluxo unificado de container em packaging.yml/release.yml..."
trivy_missing=0

check_trivy_workflow() {
    local rel_wf="$1"
    local wf_file="$REPO_ROOT/$rel_wf"
    if [ ! -f "$wf_file" ]; then
        echo "Erro: Workflow obrigatório '$rel_wf' não encontrado!"
        trivy_missing=1
        return
    fi
    if ! grep -Eq '^[[:space:]]*(-[[:space:]]*)?uses:[[:space:]]*aquasecurity/trivy-action@[0-9a-f]{40}([[:space:]]|$|#)' "$wf_file"; then
        echo "Erro: '$rel_wf' deve declarar 'aquasecurity/trivy-action@<SHA40>' pinado em 40 caracteres hexadecimais!"
        trivy_missing=1
    fi
    if ! grep -Eq "^[[:space:]]*exit-code:[[:space:]]*'1'([[:space:]]*#.*)?$" "$wf_file"; then
        echo "Erro: '$rel_wf' deve declarar \"exit-code: '1'\" (fail-closed) na varredura Trivy!"
        trivy_missing=1
    fi
}

check_reusable_container_publish() {
    local rel_wf=".github/workflows/reusable-container-publish.yml"
    local wf_file="$REPO_ROOT/$rel_wf"
    check_trivy_workflow "$rel_wf"
    [ -f "$wf_file" ] || return

    if ! grep -Eq "^[[:space:]]*severity:[[:space:]]*['\"]?HIGH,CRITICAL['\"]?([[:space:]]*#.*)?$" "$wf_file"; then
        echo "Erro: '$rel_wf' deve declarar 'severity: HIGH,CRITICAL' na varredura Trivy!"
        trivy_missing=1
    fi

    local load_line trivy_line smoke_line push_line
    load_line="$(grep -nE '^[[:space:]]*load:[[:space:]]*true([[:space:]]*#.*)?$' "$wf_file" | head -n 1 | cut -d: -f1 || true)"
    trivy_line="$(grep -nE '^[[:space:]]*(-[[:space:]]*)?uses:[[:space:]]*aquasecurity/trivy-action@[0-9a-f]{40}([[:space:]]|$|#)' "$wf_file" | head -n 1 | cut -d: -f1 || true)"
    smoke_line="$(grep -nE 'docker[[:space:]]+inspect.*State\.Health\.Status' "$wf_file" | head -n 1 | cut -d: -f1 || true)"
    push_line="$(grep -nE '^[[:space:]]*push:[[:space:]]*true([[:space:]]*#.*)?$' "$wf_file" | head -n 1 | cut -d: -f1 || true)"

    if [ -z "$load_line" ] || [ -z "$push_line" ]; then
        echo "Erro: '$rel_wf' deve executar build local ('load: true') antes do push ('push: true')!"
        trivy_missing=1
    elif [ -n "$trivy_line" ] && { [ "$load_line" -ge "$trivy_line" ] || [ "$trivy_line" -ge "$push_line" ]; }; then
        echo "Erro: '$rel_wf' deve executar varredura Trivy pré-push (ordem obrigatória: load: true -> trivy-action -> push: true)!"
        trivy_missing=1
    fi

    if [ -z "$smoke_line" ] || ! grep -Eq 'healthy' "$wf_file"; then
        echo "Erro: FAIL_CLOSED: '$rel_wf' deve executar smoke test de HEALTHCHECK via 'docker inspect' validando '.State.Health.Status == healthy'!"
        trivy_missing=1
    elif [ -n "$load_line" ] && [ -n "$push_line" ] && { [ "$load_line" -ge "$smoke_line" ] || [ "$smoke_line" -ge "$push_line" ]; }; then
        echo "Erro: FAIL_CLOSED: '$rel_wf' deve executar smoke test de HEALTHCHECK pré-push (ordem obrigatória: load: true -> docker inspect .State.Health.Status -> push: true)!"
        trivy_missing=1
    fi
}

check_container_publish_caller() {
    local rel_wf="$1"
    local wf_file="$REPO_ROOT/$rel_wf"
    if [ ! -f "$wf_file" ]; then
        echo "Erro: Workflow obrigatório '$rel_wf' não encontrado!"
        trivy_missing=1
        return
    fi
    if ! grep -Eq "^[[:space:]]*uses:[[:space:]]*['\"]?\./\.github/workflows/reusable-container-publish\.yml['\"]?([[:space:]]*#.*)?$" "$wf_file"; then
        echo "Erro: '$rel_wf' deve delegar a publicação de container para './.github/workflows/reusable-container-publish.yml'!"
        trivy_missing=1
    fi
    if grep -Eq '^[[:space:]]*push:[[:space:]]*true([[:space:]]*#.*)?$' "$wf_file"; then
        echo "Erro: '$rel_wf' não deve executar 'push: true' diretamente; delegue para './.github/workflows/reusable-container-publish.yml'!"
        trivy_missing=1
    fi
}

check_trivy_workflow ".github/workflows/security.yml"
check_reusable_container_publish
check_container_publish_caller ".github/workflows/packaging.yml"
check_container_publish_caller ".github/workflows/release.yml"

if [ "$trivy_missing" -ne 0 ]; then
    exit 1
fi

# 7. Confirmar pinagem SHA-40 do workflow reutilizável reusable-trivy-scan.yml em security.yml e packaging.yml
echo "7. Verificando pinagem SHA-40 de reusable-trivy-scan.yml em .github/workflows/..."
TRIVY_WORKFLOW_RE='rafael-arkhe/arkhe/\.github/workflows/reusable-trivy-scan\.yml@'
trivy_pin_error=0
for wf_rel in ".github/workflows/security.yml" ".github/workflows/packaging.yml"; do
    wf_file="$REPO_ROOT/$wf_rel"
    if [ ! -f "$wf_file" ]; then
        echo "Erro: Workflow obrigatório '$wf_rel' ausente para validação de reusable-trivy-scan.yml!"
        trivy_pin_error=1
        continue
    fi
    matched_lines=0
    while IFS= read -r trivy_line; do
        [ -z "$trivy_line" ] && continue
        matched_lines=$((matched_lines + 1))
        if ! grep -Eq "uses:[[:space:]]*['\"]?${TRIVY_WORKFLOW_RE}[0-9a-f]{40}(['\"]|[[:space:]]|#|$)" <<<"$trivy_line"; then
            echo "Erro: '$wf_rel' contém referência não fixada em SHA-40 para reusable-trivy-scan.yml: $trivy_line"
            trivy_pin_error=1
        fi
    done < <(grep -E "uses:[[:space:]]*['\"]?${TRIVY_WORKFLOW_RE}" "$wf_file" || true)
    if [ "$matched_lines" -eq 0 ]; then
        echo "Erro: '$wf_rel' deve invocar 'rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@<sha-40>'!"
        trivy_pin_error=1
    fi
done
if [ "$trivy_pin_error" -ne 0 ]; then
    exit 1
fi

# 8. Confirmar que todos os Dockerfile* declaram USER não-root no estágio final
echo "8. Verificando que todos os Dockerfile* declaram USER não-root no estágio final..."
dockerfile_root_violation=0
while IFS= read -r -d '' dockerfile_path; do
    rel_dockerfile="${dockerfile_path#"$REPO_ROOT/"}"
    final_user="$(
        awk '
            /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
            {
                line = $0
                sub(/^[[:space:]]+/, "", line)
                upper = toupper(line)
                if (upper ~ /^FROM[[:space:]]+/) {
                    final_user = ""
                    next
                }
                if (upper ~ /^USER[[:space:]]+/) {
                    sub(/^[^[:space:]]+[[:space:]]+/, "", line)
                    sub(/[[:space:]]*#.*$/, "", line)
                    sub(/[[:space:]]+$/, "", line)
                    final_user = line
                }
            }
            END { print final_user }
        ' "$dockerfile_path"
    )"
    user_part="${final_user%%:*}"
    user_part_lower="$(printf '%s' "$user_part" | tr '[:upper:]' '[:lower:]')"
    if [ -z "$user_part_lower" ] || [ "$user_part_lower" = "root" ] || [ "$user_part_lower" = "0" ]; then
        echo "Erro: FAIL_CLOSED: Dockerfile '$rel_dockerfile' não declara USER não-root no estágio final (encontrado: '${final_user:-<ausente>}')."
        dockerfile_root_violation=1
    fi
done < <(
    find "$REPO_ROOT" \
        \( -path "$REPO_ROOT/.git" -o -path "$REPO_ROOT/target" \) -prune -o \
        -type f \( -name 'Dockerfile' -o -name 'Dockerfile.*' -o -name '*.Dockerfile' \) -print0
)

if [ "$dockerfile_root_violation" -ne 0 ]; then
    exit 1
fi

# 9. Verificar endurecimento dos Dockerfiles de produção (distroless nonroot, HEALTHCHECK --probe-readyz, sem bash/curl)
echo "9. Verificando endurecimento distroless não-root e HEALTHCHECK (--probe-readyz) em Dockerfile, Dockerfile.mcp e Dockerfile.all..."
dockerfile_errors=0

check_prod_dockerfile() {
    local df_name="$1"
    local required="${2:-false}"
    local df_path="$REPO_ROOT/$df_name"
    if [ ! -f "$df_path" ]; then
        if [ "$required" = "true" ]; then
            echo "Erro: FAIL_CLOSED: '$df_name' obrigatório não encontrado!"
            dockerfile_errors=1
        fi
        return 0
    fi

    local final_stage
    final_stage="$(
        awk '
            {
                sub(/\r$/, "")
                line = $0
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
                if (buf == "" && (line == "" || line ~ /^#/)) next
                if (line ~ /\\$/) {
                    sub(/\\$/, "", line)
                    buf = buf line " "
                    next
                }
                full = buf line
                buf = ""
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", full)
                if (toupper(full) ~ /^FROM[[:space:]]+/) {
                    stage = full
                } else if (stage != "") {
                    stage = stage "\n" full
                }
            }
            END {
                if (buf != "") {
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", buf)
                    if (stage != "") stage = stage "\n" buf
                }
                print stage
            }
        ' "$df_path"
    )"

    if [ -z "$final_stage" ]; then
        echo "Erro: FAIL_CLOSED: '$df_name' não possui estágio FROM válido!"
        dockerfile_errors=1
        return 0
    fi

    local final_from
    final_from="$(printf '%s\n' "$final_stage" | head -n 1)"
    if ! printf '%s\n' "$final_from" | grep -Eiq '^FROM[[:space:]]+gcr\.io/distroless/cc-debian12:nonroot([[:space:]]|$)'; then
        echo "Erro: FAIL_CLOSED: '$df_name' deve usar 'gcr.io/distroless/cc-debian12:nonroot' no estágio final (encontrado: '$final_from')!"
        dockerfile_errors=1
    fi

    local final_user
    final_user="$(printf '%s\n' "$final_stage" | sed -nE 's/^[Uu][Ss][Ee][Rr][[:space:]]+([^[:space:]#]+).*/\1/p' | tail -n 1)"
    local primary_user="${final_user%%:*}"
    primary_user="$(printf '%s' "$primary_user" | tr '[:upper:]' '[:lower:]')"
    if [ -z "$primary_user" ] || [ "$primary_user" = "root" ] || [ "$primary_user" = "0" ]; then
        echo "Erro: FAIL_CLOSED: '$df_name' deve declarar USER não-root no estágio final (encontrado: '${final_user:-<ausente>}')!"
        dockerfile_errors=1
    fi

    if printf '%s\n' "$final_stage" | grep -Eiq '(^|[[:space:];&|])(apt-get|bash|curl)([[:space:];&|]|$)'; then
        echo "Erro: FAIL_CLOSED: '$df_name' não deve instalar ou invocar apt-get/bash/curl no estágio final!"
        dockerfile_errors=1
    fi

    local final_healthcheck
    final_healthcheck="$(printf '%s\n' "$final_stage" | grep -Ei '^HEALTHCHECK[[:space:]]+' | tail -n 1 || true)"
    if [ -z "$final_healthcheck" ] || printf '%s\n' "$final_healthcheck" | grep -Eiq '^HEALTHCHECK[[:space:]]+NONE([[:space:]]|$)'; then
        echo "Erro: FAIL_CLOSED: '$df_name' deve declarar HEALTHCHECK ativo com '--probe-readyz' no estágio final (encontrado: '${final_healthcheck:-<ausente>}')!"
        dockerfile_errors=1
    elif ! printf '%s\n' "$final_healthcheck" | grep -Eiq '^HEALTHCHECK([[:space:]]+--[a-z-]+=[0-9a-zA-Z]+)*[[:space:]]+CMD[[:space:]]*\[[^]]*\]' \
        || ! printf '%s\n' "$final_healthcheck" | grep -Eq '\[[^]]*"--probe-readyz"[^]]*\]'; then
        echo "Erro: FAIL_CLOSED: '$df_name' deve declarar HEALTHCHECK em forma exec JSON (CMD [...]) invocando '--probe-readyz' (encontrado: '$final_healthcheck')!"
        dockerfile_errors=1
    else
        case "$df_name" in
            Dockerfile)
                if ! printf '%s\n' "$final_healthcheck" | grep -Fq '"/usr/bin/arkhe-os"'; then
                    echo "Erro: FAIL_CLOSED: '$df_name' deve usar '/usr/bin/arkhe-os' no HEALTHCHECK (encontrado: '$final_healthcheck')!"
                    dockerfile_errors=1
                fi
                ;;
            Dockerfile.mcp)
                if ! printf '%s\n' "$final_healthcheck" | grep -Fq '"/usr/bin/arkhe-mcp"'; then
                    echo "Erro: FAIL_CLOSED: '$df_name' deve usar '/usr/bin/arkhe-mcp' no HEALTHCHECK (encontrado: '$final_healthcheck')!"
                    dockerfile_errors=1
                fi
                ;;
        esac
    fi
}

check_prod_dockerfile "Dockerfile" "true"
check_prod_dockerfile "Dockerfile.mcp" "true"
check_prod_dockerfile "Dockerfile.all" "false"

if [ "$dockerfile_errors" -ne 0 ]; then
    exit 1
fi

echo "Consistência interna OK."
