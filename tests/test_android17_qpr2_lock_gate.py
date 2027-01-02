"""Suíte consumidora fail-closed para o contrato Android 17 QPR2 (PR 1 — AND-B04/AND-B05).

Valida o schema normativo `docs/contracts/android17-qpr2-lock-and-device-gate-v0.1.json`
e o avaliador fail-closed de instâncias de metadados de `android17-qpr2-locked.xml`:
- falha imediatamente se o arquivo de contrato for removido, truncado, inválido ou contiver
  chaves JSON duplicadas;
- exige trava explícita `DEVICE_TARGET_NOT_SELECTED`, integridade SHA-256 (64 hex minúsculos,
  proibindo digests zerados) e fixação de revisões Git por commit SHA de 40 caracteres sem
  referências flutuantes (`AND-B04`/`AND-B05`);
- verifica o diferimento explícito do pacote de 16 domínios (`AND-B15`/`AND-B16`) para o PR 2;
- bloqueia qualquer SoC, fabricante OEM ou codinome de dispositivo hardcoded tanto no schema
  quanto em payloads submetidos ao portão.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/android17-qpr2-lock-and-device-gate-v0.1.json")

EXPECTED_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_VERSION = "aos.android17.qpr2.lock-device-gate.v0.1"
EXPECTED_CONTRACT_ID = "ARKHE-OS-ANDROID17-QPR2-LOCK-AND-DEVICE-GATE-v0.1"
EXPECTED_MANIFEST_FILENAME = "android17-qpr2-locked.xml"
EXPECTED_DEVICE_STATE = "DEVICE_TARGET_NOT_SELECTED"
EXPECTED_PR2_DEFERRED_SCOPE_STATUS = "PR2_ENVELOPE_PUBLISHED_SPECIFIED_DRAFT"
EXPECTED_DEFERRED_BLOCKER_STATUS = "OPEN_BLOCKER"

REQUIRED_CRITERIA_IDS: tuple[str, ...] = tuple(f"AND-DEV-CRIT-{i:02d}" for i in range(1, 9))
REQUIRED_IN_SCOPE_BLOCKERS: tuple[str, ...] = ("AND-B04", "AND-B05")
REQUIRED_DEFERRED_BLOCKERS: tuple[str, ...] = ("AND-B15", "AND-B16")

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
AOSP_RELEASE_LINE_RE = re.compile(r"^android-17\.0\.0_r[0-9]+$")
UTC_ISO8601_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")

# Padrões bloqueados de SoCs, fabricantes OEM e codinomes de dispositivos hardcoded.
# Mantidos exclusivamente no teste consumidor para impedir acoplamento de hardware no contrato.
FORBIDDEN_HARDCODED_HARDWARE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "qualcomm/snapdragon",
        re.compile(r"\b(qualcomm|snapdragon|qcom|sm8\d{3}|sdm\d{3}|qcm\d{4})\b", re.IGNORECASE),
    ),
    (
        "mediatek/dimensity",
        re.compile(r"\b(mediatek|dimensity|helio|mt6\d{3}|mt8\d{3})\b", re.IGNORECASE),
    ),
    ("exynos/samsung", re.compile(r"\b(exynos|samsung|galaxy)\b", re.IGNORECASE)),
    (
        "google/tensor/pixel",
        re.compile(
            r"\b(tensor|gs101|gs201|zuma|pixel|shiba|husky|tokay|caiman|komodo|akita|panther|cheetah|oriole|raven|bluejay|lynx)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "hisilicon/kirin/unisoc",
        re.compile(r"\b(hisilicon|kirin|unisoc|spreadtrum)\b", re.IGNORECASE),
    ),
    (
        "oem_devices",
        re.compile(
            r"\b(xiaomi|redmi|poco|oneplus|oppo|vivo|realme|motorola|fairphone|nothing\s+phone|sony\s+xperia|asus\s+rog)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sbc_socs",
        re.compile(
            r"\b(raspberry\s*pi|bcm2711|bcm2712|rk3588|rockchip|allwinner|amlogic)\b", re.IGNORECASE
        ),
    ),
)


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Parser JSON estrito que falha fechado em caso de chaves duplicadas no mesmo objeto."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_strict_json(path: Path) -> dict[str, Any]:
    """Lê e valida um arquivo JSON sem aceitar chaves duplicadas ou raiz não-objeto."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"FAIL_CLOSED: erro ao ler arquivo JSON {path.as_posix()}: {exc}") from exc

    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(
            f"FAIL_CLOSED: raiz do contrato deve ser um objeto JSON em {path.as_posix()}"
        )
    return parsed


def _scan_hardcoded_hardware(text: str) -> list[str]:
    """Retorna lista de violações de SoCs, OEMs ou dispositivos hardcoded encontrados em texto."""
    hits: list[str] = []
    for label, pattern in FORBIDDEN_HARDCODED_HARDWARE_PATTERNS:
        matches = sorted({m.group(0) for m in pattern.finditer(text)})
        if matches:
            hits.append(f"{label}: {matches}")
    return hits


def validate_android17_qpr2_lock_and_device_gate_contract(repo_root: Path) -> dict[str, Any]:
    """Valida o contrato `android17-qpr2-lock-and-device-gate-v0.1.json` em modo fail-closed.

    Lança ValueError detalhado em qualquer remoção do schema, chave duplicada, violação de
    `DEVICE_TARGET_NOT_SELECTED`, ausência de critérios agnósticos ou presença de SoCs/dispositivos
    hardcoded.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: contrato/schema normativo ausente: {CONTRACT_REL_PATH.as_posix()}"
        )

    raw_text = contract_path.read_text(encoding="utf-8")
    schema = _load_strict_json(contract_path)
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT_2020_12:
        errors.append(
            f"$schema deve ser {EXPECTED_DRAFT_2020_12!r}, obtido {schema.get('$schema')!r}"
        )
    if (
        not isinstance(schema.get("$id"), str)
        or "android17-qpr2-lock-and-device-gate-v0.1.json" not in schema["$id"]
    ):
        errors.append("$id inválido ou ausente para android17-qpr2-lock-and-device-gate-v0.1.json")
    if schema.get("type") != "object":
        errors.append("type raiz do schema deve ser 'object'")
    if schema.get("additionalProperties") is not False:
        errors.append("additionalProperties raiz deve ser false (fail-closed)")

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        errors.append("seção obrigatória x-arkhe-contract ausente ou inválida")
    else:
        if meta.get("contract_id") != EXPECTED_CONTRACT_ID:
            errors.append(f"x-arkhe-contract.contract_id divergente: {meta.get('contract_id')!r}")
        if meta.get("schema_version") != EXPECTED_SCHEMA_VERSION:
            errors.append(
                f"x-arkhe-contract.schema_version divergente: {meta.get('schema_version')!r}"
            )
        if meta.get("stage") != "PR1_LOCK_AND_DEVICE_GATE_ONLY":
            errors.append(
                f"x-arkhe-contract.stage deve fixar PR1_LOCK_AND_DEVICE_GATE_ONLY, obtido {meta.get('stage')!r}"
            )
        if tuple(meta.get("in_scope_blockers", ())) != REQUIRED_IN_SCOPE_BLOCKERS:
            errors.append(f"in_scope_blockers deve ser {REQUIRED_IN_SCOPE_BLOCKERS!r}")
        if tuple(meta.get("deferred_blockers", ())) != REQUIRED_DEFERRED_BLOCKERS:
            errors.append(f"deferred_blockers deve ser {REQUIRED_DEFERRED_BLOCKERS!r}")

    epistemic = schema.get("x-epistemic-locks")
    if not isinstance(epistemic, dict):
        errors.append("seção obrigatória x-epistemic-locks ausente ou inválida")
    else:
        if epistemic.get("device_target_state") != EXPECTED_DEVICE_STATE:
            errors.append(
                f"violação de {EXPECTED_DEVICE_STATE} em x-epistemic-locks.device_target_state: "
                f"{epistemic.get('device_target_state')!r}"
            )
        if epistemic.get("hardware_agnostic_enforced") is not True:
            errors.append("x-epistemic-locks.hardware_agnostic_enforced deve ser true")
        if epistemic.get("forbid_hardcoded_soc_or_device") is not True:
            errors.append("x-epistemic-locks.forbid_hardcoded_soc_or_device deve ser true")
        for lock_key, expected_val in (
            ("freeze", "NOT_AUTHORIZED"),
            ("build", "NOT_AUTHORIZED"),
            ("implementation", "NOT_AUTHORIZED"),
            ("homologation", "NOT_ESTABLISHED"),
        ):
            if epistemic.get(lock_key) != expected_val:
                errors.append(f"trava epistêmica {lock_key} deve ser {expected_val!r}")

    blockers = schema.get("x-blockers")
    if not isinstance(blockers, list):
        errors.append("seção obrigatória x-blockers ausente ou inválida")
    else:
        blocker_ids = tuple(item.get("id") for item in blockers if isinstance(item, dict))
        if blocker_ids != REQUIRED_IN_SCOPE_BLOCKERS:
            errors.append(
                f"x-blockers deve conter exatamente {REQUIRED_IN_SCOPE_BLOCKERS!r} no PR 1, obtido {blocker_ids!r}"
            )

    deferred = schema.get("x-deferred-scope")
    if not isinstance(deferred, dict):
        errors.append("seção obrigatória x-deferred-scope ausente ou inválida")
    else:
        if deferred.get("status") != EXPECTED_PR2_DEFERRED_SCOPE_STATUS:
            errors.append(
                f"x-deferred-scope.status deve ser {EXPECTED_PR2_DEFERRED_SCOPE_STATUS!r}, "
                f"obtido {deferred.get('status')!r}"
            )
        if deferred.get("domain_package_count") != 16:
            errors.append("x-deferred-scope.domain_package_count deve ser 16")
        def_items = deferred.get("deferred_blockers", [])
        def_ids = tuple(item.get("id") for item in def_items if isinstance(item, dict))
        if def_ids != REQUIRED_DEFERRED_BLOCKERS:
            errors.append(
                f"x-deferred-scope.deferred_blockers deve conter {REQUIRED_DEFERRED_BLOCKERS!r}"
            )
        for item in def_items:
            if (
                not isinstance(item, dict)
                or item.get("status") != EXPECTED_DEFERRED_BLOCKER_STATUS
                or item.get("not_in_scope_pr1") is not True
            ):
                errors.append(f"item diferido inválido em x-deferred-scope: {item!r}")

    criteria = schema.get("x-device-selection-criteria")
    if not isinstance(criteria, list):
        errors.append("seção obrigatória x-device-selection-criteria ausente ou inválida")
    else:
        crit_ids = tuple(item.get("criterion_id") for item in criteria if isinstance(item, dict))
        if crit_ids != REQUIRED_CRITERIA_IDS:
            errors.append(
                f"critérios agnósticos devem cobrir exatamente {REQUIRED_CRITERIA_IDS!r}, obtido {crit_ids!r}"
            )
        for item in criteria:
            if (
                not isinstance(item, dict)
                or item.get("mandatory") is not True
                or item.get("hardware_agnostic") is not True
            ):
                errors.append(f"critério de seleção inválido ou não-agnóstico: {item!r}")

    defs = schema.get("$defs")
    if not isinstance(defs, dict):
        errors.append("seção obrigatória $defs ausente ou inválida")
    else:
        sha_def = defs.get("Sha256Hex", {})
        if sha_def.get("pattern") != r"^[0-9a-f]{64}$":
            errors.append("$defs.Sha256Hex deve impor regex ^[0-9a-f]{64}$")

        git_def = defs.get("GitCommitSha40", {})
        if git_def.get("pattern") != r"^[0-9a-f]{40}$":
            errors.append("$defs.GitCommitSha40 deve impor regex ^[0-9a-f]{40}$")

        manifest_def = defs.get("ManifestLockMetadata", {})
        if manifest_def.get("additionalProperties") is not False:
            errors.append("$defs.ManifestLockMetadata.additionalProperties deve ser false")
        m_props = manifest_def.get("properties", {})
        if m_props.get("manifest_filename", {}).get("const") != EXPECTED_MANIFEST_FILENAME:
            errors.append(
                f"$defs.ManifestLockMetadata.manifest_filename deve fixar {EXPECTED_MANIFEST_FILENAME!r}"
            )
        if m_props.get("android_version", {}).get("const") != "17":
            errors.append("$defs.ManifestLockMetadata.android_version deve fixar '17'")
        if m_props.get("qpr_milestone", {}).get("const") != "QPR2":
            errors.append("$defs.ManifestLockMetadata.qpr_milestone deve fixar 'QPR2'")
        if m_props.get("forbid_floating_refs", {}).get("const") is not True:
            errors.append("$defs.ManifestLockMetadata.forbid_floating_refs deve fixar true")

        gate_def = defs.get("DeviceSelectionGate", {})
        if gate_def.get("additionalProperties") is not False:
            errors.append("$defs.DeviceSelectionGate.additionalProperties deve ser false")
        g_props = gate_def.get("properties", {})
        if g_props.get("selection_state", {}).get("const") != EXPECTED_DEVICE_STATE:
            errors.append(
                f"violação de {EXPECTED_DEVICE_STATE}: $defs.DeviceSelectionGate.properties.selection_state.const "
                f"deve ser {EXPECTED_DEVICE_STATE!r}"
            )
        if g_props.get("target_device_id", {}).get("type") != "null":
            errors.append(
                "$defs.DeviceSelectionGate.properties.target_device_id deve exigir type='null'"
            )
        if g_props.get("hardware_agnostic_enforced", {}).get("const") is not True:
            errors.append(
                "$defs.DeviceSelectionGate.properties.hardware_agnostic_enforced deve fixar true"
            )
        if g_props.get("forbid_hardcoded_soc_or_device", {}).get("const") is not True:
            errors.append(
                "$defs.DeviceSelectionGate.properties.forbid_hardcoded_soc_or_device deve fixar true"
            )

        deferred_ack_def = defs.get("DeferredScopeAck", {})
        if deferred_ack_def.get("additionalProperties") is not False:
            errors.append("$defs.DeferredScopeAck.additionalProperties deve ser false")
        d_props = deferred_ack_def.get("properties", {})
        if d_props.get("status", {}).get("const") != EXPECTED_PR2_DEFERRED_SCOPE_STATUS:
            errors.append(
                "$defs.DeferredScopeAck.properties.status.const deve ser "
                f"{EXPECTED_PR2_DEFERRED_SCOPE_STATUS!r}, obtido "
                f"{d_props.get('status', {}).get('const')!r}"
            )

    hardware_hits = _scan_hardcoded_hardware(raw_text)
    if hardware_hits:
        errors.append(f"SoC/OEM/dispositivo hardcoded detectado no contrato: {hardware_hits}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_CONTRACT_ID}:\n - {joined}")

    return schema


def validate_manifest_lock_and_device_gate_payload(
    payload: dict[str, Any],
    schema: dict[str, Any],
) -> None:
    """Valida um payload concreto contra o contrato Android 17 QPR2 em modo fail-closed."""
    if not isinstance(payload, dict):
        raise ValueError("FAIL_CLOSED: payload deve ser um objeto JSON")

    errors: list[str] = []

    required_top = set(schema.get("required", []))
    allowed_top = set(schema.get("properties", {}).keys())
    unknown_top = sorted(set(payload.keys()) - allowed_top)
    missing_top = sorted(required_top - set(payload.keys()))
    if unknown_top:
        errors.append(f"campos desconhecidos na raiz (additionalProperties=false): {unknown_top}")
    if missing_top:
        errors.append(f"campos obrigatórios ausentes na raiz: {missing_top}")

    if payload.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(f"schema_version inválido: {payload.get('schema_version')!r}")
    if payload.get("contract_id") != EXPECTED_CONTRACT_ID:
        errors.append(f"contract_id inválido: {payload.get('contract_id')!r}")

    manifest = payload.get("manifest_lock")
    if not isinstance(manifest, dict):
        errors.append("manifest_lock ausente ou inválido")
    else:
        manifest_def = schema["$defs"]["ManifestLockMetadata"]
        allowed_m = set(manifest_def["properties"].keys())
        required_m = set(manifest_def["required"])
        unknown_m = sorted(set(manifest.keys()) - allowed_m)
        missing_m = sorted(required_m - set(manifest.keys()))
        if unknown_m:
            errors.append(f"campos desconhecidos em manifest_lock: {unknown_m}")
        if missing_m:
            errors.append(f"campos obrigatórios ausentes em manifest_lock: {missing_m}")

        if manifest.get("manifest_filename") != EXPECTED_MANIFEST_FILENAME:
            errors.append(
                f"manifest_filename deve ser {EXPECTED_MANIFEST_FILENAME!r}, obtido {manifest.get('manifest_filename')!r}"
            )
        digest = manifest.get("manifest_sha256")
        if not isinstance(digest, str) or not SHA256_RE.match(digest) or digest == "0" * 64:
            errors.append(f"manifest_sha256 inválido ou digest nulo proibido: {digest!r}")
        if manifest.get("android_version") != "17":
            errors.append(f"android_version inválido: {manifest.get('android_version')!r}")
        if manifest.get("qpr_milestone") != "QPR2":
            errors.append(f"qpr_milestone inválido: {manifest.get('qpr_milestone')!r}")
        release_line = manifest.get("aosp_release_line")
        if not isinstance(release_line, str) or not AOSP_RELEASE_LINE_RE.match(release_line):
            errors.append(f"aosp_release_line inválido: {release_line!r}")
        if manifest.get("xml_canonicalization") != "C14N-1.1":
            errors.append(
                f"xml_canonicalization inválido: {manifest.get('xml_canonicalization')!r}"
            )
        if manifest.get("revision_pinning_mode") != "IMMUTABLE_40HEX_COMMIT_SHA_ONLY":
            errors.append(
                f"revision_pinning_mode inválido: {manifest.get('revision_pinning_mode')!r}"
            )
        if manifest.get("forbid_floating_refs") is not True:
            errors.append("forbid_floating_refs deve ser true")
        upstream_sha = manifest.get("upstream_manifest_commit_sha")
        if (
            not isinstance(upstream_sha, str)
            or not GIT_SHA40_RE.match(upstream_sha)
            or upstream_sha == "0" * 40
        ):
            errors.append(f"upstream_manifest_commit_sha inválido ou flutuante: {upstream_sha!r}")
        proj_count = manifest.get("project_count")
        if not isinstance(proj_count, int) or isinstance(proj_count, bool) or proj_count < 1:
            errors.append(f"project_count inválido: {proj_count!r}")
        gen_at = manifest.get("generated_at_utc")
        if not isinstance(gen_at, str) or not UTC_ISO8601_RE.match(gen_at):
            errors.append(f"generated_at_utc inválido: {gen_at!r}")
        if manifest.get("integrity_policy") != "FAIL_CLOSED_ON_SHA256_MISMATCH_OR_FLOATING_REF":
            errors.append(f"integrity_policy inválido: {manifest.get('integrity_policy')!r}")

        projects = manifest.get("pinned_projects_sample")
        if not isinstance(projects, list) or len(projects) < 1:
            errors.append("pinned_projects_sample deve conter ao menos 1 projeto fixado")
        else:
            for idx, entry in enumerate(projects):
                if not isinstance(entry, dict):
                    errors.append(f"pinned_projects_sample[{idx}] deve ser objeto")
                    continue
                extra_p = sorted(set(entry.keys()) - {"name", "path", "revision"})
                if extra_p:
                    errors.append(
                        f"campos desconhecidos em pinned_projects_sample[{idx}]: {extra_p}"
                    )
                rev = entry.get("revision")
                if not isinstance(rev, str) or not GIT_SHA40_RE.match(rev) or rev == "0" * 40:
                    errors.append(
                        f"revisão flutuante ou inválida em pinned_projects_sample[{idx}]: {rev!r}"
                    )

    gate = payload.get("device_selection_gate")
    if not isinstance(gate, dict):
        errors.append("device_selection_gate ausente ou inválido")
    else:
        gate_def = schema["$defs"]["DeviceSelectionGate"]
        allowed_g = set(gate_def["properties"].keys())
        required_g = set(gate_def["required"])
        unknown_g = sorted(set(gate.keys()) - allowed_g)
        missing_g = sorted(required_g - set(gate.keys()))
        if unknown_g:
            errors.append(f"campos desconhecidos em device_selection_gate: {unknown_g}")
        if missing_g:
            errors.append(f"campos obrigatórios ausentes em device_selection_gate: {missing_g}")

        if gate.get("selection_state") != EXPECTED_DEVICE_STATE:
            errors.append(
                f"violação de {EXPECTED_DEVICE_STATE}: selection_state={gate.get('selection_state')!r}"
            )
        if gate.get("target_device_id") is not None:
            errors.append(
                f"violação de {EXPECTED_DEVICE_STATE}: target_device_id deve ser null, obtido {gate.get('target_device_id')!r}"
            )
        if gate.get("hardware_agnostic_enforced") is not True:
            errors.append("hardware_agnostic_enforced deve ser true")
        if gate.get("forbid_hardcoded_soc_or_device") is not True:
            errors.append("forbid_hardcoded_soc_or_device deve ser true")
        crit = gate.get("required_criteria_ids")
        if (
            not isinstance(crit, list)
            or sorted(crit) != sorted(REQUIRED_CRITERIA_IDS)
            or len(crit) != len(set(crit))
        ):
            errors.append(f"required_criteria_ids incompleto ou inválido: {crit!r}")
        if gate.get("selection_policy") != "FAIL_CLOSED_UNTIL_GOVERNANCE_SELECTION_AND_PR2_DOMAINS":
            errors.append(f"selection_policy inválido: {gate.get('selection_policy')!r}")

    deferred = payload.get("deferred_scope_ack")
    if not isinstance(deferred, dict):
        errors.append("deferred_scope_ack ausente ou inválido")
    else:
        if sorted(deferred.get("deferred_blockers", [])) != sorted(REQUIRED_DEFERRED_BLOCKERS):
            errors.append(
                f"deferred_scope_ack.deferred_blockers inválido: {deferred.get('deferred_blockers')!r}"
            )
        if deferred.get("domain_package_count") != 16:
            errors.append("deferred_scope_ack.domain_package_count deve ser 16")
        if deferred.get("status") != EXPECTED_PR2_DEFERRED_SCOPE_STATUS:
            errors.append(
                f"deferred_scope_ack.status deve ser {EXPECTED_PR2_DEFERRED_SCOPE_STATUS!r}, "
                f"obtido {deferred.get('status')!r}"
            )

    epistemic = payload.get("epistemic_locks")
    if not isinstance(epistemic, dict):
        errors.append("epistemic_locks ausente ou inválido")
    else:
        for k, expected in (
            ("freeze", "NOT_AUTHORIZED"),
            ("build", "NOT_AUTHORIZED"),
            ("implementation", "NOT_AUTHORIZED"),
            ("homologation", "NOT_ESTABLISHED"),
        ):
            if epistemic.get(k) != expected:
                errors.append(f"epistemic_locks.{k} deve ser {expected!r}")

    serialized = json.dumps(payload, ensure_ascii=False)
    hw_hits = _scan_hardcoded_hardware(serialized)
    if hw_hits:
        errors.append(f"SoC/OEM/dispositivo hardcoded bloqueado no payload: {hw_hits}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: payload rejeitado pelo portão Android 17 QPR2:\n - {joined}"
        )


def _canonical_valid_payload() -> dict[str, Any]:
    """Constrói uma instância canônica agnóstica válida para testes positivos e mutações."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "manifest_lock": {
            "manifest_filename": EXPECTED_MANIFEST_FILENAME,
            "manifest_sha256": "a3f5c8e1d9b204765123456789abcdef0123456789abcdef0123456789abcdef",
            "android_version": "17",
            "qpr_milestone": "QPR2",
            "aosp_release_line": "android-17.0.0_r12",
            "xml_canonicalization": "C14N-1.1",
            "revision_pinning_mode": "IMMUTABLE_40HEX_COMMIT_SHA_ONLY",
            "forbid_floating_refs": True,
            "upstream_manifest_commit_sha": "1234567890abcdef1234567890abcdef12345678",
            "project_count": 1248,
            "pinned_projects_sample": [
                {
                    "name": "platform/build",
                    "path": "build/make",
                    "revision": "abcdef1234567890abcdef1234567890abcdef12",
                },
                {
                    "name": "platform/system/core",
                    "path": "system/core",
                    "revision": "9876543210fedcba9876543210fedcba98765432",
                },
            ],
            "generated_at_utc": "2026-12-30T00:00:00Z",
            "integrity_policy": "FAIL_CLOSED_ON_SHA256_MISMATCH_OR_FLOATING_REF",
        },
        "device_selection_gate": {
            "selection_state": EXPECTED_DEVICE_STATE,
            "target_device_id": None,
            "hardware_agnostic_enforced": True,
            "forbid_hardcoded_soc_or_device": True,
            "required_criteria_ids": list(REQUIRED_CRITERIA_IDS),
            "selection_policy": "FAIL_CLOSED_UNTIL_GOVERNANCE_SELECTION_AND_PR2_DOMAINS",
        },
        "deferred_scope_ack": {
            "deferred_blockers": list(REQUIRED_DEFERRED_BLOCKERS),
            "domain_package_count": 16,
            "status": EXPECTED_PR2_DEFERRED_SCOPE_STATUS,
        },
        "epistemic_locks": {
            "freeze": "NOT_AUTHORIZED",
            "build": "NOT_AUTHORIZED",
            "implementation": "NOT_AUTHORIZED",
            "homologation": "NOT_ESTABLISHED",
        },
    }


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Copia o contrato real para tmp_path para testes negativos isolados de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_android17_qpr2_lock_gate_contract_valid_fail_closed() -> None:
    """Teste consumidor principal: valida o contrato real no repositório em modo fail-closed."""
    schema = validate_android17_qpr2_lock_and_device_gate_contract(REPO_ROOT)
    pr2_scope = schema["x-deferred-scope"]["pr2_deferred_scope"]
    assert (REPO_ROOT / pr2_scope["homologation_envelope_schema_path"]).is_file()
    validate_manifest_lock_and_device_gate_payload(_canonical_valid_payload(), schema)


def test_fails_closed_when_schema_removed(tmp_path: Path) -> None:
    """Se o schema JSON for deletado, o teste consumidor deve falhar imediatamente."""
    with pytest.raises(ValueError, match="contrato/schema normativo ausente"):
        validate_android17_qpr2_lock_and_device_gate_contract(tmp_path)


def test_fails_closed_on_duplicate_json_keys(tmp_path: Path) -> None:
    """Parser estrito deve rejeitar chaves duplicadas no arquivo de contrato."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    contract_copy.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="chave JSON duplicada"):
        validate_android17_qpr2_lock_and_device_gate_contract(tmp_path)


def test_fails_closed_when_device_target_not_selected_violated_in_contract(tmp_path: Path) -> None:
    """Qualquer alteração ou remoção de DEVICE_TARGET_NOT_SELECTED no contrato deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace("DEVICE_TARGET_NOT_SELECTED", "DEVICE_TARGET_SELECTED")
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="DEVICE_TARGET_NOT_SELECTED"):
        validate_android17_qpr2_lock_and_device_gate_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "android17-qpr2-locked.xml",
        "AND-B04",
        "AND-B05",
        "AND-B15",
        "AND-B16",
        "PR2_ENVELOPE_PUBLISHED_SPECIFIED_DRAFT",
        "OPEN_BLOCKER",
        "AND-DEV-CRIT-01",
        "AND-DEV-CRIT-08",
        "NOT_AUTHORIZED",
    ],
)
def test_fails_closed_when_critical_contract_clause_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção ou adulteração de qualquer cláusula crítica do PR 1 deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "TAMPERED_TOKEN")
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android17_qpr2_lock_and_device_gate_contract(tmp_path)


def test_fails_closed_when_pr2_deferred_scope_reverted_to_deferred_to_pr2(tmp_path: Path) -> None:
    """Reverter x-deferred-scope.status ou AND-B15/AND-B16 para DEFERRED_TO_PR2 falha fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original_data = json.loads(contract_copy.read_text(encoding="utf-8"))

    reverted_status = copy.deepcopy(original_data)
    reverted_status["x-deferred-scope"]["status"] = "DEFERRED_TO_PR2"
    contract_copy.write_text(
        json.dumps(reverted_status, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="PR2_ENVELOPE_PUBLISHED_SPECIFIED_DRAFT"):
        validate_android17_qpr2_lock_and_device_gate_contract(tmp_path)

    reverted_blocker = copy.deepcopy(original_data)
    reverted_blocker["x-deferred-scope"]["deferred_blockers"][0]["status"] = "DEFERRED_TO_PR2"
    contract_copy.write_text(
        json.dumps(reverted_blocker, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="item diferido inválido em x-deferred-scope"):
        validate_android17_qpr2_lock_and_device_gate_contract(tmp_path)


def test_deferred_scope_ack_rejects_stale_deferred_to_pr2(tmp_path: Path) -> None:
    """Teste negativo anti-vacuidade: rejeita DEFERRED_TO_PR2 em deferred_scope_ack.status e no schema."""
    schema = validate_android17_qpr2_lock_and_device_gate_contract(REPO_ROOT)
    assert (
        schema["$defs"]["DeferredScopeAck"]["properties"]["status"]["const"]
        == EXPECTED_PR2_DEFERRED_SCOPE_STATUS
    )

    payload = _canonical_valid_payload()
    payload["deferred_scope_ack"]["status"] = "DEFERRED_TO_PR2"
    with pytest.raises(ValueError, match="deferred_scope_ack.status"):
        validate_manifest_lock_and_device_gate_payload(payload, schema)

    contract_copy = _clone_contract_to_tmp(tmp_path)
    tampered_schema = json.loads(contract_copy.read_text(encoding="utf-8"))
    tampered_schema["$defs"]["DeferredScopeAck"]["properties"]["status"]["const"] = (
        "DEFERRED_TO_PR2"
    )
    contract_copy.write_text(
        json.dumps(tampered_schema, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    with pytest.raises(ValueError, match=r"\$defs\.DeferredScopeAck\.properties\.status\.const"):
        validate_android17_qpr2_lock_and_device_gate_contract(tmp_path)


@pytest.mark.parametrize(
    "hardcoded_target",
    [
        "Snapdragon",
        "Qualcomm",
        "SM8650",
        "MediaTek",
        "Dimensity",
        "Exynos",
        "Tensor",
        "GS201",
        "Pixel",
        "shiba",
        "Galaxy",
        "Xiaomi",
        "OnePlus",
        "Fairphone",
        "qcom",
        "rk3588",
    ],
)
def test_fails_closed_when_hardcoded_soc_or_device_injected_into_contract(
    tmp_path: Path,
    hardcoded_target: str,
) -> None:
    """Injeção de qualquer SoC, OEM ou codinome de dispositivo no contrato deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    data = json.loads(contract_copy.read_text(encoding="utf-8"))
    data["description"] = f"{data['description']} Alvo indevido: {hardcoded_target}."
    contract_copy.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="SoC/OEM/dispositivo hardcoded detectado"):
        validate_android17_qpr2_lock_and_device_gate_contract(tmp_path)


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("manifest_filename", "default.xml"),
        ("manifest_filename", "android17-qpr1-locked.xml"),
        ("manifest_sha256", "0" * 64),
        ("manifest_sha256", "A" * 64),
        ("manifest_sha256", "abc123"),
        ("manifest_sha256", "z" * 64),
        ("upstream_manifest_commit_sha", "android17-qpr2-release"),
        ("upstream_manifest_commit_sha", "refs/heads/main"),
        ("upstream_manifest_commit_sha", "0" * 40),
        ("forbid_floating_refs", False),
    ],
)
def test_payload_validator_rejects_invalid_manifest_lock_fields(
    field_name: str,
    bad_value: Any,
) -> None:
    """Validador de payload deve rejeitar nome incorreto, SHA-256 inválido ou ref flutuante."""
    schema = validate_android17_qpr2_lock_and_device_gate_contract(REPO_ROOT)
    payload = _canonical_valid_payload()
    payload["manifest_lock"][field_name] = bad_value

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_manifest_lock_and_device_gate_payload(payload, schema)


def test_payload_validator_rejects_floating_project_revision() -> None:
    """Revisão flutuante em entrada de projeto do manifesto deve falhar fechado."""
    schema = validate_android17_qpr2_lock_and_device_gate_contract(REPO_ROOT)
    payload = _canonical_valid_payload()
    payload["manifest_lock"]["pinned_projects_sample"][0]["revision"] = (
        "refs/tags/android-17.0.0_r12"
    )

    with pytest.raises(ValueError, match="revisão flutuante ou inválida"):
        validate_manifest_lock_and_device_gate_payload(payload, schema)


def test_payload_validator_rejects_device_target_not_selected_violation() -> None:
    """Qualquer payload que viole DEVICE_TARGET_NOT_SELECTED ou preencha target_device_id falha fechado."""
    schema = validate_android17_qpr2_lock_and_device_gate_contract(REPO_ROOT)

    payload_state = _canonical_valid_payload()
    payload_state["device_selection_gate"]["selection_state"] = "SELECTED"
    with pytest.raises(ValueError, match="DEVICE_TARGET_NOT_SELECTED"):
        validate_manifest_lock_and_device_gate_payload(payload_state, schema)

    payload_target = _canonical_valid_payload()
    payload_target["device_selection_gate"]["target_device_id"] = "generic-board-01"
    with pytest.raises(ValueError, match="DEVICE_TARGET_NOT_SELECTED"):
        validate_manifest_lock_and_device_gate_payload(payload_target, schema)


@pytest.mark.parametrize(
    "hardcoded_soc", ["Snapdragon", "Tensor", "Exynos", "MediaTek", "Pixel", "qcom"]
)
def test_payload_validator_blocks_hardcoded_soc_or_device(hardcoded_soc: str) -> None:
    """Payload contendo referência hardcoded a SoC/OEM/dispositivo deve ser bloqueado."""
    schema = validate_android17_qpr2_lock_and_device_gate_contract(REPO_ROOT)
    payload = _canonical_valid_payload()
    payload["manifest_lock"]["pinned_projects_sample"][0]["path"] = f"device/{hardcoded_soc}/board"

    with pytest.raises(ValueError, match="SoC/OEM/dispositivo hardcoded bloqueado"):
        validate_manifest_lock_and_device_gate_payload(payload, schema)


def test_payload_validator_rejects_unknown_fields_fail_closed() -> None:
    """Campos desconhecidos devem ser rejeitados fail-closed (additionalProperties=false)."""
    schema = validate_android17_qpr2_lock_and_device_gate_contract(REPO_ROOT)
    payload = copy.deepcopy(_canonical_valid_payload())
    payload["unexpected_extra_field"] = "forbidden"

    with pytest.raises(ValueError, match="campos desconhecidos na raiz"):
        validate_manifest_lock_and_device_gate_payload(payload, schema)


PHASE1_GATE_SCRIPT_REL = Path("scripts/verify_android17_phase1_gate.py")
PHASE1_CONTRACTS_DOC_REL = Path(
    "docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md"
)
PHASE1_AIDL_ROOT_REL = Path("device/arkhe/common/aidl")
CONTRACTS_GUARD_WORKFLOW_REL = Path(".github/workflows/contracts-guard.yml")
REQUIRED_PHASE1_DEFAULT_CMD = "python3 -O scripts/verify_android17_phase1_gate.py --json"
REQUIRED_PHASE1_SELF_TEST_CMD = (
    "python3 -O scripts/verify_android17_phase1_gate.py --self-test --json"
)

EXPECTED_A17_BLOCKER_IDS: tuple[str, ...] = tuple(f"A17-B{i:02d}" for i in range(1, 13))
EXPECTED_PHASE1_ACTIVE_LOCKS: tuple[str, ...] = (
    "DEVICE_TARGET_NOT_SELECTED",
    "SERVICE_IMPLEMENTATION_NOT_AUTHORIZED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "FREEZE_NOT_AUTHORIZED",
)
REQUIRED_SELF_TEST_VECTORS: tuple[str, ...] = (
    "pending_without_manifest",
    "reject_missing_manifest_when_required",
    "accept_pinned_manifest_and_sha256",
    "reject_sha256_mismatch",
    "reject_floating_revision",
    "reject_xml_doctype",
    "reject_xml_include",
    "validate_progress_permille_domain",
    "accept_baseline_soong_aidl_tree",
    "reject_missing_unstable_true",
    "reject_forbidden_android_bp_vendor_available",
    "reject_forbidden_android_bp_stability",
    "reject_mutation_method_in_interface",
    "reject_out_of_range_progress_permille",
    "accept_baseline_gki_kmi_tree",
    "accept_clean_userspace_changed_path",
    "reject_kernel_changed_path",
    "reject_update_engine_changed_path",
    "reject_device_soc_changed_path",
    "reject_existing_kernel_directory",
    "phase1_blockers_reconciled_12_of_12",
    "reject_omitted_phase1_blocker",
    "reject_promoted_phase1_blocker_without_evidence",
)


def _extract_active_run_commands(workflow_text: str) -> tuple[str, ...]:
    """Extrai comandos `run:` ativos (linha única, não comentados) do workflow."""
    commands: list[str] = []
    for raw_line in workflow_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        run_line = stripped[2:].lstrip() if stripped.startswith("- ") else stripped
        if run_line.startswith("run:"):
            cmd = run_line[len("run:") :].strip().strip("'\"")
            if cmd and cmd not in {"|", "|-", "|+", ">", ">-", ">+"}:
                commands.append(cmd)
    return tuple(commands)


def _load_phase1_gate_module() -> ModuleType:
    """Carrega dinamicamente scripts/verify_android17_phase1_gate.py (falha se removido)."""
    script_path = REPO_ROOT / PHASE1_GATE_SCRIPT_REL
    if not script_path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: validador obrigatório ausente: {PHASE1_GATE_SCRIPT_REL.as_posix()}"
        )
    spec = importlib.util.spec_from_file_location("_verify_a17_phase1_gate_qpr2", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(
            f"FAIL_CLOSED: falha ao carregar módulo {PHASE1_GATE_SCRIPT_REL.as_posix()}"
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _clone_phase1_gate_workspace(tmp_path: Path) -> Path:
    """Clona artefatos mínimos da Fase 1 em tmp_path para mutações negativas isoladas."""
    doc_dst = tmp_path / PHASE1_CONTRACTS_DOC_REL
    doc_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / PHASE1_CONTRACTS_DOC_REL, doc_dst)
    shutil.copytree(REPO_ROOT / PHASE1_AIDL_ROOT_REL, tmp_path / PHASE1_AIDL_ROOT_REL)
    return tmp_path


def _assert_phase1_blockers_12_of_12_blocked(phase1_blockers: dict[str, Any]) -> None:
    """Valida presença exata de A17-B01..A17-B12 com 12/12 BLOCKED e reconciliação ativa."""
    assert phase1_blockers["source_document"] == PHASE1_CONTRACTS_DOC_REL.as_posix()
    assert phase1_blockers["reconciled"] is True
    assert phase1_blockers["total_count"] == 12
    assert phase1_blockers["blocked_count"] == 12
    assert phase1_blockers["summary"] == "12/12 BLOCKED"
    assert phase1_blockers["errors"] == []

    entries = phase1_blockers["blockers"]
    assert isinstance(entries, list)
    assert tuple(entry["id"] for entry in entries) == EXPECTED_A17_BLOCKER_IDS
    assert all(entry["status"] == "BLOCKED" for entry in entries)
    assert all(isinstance(entry["blocker"], str) and entry["blocker"].strip() for entry in entries)
    assert all(
        isinstance(entry["precondition"], str) and entry["precondition"].strip()
        for entry in entries
    )


def test_phase1_gate_cli_self_test_passes_under_python_O() -> None:
    """Teste consumidor: `--self-test --json` sob `python3 -O` deve cobrir os checks e 12/12 BLOCKED sem `assert`."""
    script_path = REPO_ROOT / PHASE1_GATE_SCRIPT_REL
    assert script_path.is_file(), (
        f"FAIL_CLOSED: script obrigatório ausente: {PHASE1_GATE_SCRIPT_REL.as_posix()}"
    )

    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert not assert_lines, (
        "FAIL_CLOSED: `verify_android17_phase1_gate.py` não pode usar `assert` "
        f"(risco de regressão sob `python3 -O`); linhas encontradas: {assert_lines}"
    )

    proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        "FAIL_CLOSED: `python3 -O scripts/verify_android17_phase1_gate.py --self-test --json` "
        f"falhou (rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    payload = json.loads(proc.stdout, object_pairs_hook=_strict_no_duplicate_keys_hook)
    assert payload["passed"] is True
    assert tuple(payload["active_locks"]) == EXPECTED_PHASE1_ACTIVE_LOCKS

    _assert_phase1_blockers_12_of_12_blocked(payload["phase1_blockers"])

    checks_by_id = {item["gate_id"]: item for item in payload["checks"]}
    assert {
        "A17-B09",
        "A17-B02/A17-B10",
        "A17-B03",
        "A17-B01..A17-B12",
        "A17-SELF-TEST",
    }.issubset(checks_by_id)

    self_test_check = checks_by_id["A17-SELF-TEST"]
    assert self_test_check["status"] == "PASS"
    assert self_test_check["code"] == "OK"
    assert self_test_check["errors"] == []

    details = self_test_check["details"]
    assert details["python_optimize"] is True
    assert details["covered_gates"] == [
        "A17-B09",
        "A17-B02/A17-B10",
        "A17-B03",
        "A17-B01..A17-B12",
    ]

    vectors = details["vectors"]
    assert isinstance(vectors, list) and len(vectors) >= len(REQUIRED_SELF_TEST_VECTORS)
    assert all(vec.get("passed") is True for vec in vectors), f"vetores reprovados: {vectors!r}"
    vector_gates = {vec.get("gate_id") for vec in vectors}
    assert vector_gates == {"A17-B09", "A17-B02/A17-B10", "A17-B03", "A17-B01..A17-B12"}

    vectors_by_name = {vec["name"]: vec for vec in vectors}
    for vector_name in REQUIRED_SELF_TEST_VECTORS:
        assert vector_name in vectors_by_name, (
            f"FAIL_CLOSED: vetor obrigatório de --self-test ausente: {vector_name}"
        )
        assert vectors_by_name[vector_name]["passed"] is True, (
            f"FAIL_CLOSED: vetor de --self-test falhou: {vectors_by_name[vector_name]!r}"
        )


def test_phase1_gate_default_json_emits_reconciled_phase1_blockers_under_python_O() -> None:
    """Valida que o relatório padrão --json sob python3 -O emite phase1_blockers (12/12 BLOCKED)."""
    script_path = REPO_ROOT / PHASE1_GATE_SCRIPT_REL
    proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"

    payload = json.loads(proc.stdout, object_pairs_hook=_strict_no_duplicate_keys_hook)
    assert payload["passed"] is True
    assert tuple(payload["active_locks"]) == EXPECTED_PHASE1_ACTIVE_LOCKS
    assert payload["checks"][0]["gate_id"] == "A17-B09"
    assert payload["checks"][0]["code"] == "FULL_REPOSITORY_REVISION_LOCK_PENDING"

    _assert_phase1_blockers_12_of_12_blocked(payload["phase1_blockers"])


@pytest.mark.parametrize("omitted_id", ["A17-B01", "A17-B09", "A17-B12"])
def test_phase1_blockers_fails_closed_when_blocker_omitted(
    tmp_path: Path,
    omitted_id: str,
) -> None:
    """Omitir qualquer bloqueio A17-B01..A17-B12 na Seção 10 deve falhar fechado."""
    gate = _load_phase1_gate_module()
    ws = _clone_phase1_gate_workspace(tmp_path)
    doc_path = ws / PHASE1_CONTRACTS_DOC_REL
    original = doc_path.read_text(encoding="utf-8")
    tampered = "\n".join(
        line for line in original.splitlines() if not line.startswith(f"| `{omitted_id}` |")
    )
    assert tampered != original
    doc_path.write_text(tampered + "\n", encoding="utf-8")

    with pytest.raises(gate.Phase1GateError, match=omitted_id):
        gate.assert_phase1_gate(ws)


@pytest.mark.parametrize(
    ("promoted_id", "bad_status"),
    [
        ("A17-B01", "RESOLVED"),
        ("A17-B09", "UNBLOCKED"),
        ("A17-B12", "DONE"),
    ],
)
def test_phase1_blockers_fails_closed_when_blocker_promoted_without_evidence(
    tmp_path: Path,
    promoted_id: str,
    bad_status: str,
) -> None:
    """Promover qualquer bloqueio para fora de BLOCKED sem evidência deve falhar fechado."""
    gate = _load_phase1_gate_module()
    ws = _clone_phase1_gate_workspace(tmp_path)
    doc_path = ws / PHASE1_CONTRACTS_DOC_REL
    original = doc_path.read_text(encoding="utf-8")
    replaced_lines: list[str] = []
    changed = False
    for line in original.splitlines():
        if line.startswith(f"| `{promoted_id}` |") and "| `BLOCKED` |" in line:
            replaced_lines.append(line.replace("| `BLOCKED` |", f"| `{bad_status}` |", 1))
            changed = True
        else:
            replaced_lines.append(line)
    assert changed is True
    doc_path.write_text("\n".join(replaced_lines) + "\n", encoding="utf-8")

    with pytest.raises(gate.Phase1GateError, match="promoção indevida sem evidência"):
        gate.assert_phase1_gate(ws)


def test_contracts_guard_activates_phase1_gate_self_test_under_python_O() -> None:
    """Teste consumidor: `contracts-guard.yml` deve executar `--self-test --json` e `--json` sob `python3 -O`."""
    workflow_path = REPO_ROOT / CONTRACTS_GUARD_WORKFLOW_REL
    assert workflow_path.is_file(), (
        f"FAIL_CLOSED: workflow obrigatório ausente: {CONTRACTS_GUARD_WORKFLOW_REL.as_posix()}"
    )

    workflow_text = workflow_path.read_text(encoding="utf-8")
    active_commands = _extract_active_run_commands(workflow_text)
    assert REQUIRED_PHASE1_DEFAULT_CMD in active_commands, (
        "FAIL_CLOSED: passo padrão obrigatório ausente em `.github/workflows/contracts-guard.yml`: "
        f"`{REQUIRED_PHASE1_DEFAULT_CMD}`"
    )
    assert REQUIRED_PHASE1_SELF_TEST_CMD in active_commands, (
        "FAIL_CLOSED: passo obrigatório ausente em `.github/workflows/contracts-guard.yml`: "
        f"`{REQUIRED_PHASE1_SELF_TEST_CMD}`"
    )

    commented = workflow_text.replace(
        f"run: {REQUIRED_PHASE1_SELF_TEST_CMD}",
        f"# run: {REQUIRED_PHASE1_SELF_TEST_CMD}",
    )
    assert REQUIRED_PHASE1_SELF_TEST_CMD not in _extract_active_run_commands(commented), (
        "FAIL_CLOSED: mutação negativa inválida — comentar `--self-test` deve falhar a verificação."
    )


@pytest.mark.parametrize("suffix", ["\n", "\r", "\x00"])
def test_phase1_gate_rejects_trailing_newline_and_control_chars_on_digests(
    tmp_path: Path,
    suffix: str,
) -> None:
    """Teste consumidor sob python3 -O: rejeita \\n/\\r/\\x00 em expected_sha256 e revision SHA-1."""
    import hashlib

    gate = _load_phase1_gate_module()
    manifest_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<manifest>\n"
        '  <project path="build/soong" name="platform/build/soong" '
        'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821" />\n'
        "</manifest>\n"
    )
    manifest_path = tmp_path / f"locked_{ord(suffix)}.xml"
    manifest_path.write_text(manifest_xml, encoding="utf-8")
    actual_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()

    res_sha = gate.validate_qpr2_lock(
        manifest_path,
        expected_sha256=f"{actual_sha}{suffix}",
        require_lock=True,
    )
    if res_sha.status != "FAIL":
        raise AssertionError(
            f"expected_sha256 com {suffix!r} deve falhar fechado, obtido status={res_sha.status!r}"
        )

    if suffix != "\x00":
        xml_entity = "&#10;" if suffix == "\n" else "&#13;"
        bad_rev_path = tmp_path / f"bad_rev_{ord(suffix)}.xml"
        bad_rev_path.write_text(
            manifest_xml.replace(
                'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821"',
                f'revision="ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821{xml_entity}"',
            ),
            encoding="utf-8",
        )
        bad_rev_sha = hashlib.sha256(bad_rev_path.read_bytes()).hexdigest()
        res_rev = gate.validate_qpr2_lock(
            bad_rev_path,
            expected_sha256=bad_rev_sha,
            require_lock=True,
        )
        if res_rev.status != "FAIL":
            raise AssertionError(
                f"revision com {suffix!r} deve falhar fechado, obtido status={res_rev.status!r}"
            )


@pytest.mark.parametrize("suffix", ["\n", "\r"])
def test_qpr2_lock_gate_schema_direct_validator_rejects_trailing_newlines(suffix: str) -> None:
    """Teste consumidor direto Draft202012Validator: rejeita trailing \\n/\\r nos 4 patterns do schema QPR2."""
    schema = validate_android17_qpr2_lock_and_device_gate_contract(REPO_ROOT)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    base = _canonical_valid_payload()
    base_errors = list(validator.iter_errors(base))
    if base_errors:
        raise AssertionError(f"Payload canônico válido falhou no schema QPR2: {base_errors!r}")

    cases: list[tuple[str, dict[str, Any]]] = []

    bad_sha256 = copy.deepcopy(base)
    bad_sha256["manifest_lock"]["manifest_sha256"] += suffix
    cases.append(("manifest_lock.manifest_sha256", bad_sha256))

    bad_upstream_sha = copy.deepcopy(base)
    bad_upstream_sha["manifest_lock"]["upstream_manifest_commit_sha"] += suffix
    cases.append(("manifest_lock.upstream_manifest_commit_sha", bad_upstream_sha))

    bad_project_rev = copy.deepcopy(base)
    bad_project_rev["manifest_lock"]["pinned_projects_sample"][0]["revision"] += suffix
    cases.append(("manifest_lock.pinned_projects_sample[0].revision", bad_project_rev))

    bad_generated_at = copy.deepcopy(base)
    bad_generated_at["manifest_lock"]["generated_at_utc"] += suffix
    cases.append(("manifest_lock.generated_at_utc", bad_generated_at))

    bad_release_line = copy.deepcopy(base)
    bad_release_line["manifest_lock"]["aosp_release_line"] += suffix
    cases.append(("manifest_lock.aosp_release_line", bad_release_line))

    for field_path, mutated in cases:
        if not list(validator.iter_errors(mutated)):
            raise AssertionError(
                f"FAIL_CLOSED: Draft202012Validator aceitou {field_path} com sufixo {suffix!r}"
            )
