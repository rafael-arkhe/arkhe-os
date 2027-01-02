#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para contratos ARKHE-LINUX (F0, Boot RIM e DNS).

Executa verificações determinísticas 100% offline e compatíveis com `python3 -O`
(sem nenhuma instrução `assert` no caminho de verificação):

- `--check-locks`: valida travas normativas F0 obrigatórias (`IMPLEMENTATION=NOT_AUTHORIZED`,
  `FREEZE=NOT_AUTHORIZED`, `VM_CREATION=NOT_PERFORMED`, `EGRESS_ENFORCEMENT=NOT_PERFORMED`,
  `DOH_BYPASS_PREVENTION=NOT_ESTABLISHED`, `PCR_PROFILE=SPECIFIED_DRAFT`,
  `TPM_PROFILE=NOT_FROZEN`, `ATTESTATION=NOT_IMPLEMENTED`) nos contratos
  `docs/contracts/ARKHE-LINUX-*.md`, em `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`
  e nos schemas Draft 2020-12 (`ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` e
  `ARKHE-LINUX-DNS-*-v0.1.schema.json`), bloqueando qualquer promoção prematura.
- `--verify-boot-rim <path>`: valida primeiro o payload contra o schema oficial fechado
  `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` (JSON Schema Draft 2020-12 com
  `additionalProperties: false` em todos os objetos), executa replay determinístico de
  `Event Log` TPM 2.0 `SHA-256` (`PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))`)
  e verificação de `Quote`, `challenge_nonce` anti-replay (>= 32 bytes) e `AK`
  (`ARKHE-ATTESTATION-AK`), tratando `pcr_profile_status == "SPECIFIED_DRAFT"` ou
  `tpm_profile_status == "NOT_FROZEN"` como `INDETERMINATE` (nunca `VERIFIED_WITHIN_SCOPE`).
- `--verify-dns-manifest <path>`, `--verify-dns-inventory <path>` e `--verify-dns-egress <path>`:
  validam respectivamente contra os 3 schemas JSON DNS Draft 2020-12 fechados
  (`ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json`,
  `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json` e
  `ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1.schema.json`).
- `--self-test`: executa bateria determinística em memória de casos positivos e negativos
  (validação de schema Boot RIM, mutação de SHA-256, downgrade SHA-1, `nonce` curto/reutilizado,
  `SPECIFIED_DRAFT`/`NOT_FROZEN` -> `INDETERMINATE`, trava ausente, promoção prematura e
  vetores positivos/negativos para os 3 schemas DNS, incluindo FQDN cru, chave extra e chave
  JSON duplicada).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import re
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[2]
BOOT_RIM_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json")
DNS_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json")
DNS_INVENTORY_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json"
)
DNS_EGRESS_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1.schema.json"
)
ASFC_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)
ASFC_SCHEMA_REQUIRED_LOCKS: dict[str, str] = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY": "NOT_ESTABLISHED",
    "FORMAL_VERIFICATION": "NOT_PERFORMED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}
ASFC_REQUIRED_ARKHE_LINUX_BOUND_INVARIANTS: tuple[str, ...] = (
    "AL-I04",
    "AL-I05",
    "AL-I06",
)
ASFC_REQUIRED_BOUND_SELINUX_DOMAINS: tuple[str, ...] = (
    "arkhe_effect_ledger_t",
    "arkhe_p8_tool_exec_t",
    "arkhe_p8_egress_proxy_t",
    "arkhe_quarantine_t",
)
GOVERNANCE_MAC_BRIDGE_REL_PATH = Path("docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json")
BOOT_RIM_SCHEMA_REQUIRED_LOCKS: dict[str, str] = {
    "PCR_PROFILE": "SPECIFIED_DRAFT",
    "TPM_PROFILE": "NOT_FROZEN",
    "ATTESTATION": "NOT_IMPLEMENTED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}
ADDITIONAL_DNS_SCHEMA_LOCKS: dict[Path, dict[str, str]] = {
    DNS_EGRESS_SCHEMA_REL_PATH: {
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
        "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
        "DOH_BYPASS_PREVENTION": "NOT_ESTABLISHED",
    },
    DNS_INVENTORY_SCHEMA_REL_PATH: {
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
        "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
    },
}
DNS_VALIDATION_MANIFEST_REQUIRED_LOCKS: dict[str, str] = {
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "VM_CREATION": "NOT_PERFORMED",
    "DOH_COVERAGE": "NOT_ESTABLISHED",
    "HOMOLOGATION": "NOT_ESTABLISHED",
}
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

REQUIRED_FIVE_KEY_ROLES: tuple[str, ...] = (
    "ARKHE-ROOT-RELEASE-KEY",
    "ARKHE-BOOT-SIGNING-KEY",
    "ARKHE-RECOVERY-SIGNING-KEY",
    "ARKHE-REPOSITORY-KEY",
    "ARKHE-ATTESTATION-AK",
)

REQUIRED_STATUS_LOCKS: dict[str, str] = {
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "VM_CREATION": "NOT_PERFORMED",
    "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
    "DOH_BYPASS_PREVENTION": "NOT_ESTABLISHED",
}

ARKHE_LINUX_LOCK_CONTRACTS: dict[Path, tuple[str, ...]] = {
    Path("docs/contracts/ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001.md"): (
        "BASE_DISTRIBUTION=PROPOSED",
        "KERNEL_BASELINE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md"): (
        "PCR_PROFILE=SPECIFIED_DRAFT",
        "TPM_PROFILE=NOT_FROZEN",
        "ATTESTATION=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md"): (
        "UKI_PROFILE=SPECIFIED_DRAFT",
        "KEY_CEREMONY=NOT_EXECUTED",
        "TRUST_ANCHORS=NOT_SELECTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "EGRESS_ENFORCEMENT=NOT_PERFORMED",
        "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "EGRESS_ENFORCEMENT=NOT_PERFORMED",
        "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "DOH_BYPASS_PREVENTION=NOT_ESTABLISHED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "VM_CREATION=NOT_PERFORMED",
    ),
    Path("docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "ASFC-v0.1",
        "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
        "FENCING != ROLLBACK",
        "REVOCATION_COVERAGE_NOT_ESTABLISHED",
        "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED",
        "FORMAL_VERIFICATION=NOT_PERFORMED",
    ),
    Path("docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md"): (
        "KEY_CEREMONY=NOT_EXECUTED",
        "TRUST_ANCHORS=NOT_SELECTED",
        "UKI_PROFILE=SPECIFIED_DRAFT",
        "KERNEL_CONFIG=NOT_GENERATED",
        "ISO=NOT_GENERATED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md"): (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
    Path("docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md"): (
        "UPDATE_PIPELINE=NOT_IMPLEMENTED",
        "RECOVERY=NOT_IMPLEMENTED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "ASFC-v0.1",
        "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
        "FENCING != ROLLBACK",
        "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED",
        "FORMAL_VERIFICATION=NOT_PERFORMED",
    ),
    Path("docs/contracts/ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md"): (
        "EDGE_YOCTO_LAYERS=NOT_IMPLEMENTED",
        "WSL_VARIANT_IMAGE=NOT_IMPLEMENTED",
        "IMAGE_BUILD=NOT_AUTHORIZED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
    ),
}

ARKHE_LINUX_STATE_JSON_LOCKS: dict[Path, tuple[str, dict[str, Any]]] = {
    Path("docs/contracts/arkhe-linux-baseline-status-v0.1.json"): (
        "lock_states",
        {
            "ARTIFACT_STATUS": "ARCHITECTURE_PROPOSAL",
            "ARCHITECTURE": "SPECIFIED_DRAFT",
            "BASE_DISTRIBUTION": "PROPOSED",
            "KERNEL_BASELINE": "NOT_FROZEN",
            "KERNEL_CONFIG": "NOT_GENERATED",
            "BOOT_CHAIN": "NOT_IMPLEMENTED",
            "BOOTABLE_ISO": "NOT_IMPLEMENTED",
            "ARKHE_GOVERNANCE": "NOT_IMPLEMENTED",
            "AGI_RUNTIME": "NOT_INTEGRATED",
            "BUILD_PIPELINE": "NOT_IMPLEMENTED",
            "IMAGE_BUILD": "NOT_AUTHORIZED",
            "PACKAGE_REPO": "NOT_PROVISIONED",
            "HARDWARE_TARGET": "NOT_SELECTED",
            "REPRODUCIBLE_BUILD": "NOT_VERIFIED",
            "SBOM": "NOT_GENERATED",
            "TESTS": "NOT_RUN",
            "HOMOLOGATION": "NOT_ESTABLISHED",
            "SECURITY_HOMOLOGATION": "NOT_ESTABLISHED",
            "IMPLEMENTATION": "NOT_AUTHORIZED",
            "PRODUCTION_RELEASE": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
        },
    ),
    Path("docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json"): (
        "mandatory_locks",
        {
            "CONTRACT": "SPECIFIED_DRAFT",
            "KERNEL_BASELINE": "NOT_FROZEN",
            "BOOT_CHAIN": "NOT_IMPLEMENTED",
            "UKI_PROFILE": "SPECIFIED_DRAFT",
            "KEY_HIERARCHY": "SPECIFIED_DRAFT",
            "KEY_CEREMONY": "NOT_EXECUTED",
            "TRUST_ANCHORS": "NOT_SELECTED",
            "TPM_PROFILE": "NOT_FROZEN",
            "PCR_PROFILE": "SPECIFIED_DRAFT",
            "ATTESTATION": "NOT_IMPLEMENTED",
            "ANTI_ROLLBACK": "PLATFORM_DEPENDENT",
            "RECOVERY": "NOT_IMPLEMENTED",
            "TESTS": "NOT_RUN",
            "HOMOLOGATION": "NOT_ESTABLISHED",
            "KERNEL_CONFIG": "NOT_GENERATED",
            "PRODUCTION_CONFIG": "NOT_GENERATED",
            "ISO": "NOT_GENERATED",
            "INSTALLER": "NOT_GENERATED",
            "KERNEL_CUSTOMIZATION": "NOT_AUTHORIZED",
            "IMPLEMENTATION": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
        },
    ),
    Path("docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json"): (
        "epistemic_and_integration_locks",
        {
            "ARKHE_GOVERNANCE": "NOT_IMPLEMENTED",
            "AGI_RUNTIME": "NOT_INTEGRATED",
            "mac_policy_homologation": "PENDING_HOMOLOGATION",
            "canonical_schemas_mutation_policy": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
            "fail_closed_default": True,
            "unknown_field_or_enum_policy": "REJECT_FAIL_CLOSED",
        },
    ),
}

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "HOMOLOGATION=ESTABLISHED",
    "TESTS=PASS",
    "TESTS=PASSED",
    "VM_CREATION=PERFORMED",
    "EGRESS_ENFORCEMENT=PERFORMED",
    "EGRESS_ENFORCEMENT=ACTIVE",
    "EGRESS_ENFORCEMENT=ENABLED",
    "DOH_BYPASS_PREVENTION=ESTABLISHED",
    "DOH_COVERAGE=ESTABLISHED",
    "PCR_PROFILE=FROZEN",
    "TPM_PROFILE=FROZEN",
    "BASE_DISTRIBUTION=FROZEN",
    "KERNEL_BASELINE=FROZEN",
    "ATTESTATION=IMPLEMENTED",
    "BOOT_CHAIN=IMPLEMENTED",
    "RECOVERY=IMPLEMENTED",
    "KEY_CEREMONY=EXECUTED",
    "TRUST_ANCHORS=SELECTED",
    "UKI_PROFILE=FROZEN",
    "UKI_PROFILE=PROPOSED",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=ESTABLISHED",
    "FORMAL_VERIFICATION=PERFORMED",
)

ALL_37_VALIDATION_TEST_IDS: tuple[str, ...] = tuple(
    f"DNS-IM-AT-{i:03d}" for i in range(0, 25)
) + tuple(f"DNS-IM-NT-{i:03d}" for i in range(1, 13))

_HEX_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_UTC_ISO_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z\Z"
)
_NON_NEG_INT_RE = re.compile(r"\A(0|[1-9][0-9]*)\Z")
_SYNTHETIC_AK_SECRET = b"synthetic-test-only-arkhe-attestation-ak-key-material"


class VerificationError(Exception):
    """Erro fail-closed emitido por qualquer violação estrutural, criptográfica ou normativa."""


# ---------------------------------------------------------------------------
# Utilitários JSON Estritos e Criptográficos
# ---------------------------------------------------------------------------


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX_SHA256_RE.fullmatch(value))


def _find_disallowed_line_break_paths(node: Any, path: str = "$") -> list[str]:
    """Localiza recursivamente chaves de objeto ou valores string contendo `\\n` ou `\\r`."""
    violations: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and ("\n" in key or "\r" in key):
                violations.append(f"{path}.key[{key!r}]")
            child_path = f"{path}.{key}" if isinstance(key, str) else f"{path}[{key!r}]"
            violations.extend(_find_disallowed_line_break_paths(value, child_path))
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            violations.extend(_find_disallowed_line_break_paths(item, f"{path}[{idx}]"))
    elif isinstance(node, str) and ("\n" in node or "\r" in node):
        violations.append(path)
    return violations


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas no mesmo objeto JSON em modo fail-closed."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise VerificationError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (NaN, Infinity, -Infinity)."""
    raise VerificationError(f"FAIL_CLOSED: constante JSON não finita proibida: {token!r}")


def parse_strict_json_text(raw_text: str, *, source_label: str) -> dict[str, Any]:
    """Interpreta texto JSON garantindo objeto não vazio, sem chaves duplicadas nem NaN/Infinity."""
    if not raw_text.strip():
        raise VerificationError(f"FAIL_CLOSED: conteúdo JSON vazio em {source_label}")

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_strict_no_duplicate_keys_hook,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise VerificationError(f"FAIL_CLOSED: JSON inválido em {source_label}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise VerificationError(f"FAIL_CLOSED: raiz do JSON deve ser um objeto em {source_label}")
    return parsed


def load_strict_json_object(path: Path) -> dict[str, Any]:
    """Carrega objeto JSON do disco garantindo UTF-8 sem BOM, não vazio e sem chaves duplicadas."""
    if not path.is_file():
        raise VerificationError(f"FAIL_CLOSED: arquivo JSON ausente: {path.as_posix()}")

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise VerificationError(
            f"FAIL_CLOSED: falha de leitura em {path.as_posix()}: {exc}"
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise VerificationError(f"FAIL_CLOSED: UTF-8 BOM proibido em {path.as_posix()}")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerificationError(f"FAIL_CLOSED: UTF-8 inválido em {path.as_posix()}: {exc}") from exc

    return parse_strict_json_text(raw_text, source_label=path.as_posix())


# ---------------------------------------------------------------------------
# 1. Validação de Travas Normativas F0 (--check-locks)
# ---------------------------------------------------------------------------


def _strict_json_equal(left: Any, right: Any) -> bool:
    """Compara dois valores JSON exigindo igualdade de valor e tipo exato (ex.: False != 0)."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if set(left.keys()) != set(right.keys()):
            return False
        return all(_strict_json_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(_strict_json_equal(a, b) for a, b in zip(left, right, strict=True))
    return bool(left == right)


ASFC_DUAL_BLOCK_MAPPED_FIELDS: tuple[tuple[str, str], ...] = (
    ("target_contract", "target_contract"),
    ("short_id", "short_id"),
    ("delta_id", "delta_id"),
    ("target_schema_path", "schema_path"),
    ("target_schema_id", "schema_id"),
    ("access_mode", "access_mode"),
    ("accepted_revocation_models", "accepted_revocation_models"),
    ("rejected_revocation_models", "rejected_revocation_models"),
    ("authority_ingestion_order_semantic_lock", "revocation_effectiveness_semantic_lock"),
)

ASFC_SHARED_RECONCILIATION_KEYS: tuple[str, ...] = (
    "unknown_effect_rule",
    "automatic_retry_allowed_on_unknown",
    "blind_retry_prohibited",
)


def validate_bridge_asfc_blocks_equivalence(
    payload: dict[str, Any],
    *,
    source_label: str,
) -> list[str]:
    """Impõe equivalência estrita fail-closed entre os dois blocos paralelos ASFC-v0.1 na ponte JSON."""
    errors: list[str] = []
    binding = payload.get("asfc_v01_readonly_binding")
    parallel = payload.get("asfc_authority_serialization_and_fencing")

    if not isinstance(binding, dict):
        errors.append(
            f"bloco asfc_v01_readonly_binding ausente ou inválido em {source_label} "
            "(equivalência ASFC-v0.1)"
        )
    if not isinstance(parallel, dict):
        errors.append(
            f"bloco asfc_authority_serialization_and_fencing ausente ou inválido em {source_label} "
            "(equivalência ASFC-v0.1)"
        )
    if not isinstance(binding, dict) or not isinstance(parallel, dict):
        return errors

    for key_a, key_b in ASFC_DUAL_BLOCK_MAPPED_FIELDS:
        if key_a not in binding:
            errors.append(
                f"campo obrigatório ausente em {source_label} (asfc_v01_readonly_binding.{key_a})"
            )
            continue
        if key_b not in parallel:
            errors.append(
                f"campo obrigatório ausente em {source_label} "
                f"(asfc_authority_serialization_and_fencing.{key_b})"
            )
            continue
        val_a = binding[key_a]
        val_b = parallel[key_b]
        if not _strict_json_equal(val_a, val_b):
            errors.append(
                f"divergência de equivalência ASFC-v0.1 em {source_label}: "
                f"asfc_v01_readonly_binding.{key_a}={val_a!r} != "
                f"asfc_authority_serialization_and_fencing.{key_b}={val_b!r}"
            )

    # Invariantes ASFC-I01..ASFC-I11: IDs curtos em bound_invariants devem casar 1:1 com prefixos de asfc_invariants
    short_invs = binding.get("bound_invariants")
    full_invs = parallel.get("asfc_invariants")
    if (
        not isinstance(short_invs, list)
        or not short_invs
        or not all(isinstance(item, str) and item for item in short_invs)
        or len(set(short_invs)) != len(short_invs)
    ):
        errors.append(
            f"asfc_v01_readonly_binding.bound_invariants inválido em {source_label} "
            "(esperada lista não vazia de strings únicas)"
        )
    elif (
        not isinstance(full_invs, list)
        or not full_invs
        or not all(isinstance(item, str) and item for item in full_invs)
        or len(set(full_invs)) != len(full_invs)
    ):
        errors.append(
            f"asfc_authority_serialization_and_fencing.asfc_invariants inválido em {source_label} "
            "(esperada lista não vazia de strings únicas)"
        )
    elif len(short_invs) != len(full_invs):
        errors.append(
            f"divergência de quantidade de invariantes ASFC-v0.1 em {source_label}: "
            f"bound_invariants={len(short_invs)} != asfc_invariants={len(full_invs)}"
        )
    else:
        for idx, (short_id, full_id) in enumerate(zip(short_invs, full_invs, strict=True)):
            if not (full_id.startswith(f"{short_id}-") and len(full_id) > len(short_id) + 1):
                errors.append(
                    f"divergência de equivalência ASFC-v0.1 em invariante[{idx}] de {source_label}: "
                    f"bound_invariants[{idx}]={short_id!r} não corresponde ao prefixo de "
                    f"asfc_invariants[{idx}]={full_id!r}"
                )

    # Regras de ExecutionFence
    fence_a = binding.get("execution_fence_rules")
    fence_b = parallel.get("execution_fence")
    if not isinstance(fence_a, dict) or not isinstance(fence_b, dict):
        errors.append(
            f"blocos execution_fence_rules/execution_fence ausentes ou inválidos em {source_label}"
        )
    elif not _strict_json_equal(fence_a, fence_b):
        errors.append(
            f"divergência de equivalência ASFC-v0.1 em {source_label}: "
            f"asfc_v01_readonly_binding.execution_fence_rules != "
            f"asfc_authority_serialization_and_fencing.execution_fence"
        )

    # Regras de EffectReconciliation
    rec_a = binding.get("effect_reconciliation_rules")
    rec_b = parallel.get("effect_reconciliation")
    if not isinstance(rec_a, dict) or not isinstance(rec_b, dict):
        errors.append(
            f"blocos effect_reconciliation_rules/effect_reconciliation ausentes ou inválidos "
            f"em {source_label}"
        )
    else:
        expected_keys_a = set(ASFC_SHARED_RECONCILIATION_KEYS)
        expected_keys_b = expected_keys_a | {"unknown_effect_disposition"}
        if set(rec_a.keys()) != expected_keys_a:
            errors.append(
                f"chaves inesperadas em {source_label} "
                f"(asfc_v01_readonly_binding.effect_reconciliation_rules): {sorted(rec_a.keys())!r}"
            )
        if set(rec_b.keys()) != expected_keys_b:
            errors.append(
                f"chaves inesperadas em {source_label} "
                f"(asfc_authority_serialization_and_fencing.effect_reconciliation): "
                f"{sorted(rec_b.keys())!r}"
            )
        for shared_key in ASFC_SHARED_RECONCILIATION_KEYS:
            if shared_key in rec_a and shared_key in rec_b:
                if not _strict_json_equal(rec_a[shared_key], rec_b[shared_key]):
                    errors.append(
                        f"divergência de equivalência ASFC-v0.1 em {source_label}: "
                        f"effect_reconciliation_rules.{shared_key}={rec_a[shared_key]!r} != "
                        f"effect_reconciliation.{shared_key}={rec_b[shared_key]!r}"
                    )
        disposition = rec_b.get("unknown_effect_disposition")
        unknown_rule = rec_a.get("unknown_effect_rule")
        if (
            not isinstance(disposition, str)
            or disposition != "QUARANTINE_OR_RECONCILE"
            or not isinstance(unknown_rule, str)
            or not unknown_rule.endswith(f"=> {disposition}")
        ):
            errors.append(
                f"divergência de equivalência ASFC-v0.1 em {source_label}: "
                f"effect_reconciliation.unknown_effect_disposition={disposition!r} "
                f"incompatível com unknown_effect_rule={unknown_rule!r}"
            )

    # Travas epistêmicas
    locks_a = binding.get("epistemic_locks")
    locks_b = parallel.get("upstream_epistemic_locks")
    if not isinstance(locks_a, dict) or not isinstance(locks_b, dict):
        errors.append(
            f"blocos epistemic_locks/upstream_epistemic_locks ausentes ou inválidos em {source_label}"
        )
    elif not _strict_json_equal(locks_a, locks_b):
        errors.append(
            f"divergência de equivalência ASFC-v0.1 em {source_label}: "
            f"asfc_v01_readonly_binding.epistemic_locks != "
            f"asfc_authority_serialization_and_fencing.upstream_epistemic_locks"
        )

    return errors


def validate_contract_locks_text(
    contract_name: str,
    content: str,
    required_locks: Sequence[str],
) -> list[str]:
    """Valida travas obrigatórias e ausência de promoções prematuras em texto de contrato."""
    errors: list[str] = []
    if not content or not content.strip():
        return [f"contrato vazio: {contract_name}"]

    for lock_literal in required_locks:
        if lock_literal not in content:
            errors.append(f"trava obrigatória ausente em {contract_name}: {lock_literal}")

    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in content:
            errors.append(f"promoção prematura proibida em {contract_name}: {forbidden}")

    return errors


def check_locks(repo_root: Path = REPO_ROOT_DEFAULT) -> dict[str, Any]:
    """Valida em modo fail-closed todas as travas F0 obrigatórias em disco."""
    errors: list[str] = []
    checked_contracts: list[str] = []

    for rel_path, required_locks in ARKHE_LINUX_LOCK_CONTRACTS.items():
        full_path = repo_root / rel_path
        checked_contracts.append(rel_path.as_posix())
        if not full_path.is_file():
            errors.append(f"contrato obrigatório ausente: {rel_path.as_posix()}")
            continue
        content = full_path.read_text(encoding="utf-8")
        errors.extend(validate_contract_locks_text(rel_path.as_posix(), content, required_locks))

    def _validate_schema_locks(
        schema_rel: Path,
        expected_locks: dict[str, str],
        *,
        locks_field: str = "status_locks",
    ) -> None:
        schema_path = repo_root / schema_rel
        try:
            schema = load_strict_json_object(schema_path)
        except VerificationError as exc:
            errors.append(str(exc))
            return
        meta = schema.get("x-arkhe-contract")
        if not isinstance(meta, dict):
            errors.append(f"bloco x-arkhe-contract ausente ou inválido em {schema_rel.as_posix()}")
            return
        status_locks = meta.get(locks_field)
        if not isinstance(status_locks, dict):
            errors.append(f"x-arkhe-contract.{locks_field} ausente em {schema_rel.as_posix()}")
            return
        for lock_key, expected_val in expected_locks.items():
            actual_val = status_locks.get(lock_key)
            if actual_val != expected_val:
                errors.append(
                    f"trava divergente em {schema_rel.as_posix()} "
                    f"({lock_key}): esperado {expected_val!r}, obtido {actual_val!r}"
                )

    def _validate_state_json_locks(
        json_rel: Path,
        locks_field: str,
        expected_locks: dict[str, Any],
    ) -> None:
        json_path = repo_root / json_rel
        try:
            payload = load_strict_json_object(json_path)
        except VerificationError as exc:
            errors.append(str(exc))
            return
        locks_obj = payload.get(locks_field)
        if not isinstance(locks_obj, dict):
            errors.append(f"bloco {locks_field} ausente ou inválido em {json_rel.as_posix()}")
            return
        for lock_key, expected_val in expected_locks.items():
            if lock_key not in locks_obj:
                errors.append(
                    f"trava obrigatória ausente em {json_rel.as_posix()} ({locks_field}.{lock_key})"
                )
                continue
            actual_val = locks_obj.get(lock_key)
            if actual_val != expected_val or type(actual_val) is not type(expected_val):
                errors.append(
                    f"trava divergente em {json_rel.as_posix()} "
                    f"({locks_field}.{lock_key}): esperado {expected_val!r}, obtido {actual_val!r}"
                )

    def _validate_bridge_asfc_binding(json_rel: Path) -> None:
        json_path = repo_root / json_rel
        try:
            payload = load_strict_json_object(json_path)
        except VerificationError as exc:
            errors.append(str(exc))
            return
        if "asfc_authority_serialization_and_fencing" in payload:
            errors.append(
                f"chave legada/duplicada proibida em {json_rel.as_posix()}: "
                "asfc_authority_serialization_and_fencing (use exclusivamente o bloco SSOT "
                "asfc_v01_readonly_binding)"
            )
        binding = payload.get("asfc_v01_readonly_binding")
        if not isinstance(binding, dict):
            errors.append(
                f"bloco asfc_v01_readonly_binding ausente ou inválido em {json_rel.as_posix()}"
            )
            return

        expected_top = {
            "source_loop": "dHi93Ie89Sc",
            "short_id": "ASFC-v0.1",
            "delta_id": "RA-01.2",
            "access_mode": "READ_ONLY",
            "mutation_policy": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
            "canonical_asfc_schema_mutated": False,
            "gate_g0_mutation_allowed": False,
        }
        for key, expected_val in expected_top.items():
            actual_val = binding.get(key)
            if actual_val != expected_val or type(actual_val) is not type(expected_val):
                errors.append(
                    f"trava ASFC-v0.1 divergente em {json_rel.as_posix()} "
                    f"(asfc_v01_readonly_binding.{key}): esperado {expected_val!r}, "
                    f"obtido {actual_val!r}"
                )

        if binding.get("arkhe_linux_bound_invariants") != list(
            ASFC_REQUIRED_ARKHE_LINUX_BOUND_INVARIANTS
        ):
            errors.append(
                f"trava ASFC-v0.1 divergente em {json_rel.as_posix()} "
                "(asfc_v01_readonly_binding.arkhe_linux_bound_invariants): esperado "
                f"{list(ASFC_REQUIRED_ARKHE_LINUX_BOUND_INVARIANTS)!r}, "
                f"obtido {binding.get('arkhe_linux_bound_invariants')!r}"
            )

        if binding.get("bound_selinux_domains") != list(ASFC_REQUIRED_BOUND_SELINUX_DOMAINS):
            errors.append(
                f"trava ASFC-v0.1 divergente em {json_rel.as_posix()} "
                "(asfc_v01_readonly_binding.bound_selinux_domains): esperado "
                f"{list(ASFC_REQUIRED_BOUND_SELINUX_DOMAINS)!r}, "
                f"obtido {binding.get('bound_selinux_domains')!r}"
            )

        fence_rules = binding.get("execution_fence_rules")
        if not isinstance(fence_rules, dict):
            errors.append(
                f"bloco execution_fence_rules ausente em {json_rel.as_posix()} "
                "(asfc_v01_readonly_binding)"
            )
        else:
            if fence_rules.get("fencing_is_rollback") is not False:
                errors.append(
                    f"trava ASFC-v0.1 violada em {json_rel.as_posix()} "
                    "(execution_fence_rules.fencing_is_rollback deve ser False)"
                )
            if fence_rules.get("fencing_semantics_lock") != "FENCING != ROLLBACK":
                errors.append(
                    f"trava ASFC-v0.1 violada em {json_rel.as_posix()} "
                    "(execution_fence_rules.fencing_semantics_lock deve ser 'FENCING != ROLLBACK')"
                )

        rec_rules = binding.get("effect_reconciliation_rules")
        if not isinstance(rec_rules, dict):
            errors.append(
                f"bloco effect_reconciliation_rules ausente em {json_rel.as_posix()} "
                "(asfc_v01_readonly_binding)"
            )
        else:
            if (
                rec_rules.get("unknown_effect_rule")
                != "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE"
            ):
                errors.append(
                    f"trava ASFC-v0.1 violada em {json_rel.as_posix()} "
                    "(effect_reconciliation_rules.unknown_effect_rule deve ser "
                    "'EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE')"
                )
            if rec_rules.get("automatic_retry_allowed_on_unknown") is not False:
                errors.append(
                    f"trava ASFC-v0.1 violada em {json_rel.as_posix()} "
                    "(effect_reconciliation_rules.automatic_retry_allowed_on_unknown deve ser False)"
                )
            if rec_rules.get("blind_retry_prohibited") is not True:
                errors.append(
                    f"trava ASFC-v0.1 violada em {json_rel.as_posix()} "
                    "(effect_reconciliation_rules.blind_retry_prohibited deve ser True)"
                )

        accepted_models = binding.get("accepted_revocation_models")
        if (
            not isinstance(accepted_models, list)
            or "SNAPSHOT_ONLY" in accepted_models
            or accepted_models
            != [
                "SHARED_AUTHORITY_ORDER",
                "SOURCE_PREPARE_AND_FENCE",
                "AUTHORITY_INGESTION_ORDER",
            ]
        ):
            errors.append(
                f"trava ASFC-v0.1 violada em {json_rel.as_posix()} "
                "(asfc_v01_readonly_binding.accepted_revocation_models diverge ou aceita SNAPSHOT_ONLY)"
            )

        rejected_models = binding.get("rejected_revocation_models")
        if rejected_models != {"SNAPSHOT_ONLY": "REVOCATION_COVERAGE_NOT_ESTABLISHED"}:
            errors.append(
                f"trava ASFC-v0.1 violada em {json_rel.as_posix()} "
                "(asfc_v01_readonly_binding.rejected_revocation_models deve rejeitar SNAPSHOT_ONLY)"
            )

        asfc_locks = binding.get("epistemic_locks")
        if not isinstance(asfc_locks, dict):
            errors.append(
                f"bloco epistemic_locks ausente em {json_rel.as_posix()} "
                "(asfc_v01_readonly_binding)"
            )
        else:
            for lock_key, expected_val in ASFC_SCHEMA_REQUIRED_LOCKS.items():
                actual_val = asfc_locks.get(lock_key)
                if actual_val != expected_val:
                    errors.append(
                        f"trava epistêmica ASFC-v0.1 divergente em {json_rel.as_posix()} "
                        f"(asfc_v01_readonly_binding.epistemic_locks.{lock_key}): "
                        f"esperado {expected_val!r}, obtido {actual_val!r}"
                    )

        errors.extend(
            validate_bridge_asfc_blocks_equivalence(
                payload,
                source_label=json_rel.as_posix(),
            )
        )

    checked_state_jsons: list[str] = []
    for state_json_rel, (locks_field, expected_locks) in ARKHE_LINUX_STATE_JSON_LOCKS.items():
        checked_state_jsons.append(state_json_rel.as_posix())
        _validate_state_json_locks(state_json_rel, locks_field, expected_locks)

    _validate_bridge_asfc_binding(GOVERNANCE_MAC_BRIDGE_REL_PATH)
    _validate_schema_locks(
        ASFC_SCHEMA_REL_PATH,
        ASFC_SCHEMA_REQUIRED_LOCKS,
        locks_field="epistemic_locks",
    )

    if (repo_root / BOOT_RIM_SCHEMA_REL_PATH).is_file():
        _validate_schema_locks(
            BOOT_RIM_SCHEMA_REL_PATH,
            BOOT_RIM_SCHEMA_REQUIRED_LOCKS,
            locks_field="mandatory_locks",
        )
    _validate_schema_locks(DNS_SCHEMA_REL_PATH, DNS_VALIDATION_MANIFEST_REQUIRED_LOCKS)
    for extra_schema_rel, expected_locks in ADDITIONAL_DNS_SCHEMA_LOCKS.items():
        if (repo_root / extra_schema_rel).is_file():
            _validate_schema_locks(extra_schema_rel, expected_locks)

    if errors:
        joined = "\n - ".join(errors)
        raise VerificationError(
            f"FAIL_CLOSED: violação de travas obrigatórias ARKHE-LINUX:\n - {joined}"
        )

    return {
        "check": "locks",
        "status": "PASS",
        "contracts_checked": len(checked_contracts),
        "state_jsons_checked": len(checked_state_jsons),
        "required_locks": [f"{k}={v}" for k, v in REQUIRED_STATUS_LOCKS.items()],
    }


# ---------------------------------------------------------------------------
# 2. Replay Determinístico TPM 2.0 SHA-256 + Quote/Nonce/AK (--verify-boot-rim)
# ---------------------------------------------------------------------------


def compute_composite_pcr_digest(pcr_map: dict[int, str]) -> str:
    """Calcula resumo SHA-256 composto determinístico sobre os PCRs ordenados por índice."""
    hasher = hashlib.sha256()
    for pcr_idx in sorted(pcr_map):
        hasher.update(pcr_idx.to_bytes(4, "big"))
        hasher.update(bytes.fromhex(pcr_map[pcr_idx]))
    return hasher.hexdigest()


def sign_synthetic_quote(
    qualifying_nonce_hex: str,
    pcr_composite_digest: str,
    ak_id: str,
    secret: bytes = _SYNTHETIC_AK_SECRET,
) -> str:
    """Calcula MAC determinístico da estrutura de Quote para verificação offline."""
    payload = json.dumps(
        {
            "ak_id": ak_id,
            "pcr_composite_digest": pcr_composite_digest,
            "qualifying_nonce_hex": qualifying_nonce_hex,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def compute_event_log_digest_sha256(events: Sequence[dict[str, Any]]) -> str:
    """Calcula digest SHA-256 determinístico sobre as entradas ordenadas do Event Log."""
    canonical = json.dumps(events, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_hex(canonical)


def replay_tpm2_event_log_sha256(events: Any) -> tuple[str, dict[int, str]]:
    """Executa replay determinístico de Event Log TPM 2.0 SHA-256 em modo fail-closed.

    Retorna `(status, pcr_digests)`:
    - `OK`: replay completo e íntegro.
    - `INDETERMINATE`: log ausente, vazio ou truncado.
    - `REJECTED`: algoritmo proibido (ex.: SHA-1), ordem quebrada, PCR fora de 0..23 ou digest inválido.
    """
    if not isinstance(events, list) or not events:
        return "INDETERMINATE", {}

    pcrs: dict[int, bytes] = {}
    for expected_seq, entry in enumerate(events):
        if not isinstance(entry, dict):
            return "REJECTED", {}

        if entry.get("truncated") is True:
            return "INDETERMINATE", {}

        seq = entry.get("sequence_index")
        if isinstance(seq, bool) or seq != expected_seq:
            return "REJECTED", {}

        if "hash_alg" in entry and entry.get("hash_alg") != "SHA-256":
            return "REJECTED", {}

        pcr_index = entry.get("pcr_index")
        if (
            not isinstance(pcr_index, int)
            or isinstance(pcr_index, bool)
            or pcr_index < 0
            or pcr_index > 23
        ):
            return "REJECTED", {}

        digest_hex = entry.get("digest_sha256")
        if not _is_valid_sha256_hex(digest_hex):
            return "REJECTED", {}

        prev = pcrs.get(pcr_index, bytes(32))
        pcrs[pcr_index] = hashlib.sha256(prev + bytes.fromhex(digest_hex)).digest()

    return "OK", {idx: raw.hex() for idx, raw in pcrs.items()}


def _normalize_expected_pcr_digests(raw_expected: Any) -> dict[int, str] | None:
    """Normaliza mapa de PCRs esperados aceitando chaves inteiras ou strings decimais estritas."""
    if not isinstance(raw_expected, dict) or not raw_expected:
        return None

    normalized: dict[int, str] = {}
    for raw_key, digest_val in raw_expected.items():
        if isinstance(raw_key, bool):
            return None
        if isinstance(raw_key, int):
            if raw_key < 0 or raw_key > 23:
                return None
            pcr_idx = raw_key
        elif isinstance(raw_key, str) and _NON_NEG_INT_RE.fullmatch(raw_key):
            pcr_idx = int(raw_key)
            if pcr_idx > 23:
                return None
        else:
            return None

        if pcr_idx in normalized or not _is_valid_sha256_hex(digest_val):
            return None
        normalized[pcr_idx] = digest_val
    return normalized


def evaluate_boot_rim_state(
    bundle: dict[str, Any],
    *,
    expected_nonce_hex: str | None = None,
    consumed_nonces: set[str] | None = None,
    ak_secret: bytes = _SYNTHETIC_AK_SECRET,
) -> str:
    """Avalia payload Boot RIM (schema oficial ARKHE-LINUX-BOOT-RIM-v0.1) em modo fail-closed."""
    if not isinstance(bundle, dict):
        return "INDETERMINATE"

    if _find_disallowed_line_break_paths(bundle):
        return "REJECTED"

    evidence = bundle.get("evidence")
    if not isinstance(evidence, dict):
        return "INDETERMINATE"

    # 1. Modo de recuperação isolado ou quarentena (nunca promove para VERIFIED_WITHIN_SCOPE)
    if evidence.get("boot_integrity_state") == "QUARANTINED":
        return "QUARANTINED"
    if evidence.get("uki_signer_key_id") == "ARKHE-RECOVERY-SIGNING-KEY":
        if evidence.get("boot_integrity_state") == "RECOVERY_BOOTED":
            return "RECOVERY_BOOTED"
        return "REJECTED"

    # 2. Falhas críticas que exigem modo de recuperação isolado
    if evidence.get("bootloader_chain_status") == "CORRUPTED":
        return "RECOVERY_REQUIRED"
    if evidence.get("rootfs_integrity_state") == "CORRUPTED":
        return "RECOVERY_REQUIRED"

    # 3. Banco de hash TPM (SHA-256 exclusivo; SHA-1 proibido)
    if bundle.get("hash_bank") != "SHA-256" or evidence.get("tpm_hash_bank") != "SHA-256":
        return "REJECTED"

    # 4. Política de boot verificado, UKI, cmdline, lockdown, módulos e rootfs
    sb_state = evidence.get("uefi_secure_boot_state")
    if sb_state == "UNKNOWN":
        return "INDETERMINATE"
    if sb_state != "ENFORCING":
        return "REJECTED"

    if evidence.get("bootloader_chain_status") != "VERIFIED":
        return "INDETERMINATE"

    if evidence.get("uki_signer_key_id") != "ARKHE-BOOT-SIGNING-KEY":
        return "REJECTED"

    uki_ref = bundle.get("uki_reference")
    if not isinstance(uki_ref, dict):
        return "INDETERMINATE"
    if evidence.get("uki_digest_sha256") != uki_ref.get("uki_digest_sha256"):
        return "REJECTED"

    cmdline_effective = evidence.get("kernel_cmdline_effective")
    if not isinstance(cmdline_effective, str) or not cmdline_effective.strip():
        return "INDETERMINATE"
    if not hmac.compare_digest(
        _sha256_hex(cmdline_effective.encode("utf-8")),
        str(uki_ref.get("cmdline_digest_sha256", "")),
    ):
        return "REJECTED"

    lockdown_mode = evidence.get("kernel_lockdown_mode")
    if lockdown_mode == "UNKNOWN":
        return "INDETERMINATE"
    if lockdown_mode not in ("integrity", "confidentiality"):
        return "REJECTED"

    module_state = evidence.get("kernel_module_enforcement_state")
    if module_state == "UNKNOWN":
        return "INDETERMINATE"
    if module_state != "ENFORCED_SIGNED_ONLY":
        return "REJECTED"

    if evidence.get("rootfs_integrity_state") != "VERIFIED":
        return "INDETERMINATE"

    # 5. Honestidade epistêmica de anti-rollback (AL-BOOT-I10) e janela temporal
    ar_status = evidence.get("anti_rollback_status")
    ar_ref = bundle.get("anti_rollback_reference")
    if ar_status not in ("ENFORCED", "NOT_ENFORCED"):
        return "INDETERMINATE"
    if ar_status == "ENFORCED" and (
        not isinstance(ar_ref, dict) or ar_ref.get("hardware_counter_required") is not True
    ):
        return "REJECTED"

    validity = bundle.get("validity_window")
    if not isinstance(validity, dict):
        return "INDETERMINATE"
    issued_raw = validity.get("issued_at_utc")
    expires_raw = validity.get("expires_at_utc")
    if not isinstance(issued_raw, str) or not isinstance(expires_raw, str):
        return "INDETERMINATE"
    if not _UTC_ISO_RE.fullmatch(issued_raw) or not _UTC_ISO_RE.fullmatch(expires_raw):
        return "REJECTED"
    try:
        issued_dt = datetime.fromisoformat(issued_raw.replace("Z", "+00:00"))
        expires_dt = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
    except ValueError:
        return "REJECTED"
    if expires_dt <= issued_dt:
        return "REJECTED"

    # 6. Referência do perfil PCR
    if (
        bundle.get("pcr_profile_ref") != "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1"
        or evidence.get("tpm_pcr_profile_ref") != "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1"
    ):
        return "INDETERMINATE"

    # 7. Replay determinístico do Event Log TPM 2.0 SHA-256
    events = bundle.get("expected_event_log_entries")
    replay_status, replayed_pcrs = replay_tpm2_event_log_sha256(events)
    if replay_status != "OK":
        return replay_status

    expected_log_digest = compute_event_log_digest_sha256(events)
    evidence_log_digest = evidence.get("tpm_event_log_digest_sha256")
    if not isinstance(evidence_log_digest, str) or not hmac.compare_digest(
        evidence_log_digest, expected_log_digest
    ):
        return "REJECTED"

    expected_pcrs = _normalize_expected_pcr_digests(bundle.get("expected_pcr_digests"))
    if expected_pcrs is None:
        return "INDETERMINATE"
    for pcr_idx, expected_digest in expected_pcrs.items():
        if pcr_idx not in replayed_pcrs:
            return "INDETERMINATE"
        if not hmac.compare_digest(replayed_pcrs[pcr_idx], expected_digest):
            return "REJECTED"

    # 8. Verificação de Quote TPM 2.0 com challenge_nonce anti-replay (>= 32 bytes) e AK
    quote = evidence.get("attestation_quote_envelope")
    if not isinstance(quote, dict):
        return "INDETERMINATE"

    if quote.get("ak_key_role") != "ARKHE-ATTESTATION-AK":
        return "REJECTED"
    if quote.get("ak_cert_chain_verified") is not True:
        return "INDETERMINATE"

    nonce_hex = quote.get("challenge_nonce")
    target_nonce_hex = expected_nonce_hex if expected_nonce_hex is not None else nonce_hex
    if not isinstance(nonce_hex, str) or not isinstance(target_nonce_hex, str):
        return "REJECTED"
    try:
        nonce_bytes = bytes.fromhex(nonce_hex)
    except ValueError:
        return "REJECTED"
    if len(nonce_bytes) < 32:
        return "REJECTED"
    if consumed_nonces is not None and nonce_hex in consumed_nonces:
        return "REJECTED"
    if not hmac.compare_digest(nonce_hex, target_nonce_hex):
        return "REJECTED"

    replayed_composite = compute_composite_pcr_digest(
        {idx: replayed_pcrs[idx] for idx in expected_pcrs}
    )
    quote_composite = quote.get("pcr_composite_digest_sha256")
    if not isinstance(quote_composite, str) or not hmac.compare_digest(
        quote_composite, replayed_composite
    ):
        return "REJECTED"

    ak_id = quote.get("ak_id")
    signature_hex = quote.get("quote_signature_hex")
    if not isinstance(ak_id, str) or not ak_id or not isinstance(signature_hex, str):
        return "REJECTED"

    expected_sig = sign_synthetic_quote(
        qualifying_nonce_hex=nonce_hex,
        pcr_composite_digest=quote_composite,
        ak_id=ak_id,
        secret=ak_secret,
    )
    if not hmac.compare_digest(signature_hex, expected_sig):
        return "REJECTED"

    # 9. Trava de congelamento PCR/TPM (AL-PCR-I05): SPECIFIED_DRAFT ou NOT_FROZEN -> INDETERMINATE
    if (
        bundle.get("pcr_profile_status") in ("NOT_SPECIFIED", "SPECIFIED_DRAFT")
        or bundle.get("pcr_profile_status") != "FROZEN"
        or bundle.get("tpm_profile_status") == "NOT_FROZEN"
        or bundle.get("tpm_profile_status") != "FROZEN"
    ):
        return "INDETERMINATE"

    if consumed_nonces is not None:
        consumed_nonces.add(nonce_hex)

    return "VERIFIED_WITHIN_SCOPE"


def verify_boot_rim_file(
    bundle_path: Path,
    *,
    repo_root: Path = REPO_ROOT_DEFAULT,
    expected_nonce_hex: str | None = None,
    consumed_nonces: set[str] | None = None,
    ak_secret: bytes = _SYNTHETIC_AK_SECRET,
) -> dict[str, Any]:
    """Carrega payload Boot RIM do disco, valida contra o schema oficial e executa replay TPM 2.0."""
    bundle = load_strict_json_object(bundle_path)
    line_break_paths = _find_disallowed_line_break_paths(bundle)
    if line_break_paths:
        raise VerificationError(
            f"FAIL_CLOSED: verificação Boot RIM rejeitada para {bundle_path.as_posix()}: "
            f"estado=REJECTED (quebra de linha proibida em {line_break_paths[0]})"
        )
    validator = load_boot_rim_validator(repo_root)
    verify_schema_payload(
        bundle,
        validator=validator,
        artifact_label="payload Boot RIM",
        source_label=bundle_path.as_posix(),
    )

    state = evaluate_boot_rim_state(
        bundle,
        expected_nonce_hex=expected_nonce_hex,
        consumed_nonces=consumed_nonces,
        ak_secret=ak_secret,
    )
    if state != "VERIFIED_WITHIN_SCOPE":
        raise VerificationError(
            f"FAIL_CLOSED: verificação Boot RIM rejeitada para {bundle_path.as_posix()}: "
            f"estado={state}"
        )

    return {
        "check": "boot_rim",
        "path": bundle_path.as_posix(),
        "status": "PASS",
        "state": state,
        "rim_id": bundle.get("rim_id", "UNKNOWN"),
    }


# ---------------------------------------------------------------------------
# 3. Validação Draft 2020-12 Fechada (Boot RIM e 3 Schemas DNS)
# ---------------------------------------------------------------------------


def _build_utc_format_checker() -> FormatChecker:
    """Constrói FormatChecker com validação estrita de date-time UTC (RFC 3339)."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_utc_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not _UTC_ISO_RE.fullmatch(value):
            raise ValueError(f"timestamp UTC ISO-8601 inválido: {value!r}")
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True

    return checker


def _verify_all_object_schemas_closed(node: Any, path: str = "$") -> None:
    """Garante em modo fail-closed que todo objeto no schema declara `additionalProperties: false`."""
    if isinstance(node, dict):
        if node.get("type") == "object" and ("properties" in node or "patternProperties" in node):
            if node.get("additionalProperties") is not False:
                raise VerificationError(
                    f"FAIL_CLOSED: objeto em {path} deve declarar additionalProperties=false"
                )
        for key, value in node.items():
            if key in {"if", "then", "else", "not"}:
                continue
            _verify_all_object_schemas_closed(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _verify_all_object_schemas_closed(item, f"{path}[{idx}]")


def load_closed_schema_validator(
    schema_rel_path: Path,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> Draft202012Validator:
    """Carrega, meta-valida (Draft 2020-12) e verifica fechamento de todos os objetos do schema."""
    schema_path = repo_root / schema_rel_path
    schema = load_strict_json_object(schema_path)
    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        raise VerificationError(
            f"FAIL_CLOSED: $schema divergente em {schema_path.as_posix()}: {schema.get('$schema')!r}"
        )
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise VerificationError(
            f"FAIL_CLOSED: metasschema Draft 2020-12 inválido em {schema_path.as_posix()}: {exc.message}"
        ) from exc

    defs = schema.get("$defs")
    if not isinstance(defs, dict) or not defs:
        raise VerificationError(
            f"FAIL_CLOSED: bloco $defs ausente ou vazio em {schema_path.as_posix()}"
        )
    _verify_all_object_schemas_closed(schema, "$")
    return Draft202012Validator(schema, format_checker=_build_utc_format_checker())


def load_boot_rim_validator(repo_root: Path = REPO_ROOT_DEFAULT) -> Draft202012Validator:
    """Carrega e valida o schema fechado `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`."""
    return load_closed_schema_validator(BOOT_RIM_SCHEMA_REL_PATH, repo_root)


def load_dns_validator(repo_root: Path = REPO_ROOT_DEFAULT) -> Draft202012Validator:
    """Carrega, meta-valida (Draft 2020-12) e retorna o validador de manifesto DNS fechado."""
    return load_closed_schema_validator(DNS_SCHEMA_REL_PATH, repo_root)


def load_dns_inventory_validator(repo_root: Path = REPO_ROOT_DEFAULT) -> Draft202012Validator:
    """Carrega e valida o schema fechado de inventário de rede do host DNS."""
    return load_closed_schema_validator(DNS_INVENTORY_SCHEMA_REL_PATH, repo_root)


def load_dns_egress_validator(repo_root: Path = REPO_ROOT_DEFAULT) -> Draft202012Validator:
    """Carrega e valida o schema fechado de proposta de política de egresso DNS."""
    return load_closed_schema_validator(DNS_EGRESS_SCHEMA_REL_PATH, repo_root)


def verify_schema_payload(
    payload: dict[str, Any],
    *,
    validator: Draft202012Validator,
    artifact_label: str,
    source_label: str,
) -> None:
    """Valida payload JSON contra schema Draft 2020-12 fechado em modo fail-closed."""
    line_break_paths = _find_disallowed_line_break_paths(payload)
    if line_break_paths:
        raise VerificationError(
            f"FAIL_CLOSED: {artifact_label} inválido ({source_label}) em "
            f"{line_break_paths[0]}: quebra de linha (\\n/\\r) proibida"
        )
    errors = sorted(
        validator.iter_errors(payload),
        key=lambda err: (list(err.absolute_path), err.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.absolute_path) or "$"
        raise VerificationError(
            f"FAIL_CLOSED: {artifact_label} inválido ({source_label}) em {location}: {first.message}"
        )


def verify_dns_manifest_payload(
    payload: dict[str, Any],
    *,
    validator: Draft202012Validator,
    source_label: str,
) -> None:
    """Valida payload DNS contra o schema Draft 2020-12 fechado em modo fail-closed."""
    verify_schema_payload(
        payload,
        validator=validator,
        artifact_label="manifesto DNS",
        source_label=source_label,
    )


def verify_dns_manifest_file(
    manifest_path: Path,
    *,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> dict[str, Any]:
    """Carrega manifesto DNS JSON do disco e valida contra o schema Draft 2020-12."""
    validator = load_dns_validator(repo_root)
    payload = load_strict_json_object(manifest_path)
    verify_dns_manifest_payload(payload, validator=validator, source_label=manifest_path.as_posix())
    return {
        "check": "dns_manifest",
        "path": manifest_path.as_posix(),
        "status": "PASS",
        "schema_id": payload.get("schema_id", "UNKNOWN"),
    }


def verify_dns_inventory_file(
    inventory_path: Path,
    *,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> dict[str, Any]:
    """Carrega inventário de rede do host DNS do disco e valida contra o schema Draft 2020-12."""
    validator = load_dns_inventory_validator(repo_root)
    payload = load_strict_json_object(inventory_path)
    verify_schema_payload(
        payload,
        validator=validator,
        artifact_label="inventário de rede DNS",
        source_label=inventory_path.as_posix(),
    )
    return {
        "check": "dns_inventory",
        "path": inventory_path.as_posix(),
        "status": "PASS",
        "schema_id": payload.get("schema_id", "UNKNOWN"),
    }


def verify_dns_egress_file(
    egress_path: Path,
    *,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> dict[str, Any]:
    """Carrega proposta de política de egresso DNS do disco e valida contra o schema Draft 2020-12."""
    validator = load_dns_egress_validator(repo_root)
    payload = load_strict_json_object(egress_path)
    verify_schema_payload(
        payload,
        validator=validator,
        artifact_label="proposta de política de egresso DNS",
        source_label=egress_path.as_posix(),
    )
    return {
        "check": "dns_egress",
        "path": egress_path.as_posix(),
        "status": "PASS",
        "schema_id": payload.get("schema_id", "UNKNOWN"),
    }


# ---------------------------------------------------------------------------
# 4. Autoteste Determinístico Offline (--self-test)
# ---------------------------------------------------------------------------


def build_synthetic_boot_rim_bundle(
    *,
    pcr_profile_status: str = "FROZEN",
    tpm_profile_status: str = "FROZEN",
    boot_integrity_state: str | None = None,
) -> dict[str, Any]:
    """Constrói payload Boot RIM sintético em conformidade integral com ARKHE-LINUX-BOOT-RIM-v0.1.schema.json."""
    cmdline = "ro lockdown=integrity quiet"
    events = [
        {
            "sequence_index": 0,
            "pcr_index": 0,
            "event_type": "EV_S_CRTM_VERSION",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-uefi-firmware-v0.1"),
            "component_role": "uefi_firmware",
            "required": True,
        },
        {
            "sequence_index": 1,
            "pcr_index": 4,
            "event_type": "EV_EFI_BOOT_SERVICES_APPLICATION",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-shim-and-boot-manager-v0.1"),
            "component_role": "shim_boot_manager",
            "required": True,
        },
        {
            "sequence_index": 2,
            "pcr_index": 4,
            "event_type": "EV_IPL",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-uki-bundle-v0.1"),
            "component_role": "uki_systemd_stub_kernel_initramfs_cmdline_metadata",
            "required": True,
        },
        {
            "sequence_index": 3,
            "pcr_index": 7,
            "event_type": "EV_EFI_VARIABLE_DRIVER_CONFIG",
            "digest_sha256": _sha256_hex(b"arkhe-synthetic-secure-boot-policy-v0.1"),
            "component_role": "uefi_secure_boot_policy",
            "required": True,
        },
    ]
    replay_status, expected_pcrs = replay_tpm2_event_log_sha256(events)
    if replay_status != "OK":
        raise VerificationError(
            f"FAIL_CLOSED: replay sintético falhou internamente: {replay_status}"
        )

    nonce_hex = _sha256_hex(b"fresh-challenge-nonce-session-001")
    ak_id = "ak-synthetic-platform-001"
    composite = compute_composite_pcr_digest(expected_pcrs)
    sig_hex = sign_synthetic_quote(nonce_hex, composite, ak_id)
    uki_digest = _sha256_hex(b"arkhe-synthetic-signed-uki-pe-coff")

    resolved_state = boot_integrity_state
    if resolved_state is None:
        if pcr_profile_status == "FROZEN" and tpm_profile_status == "FROZEN":
            resolved_state = "VERIFIED_WITHIN_SCOPE"
        else:
            resolved_state = "INDETERMINATE"

    return {
        "rim_schema_version": "arkhe.linux.boot.rim.v0.1-draft",
        "rim_id": "rim-arkhe-linux-x86_64-synthetic-001",
        "release_identifier": "arkhe-linux-26.04-draft-0.1",
        "target_architecture": "x86_64",
        "pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
        "pcr_profile_status": pcr_profile_status,
        "tpm_profile_status": tpm_profile_status,
        "hash_bank": "SHA-256",
        "key_roles": list(REQUIRED_FIVE_KEY_ROLES),
        "uki_reference": {
            "systemd_stub_digest_sha256": _sha256_hex(b"arkhe-synthetic-systemd-stub-v0.1"),
            "kernel_digest_sha256": _sha256_hex(b"arkhe-synthetic-vmlinuz-v0.1"),
            "initramfs_digest_sha256": _sha256_hex(b"arkhe-synthetic-initramfs-v0.1"),
            "cmdline_digest_sha256": _sha256_hex(cmdline.encode("utf-8")),
            "metadata_digest_sha256": _sha256_hex(b"arkhe-synthetic-os-release-sbat-v0.1"),
            "uki_digest_sha256": uki_digest,
            "uki_signer_key_id": "ARKHE-BOOT-SIGNING-KEY",
            "security_version_number": 1,
        },
        "expected_event_log_entries": events,
        "expected_pcr_digests": {str(idx): digest for idx, digest in expected_pcrs.items()},
        "quote_verification_policy": {
            "min_nonce_bytes": 32,
            "ak_key_role": "ARKHE-ATTESTATION-AK",
            "require_ak_cert_chain": True,
            "require_event_log_quote_match": True,
            "reject_sha1_only": True,
        },
        "anti_rollback_reference": {
            "minimum_svn": 1,
            "hardware_counter_required": False,
            "fallback_status": "NOT_ENFORCED",
        },
        "rim_signature": {
            "signer_key_role": "ARKHE-ROOT-RELEASE-KEY",
            "signature_algorithm": "Ed25519",
            "signature_hex": "a" * 128,
        },
        "validity_window": {
            "issued_at_utc": "2026-12-31T00:00:00Z",
            "expires_at_utc": "2027-06-30T23:59:59Z",
        },
        "evidence": {
            "evidence_schema_version": "arkhe.linux.boot.evidence.v0.1-draft",
            "boot_session_id": "boot-session-x86_64-synthetic-001",
            "timestamp_utc": "2026-12-31T12:00:00Z",
            "platform_identity_ref": "AOS-HW-REF-001:synthetic-node-01",
            "uefi_secure_boot_state": "ENFORCING",
            "uefi_trust_variables_digest": _sha256_hex(b"pk-kek-db-dbx-oem-ms"),
            "bootloader_chain_status": "VERIFIED",
            "uki_digest_sha256": uki_digest,
            "uki_signer_key_id": "ARKHE-BOOT-SIGNING-KEY",
            "kernel_cmdline_effective": cmdline,
            "kernel_lockdown_mode": "integrity",
            "kernel_module_enforcement_state": "ENFORCED_SIGNED_ONLY",
            "rootfs_integrity_state": "VERIFIED",
            "tpm_hash_bank": "SHA-256",
            "tpm_pcr_profile_ref": "ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1",
            "tpm_event_log_digest_sha256": compute_event_log_digest_sha256(events),
            "attestation_quote_envelope": {
                "challenge_nonce": nonce_hex,
                "ak_id": ak_id,
                "ak_key_role": "ARKHE-ATTESTATION-AK",
                "ak_cert_chain_verified": True,
                "pcr_composite_digest_sha256": composite,
                "quote_signature_hex": sig_hex,
            },
            "anti_rollback_status": "NOT_ENFORCED",
            "boot_integrity_state": resolved_state,
        },
    }


def build_synthetic_valid_dns_inventory() -> dict[str, Any]:
    """Constrói fixture válida de inventário de rede do host DNS (Draft 2020-12)."""
    return {
        "schema_id": "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-SCHEMA",
        "schema_version": "0.1",
        "contract_id": "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
        "egress_prerequisite_for": "ARKHE-LINUX-DNS-EGRESS-POLICY",
        "capture": {
            "capture_id": "cap-synthetic-host-net-001",
            "host_profile_hash": "<sha256-hex-64>",
            "captured_at_utc": "2026-12-30T10:00:00Z",
            "collector_mode": "READ_ONLY_NOT_EXECUTED",
            "collector_version": "arkhe-dns-inventory-collector-0.1.0-draft",
            "schema_version": "0.1",
            "payload_sha256": "<sha256-hex-64>",
            "redaction_applied": True,
            "capture_origin": "SIMULATED",
            "declared_as_real": False,
        },
        "interfaces": [
            {
                "name": "lo",
                "kind": "loopback",
                "admin_state": "UP",
                "oper_state": "UP",
                "mtu": 65536,
                "trust_zone": "LOOPBACK",
                "has_default_route": False,
                "mac_redacted": "NONE",
            }
        ],
        "dhcp_clients": [],
        "vpns": [
            {
                "provider_kind": "WireGuard",
                "interface_name": "wg0",
                "active": False,
                "tunnel_mode": "split-tunnel",
                "split_dns_zones_hashed": ["zone_hash:abc12345"],
                "vpn_dns_bound_to_interface": True,
                "fallback_policy": "NONE",
                "dns_leak_risk": "MITIGATED",
            }
        ],
        "proxies": [],
        "namespaces_containers": [],
        "local_listeners": [
            {
                "protocol": "UDP",
                "bind_address": "127.0.0.53",
                "bind_scope": "LOOPBACK_ONLY",
                "port": 53,
                "role": "SYSTEMD_RESOLVED_STUB",
                "expected_service": "systemd-resolved.service",
                "expected_pid_diagnostic_only": None,
                "pid_authority_note": "PID_NOT_AUTHORITY_PROOF",
            }
        ],
        "open_blockers": ["DNS-HNI-B01"],
        "egress_readiness": "EGRESS_POLICY_BLOCKED",
    }


def build_synthetic_valid_dns_egress() -> dict[str, Any]:
    """Constrói fixture válida de proposta de política de egresso DNS (Draft 2020-12)."""
    return {
        "schema_id": "ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL",
        "schema_version": "0.1",
        "policy_id": "ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1",
        "host_network_inventory_ref": "ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1",
        "inventory_domains": {
            "interfaces": ["lo", "eth0"],
            "namespaces": ["netns_default"],
            "sockets": ["127.0.0.53:53/udp"],
            "upstreams": ["upstream_hash:root_hints_v01"],
            "exceptions": [],
        },
        "active_profile": "LOCAL_RECURSIVE",
        "authority": {
            "approved_by": "ActionGate",
            "mutated_by": "arkhe-net-operator",
            "aaca_mode": "READ_ONLY_OBSERVER",
        },
        "rules": {
            "classic_dns_53": {
                "allow_direct_egress_non_unbound": False,
                "allowed_uid_mode": "NUMERIC_UNBOUND_UID",
                "plaintext_leak_allowed": False,
            },
            "dot_tcp_853": {
                "enabled": False,
                "require_authenticated_pinned_upstreams": True,
                "allow_silent_downgrade": False,
                "allowed_upstreams": [],
            },
            "doq_udp_853": {
                "enabled": False,
                "require_authenticated_pinned_upstreams": True,
                "allow_silent_downgrade": False,
                "allowed_upstreams": [],
            },
            "doh_443": {
                "mode": "PROXY_ACL_EXPLICIT_ONLY",
                "blind_block_tcp_dport_443": False,
                "blind_block_udp_dport_443": False,
                "proxy_acl_configured": False,
                "authorized_l7_routing": False,
                "allowed_endpoints": [],
                "allow_unauthorized_doh_bypass": False,
            },
            "vpn_split_dns": {
                "vpn_interface_bound": True,
                "fallback_policy": "NONE",
            },
            "firewall_hygiene": {
                "table_name": "table inet arkhe_dns",
                "preserve_loopback": True,
                "contains_flush_ruleset": False,
                "raw_nft_rules": [
                    'oifname "lo" accept',
                    "meta skuid $UNBOUND_UID udp dport 53 accept",
                ],
            },
        },
        "telemetry": {
            "log_raw_fqdns": False,
            "pseudonymization": "HMAC-SHA-256",
        },
        "state_locks": {
            "EGRESS_POLICY": "EGRESS_POLICY_PROPOSED",
            "DOH_BYPASS_PREVENTION": "NOT_ESTABLISHED",
            "EGRESS_ENFORCEMENT": "NOT_PERFORMED",
            "IMPLEMENTATION": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
        },
    }


def build_synthetic_valid_dns_manifest() -> dict[str, Any]:
    """Constrói fixture válida de DNSValidationManifest (37/37 PASS) para autoteste."""
    sample_sha256_a = "a" * 64
    sample_sha256_b = "b" * 64
    tests = [
        {
            "test_id": test_id,
            "status": "PASS",
            "started_at": "2026-12-30T10:00:00Z",
            "finished_at": "2026-12-30T10:00:10Z",
            "exit_code": 0,
            "reason": None,
            "evidence": [
                {
                    "artifact_id": f"ev-{test_id.lower()}-01",
                    "test_id": test_id,
                    "relative_path": f"evidence/{test_id.lower()}.json",
                    "sha256": sample_sha256_a,
                    "size_bytes": 512,
                    "captured_at_utc": "2026-12-30T10:00:05Z",
                    "command": "drill @127.0.0.53 fqdn_hash:abc12345",
                    "exit_code": 0,
                    "redaction_applied": True,
                }
            ],
        }
        for test_id in ALL_37_VALIDATION_TEST_IDS
    ]
    return {
        "schema_id": "ARKHE-LINUX-DNS-VALIDATION-MANIFEST",
        "schema_version": "0.1",
        "plan_id": "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
        "dns_profile": "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
        "execution_target": "DISPOSABLE_VM_ONLY",
        "environment": {
            "vm_name": "arkhe-dns-validation-01",
            "os": "Ubuntu 26.04 LTS",
            "codename": "resolute",
            "arch": "amd64",
            "vcpu": 2,
            "ram_mib": 4096,
            "disk_gib": 20,
            "host_directory_mounts": "NONE",
            "host_credentials": "NONE",
            "shared_host_dns": "NOT_ALLOWED_AS_TEST_EVIDENCE",
        },
        "provenance": {
            "image_sha256": sample_sha256_b,
            "image_signature_status": "VERIFIED",
            "IMAGE_IDENTITY_VERIFIED": True,
            "PACKAGE_PROVENANCE_VERIFIED": True,
            "EVIDENCE_INTEGRITY_VERIFIED": True,
        },
        "evidence_root": "/var/lib/arkhe-dns-validation/",
        "tests": tests,
        "verdict": "VALIDATION_PASS",
    }


def _require_condition(condition: bool, message: str) -> None:
    """Substituto fail-closed para `assert`, seguro sob `python3 -O`."""
    if not condition:
        raise VerificationError(f"FAIL_CLOSED: autoteste falhou — {message}")


def run_self_test(repo_root: Path = REPO_ROOT_DEFAULT) -> dict[str, Any]:
    """Executa bateria completa de autotestes positivos e negativos sem usar `assert`."""
    executed_checks: list[str] = []

    # 1. Boot RIM positivo (schema oficial + replay SHA-256) e bloqueio de replay de nonce
    boot_rim_validator = load_boot_rim_validator(repo_root)
    bundle = build_synthetic_boot_rim_bundle()
    verify_schema_payload(
        bundle,
        validator=boot_rim_validator,
        artifact_label="payload Boot RIM",
        source_label="self-test:boot-rim-frozen",
    )
    nonce_hex = bundle["evidence"]["attestation_quote_envelope"]["challenge_nonce"]
    consumed: set[str] = set()
    state_ok = evaluate_boot_rim_state(
        bundle,
        expected_nonce_hex=nonce_hex,
        consumed_nonces=consumed,
    )
    _require_condition(
        state_ok == "VERIFIED_WITHIN_SCOPE",
        f"esperado VERIFIED_WITHIN_SCOPE para bundle válido, obtido {state_ok}",
    )
    state_replay = evaluate_boot_rim_state(
        bundle,
        expected_nonce_hex=nonce_hex,
        consumed_nonces=consumed,
    )
    _require_condition(
        state_replay == "REJECTED",
        f"reutilização de nonce deveria retornar REJECTED, obtido {state_replay}",
    )
    executed_checks.append("boot_rim_schema_positive_and_nonce_replay")

    # 2. Boot RIM negativos: SPECIFIED_DRAFT, NOT_FROZEN, schema fechado e mutações criptográficas
    draft_bundle = build_synthetic_boot_rim_bundle(
        pcr_profile_status="SPECIFIED_DRAFT",
        tpm_profile_status="FROZEN",
    )
    verify_schema_payload(
        draft_bundle,
        validator=boot_rim_validator,
        artifact_label="payload Boot RIM",
        source_label="self-test:boot-rim-pcr-draft",
    )
    _require_condition(
        evaluate_boot_rim_state(draft_bundle) == "INDETERMINATE",
        "PCR_PROFILE=SPECIFIED_DRAFT deveria retornar INDETERMINATE",
    )

    not_frozen_bundle = build_synthetic_boot_rim_bundle(
        pcr_profile_status="FROZEN",
        tpm_profile_status="NOT_FROZEN",
    )
    verify_schema_payload(
        not_frozen_bundle,
        validator=boot_rim_validator,
        artifact_label="payload Boot RIM",
        source_label="self-test:boot-rim-tpm-not-frozen",
    )
    _require_condition(
        evaluate_boot_rim_state(not_frozen_bundle) == "INDETERMINATE",
        "TPM_PROFILE=NOT_FROZEN deveria retornar INDETERMINATE",
    )

    extra_boot_key = copy.deepcopy(bundle)
    extra_boot_key["unexpected_field"] = True
    extra_boot_rejected = False
    try:
        verify_schema_payload(
            extra_boot_key,
            validator=boot_rim_validator,
            artifact_label="payload Boot RIM",
            source_label="self-test:boot-rim-extra-key",
        )
    except VerificationError:
        extra_boot_rejected = True
    _require_condition(
        extra_boot_rejected,
        "chave extra em Boot RIM deveria falhar fechado no schema",
    )

    tampered_sha = copy.deepcopy(bundle)
    tampered_sha["expected_event_log_entries"][2]["digest_sha256"] = _sha256_hex(b"tampered-uki")
    _require_condition(
        evaluate_boot_rim_state(tampered_sha) == "REJECTED",
        "mutação de SHA-256 no Event Log deveria retornar REJECTED",
    )

    sha1_downgrade = copy.deepcopy(bundle)
    sha1_downgrade["evidence"]["tpm_hash_bank"] = "SHA-1"
    _require_condition(
        evaluate_boot_rim_state(sha1_downgrade) == "REJECTED",
        "downgrade SHA-1 deveria retornar REJECTED",
    )

    short_nonce = copy.deepcopy(bundle)
    short_nonce["evidence"]["attestation_quote_envelope"]["challenge_nonce"] = "deadbeef"
    _require_condition(
        evaluate_boot_rim_state(short_nonce, expected_nonce_hex="deadbeef") == "REJECTED",
        "nonce curto (< 32 bytes) deveria retornar REJECTED",
    )

    wrong_ak_role = copy.deepcopy(bundle)
    wrong_ak_role["evidence"]["attestation_quote_envelope"]["ak_key_role"] = (
        "ARKHE-BOOT-SIGNING-KEY"
    )
    _require_condition(
        evaluate_boot_rim_state(wrong_ak_role) == "REJECTED",
        "papel incorreto de AK deveria retornar REJECTED",
    )

    recovery_bundle = copy.deepcopy(bundle)
    recovery_bundle["evidence"]["uki_signer_key_id"] = "ARKHE-RECOVERY-SIGNING-KEY"
    recovery_bundle["evidence"]["boot_integrity_state"] = "RECOVERY_BOOTED"
    verify_schema_payload(
        recovery_bundle,
        validator=boot_rim_validator,
        artifact_label="payload Boot RIM",
        source_label="self-test:boot-rim-recovery",
    )
    _require_condition(
        evaluate_boot_rim_state(recovery_bundle) == "RECOVERY_BOOTED",
        "modo RECOVERY autenticado deveria retornar RECOVERY_BOOTED",
    )

    # Regressão anti-smuggling de quebra de linha (\n/\r) em regexes, chaves e valores
    _require_condition(
        not _is_valid_sha256_hex(("a" * 64) + "\n"),
        "_is_valid_sha256_hex deveria rejeitar digest com \\n final",
    )
    _require_condition(
        _normalize_expected_pcr_digests({"0\n": "a" * 64}) is None,
        "_normalize_expected_pcr_digests deveria rejeitar chave '0\\n'",
    )
    _require_condition(
        not bool(_UTC_ISO_RE.fullmatch("2026-12-30T10:00:00Z\n")),
        "_UTC_ISO_RE deveria rejeitar timestamp com \\n final",
    )
    newline_pcr_key_bundle = copy.deepcopy(bundle)
    newline_pcr_key_bundle["expected_pcr_digests"]["0\n"] = newline_pcr_key_bundle[
        "expected_pcr_digests"
    ].pop("0")
    _require_condition(
        evaluate_boot_rim_state(newline_pcr_key_bundle) == "REJECTED",
        "expected_pcr_digests com chave '0\\n' deveria retornar REJECTED",
    )
    newline_boot_rejected = False
    try:
        verify_schema_payload(
            newline_pcr_key_bundle,
            validator=boot_rim_validator,
            artifact_label="payload Boot RIM",
            source_label="self-test:boot-rim-newline-key",
        )
    except VerificationError:
        newline_boot_rejected = True
    _require_condition(
        newline_boot_rejected,
        "chave '0\\n' em Boot RIM deveria falhar fechado em verify_schema_payload",
    )
    executed_checks.append("boot_rim_negative_mutations")

    # 3. 3 Schemas DNS Draft 2020-12: manifesto, inventário de rede e política de egresso
    def _exercise_dns_schema_vectors(
        *,
        validator: Draft202012Validator,
        valid_payload: dict[str, Any],
        artifact_label: str,
        fqdn_mutator: Any,
        duplicate_json_text: str,
    ) -> None:
        verify_schema_payload(
            valid_payload,
            validator=validator,
            artifact_label=artifact_label,
            source_label=f"self-test:{artifact_label}:valid",
        )
        negative_cases = [
            ("unknown_field", lambda d: d.__setitem__("unexpected_field", True)),
            ("raw_fqdn", fqdn_mutator),
        ]
        for case_name, mutator in negative_cases:
            mutated = copy.deepcopy(valid_payload)
            mutator(mutated)
            rejected = False
            try:
                verify_schema_payload(
                    mutated,
                    validator=validator,
                    artifact_label=artifact_label,
                    source_label=f"self-test:{artifact_label}:{case_name}",
                )
            except VerificationError:
                rejected = True
            _require_condition(
                rejected,
                f"payload {artifact_label} inválido {case_name!r} não foi rejeitado",
            )

        dup_rejected = False
        try:
            parse_strict_json_text(
                duplicate_json_text,
                source_label=f"self-test:{artifact_label}:duplicate_key",
            )
        except VerificationError:
            dup_rejected = True
        _require_condition(
            dup_rejected,
            f"chave JSON duplicada em {artifact_label} não foi rejeitada",
        )

    dns_manifest_validator = load_dns_validator(repo_root)
    valid_dns_manifest = build_synthetic_valid_dns_manifest()
    _exercise_dns_schema_vectors(
        validator=dns_manifest_validator,
        valid_payload=valid_dns_manifest,
        artifact_label="manifesto DNS",
        fqdn_mutator=lambda d: d["tests"][0].update(
            {"status": "FAIL", "reason": "Falha em corp.example.com"}
        ),
        duplicate_json_text='{"schema_id": "A", "schema_id": "B"}',
    )
    premature_manifest = copy.deepcopy(valid_dns_manifest)
    premature_manifest["provenance"]["IMAGE_IDENTITY_VERIFIED"] = False
    premature_rejected = False
    try:
        verify_dns_manifest_payload(
            premature_manifest,
            validator=dns_manifest_validator,
            source_label="self-test:premature_validation_pass",
        )
    except VerificationError:
        premature_rejected = True
    _require_condition(
        premature_rejected,
        "manifesto DNS com VALIDATION_PASS prematuro não foi rejeitado",
    )

    dns_inventory_validator = load_dns_inventory_validator(repo_root)
    _exercise_dns_schema_vectors(
        validator=dns_inventory_validator,
        valid_payload=build_synthetic_valid_dns_inventory(),
        artifact_label="inventário de rede DNS",
        fqdn_mutator=lambda d: d["vpns"][0]["split_dns_zones_hashed"].append(
            "secret.corp.internal"
        ),
        duplicate_json_text='{"schema_id": "A", "schema_id": "B"}',
    )

    dns_egress_validator = load_dns_egress_validator(repo_root)
    valid_dns_egress = build_synthetic_valid_dns_egress()
    _exercise_dns_schema_vectors(
        validator=dns_egress_validator,
        valid_payload=valid_dns_egress,
        artifact_label="proposta de política de egresso DNS",
        fqdn_mutator=lambda d: d["inventory_domains"]["upstreams"].append("dns.example.com"),
        duplicate_json_text='{"policy_id": "A", "policy_id": "B"}',
    )
    newline_manifest = copy.deepcopy(valid_dns_manifest)
    newline_manifest["provenance"]["image_sha256"] += "\n"
    newline_manifest_rejected = False
    try:
        verify_dns_manifest_payload(
            newline_manifest,
            validator=dns_manifest_validator,
            source_label="self-test:dns-manifest-trailing-newline",
        )
    except VerificationError:
        newline_manifest_rejected = True
    _require_condition(
        newline_manifest_rejected,
        "manifesto DNS com \\n final em provenance.image_sha256 deveria falhar fechado",
    )
    executed_checks.append("dns_three_schemas_draft_2020_12_positive_and_negative")

    # 4. Travas F0 negativo em memória (incluindo perfil PCR x86_64)
    missing_lock_errors = validate_contract_locks_text(
        "synthetic-contract.md",
        "IMPLEMENTATION=NOT_AUTHORIZED\n",
        ("IMPLEMENTATION=NOT_AUTHORIZED", "FREEZE=NOT_AUTHORIZED"),
    )
    _require_condition(
        bool(missing_lock_errors),
        "ausência de trava obrigatória deveria produzir erro",
    )
    missing_pcr_lock_errors = validate_contract_locks_text(
        "synthetic-pcr-profile.md",
        "PCR_PROFILE=SPECIFIED_DRAFT\nIMPLEMENTATION=NOT_AUTHORIZED\nFREEZE=NOT_AUTHORIZED\n",
        (
            "PCR_PROFILE=SPECIFIED_DRAFT",
            "TPM_PROFILE=NOT_FROZEN",
            "ATTESTATION=NOT_IMPLEMENTED",
            "IMPLEMENTATION=NOT_AUTHORIZED",
            "FREEZE=NOT_AUTHORIZED",
        ),
    )
    _require_condition(
        bool(missing_pcr_lock_errors),
        "ausência de travas TPM_PROFILE/ATTESTATION no perfil PCR deveria produzir erro",
    )
    premature_errors = validate_contract_locks_text(
        "synthetic-contract.md",
        "IMPLEMENTATION=NOT_AUTHORIZED\nFREEZE=AUTHORIZED\n",
        ("IMPLEMENTATION=NOT_AUTHORIZED",),
    )
    _require_condition(
        bool(premature_errors),
        "promoção prematura FREEZE=AUTHORIZED deveria produzir erro",
    )
    for forbidden_tok in (
        "KEY_CEREMONY=EXECUTED",
        "TRUST_ANCHORS=SELECTED",
        "UKI_PROFILE=FROZEN",
        "UKI_PROFILE=PROPOSED",
        "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=ESTABLISHED",
        "FORMAL_VERIFICATION=PERFORMED",
    ):
        tok_errors = validate_contract_locks_text(
            "synthetic-key-ceremony.md",
            f"IMPLEMENTATION=NOT_AUTHORIZED\n{forbidden_tok}\n",
            ("IMPLEMENTATION=NOT_AUTHORIZED",),
        )
        _require_condition(
            bool(tok_errors),
            f"token proibido {forbidden_tok} deveria produzir erro",
        )
    missing_asfc_errors = validate_contract_locks_text(
        "synthetic-update-recovery.md",
        "UPDATE_PIPELINE=NOT_IMPLEMENTED\nRECOVERY=NOT_IMPLEMENTED\n"
        "IMPLEMENTATION=NOT_AUTHORIZED\nFREEZE=NOT_AUTHORIZED\n",
        (
            "ASFC-v0.1",
            "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
            "FENCING != ROLLBACK",
        ),
    )
    _require_condition(
        bool(missing_asfc_errors),
        "ausência das travas ASFC-v0.1 (EFFECT_STATE_UNKNOWN/FENCING != ROLLBACK) deveria produzir erro",
    )

    bridge_payload = load_strict_json_object(repo_root / GOVERNANCE_MAC_BRIDGE_REL_PATH)
    _require_condition(
        not validate_bridge_asfc_blocks_equivalence(
            bridge_payload,
            source_label="self-test:asfc-dual-blocks:valid",
        ),
        "blocos paralelos ASFC-v0.1 na ponte JSON real deveriam ser estritamente equivalentes",
    )
    missing_parallel_bridge = copy.deepcopy(bridge_payload)
    missing_parallel_bridge.pop("asfc_authority_serialization_and_fencing", None)
    _require_condition(
        bool(
            validate_bridge_asfc_blocks_equivalence(
                missing_parallel_bridge,
                source_label="self-test:asfc-dual-blocks:missing",
            )
        ),
        "remoção de asfc_authority_serialization_and_fencing deveria falhar equivalência",
    )
    diverged_bridge = copy.deepcopy(bridge_payload)
    diverged_bridge["asfc_authority_serialization_and_fencing"]["execution_fence"][
        "fencing_is_rollback"
    ] = True
    _require_condition(
        bool(
            validate_bridge_asfc_blocks_equivalence(
                diverged_bridge,
                source_label="self-test:asfc-dual-blocks:diverged",
            )
        ),
        "deriva em asfc_authority_serialization_and_fencing.execution_fence deveria falhar equivalência",
    )
    executed_checks.append("locks_negative_in_memory")

    return {
        "check": "self_test",
        "status": "PASS",
        "executed": executed_checks,
    }


# ---------------------------------------------------------------------------
# Interface CLI
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify_arkhe_linux_contracts.py",
        description=(
            "Verificador CLI offline fail-closed para travas F0, Boot RIM (schema oficial + "
            "TPM 2.0 SHA-256) e os 3 schemas DNS Draft 2020-12 do ARKHE-LINUX."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa autoteste determinístico em memória (casos positivos e negativos).",
    )
    parser.add_argument(
        "--check-locks",
        action="store_true",
        help="Valida travas obrigatórias F0 nos contratos ARKHE-LINUX e perfil PCR em disco.",
    )
    parser.add_argument(
        "--verify-dns-manifest",
        metavar="PATH",
        help="Valida um manifesto JSON DNS contra o schema Draft 2020-12 fechado.",
    )
    parser.add_argument(
        "--verify-dns-inventory",
        metavar="PATH",
        help="Valida um inventário JSON de rede do host DNS contra o schema Draft 2020-12 fechado.",
    )
    parser.add_argument(
        "--verify-dns-egress",
        metavar="PATH",
        help="Valida uma proposta JSON de política de egresso DNS contra o schema Draft 2020-12 fechado.",
    )
    parser.add_argument(
        "--verify-boot-rim",
        metavar="PATH",
        help="Valida um payload JSON de Boot RIM (schema oficial + replay TPM 2.0 SHA-256 + Quote/nonce/AK).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz do repositório contendo docs/contracts/ (padrão: raiz detectada).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emite resultado estruturado em JSON determinístico.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    has_action = any(
        (
            args.self_test,
            args.check_locks,
            args.verify_dns_manifest is not None,
            args.verify_dns_inventory is not None,
            args.verify_dns_egress is not None,
            args.verify_boot_rim is not None,
        )
    )
    if not has_action:
        message = (
            "FAIL_CLOSED: informe ao menos uma ação (--self-test, --check-locks, "
            "--verify-dns-manifest <path>, --verify-dns-inventory <path>, "
            "--verify-dns-egress <path> ou --verify-boot-rim <path>)."
        )
        if args.emit_json:
            print(json.dumps({"status": "FAIL", "error": message}, sort_keys=True))
        else:
            print(message, file=sys.stderr)
        return 2

    repo_root = args.repo_root.resolve()
    results: list[dict[str, Any]] = []

    try:
        if args.self_test:
            results.append(run_self_test(repo_root))
        if args.check_locks:
            results.append(check_locks(repo_root))
        if args.verify_dns_manifest is not None:
            results.append(
                verify_dns_manifest_file(Path(args.verify_dns_manifest), repo_root=repo_root)
            )
        if args.verify_dns_inventory is not None:
            results.append(
                verify_dns_inventory_file(Path(args.verify_dns_inventory), repo_root=repo_root)
            )
        if args.verify_dns_egress is not None:
            results.append(
                verify_dns_egress_file(Path(args.verify_dns_egress), repo_root=repo_root)
            )
        if args.verify_boot_rim is not None:
            results.append(verify_boot_rim_file(Path(args.verify_boot_rim), repo_root=repo_root))
    except VerificationError as exc:
        if args.emit_json:
            print(
                json.dumps(
                    {"status": "FAIL", "results": results, "error": str(exc)},
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
        else:
            print(str(exc), file=sys.stderr)
        return 1

    if args.emit_json:
        print(
            json.dumps(
                {"status": "PASS", "results": results},
                ensure_ascii=False,
                sort_keys=True,
            )
        )
    else:
        for item in results:
            print(f"OK [{item['check']}]: {item['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
