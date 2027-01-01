"""Suíte consumidora fail-closed para ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1.

Valida mecanicamente o contrato normativo
`docs/contracts/ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1.md`
em modo estritamente read-only contra os schemas canônicos reais no disco:
- `docs/contracts/AOS-AUTH-001.schema.json`
- `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json`

Falha imediatamente (fail-closed) se o contrato for removido, truncado ou adulterado
em qualquer trava obrigatória (`IMPLEMENTATION_NOT_AUTHORIZED`..`FREEZE_NOT_AUTHORIZED`),
decisão arquitetural `SPT-Txn` (`B03`), catálogo `ArkheIdentityResolver` (`B02`),
perfil canônico de `request_digest` (`AND-ID-B03`), assinatura salto a salto de
`DelegationEntry` (`B05`, `AND-ID-B04`), tabela `max_delegation_depth` (`B04`),
autoridade de revogação síncrona com preservação de `AND-I07` (`B06`), paridade com
`AOS-AUTH-001` / `AOS-IDENTITY-BINDING-001`, ou se alegações prematuras ou hardware/SoC
específico forem introduzidos.
"""

from __future__ import annotations

import ast
import copy
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1.md"
)
SPT_TXN_SCHEMA_REL_PATH = Path("docs/contracts/android17-spt-txn-issuance-v0.1.schema.json")
AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")
IDENTITY_BINDING_SCHEMA_REL_PATH = Path("docs/contracts/AOS-IDENTITY-BINDING-001.schema.json")
PQC_POLICY_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
    "Normative Contract Draft",
    "rafael-arkhe/arkhe-os",
    "atgpc2aVieE",
    "SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
)

REQUIRED_MANDATORY_LOCKS: tuple[str, ...] = (
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "SELINUX_POLICY_NOT_IMPLEMENTED",
    "SECURITY_TESTS_NOT_RUN",
    "DEVICE_TARGET_NOT_SELECTED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
)

REQUIRED_CLOSURE_IDS: tuple[str, ...] = (
    "B02",
    "B03",
    "B04",
    "B05",
    "B06",
    "AND-ID-B03",
    "AND-ID-B04",
)

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    "SPT-Txn",
    "ArkheIdentityResolver",
    "Binder.getCallingUid()",
    "ArkhePrincipal",
    "ArkhePrincipal != Authority",
    "IDENTITY_UNMAPPED_UID",
    "IDENTITY_AMBIGUOUS_SHARED_UID",
    "IDENTITY_RESOLUTION_FAILED",
    "IDENTITY_DECLARATION_MISMATCH",
    "AUTHORIZATION_INDETERMINATE",
    "POLICY_UNAVAILABLE",
    "REVOCATION_ACTIVE",
    "AOS-CBOR-C14N-1",
    "AOS-JSON-C14N-1",
    "REJECTED_NON_NFC_STRING",
    "request_digest",
    "COSE_Sign1",
    "DelegationEntry",
    "DelegationChain",
    "parent_entry_digest",
    "delegation_chain_digest",
    "max_delegation_depth",
    "MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER",
    "POLICY_PARAMETER_UNCONFIGURED",
    "DELEGATION_DEPTH_EXCEEDED",
    "DELEGATION_ATTENUATION_VIOLATED",
    "DELEGATION_CHAIN_SIGNATURE_INVALID",
    "(revocation_epoch, sequence)",
    "revocation_freshness_max_age_ms",
    "AND-I07",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "decisão comparativa SPT-Txn entre token assinado autocontido com consulta síncrona e identificador opaco",
        r"(?is)Token assinado autocontido com consulta autoritativa s[íi]ncrona de revoga[çc][ãa]o.{0,600}Identificador opaco",
    ),
    (
        "equação canônica de atenuação EffectiveAuthority",
        r"EffectiveAuthority\s*=\s*Issuer\s*∩\s*Parent\s*∩\s*Delegation\s*∩\s*Policy\s*∩\s*Runtime",
    ),
    (
        "recálculo independente calculated_delegation_depth <= max_delegation_depth",
        r"calculated_delegation_depth\s*<=\s*max_delegation_depth",
    ),
    (
        "preservação explícita de AND-I07 (recuperação nativa Android)",
        r"(?is)AND-I07.{0,300}recupera[çc][ãa]o nativa(?: do)? Android",
    ),
    (
        "proibição de grants_arkhe_authority = true",
        r"grants_arkhe_authority\s*=\s*false",
    ),
    (
        "política fail-closed de revogação sob partição",
        r"allow_stale_revocation_under_partition\s*=\s*false",
    ),
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION_AUTHORIZED",
    "AIDL_COMPILATION_PASSED",
    "SELINUX_POLICY_IMPLEMENTED",
    "SECURITY_TESTS_PASSED",
    "DEVICE_TARGET_SELECTED",
    "GKI_MODIFICATION_AUTHORIZED",
    "HOMOLOGATION_ESTABLISHED",
    "FREEZE_AUTHORIZED",
    "REQUIRE_HUMAN_APPROVAL",
)

FORBIDDEN_SCHEMA_VIOLATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("grants_arkhe_authority = true", re.compile(r"grants_arkhe_authority\s*=\s*true", re.I)),
    (
        "allow_stale_revocation_under_partition = true",
        re.compile(r"allow_stale_revocation_under_partition\s*=\s*true", re.I),
    ),
)

FORBIDDEN_HARDWARE_SOC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
)

LOCKS_BEGIN = "<!-- BEGIN: MANDATORY-LOCKS-TABLE -->"
LOCKS_END = "<!-- END: MANDATORY-LOCKS-TABLE -->"
SPT_MATRIX_BEGIN = "<!-- BEGIN: SPT-TXN-DECISION-MATRIX -->"
SPT_MATRIX_END = "<!-- END: SPT-TXN-DECISION-MATRIX -->"
RESOLVER_BEGIN = "<!-- BEGIN: IDENTITY-RESOLVER-CATALOG -->"
RESOLVER_END = "<!-- END: IDENTITY-RESOLVER-CATALOG -->"
DEPTH_BEGIN = "<!-- BEGIN: MAX-DELEGATION-DEPTH-TABLE -->"
DEPTH_END = "<!-- END: MAX-DELEGATION-DEPTH-TABLE -->"
REVOCATION_BEGIN = "<!-- BEGIN: REVOCATION-SLA-TABLE -->"
REVOCATION_END = "<!-- END: REVOCATION-SLA-TABLE -->"
CLOSURE_BEGIN = "<!-- BEGIN: CLOSURE-TRACEABILITY-TABLE -->"
CLOSURE_END = "<!-- END: CLOSURE-TRACEABILITY-TABLE -->"
NEG_TESTS_BEGIN = "<!-- BEGIN: NEGATIVE-VERIFICATION-TABLE -->"
NEG_TESTS_END = "<!-- END: NEGATIVE-VERIFICATION-TABLE -->"
SCHEMA_NEG_TESTS_BEGIN = "<!-- BEGIN: NEGATIVE-TESTS-TABLE -->"
SCHEMA_NEG_TESTS_END = "<!-- END: NEGATIVE-TESTS-TABLE -->"

EXPECTED_SPT_SCHEMA_STATUS_LOCKS: dict[str, str] = {
    "AUTHORITY_ISSUANCE_CONTRACT": "SPECIFIED_DRAFT",
    "SPT_TXN_BINDING": "PROPOSED",
    "MAX_DELEGATION_DEPTH": "SPECIFIED_AS_POLICY_PARAMETER",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "AIDL_COMPILATION": "NOT_RUN",
    "SECURITY_TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "DEVICE_TARGET": "NOT_SELECTED",
    "GKI_MODIFICATION": "NOT_AUTHORIZED",
    "BOOT_INTEGRATION": "NOT_AUTHORIZED",
    "OTA_MODIFICATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}


def _load_json_readonly(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema canônico ausente: {path.as_posix()}")
    return json.loads(path.read_text(encoding="utf-8"))


def _extract_markdown_table_rows(
    content: str,
    begin_marker: str,
    end_marker: str,
    section_label: str,
) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por marcadores BEGIN/END."""
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {section_label}")

    block = content[begin_idx + len(begin_marker) : end_idx]
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(cell) <= {"-", ":", " "} for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def validate_contract_against_schemas(
    content: str,
    auth_schema: dict[str, Any],
    identity_schema: dict[str, Any],
) -> None:
    """Valida o conteúdo do contrato em modo fail-closed contra os schemas reais AOS."""
    errors: list[str] = []

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            errors.append(f"metadado normativo obrigatório ausente: {token}")

    for token in REQUIRED_CORE_TOKENS:
        if token not in content:
            errors.append(f"identificador normativo obrigatório ausente: {token}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula semântica obrigatória ausente: {label}")

    # 1. Travas obrigatórias (8 travas literais)
    try:
        lock_rows = _extract_markdown_table_rows(
            content, LOCKS_BEGIN, LOCKS_END, "tabela de travas obrigatórias"
        )
    except ValueError as exc:
        errors.append(str(exc))
        lock_rows = []
    found_locks = [row[1].strip("`") for row in lock_rows if len(row) >= 2]
    if tuple(found_locks) != REQUIRED_MANDATORY_LOCKS:
        errors.append(
            f"travas obrigatórias divergentes: esperadas {list(REQUIRED_MANDATORY_LOCKS)}, "
            f"encontradas {found_locks}"
        )

    # 2. Alinhamento read-only com AOS-AUTH-001.schema.json
    auth_schema_id = auth_schema["$id"]
    if auth_schema_id not in content:
        errors.append(f"referência $id de AOS-AUTH-001 ausente: {auth_schema_id}")

    for verdict in auth_schema["properties"]["decision"]["enum"]:
        if verdict not in content:
            errors.append(f"veredito canônico de AOS-AUTH-001 ausente no contrato: {verdict}")

    for sep_name, sep_value in auth_schema["x-aos-contract"]["domain_separators"].items():
        if sep_value not in content:
            errors.append(
                f"separador de domínio AOS-AUTH-001 ({sep_name}={sep_value}) ausente no contrato"
            )

    for alg in auth_schema["properties"]["signature"]["properties"]["algorithm"]["enum"]:
        if alg not in content:
            errors.append(f"algoritmo de assinatura de AOS-AUTH-001 ausente: {alg}")

    c14n_profile = auth_schema["$defs"]["AuthorizationDecision"]["properties"][
        "canonicalization_profile"
    ]["const"]
    if c14n_profile not in content:
        errors.append(f"perfil canônico de AOS-AUTH-001 ausente: {c14n_profile}")

    schema_max_depth: int = auth_schema["properties"]["delegation_depth"]["maximum"]

    # 3. Alinhamento read-only com AOS-IDENTITY-BINDING-001.schema.json
    identity_schema_id = identity_schema["$id"]
    if identity_schema_id not in content:
        errors.append(f"referência $id de AOS-IDENTITY-BINDING-001 ausente: {identity_schema_id}")

    if identity_schema["properties"]["grants_arkhe_authority"]["const"] is not False:
        errors.append("schema AOS-IDENTITY-BINDING-001 violou invariante grants_arkhe_authority")

    for state in identity_schema["$defs"]["IdentityLifecycleState"]["enum"]:
        if state not in content:
            errors.append(f"estado de ciclo de vida de AOS-IDENTITY-BINDING-001 ausente: {state}")

    partition_props = identity_schema["$defs"]["PartitionRevocationPolicy"]["properties"]
    unreachable_policy = partition_props["on_revocation_unreachable"]["const"]
    if unreachable_policy not in content:
        errors.append(
            f"política de partição AOS-IDENTITY-BINDING-001 ausente: {unreachable_policy}"
        )

    forb_policy = identity_schema["$defs"]["ScopedVerificationAssertion"]["properties"][
        "unscoped_verified_policy"
    ]["const"]
    if forb_policy not in content:
        errors.append(f"política unscoped_verified_policy ({forb_policy}) ausente no contrato")

    # 4. Matriz comparativa SPT-Txn (B03)
    try:
        spt_rows = _extract_markdown_table_rows(
            content, SPT_MATRIX_BEGIN, SPT_MATRIX_END, "matriz comparativa SPT-Txn"
        )
    except ValueError as exc:
        errors.append(str(exc))
        spt_rows = []
    if len(spt_rows) < 5:
        errors.append(
            f"matriz comparativa SPT-Txn incompleta: esperadas >= 5 linhas, encontradas {len(spt_rows)}"
        )

    # 5. Catálogo ArkheIdentityResolver (B02)
    try:
        resolver_rows = _extract_markdown_table_rows(
            content, RESOLVER_BEGIN, RESOLVER_END, "catálogo ArkheIdentityResolver"
        )
    except ValueError as exc:
        errors.append(str(exc))
        resolver_rows = []
    resolver_codes_blob = " ".join(row[2] for row in resolver_rows if len(row) >= 3)
    for required_code in (
        "RESOLVED",
        "IDENTITY_UNMAPPED_UID",
        "IDENTITY_AMBIGUOUS_SHARED_UID",
        "IDENTITY_RESOLUTION_FAILED",
        "IDENTITY_DECLARATION_MISMATCH",
    ):
        if required_code not in resolver_codes_blob:
            errors.append(
                f"código obrigatório ausente no catálogo ArkheIdentityResolver: {required_code}"
            )
    for row in resolver_rows:
        if len(row) < 5 or row[3].strip("`") != "false":
            errors.append(
                f"linha do catálogo ArkheIdentityResolver violou grants_arkhe_authority=false: {row}"
            )

    # 6. Tabela max_delegation_depth (B04) vinculada ao teto de AOS-AUTH-001.schema.json
    try:
        depth_rows = _extract_markdown_table_rows(
            content, DEPTH_BEGIN, DEPTH_END, "tabela max_delegation_depth"
        )
    except ValueError as exc:
        errors.append(str(exc))
        depth_rows = []
    parsed_depths: list[int] = []
    for row in depth_rows:
        if len(row) < 5:
            errors.append(f"linha malformada na tabela max_delegation_depth: {row}")
            continue
        raw_depth = row[2].strip("` ")
        if not raw_depth.isdigit():
            errors.append(f"valor não inteiro em max_delegation_depth: {raw_depth!r}")
            continue
        depth_val = int(raw_depth)
        parsed_depths.append(depth_val)
        if depth_val > schema_max_depth:
            errors.append(
                f"max_delegation_depth={depth_val} excede teto de AOS-AUTH-001.schema.json "
                f"({schema_max_depth})"
            )
    if 0 not in parsed_depths or schema_max_depth not in parsed_depths:
        errors.append(
            f"tabela max_delegation_depth deve cobrir de 0 até teto {schema_max_depth}; "
            f"encontrado {parsed_depths}"
        )

    # 7. Tabela de SLA e frescor monotônico de revogação (B06)
    try:
        rev_rows = _extract_markdown_table_rows(
            content, REVOCATION_BEGIN, REVOCATION_END, "tabela de SLA de revogação"
        )
    except ValueError as exc:
        errors.append(str(exc))
        rev_rows = []
    if len(rev_rows) < 5:
        errors.append(
            f"tabela de SLA de revogação incompleta: esperadas >= 5 linhas, encontradas {len(rev_rows)}"
        )

    # 8. Rastreabilidade de fechamento B02..B06 e AND-ID-B03..B04
    try:
        closure_rows = _extract_markdown_table_rows(
            content, CLOSURE_BEGIN, CLOSURE_END, "tabela de rastreabilidade de fechamento"
        )
    except ValueError as exc:
        errors.append(str(exc))
        closure_rows = []
    found_closures = [row[0].strip("`") for row in closure_rows if row]
    if tuple(found_closures) != REQUIRED_CLOSURE_IDS:
        errors.append(
            f"rastreabilidade de bloqueios divergente: esperados {list(REQUIRED_CLOSURE_IDS)}, "
            f"encontrados {found_closures}"
        )

    # 9. Cenários negativos especificados todos em NOT_RUN
    try:
        neg_rows = _extract_markdown_table_rows(
            content, NEG_TESTS_BEGIN, NEG_TESTS_END, "tabela de cenários negativos"
        )
    except ValueError as exc:
        errors.append(str(exc))
        neg_rows = []
    if len(neg_rows) < 6:
        errors.append(
            f"tabela de cenários negativos incompleta: esperados >= 6 cenários, encontrados {len(neg_rows)}"
        )
    for row in neg_rows:
        if len(row) < 5:
            errors.append(f"linha malformada na tabela de cenários negativos: {row}")
            continue
        test_id = row[0].strip("`")
        status = row[4].strip("`")
        if status != "NOT_RUN":
            errors.append(
                f"cenário negativo {test_id} deve permanecer estritamente em NOT_RUN, obtido {status!r}"
            )

    # 10. Proibições: alegações prematuras, violações de schema e hardware/SoC específico
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação prematura ou token proibido detectado: {forbidden}")

    for label, pattern in FORBIDDEN_SCHEMA_VIOLATION_PATTERNS:
        if pattern.search(content):
            errors.append(f"violação de invariante de schema detectada: {label}")

    for hw_name, hw_pattern in FORBIDDEN_HARDWARE_SOC_PATTERNS:
        if hw_pattern.search(content):
            errors.append(
                f"hardware/SoC específico proibido sob DEVICE_TARGET_NOT_SELECTED: {hw_name}"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1:\n"
            f" - {joined}"
        )


def load_spt_txn_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega o schema JSON Draft 2020-12 de emissão SPT-Txn em modo fail-closed."""
    schema_path = repo_root / SPT_TXN_SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema SPT-Txn ausente: {SPT_TXN_SCHEMA_REL_PATH.as_posix()}"
        )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if not isinstance(schema, dict):
        raise ValueError("FAIL_CLOSED: raiz do schema SPT-Txn deve ser um objeto JSON")
    Draft202012Validator.check_schema(schema)
    return schema


def validate_spt_txn_schema_parity(
    spt_schema: dict[str, Any],
    auth_schema: dict[str, Any],
) -> None:
    """Valida a integridade estrutural e paridade read-only do schema SPT-Txn com AOS-AUTH-001."""
    errors: list[str] = []

    if spt_schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        errors.append(f"$schema inválido em SPT-Txn: {spt_schema.get('$schema')!r}")

    if spt_schema.get("additionalProperties") is not False:
        errors.append("raiz do schema SPT-Txn deve impor additionalProperties: false")

    for def_name in (
        "BoundedAuthorityScope",
        "ProcessStartIdentity",
        "SynchronousRevocationBinding",
        "ApprovalReference",
        "BindingProof",
    ):
        sub_schema = spt_schema.get("$defs", {}).get(def_name, {})
        if sub_schema.get("additionalProperties") is not False:
            errors.append(f"$defs/{def_name} deve impor additionalProperties: false")

    auth_ref_const = (
        spt_schema.get("properties", {})
        .get("immutable_contract_refs", {})
        .get("properties", {})
        .get("auth", {})
        .get("const")
    )
    if auth_ref_const != auth_schema["$id"]:
        errors.append(
            f"immutable_contract_refs.auth.const diverge de AOS-AUTH-001: "
            f"{auth_ref_const!r} != {auth_schema['$id']!r}"
        )

    spt_decisions = spt_schema.get("$defs", {}).get("AosAuthDecision", {}).get("enum")
    auth_decisions = auth_schema["properties"]["decision"]["enum"]
    if spt_decisions != auth_decisions:
        errors.append(
            f"AosAuthDecision enum diverge de AOS-AUTH-001: {spt_decisions!r} != {auth_decisions!r}"
        )

    spt_algs = spt_schema.get("$defs", {}).get("AosAuthSignatureAlgorithm", {}).get("enum")
    auth_algs = auth_schema["properties"]["signature"]["properties"]["algorithm"]["enum"]
    if spt_algs != auth_algs:
        errors.append(
            f"AosAuthSignatureAlgorithm enum diverge de AOS-AUTH-001: {spt_algs!r} != {auth_algs!r}"
        )

    auth_max_depth = auth_schema["properties"]["delegation_depth"]["maximum"]
    for field_name in ("delegation_depth", "max_delegation_depth"):
        field_max = spt_schema.get("properties", {}).get(field_name, {}).get("maximum")
        if field_max != auth_max_depth:
            errors.append(
                f"{field_name}.maximum ({field_max!r}) diverge de AOS-AUTH-001 ({auth_max_depth!r})"
            )

    status_locks = spt_schema.get("x-arkhe-contract", {}).get("status_locks")
    if status_locks != EXPECTED_SPT_SCHEMA_STATUS_LOCKS:
        errors.append(
            f"x-arkhe-contract.status_locks divergente: obtido={status_locks!r}, "
            f"esperado={EXPECTED_SPT_SCHEMA_STATUS_LOCKS!r}"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de paridade em {SPT_TXN_SCHEMA_REL_PATH.as_posix()}:\n - {joined}"
        )


def validate_pqc_transition_policy_reference(
    content: str,
    spt_schema: dict[str, Any],
    pqc_policy_schema: dict[str, Any],
) -> None:
    """Valida consumo read-only de AOS-PQC-TRANSITION-POLICY-v0.1 no contrato e schema SPT-Txn."""
    errors: list[str] = []
    x_aos = pqc_policy_schema["x-aos-contract"]
    pqc_schema_id = pqc_policy_schema["$id"]
    pqc_profiles = pqc_policy_schema["properties"]["signature_evaluation"]["properties"][
        "signature_profile"
    ]["enum"]

    # 1. Cláusula normativa PQC no documento Markdown
    required_doc_tokens = (
        "AOS-PQC-TRANSITION-POLICY-v0.1",
        pqc_schema_id,
        "dHi93Ie89Sc",
        x_aos["cutoff_date"],
        x_aos["ed25519_deprecated_until"],
        "deprecated",
        "disallowed",
        x_aos["ed25519_post_cutoff_verify_mode"],
        x_aos["ed25519_post_cutoff_verify_requirement"],
        "HYBRID_ED25519_ML_DSA_65",
        "ML_DSA_65",
        "SPT_TXN_BINDING=PROPOSED",
    )
    for token in required_doc_tokens:
        if token not in content:
            errors.append(
                f"cláusula PQC obrigatória ausente no contrato de emissão SPT-Txn: {token}"
            )

    # 2. Metadados read-only em x-arkhe-contract do schema SPT-Txn
    x_arkhe = spt_schema.get("x-arkhe-contract", {})
    if x_arkhe.get("immutable_contract_refs", {}).get("pqc_transition_policy") != pqc_schema_id:
        errors.append(
            "x-arkhe-contract.immutable_contract_refs.pqc_transition_policy ausente ou divergente"
        )

    pqc_meta = x_arkhe.get("pqc_transition_policy")
    if not isinstance(pqc_meta, dict):
        errors.append("x-arkhe-contract.pqc_transition_policy ausente no schema SPT-Txn")
    else:
        expected_meta = {
            "policy_id": x_aos["contract_id"],
            "source_loop_id": "dHi93Ie89Sc",
            "schema_path": PQC_POLICY_SCHEMA_REL_PATH.as_posix(),
            "schema_id": pqc_schema_id,
            "consumption_mode": "READ_ONLY_NO_MUTATION",
            "cutoff_date": x_aos["cutoff_date"],
            "ed25519_deprecated_until": x_aos["ed25519_deprecated_until"],
            "ed25519_sign_disallowed_from": x_aos["ed25519_sign_disallowed_from"],
            "ed25519_post_cutoff_verify_mode": x_aos["ed25519_post_cutoff_verify_mode"],
            "ed25519_post_cutoff_verify_requirement": x_aos[
                "ed25519_post_cutoff_verify_requirement"
            ],
            "target_profiles": x_aos["target_profiles"],
            "c14n_target_profile_ids": x_aos["c14n_target_profile_ids"],
        }
        if pqc_meta != expected_meta:
            errors.append(
                f"x-arkhe-contract.pqc_transition_policy divergente: obtido={pqc_meta!r}, "
                f"esperado={expected_meta!r}"
            )

    if x_arkhe.get("status_locks", {}).get("SPT_TXN_BINDING") != "PROPOSED":
        errors.append("trava SPT_TXN_BINDING deve permanecer exatamente em PROPOSED")

    # 3. Referência opcional fechada em immutable_contract_refs
    pqc_ref_const = (
        spt_schema.get("properties", {})
        .get("immutable_contract_refs", {})
        .get("properties", {})
        .get("pqc_transition_policy", {})
        .get("const")
    )
    if pqc_ref_const != pqc_schema_id:
        errors.append(
            "properties.immutable_contract_refs.properties.pqc_transition_policy.const ausente "
            "ou divergente de AOS-PQC-TRANSITION-POLICY-v0.1"
        )

    # 4. Vínculo read-only em AosAuthSignatureAlgorithm e metadado opcional PqcTransitionCompliance
    alg_def = spt_schema.get("$defs", {}).get("AosAuthSignatureAlgorithm", {})
    if alg_def.get("x-aos-pqc-transition-policy-ref") != PQC_POLICY_SCHEMA_REL_PATH.as_posix():
        errors.append(
            "$defs/AosAuthSignatureAlgorithm deve referenciar "
            "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
        )

    pqc_def = spt_schema.get("$defs", {}).get("PqcTransitionCompliance")
    if not isinstance(pqc_def, dict):
        errors.append("$defs/PqcTransitionCompliance ausente no schema SPT-Txn")
    else:
        if pqc_def.get("additionalProperties") is not False:
            errors.append("$defs/PqcTransitionCompliance deve impor additionalProperties: false")
        pqc_props = pqc_def.get("properties", {})
        if pqc_props.get("policy_id", {}).get("const") != x_aos["contract_id"]:
            errors.append("$defs/PqcTransitionCompliance.policy_id.const divergente")
        if pqc_props.get("policy_schema_id", {}).get("const") != pqc_schema_id:
            errors.append("$defs/PqcTransitionCompliance.policy_schema_id.const divergente")
        if pqc_props.get("cutoff_date", {}).get("const") != x_aos["cutoff_date"]:
            errors.append("$defs/PqcTransitionCompliance.cutoff_date.const divergente")
        if (
            pqc_props.get("ed25519_deprecated_until", {}).get("const")
            != x_aos["ed25519_deprecated_until"]
        ):
            errors.append("$defs/PqcTransitionCompliance.ed25519_deprecated_until.const divergente")
        if pqc_props.get("target_c14n_profile", {}).get("enum") != pqc_profiles:
            errors.append(
                "$defs/PqcTransitionCompliance.target_c14n_profile.enum diverge de "
                "AOS-PQC-TRANSITION-POLICY-v0.1"
            )

    binding_proof_def = spt_schema.get("$defs", {}).get("BindingProof", {})
    if (
        binding_proof_def.get("properties", {}).get("pqc_transition_compliance", {}).get("$ref")
        != "#/$defs/PqcTransitionCompliance"
    ):
        errors.append(
            "$defs/BindingProof deve expor propriedade opcional pqc_transition_compliance -> "
            "#/$defs/PqcTransitionCompliance"
        )
    if "pqc_transition_compliance" in binding_proof_def.get("required", []):
        errors.append(
            "pqc_transition_compliance deve permanecer opcional em BindingProof para não quebrar "
            "validação atual de SPT-Txn até 2027-12-31"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de referência PQC em {SPT_TXN_SCHEMA_REL_PATH.as_posix()}:\n"
            f" - {joined}"
        )


def validate_authority_capability_issuance_contract(repo_root: Path) -> None:
    """Carrega o contrato, o schema SPT-Txn e os schemas AOS reais do disco em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    auth_schema = _load_json_readonly(repo_root / AUTH_SCHEMA_REL_PATH)
    identity_schema = _load_json_readonly(repo_root / IDENTITY_BINDING_SCHEMA_REL_PATH)
    spt_schema = load_spt_txn_schema(repo_root)
    pqc_policy_schema = _load_json_readonly(repo_root / PQC_POLICY_SCHEMA_REL_PATH)
    content = contract_path.read_text(encoding="utf-8")
    validate_contract_against_schemas(content, auth_schema, identity_schema)
    validate_spt_txn_schema_parity(spt_schema, auth_schema)
    validate_pqc_transition_policy_reference(content, spt_schema, pqc_policy_schema)


def _read_canonical_inputs() -> tuple[str, dict[str, Any], dict[str, Any]]:
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    auth_schema = _load_json_readonly(REPO_ROOT / AUTH_SCHEMA_REL_PATH)
    identity_schema = _load_json_readonly(REPO_ROOT / IDENTITY_BINDING_SCHEMA_REL_PATH)
    return content, auth_schema, identity_schema


def test_authority_capability_issuance_contract_fail_closed() -> None:
    """Teste consumidor principal: falha se o contrato for deletado, adulterado ou divergir dos schemas."""
    validate_authority_capability_issuance_contract(REPO_ROOT)


def test_fails_closed_when_contract_is_deleted(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_authority_capability_issuance_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "AIDL_COMPILATION_NOT_RUN",
        "SELINUX_POLICY_NOT_IMPLEMENTED",
        "SECURITY_TESTS_NOT_RUN",
        "DEVICE_TARGET_NOT_SELECTED",
        "GKI_MODIFICATION_NOT_AUTHORIZED",
        "HOMOLOGATION_NOT_ESTABLISHED",
        "FREEZE_NOT_AUTHORIZED",
        "SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
        "IDENTITY_UNMAPPED_UID",
        "IDENTITY_AMBIGUOUS_SHARED_UID",
        "AUTHORIZATION_INDETERMINATE",
        "POLICY_UNAVAILABLE",
        "AOS-CBOR-C14N-1",
        "AOS-JSON-C14N-1",
        "REJECTED_NON_NFC_STRING",
        "COSE_Sign1",
        "DelegationEntry",
        "POLICY_PARAMETER_UNCONFIGURED",
        "(revocation_epoch, sequence)",
        "AND-I07",
        "B02",
        "B03",
        "B04",
        "B05",
        "B06",
        "AND-ID-B03",
        "AND-ID-B04",
    ],
)
def test_fails_closed_when_critical_clause_or_lock_is_removed(critical_token: str) -> None:
    """Remoção de qualquer trava obrigatória ou cláusula de B02..B06 / AND-ID-B03..B04 deve falhar."""
    content, auth_schema, identity_schema = _read_canonical_inputs()
    tampered = content.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_against_schemas(tampered, auth_schema, identity_schema)


def test_fails_closed_when_max_delegation_depth_exceeds_aos_auth_schema_ceiling() -> None:
    """Configurar max_delegation_depth > 8 viola AOS-AUTH-001.schema.json e deve falhar fechado."""
    content, auth_schema, identity_schema = _read_canonical_inputs()
    tampered = content.replace("| `8` | `true`", "| `9` | `true`", 1)
    assert tampered != content
    with pytest.raises(ValueError, match="excede teto de AOS-AUTH-001.schema.json"):
        validate_contract_against_schemas(tampered, auth_schema, identity_schema)


def test_fails_closed_when_aos_auth_verdict_is_violated() -> None:
    """Introduzir REQUIRE_HUMAN_APPROVAL (em vez de REQUIRES_HUMAN_APPROVAL) viola AOS-AUTH-001."""
    content, auth_schema, identity_schema = _read_canonical_inputs()
    tampered = content.replace("REQUIRES_HUMAN_APPROVAL", "REQUIRE_HUMAN_APPROVAL")
    assert tampered != content
    with pytest.raises(ValueError, match="REQUIRES_HUMAN_APPROVAL"):
        validate_contract_against_schemas(tampered, auth_schema, identity_schema)


def test_fails_closed_when_identity_binding_authority_invariant_is_violated() -> None:
    """Alterar grants_arkhe_authority para true viola AOS-IDENTITY-BINDING-001 e deve falhar fechado."""
    content, auth_schema, identity_schema = _read_canonical_inputs()
    tampered = content.replace("grants_arkhe_authority = false", "grants_arkhe_authority = true", 1)
    assert tampered != content
    with pytest.raises(ValueError, match="grants_arkhe_authority = true"):
        validate_contract_against_schemas(tampered, auth_schema, identity_schema)


def test_fails_closed_when_stale_revocation_under_partition_is_enabled() -> None:
    """Permitir revogação obsoleta sob partição viola AOS-IDENTITY-BINDING-001 e falha fechado."""
    content, auth_schema, identity_schema = _read_canonical_inputs()
    tampered = content.replace(
        "allow_stale_revocation_under_partition = false",
        "allow_stale_revocation_under_partition = true",
        1,
    )
    assert tampered != content
    with pytest.raises(ValueError, match="allow_stale_revocation_under_partition = true"):
        validate_contract_against_schemas(tampered, auth_schema, identity_schema)


def test_fails_closed_when_negative_scenario_claims_pass() -> None:
    """Promover cenário negativo especificado de NOT_RUN para PASS deve falhar fechado."""
    content, auth_schema, identity_schema = _read_canonical_inputs()
    tampered = re.sub(
        r"(\|\s*`AND-ISS-N001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        content,
        count=1,
    )
    assert tampered != content
    with pytest.raises(ValueError, match="AND-ISS-N001"):
        validate_contract_against_schemas(tampered, auth_schema, identity_schema)


@pytest.mark.parametrize("hardware_name", ["Pixel", "Tensor", "Snapdragon", "MediaTek"])
def test_fails_closed_when_specific_hardware_target_is_injected(hardware_name: str) -> None:
    """Introduzir dispositivo/SoC específico viola DEVICE_TARGET_NOT_SELECTED e falha fechado."""
    content, auth_schema, identity_schema = _read_canonical_inputs()
    tampered = f"{content}\nDispositivo alvo: {hardware_name}\n"
    with pytest.raises(ValueError, match=re.escape(hardware_name)):
        validate_contract_against_schemas(tampered, auth_schema, identity_schema)


def _valid_spt_txn_payload(
    *,
    representation_mode: str = "SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
    decision: str = "ALLOW",
    denial_reason: str | None = None,
    algorithm: str = "EdDSA",
) -> dict[str, Any]:
    """Constrói um envelope inline válido conforme android17-spt-txn-issuance-v0.1.schema.json."""
    is_opaque = representation_mode == "OPAQUE_AUTHORITY_HANDLE"
    return {
        "schema_version": "aos.android17.spt-txn.issuance.v0.1",
        "contract_id": "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
        "immutable_contract_refs": {
            "auth": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
        },
        "spt_txn_id": "spt-txn-0196f0a2-7c4d-7000-8000-000000000001",
        "representation_mode": representation_mode,
        "decision": decision,
        "denial_reason": denial_reason,
        "bound_principal_id": "arkhe:android17:u0:app10142",
        "capability_id": "cap-android17-net-egress-001",
        "issuer_id": "arkhe:p2:capability-authority:android17",
        "policy_version": "policy-android17-2026.01",
        "authority_scope": {
            "resource_scope": "service:arkhe.telemetry/readout",
            "permitted_actions": ["read_status", "emit_audit_event"],
            "scope_validation_profile_id": "aos-scope-profile-android17",
            "scope_validation_profile_version": "0.1.0",
        },
        "arguments_digest": f"sha256:{'a' * 64}",
        "nonce": "0123456789abcdef0123456789abcdef",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 1_000_000_000,
            "boot_id": "boot-00000000-0000-4000-8000-000000000001",
        },
        "issued_at_monotonic_ns": 10_000_000_000,
        "monotonic_deadline_ns": 10_060_000_000,
        "ttl_ns": 60_000_000,
        "max_uses": 1,
        "atomic_reservation_required": True,
        "delegable": False,
        "parent_capability_id": None,
        "delegation_depth": 0,
        "max_delegation_depth": 2,
        "revocation_binding": {
            "revocation_handle": "rev:android17:cap-android17-net-egress-001",
            "revocation_epoch": 1,
            "revocation_check_mode": "SYNCHRONOUS_AUTHORITATIVE",
            "cache_override_permitted": False,
            "fail_closed_result_code": "AUTHORIZATION_INDETERMINATE",
        },
        "approval_reference": None,
        "opaque_handle_ref": f"spt-opaque:{'b' * 32}" if is_opaque else None,
        "binding_proof": None
        if is_opaque
        else {
            "algorithm": algorithm,
            "key_id": "arkhe-p2-ed25519-k1",
            "value": "base64url-cose-sign1-placeholder-signature",
        },
    }


def _build_spt_txn_validator() -> Draft202012Validator:
    schema = load_spt_txn_schema(REPO_ROOT)
    return Draft202012Validator(schema)


def test_fails_closed_when_spt_txn_schema_is_deleted(tmp_path: Path) -> None:
    """Remoção de android17-spt-txn-issuance-v0.1.schema.json deve falhar imediatamente (AUT-B05)."""
    for rel_path in (CONTRACT_REL_PATH, AUTH_SCHEMA_REL_PATH, IDENTITY_BINDING_SCHEMA_REL_PATH):
        dst = tmp_path / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel_path).read_text(encoding="utf-8"), encoding="utf-8")

    with pytest.raises(ValueError, match="schema SPT-Txn ausente"):
        validate_authority_capability_issuance_contract(tmp_path)


@pytest.mark.parametrize(
    ("case_name", "payload"),
    [
        (
            "signed_self_contained_eddsa",
            _valid_spt_txn_payload(algorithm="EdDSA"),
        ),
        (
            "signed_self_contained_mldsa65",
            _valid_spt_txn_payload(algorithm="ML-DSA-65"),
        ),
        (
            "opaque_authority_handle",
            _valid_spt_txn_payload(representation_mode="OPAQUE_AUTHORITY_HANDLE"),
        ),
        (
            "delegated_depth_1_with_parent",
            {
                **_valid_spt_txn_payload(),
                "delegable": True,
                "delegation_depth": 1,
                "max_delegation_depth": 4,
                "parent_capability_id": "cap-root-0001",
            },
        ),
        (
            "requires_human_approval_with_reference",
            {
                **_valid_spt_txn_payload(
                    decision="REQUIRES_HUMAN_APPROVAL",
                    denial_reason="human_approval_required_for_r3_operation",
                ),
                "approval_reference": {
                    "approval_id": "apr-2026-0001",
                    "approver_principal_id": "arkhe:human:operator-01",
                    "bound_arguments_digest": f"sha256:{'a' * 64}",
                    "bound_capability_id": "cap-android17-net-egress-001",
                    "approved_at_ns": 10_000_000_500,
                    "signature": "cose-sign1-human-approval-signature",
                },
            },
        ),
    ],
)
def test_spt_txn_schema_accepts_valid_inline_payloads(
    case_name: str,
    payload: dict[str, Any],
) -> None:
    """Payloads válidos de emissão SPT-Txn devem passar no Draft202012Validator (AUT-B05)."""
    validator = _build_spt_txn_validator()
    errors = list(validator.iter_errors(payload))
    assert errors == [], f"Caso válido {case_name!r} rejeitado inesperadamente: {errors}"


def _build_aut_nt_negative_vectors() -> list[tuple[str, str, dict[str, Any]]]:
    """Constrói os vetores negativos estruturais AUT-NT-001..AUT-NT-012 para Draft202012Validator."""
    vectors: list[tuple[str, str, dict[str, Any]]] = []

    def _add(vector_id: str, label: str, mutator: Any) -> None:
        payload = copy.deepcopy(_valid_spt_txn_payload())
        mutator(payload)
        vectors.append((vector_id, label, payload))

    # AUT-NT-001: authority_scope com curingas ('*', '**', 'all', 'any') ou lista vazia
    _add(
        "AUT-NT-001",
        "resource_scope_wildcard_star",
        lambda p: p["authority_scope"].__setitem__("resource_scope", "*"),
    )
    _add(
        "AUT-NT-001",
        "resource_scope_partial_wildcard",
        lambda p: p["authority_scope"].__setitem__("resource_scope", "arkhe://service/*"),
    )
    _add(
        "AUT-NT-001",
        "resource_scope_unbounded_all",
        lambda p: p["authority_scope"].__setitem__("resource_scope", "all"),
    )
    _add(
        "AUT-NT-001",
        "resource_scope_unbounded_any",
        lambda p: p["authority_scope"].__setitem__("resource_scope", "ANY"),
    )
    _add(
        "AUT-NT-001",
        "permitted_actions_wildcard_doublestar",
        lambda p: p["authority_scope"].__setitem__("permitted_actions", ["**"]),
    )
    _add(
        "AUT-NT-001",
        "permitted_actions_empty_list",
        lambda p: p["authority_scope"].__setitem__("permitted_actions", []),
    )

    # AUT-NT-002: emissão sem expiração, ttl_ns <= 0 ou ttl_ns > 86400000000000
    _add("AUT-NT-002", "missing_ttl_ns", lambda p: p.pop("ttl_ns"))
    _add(
        "AUT-NT-002",
        "missing_monotonic_deadline_ns",
        lambda p: p.pop("monotonic_deadline_ns"),
    )
    _add("AUT-NT-002", "ttl_ns_zero", lambda p: p.__setitem__("ttl_ns", 0))
    _add("AUT-NT-002", "ttl_ns_negative", lambda p: p.__setitem__("ttl_ns", -1))
    _add("AUT-NT-002", "ttl_ns_exceeds_24h", lambda p: p.__setitem__("ttl_ns", 86_400_000_000_001))

    # AUT-NT-003: orçamento de uso ilimitado ou atomic_reservation_required: false
    _add("AUT-NT-003", "missing_max_uses", lambda p: p.pop("max_uses"))
    _add("AUT-NT-003", "max_uses_zero", lambda p: p.__setitem__("max_uses", 0))
    _add("AUT-NT-003", "max_uses_exceeds_1024", lambda p: p.__setitem__("max_uses", 1025))
    _add(
        "AUT-NT-003",
        "atomic_reservation_disabled",
        lambda p: p.__setitem__("atomic_reservation_required", False),
    )

    # AUT-NT-004: delegation_depth > 8, max_delegation_depth > 8 ou profundidade >= 1 sem pai
    _add("AUT-NT-004", "delegation_depth_exceeds_8", lambda p: p.__setitem__("delegation_depth", 9))
    _add(
        "AUT-NT-004",
        "max_delegation_depth_exceeds_8",
        lambda p: p.__setitem__("max_delegation_depth", 9),
    )
    _add(
        "AUT-NT-004",
        "delegated_without_parent_capability_id",
        lambda p: p.update({"delegation_depth": 1, "parent_capability_id": None}),
    )
    _add(
        "AUT-NT-004",
        "root_with_non_null_parent_capability_id",
        lambda p: p.update({"delegation_depth": 0, "parent_capability_id": "cap-orphan"}),
    )

    # AUT-NT-005: revocation_binding ausente, handle vazio, epoch < 1 ou modo não síncrono
    _add("AUT-NT-005", "missing_revocation_binding", lambda p: p.pop("revocation_binding"))
    _add(
        "AUT-NT-005",
        "empty_revocation_handle",
        lambda p: p["revocation_binding"].__setitem__("revocation_handle", ""),
    )
    _add(
        "AUT-NT-005",
        "revocation_epoch_zero",
        lambda p: p["revocation_binding"].__setitem__("revocation_epoch", 0),
    )
    _add(
        "AUT-NT-005",
        "non_synchronous_revocation_mode",
        lambda p: p["revocation_binding"].__setitem__("revocation_check_mode", "ASYNC_CACHED"),
    )

    # AUT-NT-006: tentativa de habilitar sobreposição por cache local
    _add(
        "AUT-NT-006",
        "cache_override_permitted_true",
        lambda p: p["revocation_binding"].__setitem__("cache_override_permitted", True),
    )

    # AUT-NT-007: decision fora do enum canônico de AOS-AUTH-001
    _add(
        "AUT-NT-007",
        "legacy_singular_require_human_approval",
        lambda p: p.__setitem__("decision", "REQUIRE_HUMAN_APPROVAL"),
    )
    _add(
        "AUT-NT-007",
        "non_canonical_permit_decision",
        lambda p: p.__setitem__("decision", "PERMIT"),
    )

    # AUT-NT-008: decisão != ALLOW com denial_reason null ou vazio
    for non_allow in ("DENY", "REQUIRES_HUMAN_APPROVAL", "INDETERMINATE", "POLICY_UNAVAILABLE"):
        _add(
            "AUT-NT-008",
            f"{non_allow.lower()}_with_null_denial_reason",
            lambda p, dec=non_allow: p.update({"decision": dec, "denial_reason": None}),
        )
    _add(
        "AUT-NT-008",
        "deny_with_blank_denial_reason",
        lambda p: p.update({"decision": "DENY", "denial_reason": "   "}),
    )

    # AUT-NT-009: binding_proof.algorithm fora do enum fechado de AOS-AUTH-001
    _add(
        "AUT-NT-009",
        "unauthorized_algorithm_rs256",
        lambda p: p["binding_proof"].__setitem__("algorithm", "RS256"),
    )
    _add(
        "AUT-NT-009",
        "unauthorized_algorithm_none",
        lambda p: p["binding_proof"].__setitem__("algorithm", "none"),
    )

    # AUT-NT-010: injeção de propriedade desconhecida na raiz ou em subobjetos
    _add(
        "AUT-NT-010",
        "unknown_root_property",
        lambda p: p.__setitem__("unexpected_extension", True),
    )
    _add(
        "AUT-NT-010",
        "unknown_authority_scope_property",
        lambda p: p["authority_scope"].__setitem__("extra_scope_flag", "bypass"),
    )
    _add(
        "AUT-NT-010",
        "unknown_revocation_binding_property",
        lambda p: p["revocation_binding"].__setitem__("grace_window_ms", 60000),
    )

    # AUT-NT-011: ausência de process_start_identity, arguments_digest malformado ou nonce inválido
    _add("AUT-NT-011", "missing_process_start_identity", lambda p: p.pop("process_start_identity"))
    _add(
        "AUT-NT-011",
        "malformed_arguments_digest",
        lambda p: p.__setitem__("arguments_digest", "md5:1234"),
    )
    _add("AUT-NT-011", "short_non_hex_nonce", lambda p: p.__setitem__("nonce", "not-a-hex-nonce"))

    # AUT-NT-012: violação da regra condicional de representation_mode (B03)
    _add(
        "AUT-NT-012",
        "signed_mode_with_null_binding_proof",
        lambda p: p.__setitem__("binding_proof", None),
    )
    _add(
        "AUT-NT-012",
        "signed_mode_with_non_null_opaque_handle",
        lambda p: p.__setitem__("opaque_handle_ref", f"spt-opaque:{'c' * 32}"),
    )
    _add(
        "AUT-NT-012",
        "opaque_mode_with_null_opaque_handle",
        lambda p: p.update(
            {
                "representation_mode": "OPAQUE_AUTHORITY_HANDLE",
                "opaque_handle_ref": None,
                "binding_proof": None,
            }
        ),
    )
    _add(
        "AUT-NT-012",
        "opaque_mode_with_invalid_handle_prefix",
        lambda p: p.update(
            {
                "representation_mode": "OPAQUE_AUTHORITY_HANDLE",
                "opaque_handle_ref": "invalid-prefix:1234",
                "binding_proof": None,
            }
        ),
    )

    return vectors


AUT_NT_NEGATIVE_VECTORS = _build_aut_nt_negative_vectors()


@pytest.mark.parametrize(
    ("vector_id", "case_label", "payload"),
    AUT_NT_NEGATIVE_VECTORS,
    ids=[f"{vid}-{lbl}" for vid, lbl, _ in AUT_NT_NEGATIVE_VECTORS],
)
def test_spt_txn_schema_rejects_aut_nt_negative_vectors(
    vector_id: str,
    case_label: str,
    payload: dict[str, Any],
) -> None:
    """Todos os vetores negativos AUT-NT-001..AUT-NT-012 devem ser rejeitados pelo schema Draft 2020-12."""
    validator = _build_spt_txn_validator()
    errors = list(validator.iter_errors(payload))
    assert errors, (
        f"FAIL_CLOSED: vetor negativo {vector_id} ({case_label}) foi aceito indevidamente "
        f"por {SPT_TXN_SCHEMA_REL_PATH.as_posix()}"
    )


def test_aut_nt_negative_vectors_cover_all_contract_table_ids_1_to_1() -> None:
    """Garante cobertura 1:1 entre os vetores AUT-NT-001..012 da suíte e a tabela do contrato."""
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    table_rows = _extract_markdown_table_rows(
        content,
        SCHEMA_NEG_TESTS_BEGIN,
        SCHEMA_NEG_TESTS_END,
        "tabela de casos negativos do schema AUT-NT-001..012",
    )
    contract_ids = [row[0].strip("`") for row in table_rows]
    expected_ids = [f"AUT-NT-{i:03d}" for i in range(1, 13)]
    assert contract_ids == expected_ids

    covered_ids = sorted({vid for vid, _, _ in AUT_NT_NEGATIVE_VECTORS})
    assert covered_ids == expected_ids


def test_spt_txn_schema_enforces_pqc_transition_policy_reference() -> None:
    """Garante referência PQC read-only no contrato/schema SPT-Txn sem quebrar validação até 2027-12-31."""
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    spt_schema = load_spt_txn_schema(REPO_ROOT)
    pqc_policy_schema = _load_json_readonly(REPO_ROOT / PQC_POLICY_SCHEMA_REL_PATH)

    # 1. Paridade positiva com os artefatos reais no disco
    validate_pqc_transition_policy_reference(content, spt_schema, pqc_policy_schema)

    validator = Draft202012Validator(spt_schema)

    # 2. Validação atual de SPT-Txn com EdDSA sem pqc_transition_compliance continua válida até 2027-12-31
    legacy_eddsa_payload = _valid_spt_txn_payload(algorithm="EdDSA")
    assert list(validator.iter_errors(legacy_eddsa_payload)) == []

    # 3. Payload enriquecido com referência e metadado PQC válido é aceito
    pqc_enriched_payload = _valid_spt_txn_payload(algorithm="ML-DSA-65")
    pqc_enriched_payload["immutable_contract_refs"]["pqc_transition_policy"] = pqc_policy_schema[
        "$id"
    ]
    pqc_enriched_payload["binding_proof"]["pqc_transition_compliance"] = {
        "policy_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
        "policy_schema_id": pqc_policy_schema["$id"],
        "cutoff_date": "2028-01-01",
        "ed25519_deprecated_until": "2027-12-31",
        "target_c14n_profile": "ML_DSA_65",
    }
    assert list(validator.iter_errors(pqc_enriched_payload)) == []

    # 4. Adulterações em metadados PQC do payload são rejeitadas fail-closed pelo schema
    bad_cutoff_payload = copy.deepcopy(pqc_enriched_payload)
    bad_cutoff_payload["binding_proof"]["pqc_transition_compliance"]["cutoff_date"] = "2030-01-01"
    assert list(validator.iter_errors(bad_cutoff_payload))

    bad_extra_field_payload = copy.deepcopy(pqc_enriched_payload)
    bad_extra_field_payload["binding_proof"]["pqc_transition_compliance"]["bypass_pqc"] = True
    assert list(validator.iter_errors(bad_extra_field_payload))

    bad_ref_payload = copy.deepcopy(pqc_enriched_payload)
    bad_ref_payload["immutable_contract_refs"]["pqc_transition_policy"] = (
        "https://example.invalid/fake-pqc-policy.schema.json"
    )
    assert list(validator.iter_errors(bad_ref_payload))

    # 5. Remoção da cláusula PQC no contrato ou dos metadados PQC no schema falha fechado
    tampered_doc = content.replace("AOS-PQC-TRANSITION-POLICY-v0.1", "REMOVED_PQC_POLICY")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pqc_transition_policy_reference(tampered_doc, spt_schema, pqc_policy_schema)

    tampered_schema_meta = copy.deepcopy(spt_schema)
    tampered_schema_meta["x-arkhe-contract"].pop("pqc_transition_policy")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pqc_transition_policy_reference(content, tampered_schema_meta, pqc_policy_schema)

    tampered_schema_def = copy.deepcopy(spt_schema)
    tampered_schema_def["$defs"].pop("PqcTransitionCompliance")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_pqc_transition_policy_reference(content, tampered_schema_def, pqc_policy_schema)


def test_spt_txn_cli_verifier_self_test_under_python_dash_o(tmp_path: Path) -> None:
    """Valida verificador CLI offline SPT-Txn sob python3 -O, zero assert nus e >= 10 vetores."""
    script_path = REPO_ROOT / "scripts/verify_android17_spt_txn_and_bridge.py"
    assert script_path.is_file(), (
        "FAIL_CLOSED: verificador CLI ausente em scripts/verify_android17_spt_txn_and_bridge.py"
    )

    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    bare_asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert bare_asserts == [], (
        f"FAIL_CLOSED: verificador CLI não pode conter `assert` nu (incompatível com python3 -O); "
        f"linhas encontradas: {bare_asserts}"
    )

    proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"FAIL_CLOSED: `--self-test --json` falhou sob python3 -O (rc={proc.returncode}): "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    report = json.loads(proc.stdout)
    assert report.get("passed") is True
    assert report.get("status") == "SELF_TEST_PASSED"
    assert report.get("python_optimize") is True
    assert report.get("pqc_cutoff_date") == "2028-01-01"
    assert report.get("status_locks") == {
        "DEVICE_TARGET": "NOT_SELECTED",
        "FREEZE": "NOT_AUTHORIZED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "SPT_TXN_BINDING": "PROPOSED",
    }

    summary = report.get("self_test_summary", {})
    assert summary.get("total_vectors", 0) >= 10
    assert summary.get("positive_vectors", 0) >= 2
    assert summary.get("negative_vectors", 0) >= 8
    assert summary.get("passed_vectors") == summary.get("total_vectors")

    # Valida também execução --payload sob python3 -O para aritmética monotônica quebrada
    broken_mono = _valid_spt_txn_payload(algorithm="EdDSA")
    broken_mono["monotonic_deadline_ns"] = (
        broken_mono["issued_at_monotonic_ns"] + broken_mono["ttl_ns"] + 5
    )
    broken_path = tmp_path / "broken_monotonic.json"
    broken_path.write_text(json.dumps(broken_mono), encoding="utf-8")

    proc_bad = subprocess.run(
        [
            sys.executable,
            "-O",
            str(script_path),
            "--payload",
            str(broken_path),
            "--evaluation-date",
            "2027-12-31",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 1
    bad_report = json.loads(proc_bad.stdout)
    assert bad_report.get("passed") is False
    bad_codes = {v["code"] for v in bad_report.get("violations", [])}
    assert "AND_SPT_MONOTONIC_ARITHMETIC_INVALID" in bad_codes
