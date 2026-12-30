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

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1.md"
)
AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")
IDENTITY_BINDING_SCHEMA_REL_PATH = Path("docs/contracts/AOS-IDENTITY-BINDING-001.schema.json")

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


def validate_authority_capability_issuance_contract(repo_root: Path) -> None:
    """Carrega o contrato e os schemas AOS reais do disco e valida em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    auth_schema = _load_json_readonly(repo_root / AUTH_SCHEMA_REL_PATH)
    identity_schema = _load_json_readonly(repo_root / IDENTITY_BINDING_SCHEMA_REL_PATH)
    content = contract_path.read_text(encoding="utf-8")
    validate_contract_against_schemas(content, auth_schema, identity_schema)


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
