"""Suíte consumidora fail-closed para ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.

Valida mecanicamente o contrato normativo
`docs/contracts/ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.md`
(loop `atgpc2aVieE`) e falha imediatamente se o documento for removido, truncado ou adulterado
em qualquer trava obrigatória, invariante `ID-I01..ID-I07`, limitação do trust model, resolução
Binder, separação `ArkhePrincipal != Authority`, `SPT-Txn`, cadeia de delegação, revogação
síncrona autoritativa, proteção contra spoofing, `BinderAuditRecord`, catálogo exato de 20
códigos de resultado, 20 testes negativos `AND-DR-NT-001..AND-DR-NT-020` em `NOT_RUN` ou 12 bloqueios
`B01..B12`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.md"
)
AUTHORITY_ISSUANCE_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1.md"
)
SPT_TXN_SCHEMA_REL_PATH = Path("docs/contracts/android17-spt-txn-issuance-v0.1.schema.json")

REQUIRED_SPT_TXN_B03_SYNC_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
    "AUT-B01",
    "android17-spt-txn-issuance-v0.1.schema.json",
    "SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
    "AOS-PQC-TRANSITION-POLICY-v0.1",
    "2028-01-01",
    "SPT_TXN_BINDING=PROPOSED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
)

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1",
    "Normative Contract Draft",
    "rafael-arkhe/arkhe-os",
    "atgpc2aVieE",
    "intakes/web_chat/dd052f93-d5ed-4996-ab75-b0179d050f8b",
)

REQUIRED_STATE_LOCKS: tuple[str, ...] = (
    "IDENTITY_RESOLUTION=SPECIFIED",
    "PRINCIPAL_BINDING=SPECIFIED",
    "SPT_TXN_BINDING=PROPOSED",
    "DELEGATION_CHAIN=SPECIFIED",
    "MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER",
    "REVOCATION_SEMANTICS=SPECIFIED",
    "SPOOFING_REJECTION=SPECIFIED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION_NOT_RUN",
    "SECURITY_TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "DEVICE_TARGET_NOT_SELECTED",
    "FREEZE_NOT_AUTHORIZED",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"ID-I{i:02d}" for i in range(1, 8))
REQUIRED_SECURITY_TESTS: tuple[str, ...] = tuple(f"AND-DR-NT-{i:03d}" for i in range(1, 21))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"B{i:02d}" for i in range(1, 13))

REQUIRED_RESULT_CODES_SUBSET: tuple[str, ...] = (
    "RESOLVED",
    "IDENTITY_DECLARATION_MISMATCH",
    "AUTHORIZATION_INDETERMINATE",
    "BINDER_IDENTITY_SPOOFING_DETECTED",
)

REQUIRED_CORE_TOKENS: tuple[str, ...] = (
    "Binder.getCallingUid()",
    "ArkheIdentityResolver",
    "ArkhePrincipal",
    "RESOLVED",
    "producerId",
    "IDENTITY_DECLARATION_MISMATCH",
    "ArkhePrincipal != Authority",
    "SPT-Txn",
    "DelegationChain",
    "DelegationEntry",
    "calculated_delegation_depth",
    "max_delegation_depth",
    "AUTHORIZATION_INDETERMINATE",
    "BINDER_IDENTITY_SPOOFING_DETECTED",
    "BinderAuditRecord",
    "AND-DR-NT-001",
    "AND-DR-NT-001..AND-DR-NT-020",
    "ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1",
    "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
    "AUT-B01",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "limitação explícita do trust model sobre integridade do kernel Android / driver Binder",
        r"(?i)n[ãa]o autentica sozinh[ao][^\n]*integridade do kernel Android[^\n]*driver Binder",
    ),
    (
        "premissa externa de boot verificado / integridade do kernel",
        r"(?i)(?:boot verificado|Verified Boot)[^\n]*integridade do kernel[^\n]*premissa externa",
    ),
    (
        "decisão arquitetural pendente de SPT-Txn (token assinado autocontido com consulta síncrona vs. identificador opaco)",
        r"(?is)token assinado autocontido com consulta autoritativa s[íi]ncrona de revoga[çc][ãa]o.{0,400}identificador opaco",
    ),
    (
        "atenuação estrita de autoridade na delegação",
        r"(?i)atenua[çc][ãa]o estrita de autoridade",
    ),
    (
        "verificação independente da cadeia completa em cada serviço receptor",
        r"(?i)verifica[çc][ãa]o independente da cadeia completa",
    ),
    (
        "recálculo independente de calculated_delegation_depth <= max_delegation_depth",
        r"calculated_delegation_depth\s*<=\s*max_delegation_depth",
    ),
    (
        "consulta autoritativa síncrona na próxima chamada protegida",
        r"(?i)consulta autoritativa s[íi]ncrona[^\n]*pr[óo]xima chamada protegida",
    ),
    (
        "revogação prevalece imediatamente sobre sessões ativas e caches locais",
        r"(?i)revoga[çc][ãa]o[^\n]*prevalece imediatamente sobre sess[õo]es ativas[^\n]*caches locais",
    ),
    (
        "nota de reconciliação de namespace AND-DR-NT-001..AND-DR-NT-020 disjunto de AND-NT-001..AND-NT-028",
        r"(?i)AND-DR-NT-001\.\.AND-DR-NT-020[^\n]*AND-NT-001\.\.AND-NT-028[^\n]*matriz anterior",
    ),
    (
        "nota de referência cruzada na Seção 4.3 para ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1 (AUT-B01, Opção A em rascunho)",
        r"(?i)refer[êe]ncia cruzada[^\n]*AUT-B01[^\n]*ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0\.1[^\n]*Op[çc][ãa]o A[^\n]*SPT_TXN_BINDING=PROPOSED",
    ),
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION_AUTHORIZED",
    "AIDL_COMPILATION_PASSED",
    "SECURITY_TESTS_PASSED",
    "HOMOLOGATION_ESTABLISHED",
    "DEVICE_TARGET_SELECTED",
    "FREEZE_AUTHORIZED",
)

INVARIANTS_BEGIN = "<!-- BEGIN: INVARIANTS-TABLE -->"
INVARIANTS_END = "<!-- END: INVARIANTS-TABLE -->"
RESULT_CODES_BEGIN = "<!-- BEGIN: RESULT-CODES-TABLE -->"
RESULT_CODES_END = "<!-- END: RESULT-CODES-TABLE -->"
SECURITY_TESTS_BEGIN = "<!-- BEGIN: SECURITY-TESTS-TABLE -->"
SECURITY_TESTS_END = "<!-- END: SECURITY-TESTS-TABLE -->"
BLOCKERS_BEGIN = "<!-- BEGIN: BLOCKERS-TABLE -->"
BLOCKERS_END = "<!-- END: BLOCKERS-TABLE -->"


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


def validate_android17_binder_identity_delegation_revocation_contract(repo_root: Path) -> None:
    """Valida o contrato Android 17 Binder em modo fail-closed.

    Lança ValueError detalhado se o arquivo estiver ausente, corrompido ou alterado
    de forma incompatível com os requisitos normativos.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    errors: list[str] = []

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            errors.append(f"metadado normativo obrigatório ausente: {token}")

    if len(REQUIRED_STATE_LOCKS) != 13:
        errors.append(
            f"catálogo interno inválido: esperadas 13 travas, encontradas {len(REQUIRED_STATE_LOCKS)}"
        )
    for lock in REQUIRED_STATE_LOCKS:
        if lock not in content:
            errors.append(f"estado/trava literal obrigatório ausente: {lock}")

    for token in REQUIRED_CORE_TOKENS:
        if token not in content:
            errors.append(f"identificador normativo obrigatório ausente: {token}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula semântica obrigatória ausente: {label}")

    # Validar exatamente 7 invariantes ID-I01..ID-I07
    try:
        inv_rows = _extract_markdown_table_rows(
            content, INVARIANTS_BEGIN, INVARIANTS_END, "tabela de invariantes ID-I01..ID-I07"
        )
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    inv_ids = [row[0].strip("`") for row in inv_rows if row]
    if len(inv_ids) != 7 or tuple(inv_ids) != REQUIRED_INVARIANTS:
        errors.append(
            f"invariantes inválidos: esperados exatamente {list(REQUIRED_INVARIANTS)}, "
            f"encontrados {inv_ids}"
        )

    # Validar exatamente 20 códigos de resultado propostos
    try:
        code_rows = _extract_markdown_table_rows(
            content, RESULT_CODES_BEGIN, RESULT_CODES_END, "tabela de códigos de resultado"
        )
    except ValueError as exc:
        errors.append(str(exc))
        code_rows = []
    result_codes = [row[1].strip("`") for row in code_rows if len(row) >= 2]
    if len(result_codes) != 20:
        errors.append(
            f"contagem inválida de códigos de resultado propostos: esperados 20, "
            f"encontrados {len(result_codes)}"
        )
    if len(set(result_codes)) != len(result_codes):
        errors.append("códigos de resultado propostos contêm duplicatas")
    for required_code in REQUIRED_RESULT_CODES_SUBSET:
        if required_code not in result_codes:
            errors.append(
                f"código de resultado obrigatório ausente na tabela de 20 códigos: {required_code}"
            )

    # Validar exatamente 20 testes negativos AND-DR-NT-001..AND-DR-NT-020 todos em NOT_RUN
    try:
        test_rows = _extract_markdown_table_rows(
            content,
            SECURITY_TESTS_BEGIN,
            SECURITY_TESTS_END,
            "tabela de testes negativos AND-DR-NT-001..AND-DR-NT-020",
        )
    except ValueError as exc:
        errors.append(str(exc))
        test_rows = []
    test_ids = [row[0].strip("`") for row in test_rows if row]
    if len(test_ids) != 20 or tuple(test_ids) != REQUIRED_SECURITY_TESTS:
        errors.append(
            f"entradas de teste inválidas: esperadas exatamente 20 (AND-DR-NT-001..AND-DR-NT-020), "
            f"encontradas {len(test_ids)}"
        )
    for row in test_rows:
        if len(row) < 4:
            errors.append(f"linha malformada na tabela de testes negativos: {row}")
            continue
        test_id = row[0].strip("`")
        status = row[3].strip("`")
        if status != "NOT_RUN":
            errors.append(
                f"teste {test_id} deve permanecer em estado NOT_RUN, encontrado {status!r}"
            )
        if test_id == "AND-DR-NT-001" and "BINDER_IDENTITY_SPOOFING_DETECTED" not in row[2]:
            errors.append(
                "AND-DR-NT-001 deve estar vinculado ao resultado BINDER_IDENTITY_SPOOFING_DETECTED"
            )

    # Validar exatamente 12 bloqueios B01..B12 todos em BLOCKED
    try:
        blocker_rows = _extract_markdown_table_rows(
            content, BLOCKERS_BEGIN, BLOCKERS_END, "tabela de bloqueios B01..B12"
        )
    except ValueError as exc:
        errors.append(str(exc))
        blocker_rows = []
    blocker_ids = [row[0].strip("`") for row in blocker_rows if row]
    if len(blocker_ids) != 12 or tuple(blocker_ids) != REQUIRED_BLOCKERS:
        errors.append(
            f"bloqueios inválidos: esperados exatamente 12 (B01..B12), encontrados {blocker_ids}"
        )
    for row in blocker_rows:
        if len(row) < 4:
            errors.append(f"linha malformada na tabela de bloqueios: {row}")
            continue
        blocker_id = row[0].strip("`")
        status = row[3].strip("`")
        if status != "BLOCKED":
            errors.append(
                f"bloqueio {blocker_id} deve permanecer em estado BLOCKED, encontrado {status!r}"
            )
        if blocker_id == "B03":
            if "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1" not in row[1]:
                errors.append(
                    "bloqueio B03 deve conter referência cruzada a "
                    "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1"
                )
            if "AUT-B01" not in row[1]:
                errors.append("bloqueio B03 deve referenciar o bloqueio AUT-B01")

    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação prematura proibida detectada no contrato: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            "ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1:\n"
            f" - {joined}"
        )


def _extract_section_4_3(content: str) -> str:
    """Extrai o bloco normativo da Seção 4.3 do contrato Binder."""
    match = re.search(
        r"(?ms)^### 4\.3\b.*?(?=^\s*---\s*$|^## 5\.)",
        content,
    )
    if not match:
        raise ValueError("Seção 4.3 ausente ou malformada no contrato Binder")
    return match.group(0)


def validate_spt_txn_b03_cross_contract_sync(repo_root: Path) -> None:
    """Valida em modo fail-closed a sincronização cruzada da Seção 4.3 e B03.

    Lê ambos os contratos e o schema Draft 2020-12 do disco e falha imediatamente se a
    referência cruzada entre Binder (Seção 4.3 / B03), Emissão de Autoridade (`AUT-B01` /
    `SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION`),
    `android17-spt-txn-issuance-v0.1.schema.json` e `AOS-PQC-TRANSITION-POLICY-v0.1`
    (`2028-01-01`) for removida, quebrada ou se alguma trava obrigatória for enfraquecida.
    """
    binder_path = repo_root / CONTRACT_REL_PATH
    authority_path = repo_root / AUTHORITY_ISSUANCE_CONTRACT_REL_PATH
    schema_path = repo_root / SPT_TXN_SCHEMA_REL_PATH

    for label, path in (
        ("contrato Binder", binder_path),
        ("contrato de emissão de autoridade", authority_path),
        ("schema SPT-Txn Draft 2020-12", schema_path),
    ):
        if not path.is_file():
            raise ValueError(f"FAIL_CLOSED: {label} ausente para sincronização B03: {path}")

    binder_content = binder_path.read_text(encoding="utf-8")
    authority_content = authority_path.read_text(encoding="utf-8")
    schema_data = json.loads(schema_path.read_text(encoding="utf-8"))

    errors: list[str] = []

    try:
        section_4_3 = _extract_section_4_3(binder_content)
    except ValueError as exc:
        errors.append(str(exc))
        section_4_3 = ""

    for token in REQUIRED_SPT_TXN_B03_SYNC_TOKENS:
        if token not in section_4_3:
            errors.append(f"Seção 4.3 sem referência obrigatória de sincronização B03: {token}")

    try:
        binder_blockers = _extract_markdown_table_rows(
            binder_content,
            BLOCKERS_BEGIN,
            BLOCKERS_END,
            "tabela de bloqueios B01..B12",
        )
    except ValueError as exc:
        errors.append(str(exc))
        binder_blockers = []

    b03_row = next((row for row in binder_blockers if row and row[0].strip("`") == "B03"), None)
    if b03_row is None or len(b03_row) < 4:
        errors.append("linha B03 ausente ou malformada na tabela de bloqueios do contrato Binder")
    else:
        b03_status = b03_row[3].strip("`")
        if b03_status != "BLOCKED":
            errors.append(f"B03 deve permanecer em estado BLOCKED, encontrado {b03_status!r}")
        b03_row_text = " | ".join(b03_row)
        for token in REQUIRED_SPT_TXN_B03_SYNC_TOKENS:
            if token not in b03_row_text:
                errors.append(f"linha B03 sem referência obrigatória de sincronização: {token}")

    for token in REQUIRED_SPT_TXN_B03_SYNC_TOKENS:
        if token not in authority_content:
            errors.append(
                f"contrato de emissão de autoridade sem token sincronizado obrigatório: {token}"
            )

    try:
        authority_blockers = _extract_markdown_table_rows(
            authority_content,
            BLOCKERS_BEGIN,
            BLOCKERS_END,
            "tabela de bloqueios AUT-B01..AUT-B08",
        )
    except ValueError as exc:
        errors.append(str(exc))
        authority_blockers = []

    aut_b01_row = next(
        (row for row in authority_blockers if row and row[0].strip("`") == "AUT-B01"),
        None,
    )
    if aut_b01_row is None or len(aut_b01_row) < 5:
        errors.append(
            "linha AUT-B01 ausente ou malformada na tabela de bloqueios do contrato de autoridade"
        )
    else:
        if aut_b01_row[2].strip("`") != "B03":
            errors.append(
                f"AUT-B01 deve apontar para vínculo upstream B03, encontrado {aut_b01_row[2]!r}"
            )
        if aut_b01_row[4].strip("`") != "BLOCKED":
            errors.append(
                f"AUT-B01 deve permanecer em estado BLOCKED, encontrado {aut_b01_row[4]!r}"
            )

    contract_meta = schema_data.get("x-arkhe-contract", {})
    status_locks = contract_meta.get("status_locks", {})
    pqc_policy = contract_meta.get("pqc_transition_policy", {})
    if status_locks.get("SPT_TXN_BINDING") != "PROPOSED":
        errors.append(
            "schema SPT-Txn deve manter status_locks.SPT_TXN_BINDING='PROPOSED', "
            f"encontrado {status_locks.get('SPT_TXN_BINDING')!r}"
        )
    if status_locks.get("IMPLEMENTATION") != "NOT_AUTHORIZED":
        errors.append(
            "schema SPT-Txn deve manter status_locks.IMPLEMENTATION='NOT_AUTHORIZED', "
            f"encontrado {status_locks.get('IMPLEMENTATION')!r}"
        )
    if status_locks.get("FREEZE") != "NOT_AUTHORIZED":
        errors.append(
            "schema SPT-Txn deve manter status_locks.FREEZE='NOT_AUTHORIZED', "
            f"encontrado {status_locks.get('FREEZE')!r}"
        )
    if pqc_policy.get("policy_id") != "AOS-PQC-TRANSITION-POLICY-v0.1":
        errors.append(
            "schema SPT-Txn deve referenciar AOS-PQC-TRANSITION-POLICY-v0.1, "
            f"encontrado {pqc_policy.get('policy_id')!r}"
        )
    if pqc_policy.get("cutoff_date") != "2028-01-01":
        errors.append(
            "schema SPT-Txn deve manter pqc_transition_policy.cutoff_date='2028-01-01', "
            f"encontrado {pqc_policy.get('cutoff_date')!r}"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: divergência de sincronização cruzada SPT-Txn / B03 / PQC:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def _clone_sync_artifacts_to_tmp(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Cria cópia isolada dos dois contratos e do schema SPT-Txn em tmp_path."""
    paths: list[Path] = []
    for rel_path in (
        CONTRACT_REL_PATH,
        AUTHORITY_ISSUANCE_CONTRACT_REL_PATH,
        SPT_TXN_SCHEMA_REL_PATH,
    ):
        target = tmp_path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text((REPO_ROOT / rel_path).read_text(encoding="utf-8"), encoding="utf-8")
        paths.append(target)
    return paths[0], paths[1], paths[2]


def test_android17_binder_contract_fail_closed() -> None:
    """Teste consumidor principal: falha imediatamente se o contrato real for removido ou adulterado."""
    validate_android17_binder_identity_delegation_revocation_contract(REPO_ROOT)


def test_android17_binder_contract_fails_closed_when_removed(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_android17_binder_identity_delegation_revocation_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "Normative Contract Draft",
        "IDENTITY_RESOLUTION=SPECIFIED",
        "PRINCIPAL_BINDING=SPECIFIED",
        "SPT_TXN_BINDING=PROPOSED",
        "DELEGATION_CHAIN=SPECIFIED",
        "MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER",
        "REVOCATION_SEMANTICS=SPECIFIED",
        "SPOOFING_REJECTION=SPECIFIED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "AIDL_COMPILATION_NOT_RUN",
        "SECURITY_TESTS_NOT_RUN",
        "HOMOLOGATION_NOT_ESTABLISHED",
        "DEVICE_TARGET_NOT_SELECTED",
        "FREEZE_NOT_AUTHORIZED",
        "ID-I01",
        "ID-I07",
        "Binder.getCallingUid()",
        "ArkheIdentityResolver",
        "ArkhePrincipal",
        "IDENTITY_DECLARATION_MISMATCH",
        "ArkhePrincipal != Authority",
        "SPT-Txn",
        "identificador opaco",
        "DelegationChain",
        "DelegationEntry",
        "calculated_delegation_depth",
        "max_delegation_depth",
        "AUTHORIZATION_INDETERMINATE",
        "BINDER_IDENTITY_SPOOFING_DETECTED",
        "BinderAuditRecord",
        "AND-DR-NT-001",
        "AND-DR-NT-020",
        "AND-DR-NT-001..AND-DR-NT-020",
        "B01",
        "B12",
        "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1",
        "AUT-B01",
    ],
)
def test_android17_binder_contract_fails_closed_when_critical_clause_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção ou adulteração de qualquer trava, invariante ou conceito crítico deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        re.escape(critical_token),
        "REMOVED_BY_TAMPER_TEST",
        original,
        flags=re.IGNORECASE,
    )
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android17_binder_identity_delegation_revocation_contract(tmp_path)


def test_android17_binder_contract_fails_closed_when_security_test_claims_pass(
    tmp_path: Path,
) -> None:
    """Trocar NOT_RUN por PASS em AND-DR-NT-* deve falhar imediatamente em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AND-DR-NT-001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AND-DR-NT-001"):
        validate_android17_binder_identity_delegation_revocation_contract(tmp_path)


def test_android17_binder_contract_fails_closed_when_blocker_prematurely_closed(
    tmp_path: Path,
) -> None:
    """Alterar um bloqueio B01..B12 de BLOCKED para CLOSED deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`B03`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`CLOSED`\2",
        original,
        count=1,
    )
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="B03"):
        validate_android17_binder_identity_delegation_revocation_contract(tmp_path)


def test_android17_binder_contract_fails_closed_when_result_code_count_changes(
    tmp_path: Path,
) -> None:
    """Remover um dos 20 códigos de resultado propostos deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"\n\|\s*`20`\s*\|\s*`POLICY_PARAMETER_UNCONFIGURED`[^\n]*",
        "",
        original,
        count=1,
    )
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="contagem inválida de códigos de resultado"):
        validate_android17_binder_identity_delegation_revocation_contract(tmp_path)


def test_android17_binder_spt_txn_b03_cross_contract_sync_fail_closed() -> None:
    """Teste consumidor fail-closed da sincronização Seção 4.3 / B03 entre os dois contratos."""
    validate_spt_txn_b03_cross_contract_sync(REPO_ROOT)


@pytest.mark.parametrize("sync_token", REQUIRED_SPT_TXN_B03_SYNC_TOKENS)
def test_android17_binder_spt_txn_b03_sync_fails_closed_when_section_4_3_tampered(
    tmp_path: Path,
    sync_token: str,
) -> None:
    """Remover qualquer referência obrigatória da Seção 4.3 deve falhar imediatamente."""
    binder_copy, _, _ = _clone_sync_artifacts_to_tmp(tmp_path)
    original = binder_copy.read_text(encoding="utf-8")
    section_4_3 = _extract_section_4_3(original)
    tampered_section = section_4_3.replace(sync_token, "REMOVED_SYNC_TOKEN")
    binder_copy.write_text(original.replace(section_4_3, tampered_section, 1), encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(sync_token)):
        validate_spt_txn_b03_cross_contract_sync(tmp_path)


@pytest.mark.parametrize("sync_token", REQUIRED_SPT_TXN_B03_SYNC_TOKENS)
def test_android17_binder_spt_txn_b03_sync_fails_closed_when_b03_row_tampered(
    tmp_path: Path,
    sync_token: str,
) -> None:
    """Remover qualquer referência obrigatória da entrada B03 deve falhar imediatamente."""
    binder_copy, _, _ = _clone_sync_artifacts_to_tmp(tmp_path)
    original = binder_copy.read_text(encoding="utf-8")
    match = re.search(r"(?m)^\| `B03` \|[^\n]*$", original)
    assert match is not None
    b03_line = match.group(0)
    tampered_line = b03_line.replace(sync_token, "REMOVED_SYNC_TOKEN")
    binder_copy.write_text(original.replace(b03_line, tampered_line, 1), encoding="utf-8")

    with pytest.raises(ValueError, match=re.escape(sync_token)):
        validate_spt_txn_b03_cross_contract_sync(tmp_path)


def test_android17_binder_spt_txn_b03_sync_fails_closed_when_authority_contract_drifts(
    tmp_path: Path,
) -> None:
    """Deriva em AUT-B01 ou na decisão SPT-Txn no contrato de autoridade deve falhar fechado."""
    _, authority_copy, _ = _clone_sync_artifacts_to_tmp(tmp_path)
    original = authority_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AUT-B01`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`CLOSED`\2",
        original,
        count=1,
    )
    authority_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AUT-B01"):
        validate_spt_txn_b03_cross_contract_sync(tmp_path)


def test_android17_binder_spt_txn_b03_sync_fails_closed_when_schema_cutoff_drifts(
    tmp_path: Path,
) -> None:
    """Alterar a data de corte PQC ou a trava SPT_TXN_BINDING no schema deve falhar fechado."""
    _, _, schema_copy = _clone_sync_artifacts_to_tmp(tmp_path)
    schema_data = json.loads(schema_copy.read_text(encoding="utf-8"))
    schema_data["x-arkhe-contract"]["pqc_transition_policy"]["cutoff_date"] = "2030-01-01"
    schema_copy.write_text(json.dumps(schema_data, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="2028-01-01"):
        validate_spt_txn_b03_cross_contract_sync(tmp_path)


def test_android17_binder_contract_fails_closed_when_b03_authority_crossref_removed(
    tmp_path: Path,
) -> None:
    """Remover a referência cruzada em B03 deve falhar imediatamente em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`B03`\s*\|[^\n]*?)\s*\(Opção A em rascunho em `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0\.1`, bloqueio `AUT-B01`\)([^\n]*\|)",
        r"\1\2",
        original,
        count=1,
    )
    if tampered == original:
        raise AssertionError("falha ao remover referência cruzada de B03 no teste negativo")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(
        ValueError,
        match=r"B03.*ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0\.1",
    ):
        validate_android17_binder_identity_delegation_revocation_contract(tmp_path)
