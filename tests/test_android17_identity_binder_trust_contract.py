"""Suíte consumidora fail-closed consolidada para ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.

Valida o contrato normativo
`docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md`
(loop `atgpc2aVieE` e fechamento documental de `AND-B07`) e falha imediatamente
se o documento ou qualquer trava de não-autorização, identidade, invariante
(`AND-ID-I01..I12`), ameaça (`AND-ID-T01..T18`), regra `IDENTITY != AUTHORITY` /
`TRANSPORT != AUTHORIZATION`, composição `SELinux/Android Permission (P5)` ->
`ActionGate / AOS-AUTH-001 (P2)`, regra de atenuação de delegação, revogação
monotônica (`AND-I07`), pipeline vinculado a `request_digest`, regra Binder,
integração declarativa AIDL, teste especificado (`AND-ID-P001..P010`,
`AND-ID-N001..N018` e `BND-N001..N010` em `NOT_RUN`) ou bloqueio
(`AND-ID-B01..B15` em `BLOCKED`) for removido ou adulterado — ou se hardware/SoC
específico, alegação prematura de aprovação/autorização, duplicação de
`AOS-AUTH-001.schema.json` ou implementação Binder/AIDL não autorizada for
introduzida no repositório.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md"
)
CANONICAL_AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")

REQUIRED_METADATA_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1",
    "atgpc2aVieE",
    "IDENTITY_CONTRACT=SPECIFIED_DRAFT",
)

REQUIRED_NON_AUTH_LOCKS: tuple[str, ...] = (
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "AIDL_COMPILATION=NOT_RUN",
    "SELINUX_VALIDATION=NOT_RUN",
    "SECURITY_TESTING=NOT_RUN",
    "DEVICE_HOMOLOGATION=NOT_ESTABLISHED",
    "DEVICE_TARGET_NOT_SELECTED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "OTA_MODIFICATION_NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
)

REQUIRED_NORMATIVE_TOKENS: tuple[str, ...] = (
    "AND-B07",
    "AND-I07",
    "IDENTITY != AUTHORITY",
    "TRANSPORT != AUTHORIZATION",
    "callingUid",
    "callingPid",
    "SELinux",
    "AIDL",
    "SELinux/Android Permission (P5)",
    "ActionGate / AOS-AUTH-001 (P2)",
    "system_ext",
    "revocation_epoch",
    "process_start_identity",
    "POLICY_UNAVAILABLE",
    "INDETERMINATE",
    "docs/contracts/AOS-AUTH-001.schema.json",
)

REQUIRED_FOUR_IDENTITIES: tuple[str, ...] = (
    "CallerIdentity",
    "ReceiverServiceIdentity",
    "DelegatedSubjectIdentity",
    "PolicyAuditAuthorityIdentity",
    "CALLER_BINDER_IDENTITY ≠ RECEIVER_SERVICE_IDENTITY ≠ DELEGATED_SUBJECT_IDENTITY ≠ POLICY_AUDIT_AUTHORITY_IDENTITY",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AND-ID-I{i:02d}" for i in range(1, 13))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"AND-ID-T{i:02d}" for i in range(1, 19))
REQUIRED_POSITIVE_TESTS: tuple[str, ...] = tuple(f"AND-ID-P{i:03d}" for i in range(1, 11))
REQUIRED_NEGATIVE_TESTS: tuple[str, ...] = tuple(f"AND-ID-N{i:03d}" for i in range(1, 19))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"AND-ID-B{i:02d}" for i in range(1, 16))

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "atenuação de delegação (escopo, TTL, capacidades, alvo)",
        r"(?is)atenuação de delegação.*escopo.*ttl.*capacidades.*alvo",
    ),
    (
        "interseção monotônica de autoridade efetiva",
        r"EffectiveAuthority\s*=\s*Issuer\s*∩\s*Parent\s*∩\s*Delegation\s*∩\s*Policy\s*∩\s*Runtime",
    ),
    (
        "pipeline ordenado de autorização vinculado a request_digest",
        r"(?is)Estágio 1.*getCallingUid.*Estágio 2.*SELinux.*Estágio 3.*delegação.*Estágio 4.*request_digest.*Estágio 5.*fail-closed.*Estágio 6.*auditoria",
    ),
    (
        "proteção anti-TOCTOU vinculada a request_digest",
        r"(?i)TOCTOU[^\n]*request_digest|request_digest[^\n]*TOCTOU",
    ),
    (
        "disciplina de getCallingUid e getCallingPid estritamente auxiliar",
        r"(?is)getCallingUid.*getCallingPid[^\n]*(?:auxiliar|nunca)",
    ),
    (
        "pareamento simétrico clearCallingIdentity / restoreCallingIdentity com try/finally ou RAII",
        r"(?is)clearCallingIdentity.*restoreCallingIdentity.*(?:try/finally|RAII)",
    ),
    (
        "regras obrigatórias para transações oneway",
        r"(?is)oneway[^\n]*(?:segredo|estado sensível|pipeline)",
    ),
    (
        "tratamento explícito para chamadas locais / in-process",
        r"(?is)(?:chamadas locais\s*/\s*\*?in-process\*?[^\n]*getCallingUid|in-process.*getCallingUid)",
    ),
    (
        "integração declarativa AIDL (com.arkhe.android.update) sem congelar assinaturas",
        r"(?is)(?:com\.arkhe\.android\.update.*FREEZE=NOT_AUTHORIZED|FREEZE=NOT_AUTHORIZED.*com\.arkhe\.android\.update)",
    ),
    (
        "contexto SELinux do peer",
        r"(?i)contexto\s+SELinux\s+do\s+peer",
    ),
    (
        "composição P5 -> P2 proibindo ALLOW implícito",
        r"(?i)permiss(?:ão|ao)\s+Android[^\n]*(?:jamais|nunca)[^\n]*ALLOW",
    ),
    (
        "separação de payload AIDL não confiável",
        r"(?i)payload\s+AIDL[^\n]*(?:nunca|não confiável|ignorada)",
    ),
    (
        "revogação monotônica preservando AND-I07",
        r"(?i)revogação\s+monotônica[^\n]*AND-I07|AND-I07[^\n]*recuperação\s+nativa",
    ),
    (
        "POLICY_UNAVAILABLE e INDETERMINATE nunca equivalem a ALLOW",
        r"(?i)POLICY_UNAVAILABLE[^\n]*INDETERMINATE[^\n]*(?:nunca|jamais)[^\n]*ALLOW",
    ),
)

REQUIRED_BINDER_NEGATIVE_SCENARIOS: tuple[tuple[str, str], ...] = (
    ("BND-N001", r"(?i)spoofing|payload\s+AIDL"),
    ("BND-N002", r"(?i)PID\s+reuse|reutilização\s+de\s+PID"),
    ("BND-N003", r"(?i)serviço\s+intermediário|system_ext"),
    ("BND-N004", r"(?i)delegação\s+amplificadora"),
    ("BND-N005", r"(?i)permissão\s+Android|P5[^\n]*P2"),
    ("BND-N006", r"(?i)contexto\s+SELinux"),
    ("BND-N007", r"(?i)arguments_digest|replay"),
    ("BND-N008", r"(?i)revocation_epoch|revogação\s+monotônica"),
    ("BND-N009", r"(?i)POLICY_UNAVAILABLE[^\n]*INDETERMINATE"),
    ("BND-N010", r"(?i)AND-I07|recuperação\s+nativa"),
)

FORBIDDEN_HARDWARE_SOC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Pixel", re.compile(r"\bpixel\b", re.IGNORECASE)),
    ("Tensor", re.compile(r"\btensor\b", re.IGNORECASE)),
    ("Snapdragon", re.compile(r"\bsnapdragon\b", re.IGNORECASE)),
    ("MediaTek", re.compile(r"\bmediatek\b", re.IGNORECASE)),
)

FORBIDDEN_PREMATURE_CLAIM_TOKENS: tuple[str, ...] = (
    "DEVICE_TARGET_SELECTED",
    "IMPLEMENTATION=AUTHORIZED",
    "IMPLEMENTATION_AUTHORIZED",
    "AIDL_COMPILATION=PASS",
    "AIDL_COMPILATION=PASSED",
    "SELINUX_VALIDATION=PASS",
    "SELINUX_VALIDATION=PASSED",
    "SECURITY_TESTING=PASS",
    "SECURITY_TESTING=PASSED",
    "DEVICE_HOMOLOGATION=ESTABLISHED",
    "GKI_MODIFICATION_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "FREEZE_AUTHORIZED",
)

FORBIDDEN_BINDER_BUILD_FILENAMES: frozenset[str] = frozenset({"Android.bp", "Android.mk"})
FORBIDDEN_BINDER_EXTENSIONS: frozenset[str] = frozenset({".aidl"})
ALLOWED_DECLARATIVE_PHASE1_AIDL_PREFIX = "device/arkhe/common/aidl/"
FORBIDDEN_IMPL_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".kt", ".go"}
)
FORBIDDEN_ANDROID_TOP_DIRS: tuple[str, ...] = ("android", "system_ext", "binder")
FORBIDDEN_BINDER_IMPL_PATH_PATTERN: re.Pattern[str] = re.compile(
    r"(?i)(?:android17.*binder|binder.*android17|arkhe[-_]?binder[-_]?service)"
)
SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {".git", "target", "node_modules", ".venv", "__pycache__", ".pytest_cache"}
)


def _is_declarative_phase1_aidl_baseline(rel_posix: str, path: Path) -> bool:
    """Permite apenas a linha de base declarativa AIDL da Fase 1 em device/arkhe/common/aidl/."""
    if not rel_posix.startswith(ALLOWED_DECLARATIVE_PHASE1_AIDL_PREFIX):
        return False
    return path.name == "Android.bp" or path.suffix == ".aidl"


def _find_unauthorized_binder_artifacts(repo_root: Path) -> list[str]:
    """Detecta implementação Binder/AIDL ou receitas Android não autorizadas no repositório."""
    found: list[str] = []

    for top_dir_name in FORBIDDEN_ANDROID_TOP_DIRS:
        top_dir = repo_root / top_dir_name
        if not top_dir.exists():
            continue
        for path in top_dir.rglob("*"):
            if path.is_file():
                found.append(path.relative_to(repo_root).as_posix())

    for path in repo_root.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(repo_root).parts
        if any(part in SKIP_SCAN_DIRS for part in rel_parts):
            continue
        rel_posix = path.relative_to(repo_root).as_posix()

        if (
            path.name in FORBIDDEN_BINDER_BUILD_FILENAMES
            or path.suffix in FORBIDDEN_BINDER_EXTENSIONS
        ):
            if _is_declarative_phase1_aidl_baseline(rel_posix, path):
                continue
            found.append(rel_posix)
            continue

        if (
            path.suffix in FORBIDDEN_IMPL_SOURCE_EXTENSIONS
            and FORBIDDEN_BINDER_IMPL_PATH_PATTERN.search(rel_posix)
        ):
            found.append(rel_posix)

    return sorted(set(found))


def _find_duplicate_auth_schemas(repo_root: Path) -> list[str]:
    """Garante que AOS-AUTH-001.schema.json não seja duplicado fora do caminho canônico."""
    duplicates: list[str] = []
    for path in repo_root.rglob("AOS-AUTH-001.schema.json"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(repo_root).parts
        if any(part in SKIP_SCAN_DIRS for part in rel_parts):
            continue
        rel_path = path.relative_to(repo_root)
        if rel_path != CANONICAL_AUTH_SCHEMA_REL_PATH:
            duplicates.append(rel_path.as_posix())
    return sorted(set(duplicates))


def validate_contract_content(content: str) -> None:
    """Valida o conteúdo textual do contrato em modo fail-closed.

    Lança ValueError detalhado se qualquer trava, identidade, invariante, ameaça,
    regra normativa, teste especificado em `NOT_RUN` ou bloqueio em `BLOCKED`
    estiver ausente ou adulterado, ou se houver menção a hardware/SoC específico
    ou alegação prematura de autorização/aprovação.
    """
    errors: list[str] = []

    for token in REQUIRED_METADATA_TOKENS:
        if token not in content:
            errors.append(f"metadado obrigatório ausente: {token}")

    for lock in REQUIRED_NON_AUTH_LOCKS:
        if lock not in content:
            errors.append(f"trava obrigatória de não-autorização ausente: {lock}")

    for token in REQUIRED_NORMATIVE_TOKENS:
        if token not in content:
            errors.append(f"marcador normativo obrigatório ausente: {token}")

    for identity_token in REQUIRED_FOUR_IDENTITIES:
        if identity_token not in content:
            errors.append(f"identidade ou regra de separação obrigatória ausente: {identity_token}")

    for inv_id in REQUIRED_INVARIANTS:
        if not re.search(rf"\|\s*`{re.escape(inv_id)}`\s*\|", content):
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    for idx, threat_id in enumerate(REQUIRED_THREATS, start=1):
        expected_neg_id = f"AND-ID-N{idx:03d}"
        if not re.search(
            rf"\|\s*`{re.escape(threat_id)}`\s*\|[^\n]*`{re.escape(expected_neg_id)}`",
            content,
        ):
            errors.append(
                f"ameaça obrigatória {threat_id} ausente ou sem mapeamento para {expected_neg_id}"
            )

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"cláusula normativa obrigatória ausente: {label}")

    for test_id in (*REQUIRED_POSITIVE_TESTS, *REQUIRED_NEGATIVE_TESTS):
        if re.search(
            rf"\|\s*`{re.escape(test_id)}`\s*\|[^\n]*\|\s*`?(?:PASS|PASSED)`?\s*\|",
            content,
            re.IGNORECASE,
        ):
            errors.append(
                f"alegação proibida de execução aprovada (PASS/PASSED) detectada em {test_id}"
            )
        if not re.search(
            rf"\|\s*`{re.escape(test_id)}`\s*\|[^\n]*\|\s*`NOT_RUN`\s*\|",
            content,
        ):
            errors.append(f"teste especificado {test_id} ausente ou sem status explícito NOT_RUN")

    for scenario_id, topic_pattern in REQUIRED_BINDER_NEGATIVE_SCENARIOS:
        row_match = re.search(
            rf"^\|\s*`{re.escape(scenario_id)}`\s*\|([^\n]+)\|\s*`NOT_RUN`\s*\|$",
            content,
            flags=re.MULTILINE,
        )
        if row_match is None:
            errors.append(
                f"cenário negativo obrigatório {scenario_id} ausente na tabela ou sem status NOT_RUN"
            )
            continue
        if not re.search(topic_pattern, row_match.group(1)):
            errors.append(
                f"cenário negativo {scenario_id} sem cobertura semântica esperada ({topic_pattern})"
            )

    for blocker_id in REQUIRED_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            content,
        ):
            errors.append(f"bloqueio obrigatório {blocker_id} ausente ou sem status BLOCKED")

    for hw_name, hw_pattern in FORBIDDEN_HARDWARE_SOC_PATTERNS:
        if hw_pattern.search(content):
            errors.append(
                f"hardware/SoC específico proibido detectado sob DEVICE_TARGET_NOT_SELECTED: {hw_name}"
            )

    for forbidden_claim in FORBIDDEN_PREMATURE_CLAIM_TOKENS:
        if forbidden_claim in content:
            errors.append(f"alegação prematura proibida detectada: {forbidden_claim}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            f"ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1:\n - {joined}"
        )


def validate_android17_identity_binder_trust_contract(repo_root: Path) -> None:
    """Valida o contrato, unicidade de AOS-AUTH-001 e ausência de artefatos Binder não autorizados."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    validate_contract_content(content)

    repo_errors: list[str] = []
    duplicate_schemas = _find_duplicate_auth_schemas(repo_root)
    if duplicate_schemas:
        repo_errors.append(
            f"duplicação proibida de AOS-AUTH-001.schema.json detectada: {duplicate_schemas}"
        )

    unauthorized_artifacts = _find_unauthorized_binder_artifacts(repo_root)
    if unauthorized_artifacts:
        repo_errors.append(
            "implementação Binder/AIDL não autorizada detectada no repositório: "
            f"{unauthorized_artifacts}"
        )

    if repo_errors:
        joined = "\n - ".join(repo_errors)
        raise ValueError(
            "FAIL_CLOSED: violação de "
            f"ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1:\n - {joined}"
        )


def _read_canonical_contract() -> str:
    return (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de filesystem."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_read_canonical_contract(), encoding="utf-8")
    return target


def test_android17_identity_binder_trust_contract_fail_closed() -> None:
    """Teste consumidor principal: valida integralmente o contrato real no repositório."""
    validate_android17_identity_binder_trust_contract(REPO_ROOT)


def test_fails_closed_when_contract_document_is_missing(tmp_path: Path) -> None:
    """Remoção ou ausência do documento normativo deve falhar imediatamente."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_android17_identity_binder_trust_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "IDENTITY_CONTRACT=SPECIFIED_DRAFT",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "AIDL_COMPILATION=NOT_RUN",
        "SELINUX_VALIDATION=NOT_RUN",
        "SECURITY_TESTING=NOT_RUN",
        "DEVICE_HOMOLOGATION=NOT_ESTABLISHED",
        "DEVICE_TARGET_NOT_SELECTED",
        "GKI_MODIFICATION_NOT_AUTHORIZED",
        "BOOT_INTEGRATION_NOT_AUTHORIZED",
        "OTA_MODIFICATION_NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
        "AND-B07",
        "AND-I07",
        "IDENTITY != AUTHORITY",
        "TRANSPORT != AUTHORIZATION",
        "callingUid",
        "callingPid",
        "SELinux/Android Permission (P5)",
        "ActionGate / AOS-AUTH-001 (P2)",
        "system_ext",
        "EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime",
        "POLICY_UNAVAILABLE",
        "INDETERMINATE",
        "CallerIdentity",
        "ReceiverServiceIdentity",
        "DelegatedSubjectIdentity",
        "PolicyAuditAuthorityIdentity",
        "AND-ID-I01",
        "AND-ID-I12",
        "AND-ID-T01",
        "AND-ID-T18",
        "AND-ID-P001",
        "AND-ID-P010",
        "AND-ID-N001",
        "AND-ID-N018",
        *[scenario_id for scenario_id, _ in REQUIRED_BINDER_NEGATIVE_SCENARIOS],
        "AND-ID-B01",
        "AND-ID-B15",
        "getCallingUid",
        "clearCallingIdentity",
        "restoreCallingIdentity",
        "request_digest",
        "com.arkhe.android.update",
    ],
)
def test_fails_closed_when_critical_clause_is_tampered(critical_token: str) -> None:
    """Remoção ou adulteração de qualquer trava, identidade, invariante, ameaça ou bloqueio falha."""
    tampered = _read_canonical_contract().replace(critical_token, "REMOVED_BY_MUTATION_TEST")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_contract_content(tampered)


@pytest.mark.parametrize(
    ("test_id", "fake_status"),
    [
        ("AND-ID-P001", "PASS"),
        ("AND-ID-P010", "PASSED"),
        ("AND-ID-N001", "PASS"),
        ("AND-ID-N018", "PASSED"),
        ("BND-N001", "PASS"),
        ("BND-N010", "PASSED"),
    ],
)
def test_fails_closed_when_specified_test_claims_pass(test_id: str, fake_status: str) -> None:
    """Marcar qualquer teste especificado AND-ID-P* ou AND-ID-N* como PASS/PASSED deve falhar."""
    original = _read_canonical_contract()
    tampered = re.sub(
        rf"(\|\s*`{re.escape(test_id)}`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        rf"\1`{fake_status}`\2",
        original,
        count=1,
    )
    assert tampered != original
    with pytest.raises(ValueError, match=re.escape(test_id)):
        validate_contract_content(tampered)


@pytest.mark.parametrize("hardware_name", ["Pixel", "Tensor", "Snapdragon", "MediaTek"])
def test_fails_closed_when_specific_hardware_target_is_injected(hardware_name: str) -> None:
    """Introdução de dispositivo/SoC específico deve violar DEVICE_TARGET_NOT_SELECTED e falhar."""
    tampered = f"{_read_canonical_contract()}\nAlvo selecionado: {hardware_name}\n"
    with pytest.raises(ValueError, match=re.escape(hardware_name)):
        validate_contract_content(tampered)


def test_fails_closed_when_blocker_status_is_cleared() -> None:
    """Remover status BLOCKED de um bloqueio AND-ID-B* deve falhar imediatamente."""
    original = _read_canonical_contract()
    tampered = re.sub(
        r"(\|\s*`AND-ID-B07`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`CLOSED`\2",
        original,
        count=1,
    )
    assert tampered != original
    with pytest.raises(ValueError, match="AND-ID-B07"):
        validate_contract_content(tampered)


@pytest.mark.parametrize(
    "unauthorized_rel_path",
    [
        "interfaces/IArkheActionGate.aidl",
        "Android.bp",
        "Android.mk",
        "system_ext/bin/arkhe_binder_service.cpp",
        "android/binder/service.rs",
        "crates/arkhe-os-core/src/android17_binder.rs",
    ],
)
def test_fails_closed_when_unauthorized_binder_impl_exists(
    tmp_path: Path,
    unauthorized_rel_path: str,
) -> None:
    """Presença de implementação Binder/AIDL ou receita Android não autorizada deve falhar fechado."""
    _clone_contract_to_tmp(tmp_path)
    artifact = tmp_path / unauthorized_rel_path
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("// unauthorized binder artifact\n", encoding="utf-8")

    with pytest.raises(ValueError, match="implementação Binder/AIDL não autorizada"):
        validate_android17_identity_binder_trust_contract(tmp_path)


def test_fails_closed_when_auth_schema_duplicated(tmp_path: Path) -> None:
    """Duplicar AOS-AUTH-001.schema.json fora do caminho canônico deve falhar fechado."""
    _clone_contract_to_tmp(tmp_path)
    dup = tmp_path / "docs/contracts/android17/AOS-AUTH-001.schema.json"
    dup.parent.mkdir(parents=True, exist_ok=True)
    dup.write_text("{}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="duplicação proibida de AOS-AUTH-001.schema.json"):
        validate_android17_identity_binder_trust_contract(tmp_path)
