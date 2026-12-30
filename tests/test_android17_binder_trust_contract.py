"""Suíte consumidora fail-closed para ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.

Valida o contrato normativo `docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md`
(fechamento documental de `AND-B07`) e falha imediatamente se o contrato, qualquer trava obrigatória,
as regras `IDENTITY != AUTHORITY` / `TRANSPORT != AUTHORIZATION`, a composição
`SELinux/Android Permission (P5)` -> `ActionGate / AOS-AUTH-001 (P2)`, as regras de serviços
`system_ext` / delegação atenuada / revogação monotônica (`AND-I07`) ou qualquer cenário negativo
`BND-N001..N010` for removido ou adulterado — ou se houver menção a SoCs/dispositivos proibidos,
duplicação de `AOS-AUTH-001.schema.json` ou implementação Binder não autorizada no repositório.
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

REQUIRED_LOCKS: tuple[str, ...] = (
    "DEVICE_TARGET_NOT_SELECTED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "GKI_MODIFICATION_NOT_AUTHORIZED",
    "BOOT_INTEGRATION_NOT_AUTHORIZED",
    "OTA_MODIFICATION_NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
)

REQUIRED_NORMATIVE_TOKENS: tuple[str, ...] = (
    "ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1",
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
    "EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime",
    "revocation_epoch",
    "process_start_identity",
    "POLICY_UNAVAILABLE",
    "INDETERMINATE",
    "docs/contracts/AOS-AUTH-001.schema.json",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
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

REQUIRED_NEGATIVE_SCENARIOS: tuple[tuple[str, str], ...] = (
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

FORBIDDEN_HARDWARE_TERMS: tuple[str, ...] = (
    "Pixel",
    "Tensor",
    "Snapdragon",
    "MediaTek",
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "DEVICE_TARGET_SELECTED",
    "IMPLEMENTATION_AUTHORIZED",
    "GKI_MODIFICATION_AUTHORIZED",
    "BOOT_INTEGRATION_AUTHORIZED",
    "OTA_MODIFICATION_AUTHORIZED",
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


def validate_android17_binder_trust_contract(repo_root: Path) -> None:
    """Valida ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1 em modo fail-closed.

    Lança ValueError detalhado se o contrato estiver ausente, se qualquer trava obrigatória,
    regra normativa ou cenário BND-N001..N010 for omitido/adulterado, se houver menção a
    SoCs/dispositivos proibidos, se AOS-AUTH-001.schema.json for duplicado ou se existir
    implementação Binder/AIDL não autorizada.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    errors: list[str] = []

    for lock_token in REQUIRED_LOCKS:
        if lock_token not in content:
            errors.append(f"trava obrigatória ausente: {lock_token}")

    for token in REQUIRED_NORMATIVE_TOKENS:
        if token not in content:
            errors.append(f"marcador normativo obrigatório ausente: {token}")

    for label, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"regra semântica obrigatória ausente: {label}")

    for scenario_id, topic_pattern in REQUIRED_NEGATIVE_SCENARIOS:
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

    for hw_term in FORBIDDEN_HARDWARE_TERMS:
        if re.search(rf"\b{re.escape(hw_term)}\b", content, flags=re.IGNORECASE):
            errors.append(
                f"SoC ou dispositivo proibido detectado no contrato (viola DEVICE_TARGET_NOT_SELECTED): {hw_term}"
            )

    for forbidden_claim in FORBIDDEN_CLAIM_TOKENS:
        if forbidden_claim in content:
            errors.append(
                f"alegação de autorização proibida detectada no contrato: {forbidden_claim}"
            )

    duplicate_schemas = _find_duplicate_auth_schemas(repo_root)
    if duplicate_schemas:
        errors.append(
            f"duplicação proibida de AOS-AUTH-001.schema.json detectada: {duplicate_schemas}"
        )

    unauthorized_artifacts = _find_unauthorized_binder_artifacts(repo_root)
    if unauthorized_artifacts:
        errors.append(
            f"implementação Binder/AIDL não autorizada detectada no repositório: {unauthorized_artifacts}"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_android17_binder_trust_contract_fail_closed() -> None:
    """Teste consumidor principal: valida o contrato real no repositório e falha se adulterado."""
    validate_android17_binder_trust_contract(REPO_ROOT)


def test_android17_binder_trust_fails_closed_when_contract_removed(tmp_path: Path) -> None:
    """Remoção do contrato normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_android17_binder_trust_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        *REQUIRED_LOCKS,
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
        *[scenario_id for scenario_id, _ in REQUIRED_NEGATIVE_SCENARIOS],
    ],
)
def test_android17_binder_trust_fails_closed_when_critical_clause_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção ou adulteração de qualquer trava, regra crítica ou cenário BND-N001..N010 falha fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_android17_binder_trust_contract(tmp_path)


def test_android17_binder_trust_fails_closed_when_scenario_claims_pass(tmp_path: Path) -> None:
    """Promover cenário documental BND-N* de NOT_RUN para PASS sem autorização deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`BND-N001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="BND-N001"):
        validate_android17_binder_trust_contract(tmp_path)


@pytest.mark.parametrize("forbidden_hw", FORBIDDEN_HARDWARE_TERMS)
def test_android17_binder_trust_fails_closed_on_forbidden_soc_or_device(
    tmp_path: Path,
    forbidden_hw: str,
) -> None:
    """Menção a SoC ou dispositivo proibido no contrato deve falhar imediatamente."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\nAlvo indevido: {forbidden_hw}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="SoC ou dispositivo proibido detectado"):
        validate_android17_binder_trust_contract(tmp_path)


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
def test_android17_binder_trust_fails_closed_when_unauthorized_binder_impl_exists(
    tmp_path: Path,
    unauthorized_rel_path: str,
) -> None:
    """Presença de implementação Binder/AIDL ou receita Android não autorizada deve falhar fechado."""
    _clone_contract_to_tmp(tmp_path)
    artifact = tmp_path / unauthorized_rel_path
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("// unauthorized binder artifact\n", encoding="utf-8")

    with pytest.raises(ValueError, match="implementação Binder/AIDL não autorizada"):
        validate_android17_binder_trust_contract(tmp_path)


def test_android17_binder_trust_fails_closed_when_auth_schema_duplicated(tmp_path: Path) -> None:
    """Duplicar AOS-AUTH-001.schema.json fora do caminho canônico deve falhar fechado."""
    _clone_contract_to_tmp(tmp_path)
    dup = tmp_path / "docs/contracts/android17/AOS-AUTH-001.schema.json"
    dup.parent.mkdir(parents=True, exist_ok=True)
    dup.write_text("{}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="duplicação proibida de AOS-AUTH-001.schema.json"):
        validate_android17_binder_trust_contract(tmp_path)
