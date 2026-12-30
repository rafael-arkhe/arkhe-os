"""Suíte consumidora fail-closed para docs/contracts/windows11-blockers-status-v0.1.json.

Valida o manifesto JSON mínimo de status dos 9 bloqueios Windows 11 E1 (`CAT-B01..CAT-B09`,
todos em `OPEN_BLOCKING`) e fornece a contagem automatizável `win11-blockers-open-count`:
- falha imediatamente se o manifesto for removido, truncado, contiver JSON inválido, chaves
  duplicadas ou campos desconhecidos;
- exige os 9 bloqueios ordenados (`CAT-B01..CAT-B09`) todos em `OPEN_BLOCKING`, com
  `evidence_status == "NOT_COLLECTED"` e `evidence_ref is None`;
- verifica consistência exata da métrica `win11-blockers-open-count` (`9` abertos, `0` fechados);
- verifica preservação das 9 travas epistêmicas literais e do diferimento explícito do documento
  normativo de procedimentos em VM descartável para PR subsequente (`DEFERRED_TO_PR2`);
- bloqueia hashes SHA-256 fabricados (64 hex) e alegações prematuras de homologação/autorização;
- confirma paridade 1-para-1 entre `windows11-blockers-status-v0.1.json` e o catálogo normativo
  `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_REL_PATH = Path("docs/contracts/windows11-blockers-status-v0.1.json")
CATALOG_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md")

EXPECTED_SCHEMA_VERSION = "aos.windows11.blockers-status.v0.1"
EXPECTED_MANIFEST_ID = "ARKHE-WINDOWS11-BLOCKERS-STATUS-v0.1"
EXPECTED_CATALOG_ID = "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1"
EXPECTED_ENVIRONMENT_ID = "ARKHE-WIN11-WSL2-E1-001"
EXPECTED_METRIC_ID = "win11-blockers-open-count"
EXPECTED_BLOCKER_STATUS = "OPEN_BLOCKING"

REQUIRED_BLOCKER_IDS: tuple[str, ...] = tuple(f"CAT-B{i:02d}" for i in range(1, 10))

REQUIRED_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "manifest_id",
        "catalog_id",
        "catalog_reference",
        "repository",
        "environment_id",
        "environment_lock_status",
        "stage",
        "consumer_test",
        "deferred_scope",
        "metrics",
        "epistemic_locks",
        "promotion_policy",
        "blockers",
    }
)

REQUIRED_BLOCKER_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "status",
        "summary",
        "associated_locks",
        "resolution_condition",
        "evidence_status",
        "evidence_ref",
    }
)

EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "E1_PRODUCTION": "NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS": "BLOCKED",
    "FREEZE": "NOT_AUTHORIZED",
}

EXPECTED_BLOCKER_LOCKS: dict[str, tuple[str, ...]] = {
    "CAT-B01": ("ENVIRONMENT_INSTALLED=NOT_VERIFIED",),
    "CAT-B02": ("ENVIRONMENT_INSTALLED=NOT_VERIFIED",),
    "CAT-B03": ("E1_G_BINARY_HASHES=HASH_PENDING",),
    "CAT-B04": ("BINARY_MANIFEST=NOT_GENERATED",),
    "CAT-B05": ("IMPLEMENTATION=NOT_AUTHORIZED",),
    "CAT-B06": ("TESTS=NOT_RUN",),
    "CAT-B07": ("HOMOLOGATION=NOT_ESTABLISHED",),
    "CAT-B08": ("E1_PRODUCTION=NOT_AUTHORIZED", "E2_PRIVILEGED_EFFECTS=BLOCKED"),
    "CAT-B09": ("FREEZE=NOT_AUTHORIZED",),
}

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "IMPLEMENTATION=AUTHORIZED",
    "E1_PRODUCTION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "ENVIRONMENT_INSTALLED=VERIFIED",
    "BINARY_MANIFEST=GENERATED",
    "E2_PRIVILEGED_EFFECTS=AUTHORIZED",
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Parser JSON estrito que falha fechado em caso de chaves duplicadas no mesmo objeto."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_strict_json(path: Path) -> tuple[str, dict[str, Any]]:
    """Lê e valida um arquivo JSON sem aceitar chaves duplicadas ou raiz não-objeto."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"FAIL_CLOSED: erro ao ler arquivo JSON {path.as_posix()}: {exc}") from exc

    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: manifesto JSON vazio: {path.as_posix()}")

    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(
            f"FAIL_CLOSED: raiz do manifesto deve ser um objeto JSON em {path.as_posix()}"
        )
    return raw_text, parsed


def _is_strict_int(value: Any) -> bool:
    """Retorna True somente para inteiros puros (excluindo bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def compute_win11_blockers_open_count(manifest: dict[str, Any]) -> int:
    """Calcula a métrica `win11-blockers-open-count` diretamente da lista de bloqueios."""
    blockers = manifest.get("blockers")
    if not isinstance(blockers, list):
        raise ValueError("FAIL_CLOSED: campo 'blockers' ausente ou inválido")
    return sum(
        1
        for item in blockers
        if isinstance(item, dict) and item.get("status") == EXPECTED_BLOCKER_STATUS
    )


def validate_windows11_blockers_status_manifest(repo_root: Path) -> dict[str, Any]:
    """Valida `docs/contracts/windows11-blockers-status-v0.1.json` em modo fail-closed."""
    manifest_path = repo_root / MANIFEST_REL_PATH
    if not manifest_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: manifesto de bloqueios ausente: {MANIFEST_REL_PATH.as_posix()}"
        )

    raw_text, manifest = _load_strict_json(manifest_path)
    errors: list[str] = []

    top_keys = set(manifest.keys())
    missing_top = sorted(REQUIRED_TOP_LEVEL_KEYS - top_keys)
    unknown_top = sorted(top_keys - REQUIRED_TOP_LEVEL_KEYS)
    if missing_top:
        errors.append(f"campos obrigatórios ausentes na raiz: {missing_top}")
    if unknown_top:
        errors.append(f"campos desconhecidos na raiz (schema fechado): {unknown_top}")

    if manifest.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(f"schema_version divergente: {manifest.get('schema_version')!r}")
    if manifest.get("manifest_id") != EXPECTED_MANIFEST_ID:
        errors.append(f"manifest_id divergente: {manifest.get('manifest_id')!r}")
    if manifest.get("catalog_id") != EXPECTED_CATALOG_ID:
        errors.append(f"catalog_id divergente: {manifest.get('catalog_id')!r}")
    if manifest.get("catalog_reference") != CATALOG_REL_PATH.as_posix():
        errors.append(f"catalog_reference divergente: {manifest.get('catalog_reference')!r}")
    if manifest.get("repository") != "rafael-arkhe/arkhe-os":
        errors.append(f"repository divergente: {manifest.get('repository')!r}")
    if manifest.get("environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(f"environment_id divergente: {manifest.get('environment_id')!r}")
    if manifest.get("environment_lock_status") != "NOT_GENERATED":
        errors.append(
            f"environment_lock_status deve ser 'NOT_GENERATED', obtido "
            f"{manifest.get('environment_lock_status')!r}"
        )
    if manifest.get("stage") != "PR1_MINIMAL_BLOCKERS_STATUS_MANIFEST":
        errors.append(f"stage divergente: {manifest.get('stage')!r}")
    if manifest.get("consumer_test") != "tests/test_windows11_blocker_resolution.py":
        errors.append(f"consumer_test divergente: {manifest.get('consumer_test')!r}")

    # Escopo diferido explícito para PR2 (procedimentos em VM descartável)
    deferred = manifest.get("deferred_scope")
    if not isinstance(deferred, dict):
        errors.append("seção obrigatória deferred_scope ausente ou inválida")
    else:
        if deferred.get("target_pr") != "PR2":
            errors.append(
                f"deferred_scope.target_pr deve ser 'PR2', obtido {deferred.get('target_pr')!r}"
            )
        if deferred.get("status") != "DEFERRED_TO_PR2":
            errors.append(
                f"deferred_scope.status deve ser 'DEFERRED_TO_PR2', obtido {deferred.get('status')!r}"
            )
        if not isinstance(deferred.get("artifact"), str) or not deferred["artifact"].strip():
            errors.append("deferred_scope.artifact deve ser string não vazia")
        if not isinstance(deferred.get("rationale"), str) or not deferred["rationale"].strip():
            errors.append("deferred_scope.rationale deve ser string não vazia")

    # Travas epistêmicas literais (9 travas)
    locks = manifest.get("epistemic_locks")
    if not isinstance(locks, dict):
        errors.append("seção obrigatória epistemic_locks ausente ou inválida")
    else:
        extra_locks = sorted(set(locks.keys()) - set(EXPECTED_EPISTEMIC_LOCKS.keys()))
        if extra_locks:
            errors.append(f"travas desconhecidas em epistemic_locks: {extra_locks}")
        for lock_key, expected_val in EXPECTED_EPISTEMIC_LOCKS.items():
            actual_val = locks.get(lock_key)
            if actual_val != expected_val:
                errors.append(
                    f"trava epistêmica {lock_key} deve ser {expected_val!r}, obtido {actual_val!r}"
                )

    # Política de promoção fail-closed
    policy = manifest.get("promotion_policy")
    if not isinstance(policy, dict):
        errors.append("seção obrigatória promotion_policy ausente ou inválida")
    else:
        if policy.get("fail_closed") is not True:
            errors.append("promotion_policy.fail_closed deve ser true")
        if policy.get("current_required_status") != EXPECTED_BLOCKER_STATUS:
            errors.append("promotion_policy.current_required_status deve ser 'OPEN_BLOCKING'")
        allowed_statuses = policy.get("allowed_statuses")
        if (
            not isinstance(allowed_statuses, list)
            or EXPECTED_BLOCKER_STATUS not in allowed_statuses
        ):
            errors.append("promotion_policy.allowed_statuses deve incluir 'OPEN_BLOCKING'")
        if not isinstance(policy.get("closure_rule"), str) or not policy["closure_rule"].strip():
            errors.append("promotion_policy.closure_rule deve ser string não vazia")

    # 9 Bloqueios ordenados CAT-B01..CAT-B09, todos em OPEN_BLOCKING
    blockers = manifest.get("blockers")
    if not isinstance(blockers, list):
        errors.append("seção obrigatória blockers ausente ou inválida")
        computed_open_count = -1
    else:
        blocker_ids = [item.get("id") for item in blockers if isinstance(item, dict)]
        if blocker_ids != list(REQUIRED_BLOCKER_IDS):
            errors.append(
                f"blockers deve conter exatamente {list(REQUIRED_BLOCKER_IDS)}, obtido {blocker_ids}"
            )

        for idx, item in enumerate(blockers):
            if not isinstance(item, dict):
                errors.append(f"blockers[{idx}] deve ser objeto JSON")
                continue

            item_keys = set(item.keys())
            missing_item = sorted(REQUIRED_BLOCKER_KEYS - item_keys)
            unknown_item = sorted(item_keys - REQUIRED_BLOCKER_KEYS)
            if missing_item:
                errors.append(f"blockers[{idx}] com campos ausentes: {missing_item}")
            if unknown_item:
                errors.append(f"blockers[{idx}] com campos desconhecidos: {unknown_item}")

            blk_id = item.get("id")
            if item.get("status") != EXPECTED_BLOCKER_STATUS:
                errors.append(
                    f"bloqueio {blk_id!r} deve permanecer em {EXPECTED_BLOCKER_STATUS!r} "
                    f"(obtido: {item.get('status')!r})"
                )
            if not isinstance(item.get("summary"), str) or not item["summary"].strip():
                errors.append(f"bloqueio {blk_id!r} deve ter summary não vazio")
            if (
                not isinstance(item.get("resolution_condition"), str)
                or not item["resolution_condition"].strip()
            ):
                errors.append(f"bloqueio {blk_id!r} deve ter resolution_condition não vazio")
            if item.get("evidence_status") != "NOT_COLLECTED":
                errors.append(
                    f"bloqueio {blk_id!r} deve ter evidence_status='NOT_COLLECTED' "
                    f"(obtido: {item.get('evidence_status')!r})"
                )
            if item.get("evidence_ref") is not None:
                errors.append(
                    f"bloqueio {blk_id!r} deve ter evidence_ref=null "
                    f"(obtido: {item.get('evidence_ref')!r})"
                )

            expected_locks = EXPECTED_BLOCKER_LOCKS.get(str(blk_id))
            actual_locks = item.get("associated_locks")
            if expected_locks is not None and actual_locks != list(expected_locks):
                errors.append(
                    f"bloqueio {blk_id!r} deve vincular associated_locks={list(expected_locks)!r}, "
                    f"obtido {actual_locks!r}"
                )

        computed_open_count = compute_win11_blockers_open_count(manifest)

    # Métrica automatizada win11-blockers-open-count
    metrics = manifest.get("metrics")
    if not isinstance(metrics, dict):
        errors.append("seção obrigatória metrics ausente ou inválida")
    else:
        if metrics.get("metric_id") != EXPECTED_METRIC_ID:
            errors.append(
                f"metrics.metric_id deve ser {EXPECTED_METRIC_ID!r}, obtido {metrics.get('metric_id')!r}"
            )
        total_b = metrics.get("total_blockers")
        open_b = metrics.get("open_blocking_count")
        closed_b = metrics.get("closed_count")
        if not _is_strict_int(total_b) or total_b != 9:
            errors.append(f"metrics.total_blockers deve ser inteiro 9, obtido {total_b!r}")
        if not _is_strict_int(open_b) or open_b != 9:
            errors.append(f"metrics.open_blocking_count deve ser inteiro 9, obtido {open_b!r}")
        if not _is_strict_int(closed_b) or closed_b != 0:
            errors.append(f"metrics.closed_count deve ser inteiro 0, obtido {closed_b!r}")
        if metrics.get("all_blockers_open") is not True:
            errors.append("metrics.all_blockers_open deve ser true")
        if _is_strict_int(open_b) and computed_open_count >= 0 and open_b != computed_open_count:
            errors.append(
                f"divergência em {EXPECTED_METRIC_ID}: declarado={open_b}, "
                f"calculado={computed_open_count}"
            )

    # Proibição absoluta de SHA-256 fabricado (64 hex) e alegações prematuras
    fabricated_hashes = SHA256_HEX_RE.findall(raw_text)
    if fabricated_hashes:
        errors.append(
            f"hash SHA-256 hexadecimal de 64 caracteres proibido detectado no manifesto: "
            f"{fabricated_hashes[:3]}"
        )
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in raw_text:
            errors.append(f"alegação proibida detectada no manifesto: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_MANIFEST_ID}:\n - {joined}")

    return manifest


def _clone_manifest_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do manifesto em tmp_path para testes negativos de adulteração."""
    target = tmp_path / MANIFEST_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / MANIFEST_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def _write_json(path: Path, data: dict[str, Any]) -> None:
    """Persiste dicionário como JSON UTF-8 formatado."""
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def test_windows11_blockers_status_manifest_valid_and_open_count_is_9() -> None:
    """Teste consumidor principal: valida o manifesto real e confirma win11-blockers-open-count=9."""
    manifest = validate_windows11_blockers_status_manifest(REPO_ROOT)
    assert compute_win11_blockers_open_count(manifest) == 9
    assert manifest["metrics"]["metric_id"] == EXPECTED_METRIC_ID
    assert manifest["metrics"]["open_blocking_count"] == 9


def test_cross_contract_parity_with_windows11_e1_catalog() -> None:
    """Garante paridade 1-para-1 dos 9 bloqueios e 9 travas com ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1."""
    manifest = validate_windows11_blockers_status_manifest(REPO_ROOT)
    catalog_path = REPO_ROOT / manifest["catalog_reference"]
    assert catalog_path.is_file(), f"catálogo referenciado ausente: {catalog_path.as_posix()}"

    catalog_text = catalog_path.read_text(encoding="utf-8")
    for blk in manifest["blockers"]:
        assert f"`{blk['id']}`" in catalog_text, f"bloqueio {blk['id']} ausente no catálogo"
        for lock_literal in blk["associated_locks"]:
            assert lock_literal in catalog_text, (
                f"trava {lock_literal} de {blk['id']} ausente no catálogo"
            )

    for lock_key, lock_val in manifest["epistemic_locks"].items():
        literal = f"{lock_key}={lock_val}"
        assert literal in catalog_text, f"trava epistêmica {literal} ausente no catálogo"


def test_fails_closed_when_manifest_missing(tmp_path: Path) -> None:
    """Remoção do manifesto JSON deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="manifesto de bloqueios ausente"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_manifest_invalid_json(tmp_path: Path) -> None:
    """JSON corrompido ou truncado deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / MANIFEST_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('{"schema_version": "broken"', encoding="utf-8")

    with pytest.raises(ValueError, match="JSON inválido"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_on_duplicate_json_keys(tmp_path: Path) -> None:
    """Parser estrito deve rejeitar chaves duplicadas no manifesto."""
    target = _clone_manifest_to_tmp(tmp_path)
    target.write_text('{"stage": "a", "stage": "b"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="chave JSON duplicada"):
        validate_windows11_blockers_status_manifest(tmp_path)


@pytest.mark.parametrize("blocker_id", REQUIRED_BLOCKER_IDS)
def test_fails_closed_when_any_blocker_leaves_open_blocking(
    tmp_path: Path,
    blocker_id: str,
) -> None:
    """Qualquer bloqueio CAT-B01..CAT-B09 alterado para fora de OPEN_BLOCKING deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    for item in data["blockers"]:
        if item["id"] == blocker_id:
            item["status"] = "CLOSED_VERIFIED"
            break
    _write_json(target, data)

    with pytest.raises(ValueError, match=blocker_id):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_blocker_removed(tmp_path: Path) -> None:
    """Remoção de qualquer um dos 9 bloqueios deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["blockers"] = data["blockers"][:-1]
    _write_json(target, data)

    with pytest.raises(ValueError, match="blockers deve conter exatamente"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_open_count_metric_diverges(tmp_path: Path) -> None:
    """Adulteração de metrics.open_blocking_count (ex.: 8 ou 0) deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["metrics"]["open_blocking_count"] = 8
    _write_json(target, data)

    with pytest.raises(ValueError, match="open_blocking_count"):
        validate_windows11_blockers_status_manifest(tmp_path)


@pytest.mark.parametrize("lock_key", tuple(EXPECTED_EPISTEMIC_LOCKS.keys()))
def test_fails_closed_when_epistemic_lock_weakened(
    tmp_path: Path,
    lock_key: str,
) -> None:
    """Enfraquecimento de qualquer uma das 9 travas epistêmicas deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["epistemic_locks"][lock_key] = "AUTHORIZED"
    _write_json(target, data)

    with pytest.raises(ValueError, match=lock_key):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_evidence_forged(tmp_path: Path) -> None:
    """Forjar evidence_ref não nulo ou evidence_status != NOT_COLLECTED deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["blockers"][0]["evidence_status"] = "VERIFIED"
    data["blockers"][0]["evidence_ref"] = "audit/fake-win11-vm-evidence.json"
    _write_json(target, data)

    with pytest.raises(ValueError, match="CAT-B01"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_unknown_field_added(tmp_path: Path) -> None:
    """Campos extras não especificados na raiz ou em bloqueio devem ser rejeitados fail-closed."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["unexpected_extra_field"] = "forbidden"
    _write_json(target, data)

    with pytest.raises(ValueError, match="campos desconhecidos na raiz"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_fabricated_sha256_injected(tmp_path: Path) -> None:
    """Injeção de hash SHA-256 hexadecimal de 64 caracteres deve falhar imediatamente."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["blockers"][2]["summary"] = f"{data['blockers'][2]['summary']} {'a' * 64}"
    _write_json(target, data)

    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_deferred_scope_tampered(tmp_path: Path) -> None:
    """Alterar o diferimento explícito dos procedimentos em VM descartável deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["deferred_scope"]["status"] = "COMPLETED_IN_PR1"
    _write_json(target, data)

    with pytest.raises(ValueError, match="DEFERRED_TO_PR2"):
        validate_windows11_blockers_status_manifest(tmp_path)
