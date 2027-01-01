"""Suíte consumidora fail-closed para `ARKHE-EXP-PHOTONIC-BENCH-DEVICES-CONTRACT-v0.1`.

Valida diretamente do disco (em modo somente leitura) o contrato secundário
`docs/contracts/ARKHE-EXP-PHOTONIC-BENCH-DEVICES-CONTRACT-v0.1.json`, garantindo:
- preservação da taxonomia de níveis epistêmicos e das travas fail-closed;
- ausência de entradas duplicadas em `fronts` (`fronts == {}`), mantendo as
  Frentes 7, 8, 19, 20 e 25 exclusivamente no contrato canônico
  `docs/contracts/ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1.json`;
- ponteiros vivos em `canonical_owner_contract` para arquivos existentes em disco;
- rejeição fail-closed de qualquer reintrodução de `front_id` duplicado,
  promoção de `authority_eligible=True` ou enfraquecimento de `epistemic_locks`.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EXP-PHOTONIC-BENCH-DEVICES-CONTRACT-v0.1.json")
CONTRACT_PATH = REPO_ROOT / CONTRACT_REL_PATH

EXPECTED_CONTRACT_ID = "ARKHE-EXP-PHOTONIC-BENCH-DEVICES-CONTRACT-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.exp.photonic.bench.devices.v0.1"
EXPECTED_SOURCE_ARTIFACT = (
    "artifacts/4c417385-e402-45b4-a05d-dc870c093dcc/"
    "experimental-quantum-nanophotonics-round2-audit.md"
)
EXPECTED_CANONICAL_OWNER_ID = "ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1"
EXPECTED_CANONICAL_OWNER_PATH = "docs/contracts/ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1.json"
EXPECTED_CANONICAL_OWNER_TEST_PATH = "tests/test_exp_nanophotonics_devices_contract.py"

ALLOWED_EVIDENCE_TIERS: frozenset[str] = frozenset(
    {
        "NUMERICAL_SIMULATION",
        "NUMERICAL_FEM",
        "BENCH_OPTICAL_MEASURED",
        "FABRICATED_DEVICE_MEASURED",
    }
)
EXPECTED_EPISTEMIC_LOCK_BOOLS: dict[str, bool] = {
    "strict_tier_separation_required": True,
    "implicit_tier_promotion_allowed": False,
    "postselected_to_deterministic_conflation_forbidden": True,
    "bench_cmos_mz_to_100x100_simulation_conflation_forbidden": True,
    "cryo_micro_pl_to_integrated_deterministic_source_conflation_forbidden": True,
    "discrete_measured_bands_to_continuous_fdtd_conflation_forbidden": True,
    "narrowband_metalens_to_white_light_achromatic_conflation_forbidden": True,
}


def _fail(message: str) -> None:
    """Lança erro fail-closed sem depender de `assert` (seguro sob `python -O`)."""
    raise ValueError(f"FAIL_CLOSED: {message}")


def _require_dict(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{path} deve ser um objeto JSON.")
    return value


def _require_bool(value: Any, expected: bool, path: str) -> None:
    if not isinstance(value, bool) or value is not expected:
        _fail(f"{path} deve ser estritamente {expected!r}; obtido {value!r}.")


def _load_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    path = repo_root / CONTRACT_REL_PATH
    if not path.is_file():
        _fail(f"contrato ausente em {CONTRACT_REL_PATH.as_posix()}.")
    raw = json.loads(path.read_text(encoding="utf-8"))
    return _require_dict(raw, "$")


def validate_photonic_bench_devices_contract(
    contract: dict[str, Any],
    *,
    repo_root: Path = REPO_ROOT,
) -> None:
    """Valida fail-closed o contrato secundário consolidado sem duplicatas de front_id."""
    root = _require_dict(contract, "$")

    if root.get("contract_id") != EXPECTED_CONTRACT_ID:
        _fail(f"contract_id deve ser {EXPECTED_CONTRACT_ID!r}.")
    if root.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        _fail(f"schema_version deve ser {EXPECTED_SCHEMA_VERSION!r}.")
    _require_bool(root.get("authority_eligible"), False, "authority_eligible")
    if root.get("source_artifact") != EXPECTED_SOURCE_ARTIFACT:
        _fail(f"source_artifact deve ser {EXPECTED_SOURCE_ARTIFACT!r}.")

    owner = _require_dict(root.get("canonical_owner_contract"), "canonical_owner_contract")
    if owner.get("contract_id") != EXPECTED_CANONICAL_OWNER_ID:
        _fail(f"canonical_owner_contract.contract_id deve ser {EXPECTED_CANONICAL_OWNER_ID!r}.")
    if owner.get("contract_path") != EXPECTED_CANONICAL_OWNER_PATH:
        _fail(f"canonical_owner_contract.contract_path deve ser {EXPECTED_CANONICAL_OWNER_PATH!r}.")
    if owner.get("test_path") != EXPECTED_CANONICAL_OWNER_TEST_PATH:
        _fail(
            f"canonical_owner_contract.test_path deve ser {EXPECTED_CANONICAL_OWNER_TEST_PATH!r}."
        )
    if owner.get("consolidation_status") != "CONSOLIDATED_NO_DUPLICATE_FRONTS":
        _fail(
            "canonical_owner_contract.consolidation_status deve ser "
            "'CONSOLIDATED_NO_DUPLICATE_FRONTS'."
        )
    for key in ("contract_path", "test_path"):
        target = repo_root / str(owner[key])
        if not target.is_file():
            _fail(f"canonical_owner_contract.{key} aponta para arquivo inexistente: {owner[key]}")

    taxonomy = _require_dict(root.get("evidence_tier_taxonomy"), "evidence_tier_taxonomy")
    if set(taxonomy.keys()) != ALLOWED_EVIDENCE_TIERS:
        _fail(f"evidence_tier_taxonomy deve conter exatamente {sorted(ALLOWED_EVIDENCE_TIERS)}.")
    for numerical_tier in ("NUMERICAL_SIMULATION", "NUMERICAL_FEM"):
        tier_obj = _require_dict(
            taxonomy.get(numerical_tier), f"evidence_tier_taxonomy.{numerical_tier}"
        )
        _require_bool(
            tier_obj.get("device_fabricated_allowed"),
            False,
            f"evidence_tier_taxonomy.{numerical_tier}.device_fabricated_allowed",
        )
        _require_bool(
            tier_obj.get("experimental_measurement_claimed"),
            False,
            f"evidence_tier_taxonomy.{numerical_tier}.experimental_measurement_claimed",
        )

    locks = _require_dict(root.get("epistemic_locks"), "epistemic_locks")
    for lock_key, expected_val in EXPECTED_EPISTEMIC_LOCK_BOOLS.items():
        _require_bool(locks.get(lock_key), expected_val, f"epistemic_locks.{lock_key}")

    fronts = _require_dict(root.get("fronts"), "fronts")
    if fronts:
        _fail(
            "fronts deve permanecer vazio ({}) neste contrato secundário para evitar duplicação "
            f"de front_id frente a {EXPECTED_CANONICAL_OWNER_ID}; encontrado {sorted(fronts.keys())}."
        )


def test_canonical_photonic_bench_devices_contract_is_valid() -> None:
    """Garante que o contrato secundário consolidado publicado em disco passa na validação."""
    contract = _load_contract()
    validate_photonic_bench_devices_contract(contract)


def test_contract_is_covered_by_contracts_guard_workflow() -> None:
    """Confirma que o contrato e esta suíte estão cobertos por contracts-guard.yml."""
    workflow_path = REPO_ROOT / ".github/workflows/contracts-guard.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")
    if "docs/contracts/**" not in workflow_text or "test_*contract*.py" not in workflow_text:
        _fail("contracts-guard.yml não cobre docs/contracts/** ou test_*contract*.py.")
    if not Path(__file__).name.startswith("test_") or "contract" not in Path(__file__).name:
        _fail(f"nome de suíte fora do padrão de contracts-guard.yml: {Path(__file__).name}")


def test_rejects_reintroduced_duplicate_fronts_and_lock_drift() -> None:
    """Teste consumidor obrigatório: rejeita duplicação de front_id, autoridade ou ponteiro morto."""
    baseline = _load_contract()
    validate_photonic_bench_devices_contract(baseline)

    # 1. Reintroduzir qualquer frente duplicada (ex.: FRONT-7) deve falhar fechado.
    duplicated_front = copy.deepcopy(baseline)
    duplicated_front["fronts"]["front_7_dalidet_postselected_source"] = {"front_id": "FRONT-7"}
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(duplicated_front)

    # 2. Promover authority_eligible ou implicit_tier_promotion_allowed deve falhar fechado.
    auth_promoted = copy.deepcopy(baseline)
    auth_promoted["authority_eligible"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(auth_promoted)

    tier_promoted = copy.deepcopy(baseline)
    tier_promoted["epistemic_locks"]["implicit_tier_promotion_allowed"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(tier_promoted)

    # 3. Apontar canonical_owner_contract para arquivo inexistente deve falhar fechado.
    dead_owner = copy.deepcopy(baseline)
    dead_owner["canonical_owner_contract"]["contract_path"] = (
        "docs/contracts/ARKHE-EXP-INEXISTENTE.json"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(dead_owner)
