"""Suíte consumidora fail-closed para `ARKHE-EXP-PHOTONIC-BENCH-DEVICES-CONTRACT-v0.1`.

Valida diretamente do disco (em modo somente leitura) o contrato unificado
`docs/contracts/ARKHE-EXP-PHOTONIC-BENCH-DEVICES-CONTRACT-v0.1.json` cobrindo
as Frentes 7, 8, 19, 20 e 25 e executa mutações adversariais que DEVEM falhar fechado:
- Frente 7 (Dalidet): `post_selected_success_ideal=0.50`,
  `phase_offset_optimized=True`, `deterministic_scalable_generation=False`.
- Frente 8 (Suganthi): separação estrita entre bancada CMOS/MZ (`11x11`, `33x33`,
  `BENCH_OPTICAL_MEASURED`) e escala `100x100` (`NUMERICAL_SIMULATION`), com
  `ion_atom_gate_fidelity_measured=False`.
- Frente 19 (Gaignard): micro-PL criogênica a `3,7 K`, `g^(2)(0) < 0,03`,
  `p_loss = 3-8%`, `integrated_deterministic_source=False`.
- Frente 20 (Xu): medição experimental restrita a `770-780 nm` (`1,41 dB/face`) e
  `1045-1085 nm` (`1,09 dB/face`) separada de banda contínua FDTD/FAU
  (`NUMERICAL_FEM`), com fronteiras explícitas `MT50apLf6HA` e `3GLRNV1z9q4`.
- Frente 25 (Liu): banda estreita `930-950 nm`, abertura efetiva `1,47 mm`,
  `white_light_achromatic=False`, `voltage_cycling_aging_validated=False`.
"""

from __future__ import annotations

import copy
import json
import math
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
ALLOWED_EVIDENCE_TIERS: frozenset[str] = frozenset(
    {
        "NUMERICAL_SIMULATION",
        "NUMERICAL_FEM",
        "BENCH_OPTICAL_MEASURED",
        "FABRICATED_DEVICE_MEASURED",
    }
)
EXPECTED_FRONT_KEYS: frozenset[str] = frozenset(
    {
        "front_7_dalidet_postselected_source",
        "front_8_suganthi_cmos_mz_bench",
        "front_19_gaignard_cryo_micro_pl",
        "front_20_xu_dual_band_coupler",
        "front_25_liu_narrowband_metalens",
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
EXPECTED_XU_BANDS: dict[str, tuple[float, float, float]] = {
    "band_770_780_nm": (770.0, 780.0, 1.41),
    "band_1045_1085_nm": (1045.0, 1085.0, 1.09),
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


def _require_close(value: Any, expected: float, path: str, *, tol: float = 1e-9) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"{path} deve ser numérico; obtido {value!r}.")
    if not math.isclose(float(value), expected, rel_tol=0.0, abs_tol=tol):
        _fail(f"{path} esperado={expected!r}, obtido={value!r}.")


def _require_non_empty_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(f"{path} deve ser string não vazia; obtido {value!r}.")
    return value


def _validate_citation(citation_raw: Any, expected_author_token: str, path: str) -> None:
    citation = _require_dict(citation_raw, path)
    authors = _require_non_empty_str(citation.get("authors"), f"{path}.authors")
    if expected_author_token not in authors:
        _fail(f"{path}.authors deve referenciar {expected_author_token!r}; obtido {authors!r}.")
    _require_non_empty_str(citation.get("reference"), f"{path}.reference")
    if citation.get("reference_registry") != "arXiv/DOI":
        _fail(f"{path}.reference_registry deve ser 'arXiv/DOI'.")
    if citation.get("source_artifact") != EXPECTED_SOURCE_ARTIFACT:
        _fail(f"{path}.source_artifact deve referenciar {EXPECTED_SOURCE_ARTIFACT!r}.")


def _load_contract() -> dict[str, Any]:
    if not CONTRACT_PATH.is_file():
        _fail(f"contrato ausente em {CONTRACT_REL_PATH.as_posix()}.")
    raw = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    return _require_dict(raw, "$")


def _validate_front_7_dalidet(front_7: dict[str, Any]) -> None:
    base = "fronts.front_7_dalidet_postselected_source"
    if front_7.get("front_id") != "FRONT-7":
        _fail(f"{base}.front_id deve ser 'FRONT-7'.")
    _validate_citation(front_7.get("citation"), "Dalidet", f"{base}.citation")

    if front_7.get("evidence_tier") != "BENCH_OPTICAL_MEASURED":
        _fail(
            "Frente 7 (Dalidet) exige evidence_tier == 'BENCH_OPTICAL_MEASURED'; "
            f"obtido {front_7.get('evidence_tier')!r}."
        )
    _require_close(
        front_7.get("post_selected_success_ideal"),
        0.50,
        f"{base}.post_selected_success_ideal",
    )
    _require_bool(
        front_7.get("phase_offset_optimized"),
        True,
        f"{base}.phase_offset_optimized",
    )
    _require_bool(
        front_7.get("deterministic_scalable_generation"),
        False,
        f"{base}.deterministic_scalable_generation",
    )


def _validate_front_8_suganthi(front_8: dict[str, Any]) -> None:
    base = "fronts.front_8_suganthi_cmos_mz_bench"
    if front_8.get("front_id") != "FRONT-8":
        _fail(f"{base}.front_id deve ser 'FRONT-8'.")
    _validate_citation(front_8.get("citation"), "Suganthi", f"{base}.citation")
    _require_bool(
        front_8.get("strict_block_separation_required"),
        True,
        f"{base}.strict_block_separation_required",
    )
    _require_bool(
        front_8.get("ion_atom_gate_fidelity_measured"),
        False,
        f"{base}.ion_atom_gate_fidelity_measured",
    )

    bench = _require_dict(front_8.get("cmos_mz_bench_measured"), f"{base}.cmos_mz_bench_measured")
    sim = _require_dict(
        front_8.get("scaled_100x100_simulation"), f"{base}.scaled_100x100_simulation"
    )

    # Bloco 1: bancada CMOS/MZ medida (11x11 e 33x33)
    if bench.get("evidence_tier") != "BENCH_OPTICAL_MEASURED":
        _fail(
            "cmos_mz_bench_measured exige evidence_tier == 'BENCH_OPTICAL_MEASURED'; "
            f"obtido {bench.get('evidence_tier')!r}."
        )
    _require_bool(
        bench.get("device_fabricated"), True, f"{base}.cmos_mz_bench_measured.device_fabricated"
    )
    if bench.get("platform") != "CMOS/MZ":
        _fail(f"{base}.cmos_mz_bench_measured.platform deve ser 'CMOS/MZ'.")
    sizes = bench.get("measured_array_sizes")
    if not isinstance(sizes, list) or set(sizes) != {"11x11", "33x33"} or len(sizes) != 2:
        _fail(
            f"{base}.cmos_mz_bench_measured.measured_array_sizes deve conter exatamente "
            "['11x11', '33x33'] sem incluir '100x100'."
        )
    _require_bool(
        bench.get("ion_atom_gate_fidelity_measured"),
        False,
        f"{base}.cmos_mz_bench_measured.ion_atom_gate_fidelity_measured",
    )

    # Bloco 2: escala 100x100 estritamente NUMERICAL_SIMULATION
    if sim.get("evidence_tier") != "NUMERICAL_SIMULATION":
        _fail(
            "scaled_100x100_simulation exige evidence_tier == 'NUMERICAL_SIMULATION'; "
            f"obtido {sim.get('evidence_tier')!r}."
        )
    _require_bool(
        sim.get("device_fabricated"), False, f"{base}.scaled_100x100_simulation.device_fabricated"
    )
    _require_bool(
        sim.get("experimental_measurement_claimed"),
        False,
        f"{base}.scaled_100x100_simulation.experimental_measurement_claimed",
    )
    if sim.get("simulated_array_size") != "100x100":
        _fail(f"{base}.scaled_100x100_simulation.simulated_array_size deve ser '100x100'.")
    _require_bool(
        sim.get("ion_atom_gate_fidelity_measured"),
        False,
        f"{base}.scaled_100x100_simulation.ion_atom_gate_fidelity_measured",
    )


def _validate_front_19_gaignard(front_19: dict[str, Any]) -> None:
    base = "fronts.front_19_gaignard_cryo_micro_pl"
    if front_19.get("front_id") != "FRONT-19":
        _fail(f"{base}.front_id deve ser 'FRONT-19'.")
    _validate_citation(front_19.get("citation"), "Gaignard", f"{base}.citation")

    if front_19.get("evidence_tier") != "BENCH_OPTICAL_MEASURED":
        _fail(
            "Frente 19 (Gaignard) exige evidence_tier == 'BENCH_OPTICAL_MEASURED'; "
            f"obtido {front_19.get('evidence_tier')!r}."
        )
    if front_19.get("measurement_technique") != "cryogenic_micro_pl":
        _fail(f"{base}.measurement_technique deve ser 'cryogenic_micro_pl'.")
    _require_close(front_19.get("cryogenic_temperature_k"), 3.7, f"{base}.cryogenic_temperature_k")
    _require_close(front_19.get("g2_zero_upper_bound"), 0.03, f"{base}.g2_zero_upper_bound")
    if front_19.get("g2_zero_relation") != "< 0.03":
        _fail(f"{base}.g2_zero_relation deve ser '< 0.03'.")

    p_loss = _require_dict(front_19.get("p_loss_pct_range"), f"{base}.p_loss_pct_range")
    _require_close(p_loss.get("min"), 3.0, f"{base}.p_loss_pct_range.min")
    _require_close(p_loss.get("max"), 8.0, f"{base}.p_loss_pct_range.max")

    _require_bool(
        front_19.get("integrated_deterministic_source"),
        False,
        f"{base}.integrated_deterministic_source",
    )


def _validate_front_20_xu(front_20: dict[str, Any]) -> None:
    base = "fronts.front_20_xu_dual_band_coupler"
    if front_20.get("front_id") != "FRONT-20":
        _fail(f"{base}.front_id deve ser 'FRONT-20'.")
    _validate_citation(front_20.get("citation"), "Xu", f"{base}.citation")
    _require_bool(
        front_20.get("strict_block_separation_required"),
        True,
        f"{base}.strict_block_separation_required",
    )

    exp_bands = _require_dict(
        front_20.get("experimental_measured_bands"), f"{base}.experimental_measured_bands"
    )
    fdtd = _require_dict(
        front_20.get("continuous_band_fdtd_fau"), f"{base}.continuous_band_fdtd_fau"
    )
    boundaries = _require_dict(
        front_20.get("boundary_non_duplication"), f"{base}.boundary_non_duplication"
    )

    # Bloco 1: janelas experimentais discretas (770-780 nm e 1045-1085 nm)
    if exp_bands.get("evidence_tier") != "FABRICATED_DEVICE_MEASURED":
        _fail(
            "experimental_measured_bands exige evidence_tier == 'FABRICATED_DEVICE_MEASURED'; "
            f"obtido {exp_bands.get('evidence_tier')!r}."
        )
    _require_bool(
        exp_bands.get("device_fabricated"),
        True,
        f"{base}.experimental_measured_bands.device_fabricated",
    )
    _require_bool(
        exp_bands.get("continuous_broadband_measured"),
        False,
        f"{base}.experimental_measured_bands.continuous_broadband_measured",
    )

    bands = _require_dict(exp_bands.get("bands"), f"{base}.experimental_measured_bands.bands")
    if set(bands.keys()) != set(EXPECTED_XU_BANDS.keys()):
        _fail(
            f"{base}.experimental_measured_bands.bands deve conter exatamente "
            f"{sorted(EXPECTED_XU_BANDS.keys())}."
        )
    for band_key, (wl_min, wl_max, loss_db) in EXPECTED_XU_BANDS.items():
        entry = _require_dict(
            bands.get(band_key), f"{base}.experimental_measured_bands.bands.{band_key}"
        )
        wl = _require_dict(
            entry.get("wavelength_range_nm"),
            f"{base}.experimental_measured_bands.bands.{band_key}.wavelength_range_nm",
        )
        _require_close(wl.get("min"), wl_min, f"{base}.bands.{band_key}.wavelength_range_nm.min")
        _require_close(wl.get("max"), wl_max, f"{base}.bands.{band_key}.wavelength_range_nm.max")
        _require_close(
            entry.get("insertion_loss_db_per_facet"),
            loss_db,
            f"{base}.bands.{band_key}.insertion_loss_db_per_facet",
        )

    # Bloco 2: banda contínua FDTD/FAU estritamente NUMERICAL_FEM
    if fdtd.get("evidence_tier") != "NUMERICAL_FEM":
        _fail(
            "continuous_band_fdtd_fau exige evidence_tier == 'NUMERICAL_FEM'; "
            f"obtido {fdtd.get('evidence_tier')!r}."
        )
    _require_bool(
        fdtd.get("device_fabricated"), False, f"{base}.continuous_band_fdtd_fau.device_fabricated"
    )
    _require_bool(
        fdtd.get("experimental_measurement_claimed"),
        False,
        f"{base}.continuous_band_fdtd_fau.experimental_measurement_claimed",
    )
    methods = fdtd.get("modeling_methods")
    if not isinstance(methods, list) or set(methods) != {"FDTD", "FAU"} or len(methods) != 2:
        _fail(
            f"{base}.continuous_band_fdtd_fau.modeling_methods deve ser exatamente ['FDTD', 'FAU']."
        )

    # Bloco 3: fronteiras explícitas MT50apLf6HA e 3GLRNV1z9q4
    mt50 = _require_dict(
        boundaries.get("mt50aplf6ha_loop"), f"{base}.boundary_non_duplication.mt50aplf6ha_loop"
    )
    cpo = _require_dict(
        boundaries.get("fotonica_cpo_loop"), f"{base}.boundary_non_duplication.fotonica_cpo_loop"
    )
    if mt50.get("loop_id") != "MT50apLf6HA":
        _fail(f"{base}.boundary_non_duplication.mt50aplf6ha_loop.loop_id deve ser 'MT50apLf6HA'.")
    _require_bool(
        mt50.get("replaces_loop"),
        False,
        f"{base}.boundary_non_duplication.mt50aplf6ha_loop.replaces_loop",
    )
    if cpo.get("loop_id") != "3GLRNV1z9q4":
        _fail(f"{base}.boundary_non_duplication.fotonica_cpo_loop.loop_id deve ser '3GLRNV1z9q4'.")
    _require_bool(
        cpo.get("replaces_loop"),
        False,
        f"{base}.boundary_non_duplication.fotonica_cpo_loop.replaces_loop",
    )


def _validate_front_25_liu(front_25: dict[str, Any]) -> None:
    base = "fronts.front_25_liu_narrowband_metalens"
    if front_25.get("front_id") != "FRONT-25":
        _fail(f"{base}.front_id deve ser 'FRONT-25'.")
    _validate_citation(front_25.get("citation"), "Liu", f"{base}.citation")

    if front_25.get("evidence_tier") != "FABRICATED_DEVICE_MEASURED":
        _fail(
            "Frente 25 (Liu) exige evidence_tier == 'FABRICATED_DEVICE_MEASURED'; "
            f"obtido {front_25.get('evidence_tier')!r}."
        )
    wl_band = _require_dict(front_25.get("wavelength_band_nm"), f"{base}.wavelength_band_nm")
    _require_close(wl_band.get("min"), 930.0, f"{base}.wavelength_band_nm.min")
    _require_close(wl_band.get("max"), 950.0, f"{base}.wavelength_band_nm.max")
    _require_close(front_25.get("effective_aperture_mm"), 1.47, f"{base}.effective_aperture_mm")
    _require_bool(front_25.get("white_light_achromatic"), False, f"{base}.white_light_achromatic")
    _require_bool(
        front_25.get("voltage_cycling_aging_validated"),
        False,
        f"{base}.voltage_cycling_aging_validated",
    )


def validate_photonic_bench_devices_contract(contract: dict[str, Any]) -> None:
    """Valida fail-closed a integridade estrutural e epistêmica das Frentes 7, 8, 19, 20 e 25."""
    root = _require_dict(contract, "$")

    if root.get("contract_id") != EXPECTED_CONTRACT_ID:
        _fail(f"contract_id deve ser {EXPECTED_CONTRACT_ID!r}.")
    if root.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        _fail(f"schema_version deve ser {EXPECTED_SCHEMA_VERSION!r}.")
    _require_bool(root.get("authority_eligible"), False, "authority_eligible")
    if root.get("source_artifact") != EXPECTED_SOURCE_ARTIFACT:
        _fail(f"source_artifact deve ser {EXPECTED_SOURCE_ARTIFACT!r}.")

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
    if set(fronts.keys()) != EXPECTED_FRONT_KEYS:
        _fail(f"fronts deve conter exatamente {sorted(EXPECTED_FRONT_KEYS)}.")

    _validate_front_7_dalidet(
        _require_dict(
            fronts.get("front_7_dalidet_postselected_source"),
            "fronts.front_7_dalidet_postselected_source",
        )
    )
    _validate_front_8_suganthi(
        _require_dict(
            fronts.get("front_8_suganthi_cmos_mz_bench"),
            "fronts.front_8_suganthi_cmos_mz_bench",
        )
    )
    _validate_front_19_gaignard(
        _require_dict(
            fronts.get("front_19_gaignard_cryo_micro_pl"),
            "fronts.front_19_gaignard_cryo_micro_pl",
        )
    )
    _validate_front_20_xu(
        _require_dict(
            fronts.get("front_20_xu_dual_band_coupler"),
            "fronts.front_20_xu_dual_band_coupler",
        )
    )
    _validate_front_25_liu(
        _require_dict(
            fronts.get("front_25_liu_narrowband_metalens"),
            "fronts.front_25_liu_narrowband_metalens",
        )
    )


def test_canonical_photonic_bench_devices_contract_is_valid() -> None:
    """Garante que o contrato canônico publicado em disco passa na validação fail-closed."""
    contract = _load_contract()
    validate_photonic_bench_devices_contract(contract)


def test_contract_is_covered_by_contracts_guard_workflow() -> None:
    """Confirma que o contrato e esta suíte estão cobertos por contracts-guard.yml."""
    workflow_path = REPO_ROOT / ".github/workflows/contracts-guard.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")
    assert "docs/contracts/**" in workflow_text
    assert "test_*contract*.py" in workflow_text
    assert Path(__file__).name.startswith("test_")
    assert "contract" in Path(__file__).name


def test_rejects_postselected_bench_cryo_narrowband_and_fdtd_conflation() -> None:
    """Teste consumidor obrigatório: rejeita mutações adversariais de conflação epistêmica.

    Mutações adversariais que DEVEM falhar fechado:
    1. Frente 7 (Dalidet): promover pós-seleção (`0.50`) para geração determinística
       escalável ou adulterar `post_selected_success_ideal` / `phase_offset_optimized`.
    2. Frente 8 (Suganthi): conflacionar escala simulada `100x100` (`NUMERICAL_SIMULATION`)
       com bancada medida CMOS/MZ (`11x11`, `33x33`) ou alegar fidelidade de porta
       íon/átomo medida (`ion_atom_gate_fidelity_measured=True`).
    3. Frente 19 (Gaignard): promover micro-PL criogênica (`3,7 K`, `g^(2)(0) < 0,03`,
       `p_loss = 3-8%`) para fonte determinística integrada (`integrated_deterministic_source=True`).
    4. Frente 20 (Xu): promover banda contínua FDTD/FAU (`NUMERICAL_FEM`) para medição
       experimental ou alegar banda larga contínua medida no dispositivo fabricado, ou
       violar fronteiras `MT50apLf6HA` / `3GLRNV1z9q4`.
    5. Frente 25 (Liu): promover metalente de banda estreita (`930-950 nm`, `1,47 mm`)
       para acromática em luz branca (`white_light_achromatic=True`) ou validada em
       envelhecimento por ciclagem de tensão (`voltage_cycling_aging_validated=True`).
    """
    baseline = _load_contract()
    validate_photonic_bench_devices_contract(baseline)

    # 1a. Frente 7 (Dalidet): alegar geração determinística escalável
    dalidet_det = copy.deepcopy(baseline)
    dalidet_det["fronts"]["front_7_dalidet_postselected_source"][
        "deterministic_scalable_generation"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(dalidet_det)

    # 1b. Frente 7 (Dalidet): inflar sucesso ideal pós-selecionado acima de 0.50
    dalidet_success = copy.deepcopy(baseline)
    dalidet_success["fronts"]["front_7_dalidet_postselected_source"][
        "post_selected_success_ideal"
    ] = 1.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(dalidet_success)

    # 1c. Frente 7 (Dalidet): desabilitar phase_offset_optimized
    dalidet_phase = copy.deepcopy(baseline)
    dalidet_phase["fronts"]["front_7_dalidet_postselected_source"]["phase_offset_optimized"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(dalidet_phase)

    # 2a. Frente 8 (Suganthi): promover 100x100 para BENCH_OPTICAL_MEASURED
    suganthi_promoted = copy.deepcopy(baseline)
    suganthi_promoted["fronts"]["front_8_suganthi_cmos_mz_bench"]["scaled_100x100_simulation"][
        "evidence_tier"
    ] = "BENCH_OPTICAL_MEASURED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(suganthi_promoted)

    # 2b. Frente 8 (Suganthi): marcar 100x100 como fabricado
    suganthi_fab = copy.deepcopy(baseline)
    suganthi_fab["fronts"]["front_8_suganthi_cmos_mz_bench"]["scaled_100x100_simulation"][
        "device_fabricated"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(suganthi_fab)

    # 2c. Frente 8 (Suganthi): injetar 100x100 na lista medida da bancada CMOS/MZ
    suganthi_mixed = copy.deepcopy(baseline)
    suganthi_mixed["fronts"]["front_8_suganthi_cmos_mz_bench"]["cmos_mz_bench_measured"][
        "measured_array_sizes"
    ] = ["11x11", "33x33", "100x100"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(suganthi_mixed)

    # 2d. Frente 8 (Suganthi): alegar fidelidade de porta íon/átomo medida
    suganthi_gate = copy.deepcopy(baseline)
    suganthi_gate["fronts"]["front_8_suganthi_cmos_mz_bench"]["ion_atom_gate_fidelity_measured"] = (
        True
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(suganthi_gate)

    # 3a. Frente 19 (Gaignard): promover micro-PL criogênica para fonte determinística integrada
    gaignard_det = copy.deepcopy(baseline)
    gaignard_det["fronts"]["front_19_gaignard_cryo_micro_pl"]["integrated_deterministic_source"] = (
        True
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(gaignard_det)

    # 3b. Frente 19 (Gaignard): alterar temperatura criogênica para ambiente
    gaignard_temp = copy.deepcopy(baseline)
    gaignard_temp["fronts"]["front_19_gaignard_cryo_micro_pl"]["cryogenic_temperature_k"] = 300.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(gaignard_temp)

    # 4a. Frente 20 (Xu): promover FDTD/FAU para FABRICATED_DEVICE_MEASURED
    xu_fdtd_promoted = copy.deepcopy(baseline)
    xu_fdtd_promoted["fronts"]["front_20_xu_dual_band_coupler"]["continuous_band_fdtd_fau"][
        "evidence_tier"
    ] = "FABRICATED_DEVICE_MEASURED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(xu_fdtd_promoted)

    # 4b. Frente 20 (Xu): alegar banda contínua medida nas bandas experimentais
    xu_broadband = copy.deepcopy(baseline)
    xu_broadband["fronts"]["front_20_xu_dual_band_coupler"]["experimental_measured_bands"][
        "continuous_broadband_measured"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(xu_broadband)

    # 4c. Frente 20 (Xu): violar fronteira MT50apLf6HA ou 3GLRNV1z9q4
    xu_mt50_drift = copy.deepcopy(baseline)
    xu_mt50_drift["fronts"]["front_20_xu_dual_band_coupler"]["boundary_non_duplication"][
        "mt50aplf6ha_loop"
    ]["replaces_loop"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(xu_mt50_drift)

    xu_cpo_drift = copy.deepcopy(baseline)
    xu_cpo_drift["fronts"]["front_20_xu_dual_band_coupler"]["boundary_non_duplication"][
        "fotonica_cpo_loop"
    ]["loop_id"] = "INVALID_LOOP"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(xu_cpo_drift)

    # 5a. Frente 25 (Liu): alegar operação acromática em luz branca
    liu_white = copy.deepcopy(baseline)
    liu_white["fronts"]["front_25_liu_narrowband_metalens"]["white_light_achromatic"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(liu_white)

    # 5b. Frente 25 (Liu): alegar envelhecimento por ciclagem de tensão validado
    liu_aging = copy.deepcopy(baseline)
    liu_aging["fronts"]["front_25_liu_narrowband_metalens"]["voltage_cycling_aging_validated"] = (
        True
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(liu_aging)

    # 5c. Frente 25 (Liu): alargar banda estreita além de 930-950 nm
    liu_band = copy.deepcopy(baseline)
    liu_band["fronts"]["front_25_liu_narrowband_metalens"]["wavelength_band_nm"]["min"] = 400.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(liu_band)


def test_rejects_authority_eligibility_and_citation_drift() -> None:
    """Garante rejeição fail-closed para elegibilidade de autoridade ou drift de citação."""
    baseline = _load_contract()

    auth_promoted = copy.deepcopy(baseline)
    auth_promoted["authority_eligible"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(auth_promoted)

    tier_promoted = copy.deepcopy(baseline)
    tier_promoted["epistemic_locks"]["implicit_tier_promotion_allowed"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(tier_promoted)

    corrupted_citation = copy.deepcopy(baseline)
    corrupted_citation["fronts"]["front_20_xu_dual_band_coupler"]["citation"]["authors"] = ""
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_photonic_bench_devices_contract(corrupted_citation)
