"""Suíte consumidora fail-closed para `ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1`.

Valida diretamente do disco (em modo somente leitura) o contrato unificado
`docs/contracts/ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1.json` cobrindo
as Frentes 2, 4 e 5 e executa mutações adversariais que DEVEM falhar fechado:
- Frente 2 (Diamante NV — Roy, Hu & Momeen): `NUMERICAL_FEM`, micro-guia +
  e-SIL + filtro 8 camadas SiO2/Ta2O5 (637 nm emissão / 532 nm excitação),
  com `device_fabricated=False` e `experimental_snr_measured=False`.
- Frente 4 (Roteadores DL TiO2/HfO2 em CIS — Zhou et al., 2026,
  doi:10.29026/oei.2026.260007): separação estrita entre `quartz_test_substrate`
  (`TEST_SUBSTRATE_OPTICAL`, 0,7 um: 58% R, 62% G, 70% B,
  `chip_electrical_photoresponse_measured=False`) e `cis_imx214_integrated`
  (`FABRICATED_DEVICE_MEASURED`, Sony IMX214 1,12 um, razão de aspecto <= 3:1,
  vernier < 40 nm, ganhos +64% R 670 nm, +43% G 570 nm, +52% B 440 nm,
  crosstalk < 1% em SNR < 20 dB, fatores `tungsten_grid`, `su8_spacer`,
  `acceptance_angle`).
- Frente 5 (Laje PhC a-Si SP-BIC + Mie/Q-BIC — Hu et al., 2026,
  doi:10.1002/nap2.70427): separação estrita entre `fabricated_1d_vortex_device`
  (`FABRICATED_DEVICE_MEASURED`, 400 nm a-Si em SiO2, 650x650 um^2, EBL+RIE,
  SP-BIC Gamma em 1364,6 nm, q=-1, vórtices +-2, eficiência 7,12%,
  SSIM 0,932-0,936, bordas 1D 6,2 um em 1431-1501 nm, NA=0,64) e
  `broken_symmetry_2d_circular_variant` (`NUMERICAL_FEM`, < 5 um em 1453 nm,
  `device_fabricated=False`).
"""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1.json")
CONTRACT_PATH = REPO_ROOT / CONTRACT_REL_PATH

EXPECTED_CONTRACT_ID = "ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.exp.nanophotonics.devices.v0.1"
ALLOWED_EVIDENCE_TIERS: frozenset[str] = frozenset(
    {
        "NUMERICAL_FEM",
        "TEST_SUBSTRATE_OPTICAL",
        "FABRICATED_DEVICE_MEASURED",
    }
)
EXPECTED_FRONT_KEYS: frozenset[str] = frozenset(
    {
        "front_2_diamond_nv",
        "front_4_dl_cis_color_routers",
        "front_5_asi_phc_sp_bic_mie_qbic",
    }
)
EXPECTED_COUPLING_FACTORS: frozenset[str] = frozenset(
    {
        "tungsten_grid",
        "su8_spacer",
        "acceptance_angle",
    }
)
EXPECTED_QUARTZ_EFFICIENCIES_PCT: dict[str, float] = {
    "R": 58.0,
    "G": 62.0,
    "B": 70.0,
}
EXPECTED_CIS_PHOTORESPONSE_GAINS: dict[str, tuple[float, float]] = {
    "R": (64.0, 670.0),
    "G": (43.0, 570.0),
    "B": (52.0, 440.0),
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


def _load_contract() -> dict[str, Any]:
    if not CONTRACT_PATH.is_file():
        _fail(f"contrato ausente em {CONTRACT_REL_PATH.as_posix()}.")
    raw = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    return _require_dict(raw, "$")


def _validate_front_2_nv(front_2: dict[str, Any]) -> None:
    if front_2.get("front_id") != "FRONT-2":
        _fail("front_2_diamond_nv.front_id deve ser 'FRONT-2'.")

    citation = _require_dict(front_2.get("citation"), "fronts.front_2_diamond_nv.citation")
    if citation.get("authors") != "Roy, Hu & Momeen":
        _fail("front_2_diamond_nv.citation.authors deve ser 'Roy, Hu & Momeen'.")

    if front_2.get("evidence_tier") != "NUMERICAL_FEM":
        _fail(
            "Frente 2 (Diamante NV) exige evidence_tier == 'NUMERICAL_FEM'; "
            f"obtido {front_2.get('evidence_tier')!r}."
        )
    _require_bool(
        front_2.get("device_fabricated"),
        False,
        "fronts.front_2_diamond_nv.device_fabricated",
    )
    _require_bool(
        front_2.get("experimental_snr_measured"),
        False,
        "fronts.front_2_diamond_nv.experimental_snr_measured",
    )

    arch = _require_dict(
        front_2.get("optical_architecture"),
        "fronts.front_2_diamond_nv.optical_architecture",
    )
    _require_bool(
        arch.get("micro_waveguide"),
        True,
        "fronts.front_2_diamond_nv.optical_architecture.micro_waveguide",
    )
    _require_bool(
        arch.get("e_sil"),
        True,
        "fronts.front_2_diamond_nv.optical_architecture.e_sil",
    )
    structures = arch.get("collection_structures")
    if not isinstance(structures, list) or set(structures) != {"micro_waveguide", "e_sil"}:
        _fail(
            "fronts.front_2_diamond_nv.optical_architecture.collection_structures "
            "deve conter exatamente {'micro_waveguide', 'e_sil'}."
        )

    dielectric = _require_dict(
        arch.get("dielectric_filter"),
        "fronts.front_2_diamond_nv.optical_architecture.dielectric_filter",
    )
    if dielectric.get("layer_count") != 8:
        _fail("Filtro dielétrico NV deve declarar exatamente 8 camadas.")
    if dielectric.get("material_stack") != ["SiO2", "Ta2O5"]:
        _fail("Filtro dielétrico NV deve declarar material_stack == ['SiO2', 'Ta2O5'].")
    _require_close(
        dielectric.get("emission_wavelength_nm"),
        637.0,
        "fronts.front_2_diamond_nv.optical_architecture.dielectric_filter.emission_wavelength_nm",
    )
    _require_close(
        dielectric.get("excitation_wavelength_nm"),
        532.0,
        "fronts.front_2_diamond_nv.optical_architecture.dielectric_filter.excitation_wavelength_nm",
    )


def _validate_front_4_cis(front_4: dict[str, Any]) -> None:
    if front_4.get("front_id") != "FRONT-4":
        _fail("front_4_dl_cis_color_routers.front_id deve ser 'FRONT-4'.")

    citation = _require_dict(
        front_4.get("citation"), "fronts.front_4_dl_cis_color_routers.citation"
    )
    if citation.get("authors") != "Zhou et al." or citation.get("year") != 2026:
        _fail("Frente 4 deve citar 'Zhou et al.', 2026.")
    if citation.get("doi") != "10.29026/oei.2026.260007":
        _fail("Frente 4 exige DOI '10.29026/oei.2026.260007'.")

    if front_4.get("material_system") != ["TiO2", "HfO2"]:
        _fail("Frente 4 exige material_system == ['TiO2', 'HfO2'].")
    _require_bool(
        front_4.get("strict_block_separation_required"),
        True,
        "fronts.front_4_dl_cis_color_routers.strict_block_separation_required",
    )

    quartz = _require_dict(
        front_4.get("quartz_test_substrate"),
        "fronts.front_4_dl_cis_color_routers.quartz_test_substrate",
    )
    cis = _require_dict(
        front_4.get("cis_imx214_integrated"),
        "fronts.front_4_dl_cis_color_routers.cis_imx214_integrated",
    )

    # Bloco 1: quartz_test_substrate
    if quartz.get("evidence_tier") != "TEST_SUBSTRATE_OPTICAL":
        _fail(
            "quartz_test_substrate exige evidence_tier == 'TEST_SUBSTRATE_OPTICAL'; "
            f"obtido {quartz.get('evidence_tier')!r}."
        )
    _require_close(
        quartz.get("pixel_pitch_um"),
        0.7,
        "fronts.front_4_dl_cis_color_routers.quartz_test_substrate.pixel_pitch_um",
    )
    _require_bool(
        quartz.get("chip_electrical_photoresponse_measured"),
        False,
        "fronts.front_4_dl_cis_color_routers.quartz_test_substrate.chip_electrical_photoresponse_measured",
    )
    if "photoresponse_gains_pct" in quartz or "sensor_model" in quartz:
        _fail("quartz_test_substrate não pode conter métricas elétricas ou modelo de sensor CIS.")

    quartz_eff = _require_dict(
        quartz.get("optical_efficiency_pct"),
        "fronts.front_4_dl_cis_color_routers.quartz_test_substrate.optical_efficiency_pct",
    )
    if set(quartz_eff.keys()) != {"R", "G", "B"}:
        _fail("quartz_test_substrate.optical_efficiency_pct deve conter exatamente R, G e B.")
    for channel, expected_eff in EXPECTED_QUARTZ_EFFICIENCIES_PCT.items():
        _require_close(
            quartz_eff.get(channel),
            expected_eff,
            f"fronts.front_4_dl_cis_color_routers.quartz_test_substrate.optical_efficiency_pct.{channel}",
        )

    # Bloco 2: cis_imx214_integrated
    if cis.get("evidence_tier") != "FABRICATED_DEVICE_MEASURED":
        _fail(
            "cis_imx214_integrated exige evidence_tier == 'FABRICATED_DEVICE_MEASURED'; "
            f"obtido {cis.get('evidence_tier')!r}."
        )
    _require_bool(
        cis.get("device_fabricated"),
        True,
        "fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.device_fabricated",
    )
    if cis.get("sensor_model") != "Sony IMX214":
        _fail("cis_imx214_integrated.sensor_model deve ser 'Sony IMX214'.")
    _require_close(
        cis.get("pixel_pitch_um"),
        1.12,
        "fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.pixel_pitch_um",
    )
    _require_close(
        cis.get("aspect_ratio_max"),
        3.0,
        "fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.aspect_ratio_max",
    )
    if cis.get("aspect_ratio_notation") != "<= 3:1":
        _fail("cis_imx214_integrated.aspect_ratio_notation deve ser '<= 3:1'.")
    _require_close(
        cis.get("vernier_alignment_error_nm_max"),
        40.0,
        "fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.vernier_alignment_error_nm_max",
    )
    _require_close(
        cis.get("crosstalk_pct_max"),
        1.0,
        "fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.crosstalk_pct_max",
    )
    _require_close(
        cis.get("crosstalk_snr_condition_db_max"),
        20.0,
        "fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.crosstalk_snr_condition_db_max",
    )

    coupling = cis.get("coupling_factors")
    if not isinstance(coupling, list) or set(coupling) != EXPECTED_COUPLING_FACTORS:
        _fail(
            "cis_imx214_integrated.coupling_factors deve conter exatamente "
            f"{sorted(EXPECTED_COUPLING_FACTORS)}."
        )

    if "optical_efficiency_pct" in cis:
        _fail(
            "cis_imx214_integrated não pode importar optical_efficiency_pct do substrato de quartzo."
        )

    gains = _require_dict(
        cis.get("photoresponse_gains_pct"),
        "fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.photoresponse_gains_pct",
    )
    if set(gains.keys()) != {"R", "G", "B"}:
        _fail("cis_imx214_integrated.photoresponse_gains_pct deve conter exatamente R, G e B.")

    extracted_cis_gains: dict[str, float] = {}
    for channel, (expected_gain, expected_wl) in EXPECTED_CIS_PHOTORESPONSE_GAINS.items():
        ch_entry = _require_dict(
            gains.get(channel),
            f"fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.photoresponse_gains_pct.{channel}",
        )
        gain_val = ch_entry.get("gain_pct")
        if isinstance(gain_val, bool) or not isinstance(gain_val, (int, float)):
            _fail(f"photoresponse_gains_pct.{channel}.gain_pct deve ser numérico.")
        extracted_cis_gains[channel] = float(gain_val)
        _require_close(
            gain_val,
            expected_gain,
            f"fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.photoresponse_gains_pct.{channel}.gain_pct",
        )
        _require_close(
            ch_entry.get("wavelength_nm"),
            expected_wl,
            f"fronts.front_4_dl_cis_color_routers.cis_imx214_integrated.photoresponse_gains_pct.{channel}.wavelength_nm",
        )

    # Guarda explícita contra cópia das eficiências de quartzo para ganhos CIS
    if all(
        math.isclose(extracted_cis_gains[ch], float(quartz_eff[ch]), abs_tol=1e-9)
        for ch in ("R", "G", "B")
    ):
        _fail(
            "Conflação detectada: ganhos de fotorresposta CIS coincidem com as eficiências ópticas "
            "do substrato de quartzo."
        )


def _validate_front_5_phc(front_5: dict[str, Any]) -> None:
    if front_5.get("front_id") != "FRONT-5":
        _fail("front_5_asi_phc_sp_bic_mie_qbic.front_id deve ser 'FRONT-5'.")

    citation = _require_dict(
        front_5.get("citation"),
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.citation",
    )
    if citation.get("authors") != "Hu et al." or citation.get("year") != 2026:
        _fail("Frente 5 deve citar 'Hu et al.', 2026.")
    if citation.get("doi") != "10.1002/nap2.70427":
        _fail("Frente 5 exige DOI '10.1002/nap2.70427'.")
    _require_bool(
        front_5.get("strict_block_separation_required"),
        True,
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.strict_block_separation_required",
    )

    dev_1d = _require_dict(
        front_5.get("fabricated_1d_vortex_device"),
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.fabricated_1d_vortex_device",
    )
    var_2d = _require_dict(
        front_5.get("broken_symmetry_2d_circular_variant"),
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.broken_symmetry_2d_circular_variant",
    )

    # Bloco 1: fabricated_1d_vortex_device
    if dev_1d.get("evidence_tier") != "FABRICATED_DEVICE_MEASURED":
        _fail(
            "fabricated_1d_vortex_device exige evidence_tier == 'FABRICATED_DEVICE_MEASURED'; "
            f"obtido {dev_1d.get('evidence_tier')!r}."
        )
    _require_bool(
        dev_1d.get("device_fabricated"),
        True,
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.fabricated_1d_vortex_device.device_fabricated",
    )
    if dev_1d.get("slab_material") != "a-Si" or dev_1d.get("substrate_material") != "SiO2":
        _fail("fabricated_1d_vortex_device exige a-Si em SiO2.")
    _require_close(
        dev_1d.get("slab_thickness_nm"),
        400.0,
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.fabricated_1d_vortex_device.slab_thickness_nm",
    )
    footprint = _require_dict(
        dev_1d.get("footprint_um"),
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.fabricated_1d_vortex_device.footprint_um",
    )
    _require_close(
        footprint.get("width_um"), 650.0, "fabricated_1d_vortex_device.footprint_um.width_um"
    )
    _require_close(
        footprint.get("height_um"), 650.0, "fabricated_1d_vortex_device.footprint_um.height_um"
    )
    if dev_1d.get("fabrication_process") != ["EBL", "RIE"]:
        _fail("fabricated_1d_vortex_device exige fabrication_process == ['EBL', 'RIE'].")

    sp_bic = _require_dict(
        dev_1d.get("sp_bic_gamma"),
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.fabricated_1d_vortex_device.sp_bic_gamma",
    )
    _require_close(sp_bic.get("wavelength_nm"), 1364.6, "sp_bic_gamma.wavelength_nm")
    if sp_bic.get("topological_charge_q") != -1:
        _fail("sp_bic_gamma.topological_charge_q deve ser -1.")
    if sp_bic.get("vortex_orders") != [-2, 2]:
        _fail("sp_bic_gamma.vortex_orders deve ser [-2, 2].")
    _require_close(sp_bic.get("efficiency_pct"), 7.12, "sp_bic_gamma.efficiency_pct")
    ssim = _require_dict(sp_bic.get("ssim_range"), "sp_bic_gamma.ssim_range")
    _require_close(ssim.get("min"), 0.932, "sp_bic_gamma.ssim_range.min")
    _require_close(ssim.get("max"), 0.936, "sp_bic_gamma.ssim_range.max")

    edge_1d = _require_dict(
        dev_1d.get("edge_detection_1d"),
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.fabricated_1d_vortex_device.edge_detection_1d",
    )
    _require_close(
        edge_1d.get("spatial_resolution_um"), 6.2, "edge_detection_1d.spatial_resolution_um"
    )
    wl_range = _require_dict(
        edge_1d.get("wavelength_range_nm"),
        "edge_detection_1d.wavelength_range_nm",
    )
    _require_close(wl_range.get("min"), 1431.0, "edge_detection_1d.wavelength_range_nm.min")
    _require_close(wl_range.get("max"), 1501.0, "edge_detection_1d.wavelength_range_nm.max")
    _require_close(edge_1d.get("numerical_aperture"), 0.64, "edge_detection_1d.numerical_aperture")

    # Bloco 2: broken_symmetry_2d_circular_variant
    if var_2d.get("evidence_tier") != "NUMERICAL_FEM":
        _fail(
            "broken_symmetry_2d_circular_variant exige evidence_tier == 'NUMERICAL_FEM'; "
            f"obtido {var_2d.get('evidence_tier')!r}."
        )
    _require_bool(
        var_2d.get("device_fabricated"),
        False,
        "fronts.front_5_asi_phc_sp_bic_mie_qbic.broken_symmetry_2d_circular_variant.device_fabricated",
    )
    _require_close(
        var_2d.get("spatial_resolution_um_max"),
        5.0,
        "broken_symmetry_2d_circular_variant.spatial_resolution_um_max",
    )
    _require_close(
        var_2d.get("wavelength_nm"),
        1453.0,
        "broken_symmetry_2d_circular_variant.wavelength_nm",
    )


def validate_nanophotonics_devices_contract(contract: dict[str, Any]) -> None:
    """Valida fail-closed a integridade estrutural e epistêmica das Frentes 2, 4 e 5."""
    root = _require_dict(contract, "$")

    if root.get("contract_id") != EXPECTED_CONTRACT_ID:
        _fail(f"contract_id deve ser {EXPECTED_CONTRACT_ID!r}.")
    if root.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        _fail(f"schema_version deve ser {EXPECTED_SCHEMA_VERSION!r}.")

    taxonomy = _require_dict(root.get("evidence_tier_taxonomy"), "evidence_tier_taxonomy")
    if set(taxonomy.keys()) != ALLOWED_EVIDENCE_TIERS:
        _fail(f"evidence_tier_taxonomy deve conter exatamente {sorted(ALLOWED_EVIDENCE_TIERS)}.")

    locks = _require_dict(root.get("epistemic_locks"), "epistemic_locks")
    _require_bool(
        locks.get("strict_tier_separation_required"),
        True,
        "epistemic_locks.strict_tier_separation_required",
    )
    _require_bool(
        locks.get("implicit_tier_promotion_allowed"),
        False,
        "epistemic_locks.implicit_tier_promotion_allowed",
    )
    _require_bool(
        locks.get("fem_to_fabricated_conflation_forbidden"),
        True,
        "epistemic_locks.fem_to_fabricated_conflation_forbidden",
    )
    _require_bool(
        locks.get("quartz_to_cis_photoresponse_conflation_forbidden"),
        True,
        "epistemic_locks.quartz_to_cis_photoresponse_conflation_forbidden",
    )
    _require_bool(
        locks.get("phc_2d_variant_to_fabricated_conflation_forbidden"),
        True,
        "epistemic_locks.phc_2d_variant_to_fabricated_conflation_forbidden",
    )

    fronts = _require_dict(root.get("fronts"), "fronts")
    if set(fronts.keys()) != EXPECTED_FRONT_KEYS:
        _fail(f"fronts deve conter exatamente {sorted(EXPECTED_FRONT_KEYS)}.")

    _validate_front_2_nv(
        _require_dict(fronts.get("front_2_diamond_nv"), "fronts.front_2_diamond_nv")
    )
    _validate_front_4_cis(
        _require_dict(
            fronts.get("front_4_dl_cis_color_routers"),
            "fronts.front_4_dl_cis_color_routers",
        )
    )
    _validate_front_5_phc(
        _require_dict(
            fronts.get("front_5_asi_phc_sp_bic_mie_qbic"),
            "fronts.front_5_asi_phc_sp_bic_mie_qbic",
        )
    )


def test_canonical_nanophotonics_devices_contract_is_valid() -> None:
    """Garante que o contrato canônico publicado em disco passa na validação fail-closed."""
    contract = _load_contract()
    validate_nanophotonics_devices_contract(contract)


def test_contract_is_covered_by_contracts_guard_workflow() -> None:
    """Confirma que o contrato e esta suíte estão cobertos por contracts-guard.yml."""
    workflow_path = REPO_ROOT / ".github/workflows/contracts-guard.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")
    assert "docs/contracts/**" in workflow_text
    assert "test_*contract*.py" in workflow_text
    assert Path(__file__).name.startswith("test_")
    assert "contract" in Path(__file__).name


def test_rejects_fem_quartz_cis_and_2d_phc_conflation() -> None:
    """Teste consumidor obrigatório: rejeita mutações adversariais de conflação epistêmica.

    Mutações adversariais que DEVEM falhar fechado:
    1. Marcar Diamante NV (Frente 2) como fabricado, com SNR experimental medido
       ou promovido para `FABRICATED_DEVICE_MEASURED`.
    2. Copiar eficiências ópticas do substrato de quartzo (58/62/70) para a
       fotorresposta elétrica do CIS Sony IMX214, ou marcar o bloco de quartzo
       com `chip_electrical_photoresponse_measured=True` / `FABRICATED_DEVICE_MEASURED`.
    3. Promover a variante circular 2D PhC/BIC (Frente 5) para
       `FABRICATED_DEVICE_MEASURED` ou `device_fabricated=True`.
    """
    baseline = _load_contract()
    validate_nanophotonics_devices_contract(baseline)

    # 1a. Frente 2 (NV): marcar como fabricado
    nv_fabricated = copy.deepcopy(baseline)
    nv_fabricated["fronts"]["front_2_diamond_nv"]["device_fabricated"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(nv_fabricated)

    # 1b. Frente 2 (NV): marcar SNR experimental como medido
    nv_snr = copy.deepcopy(baseline)
    nv_snr["fronts"]["front_2_diamond_nv"]["experimental_snr_measured"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(nv_snr)

    # 1c. Frente 2 (NV): promover evidence_tier para FABRICATED_DEVICE_MEASURED
    nv_promoted = copy.deepcopy(baseline)
    nv_promoted["fronts"]["front_2_diamond_nv"]["evidence_tier"] = "FABRICATED_DEVICE_MEASURED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(nv_promoted)

    # 2a. Frente 4 (Quartzo -> CIS): copiar eficiências de quartzo (58/62/70) para ganhos CIS
    quartz_copied_to_cis = copy.deepcopy(baseline)
    quartz_eff = quartz_copied_to_cis["fronts"]["front_4_dl_cis_color_routers"][
        "quartz_test_substrate"
    ]["optical_efficiency_pct"]
    cis_gains = quartz_copied_to_cis["fronts"]["front_4_dl_cis_color_routers"][
        "cis_imx214_integrated"
    ]["photoresponse_gains_pct"]
    for channel in ("R", "G", "B"):
        cis_gains[channel]["gain_pct"] = quartz_eff[channel]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(quartz_copied_to_cis)

    # 2b. Frente 4 (Quartzo): alegar fotorresposta elétrica medida em substrato de quartzo
    quartz_electrical = copy.deepcopy(baseline)
    quartz_electrical["fronts"]["front_4_dl_cis_color_routers"]["quartz_test_substrate"][
        "chip_electrical_photoresponse_measured"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(quartz_electrical)

    # 2c. Frente 4 (Quartzo): promover substrato de quartzo para FABRICATED_DEVICE_MEASURED
    quartz_promoted = copy.deepcopy(baseline)
    quartz_promoted["fronts"]["front_4_dl_cis_color_routers"]["quartz_test_substrate"][
        "evidence_tier"
    ] = "FABRICATED_DEVICE_MEASURED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(quartz_promoted)

    # 3a. Frente 5 (Variante 2D PhC/BIC): promover para FABRICATED_DEVICE_MEASURED
    phc_2d_promoted = copy.deepcopy(baseline)
    phc_2d_promoted["fronts"]["front_5_asi_phc_sp_bic_mie_qbic"][
        "broken_symmetry_2d_circular_variant"
    ]["evidence_tier"] = "FABRICATED_DEVICE_MEASURED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(phc_2d_promoted)

    # 3b. Frente 5 (Variante 2D PhC/BIC): marcar device_fabricated=True
    phc_2d_fabricated = copy.deepcopy(baseline)
    phc_2d_fabricated["fronts"]["front_5_asi_phc_sp_bic_mie_qbic"][
        "broken_symmetry_2d_circular_variant"
    ]["device_fabricated"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(phc_2d_fabricated)


def test_rejects_missing_coupling_factors_and_doi_drift() -> None:
    """Garante rejeição fail-closed quando fatores de acoplamento ou DOIs são omitidos/alterados."""
    baseline = _load_contract()

    missing_coupling = copy.deepcopy(baseline)
    missing_coupling["fronts"]["front_4_dl_cis_color_routers"]["cis_imx214_integrated"][
        "coupling_factors"
    ] = ["tungsten_grid", "su8_spacer"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_coupling)

    corrupted_doi_f4 = copy.deepcopy(baseline)
    corrupted_doi_f4["fronts"]["front_4_dl_cis_color_routers"]["citation"]["doi"] = (
        "10.0000/invalid"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(corrupted_doi_f4)

    corrupted_doi_f5 = copy.deepcopy(baseline)
    corrupted_doi_f5["fronts"]["front_5_asi_phc_sp_bic_mie_qbic"]["citation"]["doi"] = (
        "10.0000/invalid"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(corrupted_doi_f5)
