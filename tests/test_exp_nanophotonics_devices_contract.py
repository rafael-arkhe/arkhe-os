"""Suíte consumidora fail-closed para `ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1`.

Valida diretamente do disco (em modo somente leitura) o contrato unificado
`docs/contracts/ARKHE-EXP-NANOPHOTONICS-DEVICES-CONTRACT-v0.1.json` cobrindo
as Frentes 2, 4, 5, 7, 8, 19, 20, 25, 28, 33 e 34 e executa mutações adversariais que DEVEM
falhar fechado:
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
- Frente 7 (Fusão time-bin em fibra telecom — Dalidet et al.,
  arXiv:2612.39941v1): `OPTICAL_BENCH_MEASURED`, `F_swap_max = 0,90 +- 0,02`,
  `F_GHZ_max = 0,82 +- 0,02`, `g_h^(2)(0) ~= 0,04`, pós-seleção 50%, fase
  otimizada e `deterministic_scalable_generation=False`.
- Frente 8 (LCOS-SLM UV 411 nm — Suganthi et al., arXiv:2612.39902v1):
  separação estrita entre `cmos_mach_zehnder_bench` (`OPTICAL_BENCH_MEASURED`,
  11x11 `eta=19,3%`, 33x33 `F=0,999`, `ion_atom_gate_fidelity_measured=False`)
  e `scale_100x100_numerical` (`NUMERICAL_SIMULATION`).
- Frente 19 (Gating óptico pulsado em QD InAs/GaAs — Gaignard et al.,
  arXiv:2612.41136v1): `OPTICAL_BENCH_MEASURED`, micro-PL criogênica 3,7 K,
  `g^(2)(0) < 0,03`, HOM `0,25 -> 0,59`, `p_loss = 3-8%`,
  `integrated_deterministic_source=False`.
- Frente 20 (Acoplador tridente 3D Si3N4 — Xu et al., LAM 2027): separação
  estrita entre `lensed_fiber_narrow_window_measured` (`1,09 dB/face` em
  1045-1085 nm, `1,41 dB/face` em 770-780 nm, fora de `MT50apLf6HA` e
  `3GLRNV1z9q4`) e `fdtd_fau_continuous_band_numerical` (`NUMERICAL_FEM`).
- Frente 25 (Lente zoom eletro-molhável + metalente Si — Liu et al., OEA 2026):
  940 nm, zoom 1,65x, 59,06%, 75/80 ms, banda estreita 930-950 nm, abertura
  efetiva 1,47 mm, ciclagem 0-150 V, `white_light_achromatic=False` e
  `voltage_cycling_aging_validated=False`.
- Frente 28 (Óptica dicroica/TIR fotovoltaica em prisma dicroico —
  Pietralunga et al., Energies 2026, 19(24), 6230, doi:10.3390/en19246230):
  separação estrita entre `zemax_ideal_raytracing_numerical`
  (`NUMERICAL_SIMULATION`, ZEMAX `OPRtotal > 90%`) e
  `optical_bench_nbk7_corning_79800f` (`OPTICAL_BENCH_MEASURED`,
  N-BK7/Corning 79800F, TIR espúria `theta_L ~= 41,81°`, `OPRtotal ~ 62%`,
  deslocamento `+100 nm` em `lambda_cut` de `805 -> 900 nm`), trava
  `ray_tracing_ideal_not_equal_bench_prism_dichroic`, sem curva I-V
  completa/MPP/PCE nem ciclagem térmica/UV, fronteira `MT50apLf6HA` (`H03`)
  explícita sem duplicar engenharia FV e `h4_plus_eligible=False`.
- Frente 33 (Termometria de Bogoliubov com 1 íon 88Sr+ em 674 nm — Kinase,
  Nakamura & Noguchi, arXiv:2612.41758v1, 2026): `OPTICAL_BENCH_MEASURED`
  (`optical_bench_only=True`, `device_fabricated=False`,
  `authority_eligible=False`), SMS `lambda = 2pi*(9,0 +- 0,8) kHz`,
  TMS `lambda_TM = 2pi*(6,6 +- 1,5) kHz`, `n_bar_a = 0,28 +- 0,16` vs.
  `0,34 +- 0,07`, trava explícita de regime fraco (`r_TM << 1`, `<ab> = 0`),
  não equivale a porta lógica multi-qubit tolerante a falhas (`iY9itmBSEs0`)
  nem a termometria escalável em cadeias longas.
- Frente 34 (Plataforma integrada X-cut TFLT visível próximo/NIR de baixa
  birrefringência para EOCs — Liu et al., arXiv:2612.41624v1, 2026):
  `FABRICATED_DEVICE_MEASURED` (`device_fabricated=True`, `cpo_qualified=False`,
  `production_eoc_qualified=False`, `authority_eligible=False`,
  `excluded_qualification_scopes=["3GLRNV1z9q4", "MT50apLf6HA"]`), bloqueando
  promoção de chip de pesquisa para CPO (`3GLRNV1z9q4`) ou produção/empacotamento
  EOC (`MT50apLf6HA`).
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
        "NUMERICAL_SIMULATION",
        "TEST_SUBSTRATE_OPTICAL",
        "OPTICAL_BENCH_MEASURED",
        "FABRICATED_DEVICE_MEASURED",
    }
)
EXPECTED_FRONT_KEYS: frozenset[str] = frozenset(
    {
        "front_2_diamond_nv",
        "front_4_dl_cis_color_routers",
        "front_5_asi_phc_sp_bic_mie_qbic",
        "front_7_telecom_time_bin_fusion",
        "front_8_uv_lcos_slm",
        "front_19_qd_optical_gating",
        "front_20_si3n4_trident_coupler",
        "front_25_electrowetting_si_metalens",
        "front_28_pv_dichroic_optics",
        "front_33_sr88_bogoliubov_thermometry",
        "front_34_tflt_vis_nir_eoc",
    }
)
FORBIDDEN_DUPLICATED_H03_PV_KEYS: frozenset[str] = frozenset(
    {
        "iv_curve",
        "mpp",
        "pce",
        "iec_61215",
        "thermal_uv_cycling",
    }
)
EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F20: frozenset[str] = frozenset(
    {
        "MT50apLf6HA",
        "3GLRNV1z9q4",
    }
)
EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F28: frozenset[str] = frozenset({"MT50apLf6HA"})
EXPECTED_SUBSTRATES_F28: frozenset[str] = frozenset({"N-BK7", "Corning 79800F"})
EXPECTED_FORBIDDEN_CLAIM_F28 = (
    "ZEMAX_OPRTOTAL_GT_90_AS_NBK7_CORNING_79800F_BENCH_OR_QUALIFIED_PV_MT50APLF6HA"
)
EXPECTED_FORBIDDEN_CLAIM_F28_PRISM = (
    "IDEAL_RAY_TRACING_ZEMAX_AS_BENCH_PRISM_DICHROIC_OR_H03_PV_QUALIFIED"
)
EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F33: frozenset[str] = frozenset({"iY9itmBSEs0"})
EXPECTED_FORBIDDEN_CLAIM_F33_GATE = (
    "SR88_SINGLE_ION_WEAK_BOGOLIUBOV_AS_FAULT_TOLERANT_MULTI_QUBIT_GATE_IY9ITMBSES0"
)
EXPECTED_FORBIDDEN_CLAIM_F33_LONG_CHAIN = (
    "SR88_SINGLE_ION_WEAK_BOGOLIUBOV_AS_SCALABLE_LONG_CHAIN_THERMOMETRY"
)
EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F34: frozenset[str] = frozenset(
    {
        "3GLRNV1z9q4",
        "MT50apLf6HA",
    }
)
EXPECTED_FORBIDDEN_CLAIM_F34_CPO = "TFLT_VIS_NIR_EOC_RESEARCH_CHIP_AS_CPO_QUALIFIED_3GLRNV1Z9Q4"
EXPECTED_FORBIDDEN_CLAIM_F34_PRODUCTION = (
    "TFLT_VIS_NIR_EOC_RESEARCH_CHIP_AS_PRODUCTION_EOC_QUALIFIED_MT50APLF6HA"
)
EXPECTED_FORBIDDEN_CLAIM_JOINT_PRODUCT = (
    "SINGLE_AXIS_QUBIT_SOURCE_OPTIMIZATION_WITHOUT_JOINT_PRODUCT"
)
EXPECTED_JOINT_PRODUCT_AXES: tuple[str, ...] = ("rate", "fidelity", "coupling")
EXPECTED_JOINT_PRODUCT_APPLICABLE_FRONTS: frozenset[str] = frozenset({"FRONT-7", "FRONT-19"})
QUBIT_SOURCE_CLASSIFICATIONS: frozenset[str] = frozenset(
    {
        "physical_photonic_qubit_source",
        "physical_qubit_source",
        "photonic_qubit_source",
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
REQUIRED_JOINT_PRODUCT_AXES: tuple[str, ...] = (
    "rate_or_first_lens_brightness",
    "fidelity_or_indistinguishability",
    "coupling_efficiency_or_loss_db",
)
EXPECTED_F19_FIRST_LENS_BRIGHTNESS_PCT_MAX = 21.0
EXPECTED_F19_P_CHARGE_PCT_RANGE: tuple[float, float] = (64.0, 75.0)
EXPECTED_F19_COUPLING_REGIME = "cryogenic_micro_pl_first_lens_only"
EXPECTED_F20_COUPLING_LOSSES_DB: dict[str, float] = {
    "window_1045_1085_nm": 1.09,
    "window_770_780_nm": 1.41,
}
EXPECTED_FORBIDDEN_CLAIM_JOINT_PRODUCT_SCALABLE = (
    "SINGLE_AXIS_QUBIT_SOURCE_OPTIMIZATION_AS_SCALABLE_PRODUCTION"
)
EXPECTED_FORBIDDEN_CLAIM_CRYO_FDTD_SOURCE = (
    "FDTD_OR_CRYO_MICRO_PL_AS_SCALABLE_INTEGRATED_QUBIT_SOURCE"
)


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


def _load_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    path = repo_root / CONTRACT_REL_PATH
    if not path.is_file():
        _fail(f"contrato ausente em {CONTRACT_REL_PATH.as_posix()}.")
    raw = json.loads(path.read_text(encoding="utf-8"))
    return _require_dict(raw, "$")


def validate_joint_product_triad(
    payload: dict[str, Any],
    path: str,
    *,
    is_policy: bool = False,
) -> None:
    """Validador puro fail-closed para a tríade de Produto Conjunto (Taxa x Fidelidade x Acoplamento).

    Seguro sob `python3 -O`: rejeita via `ValueError("FAIL_CLOSED: ...")` sem usar `assert`.
    Quando `is_policy=True`, valida a declaração normativa dos 3 eixos em `required_axes`.
    Quando `is_policy=False`, valida a presença não vazia dos 3 eixos no relatório e bloqueia
    otimização de eixo único ou promoção de micro-PL criogênica / FDTD a fonte integrada escalável.
    """
    node = _require_dict(payload, path)
    _require_bool(
        node.get("single_axis_optimization_prohibited"),
        True,
        f"{path}.single_axis_optimization_prohibited",
    )
    _require_bool(
        node.get("fdtd_or_cryogenic_micro_pl_is_not_scalable_integrated_source"),
        True,
        f"{path}.fdtd_or_cryogenic_micro_pl_is_not_scalable_integrated_source",
    )

    if is_policy:
        axes = node.get("required_axes")
        if not isinstance(axes, list) or set(axes) != set(REQUIRED_JOINT_PRODUCT_AXES):
            _fail(
                f"{path}.required_axes deve exigir exatamente os 3 eixos "
                f"{list(REQUIRED_JOINT_PRODUCT_AXES)}; obtido {axes!r}."
            )
    else:
        for axis in REQUIRED_JOINT_PRODUCT_AXES:
            axis_val = node.get(axis)
            if not isinstance(axis_val, dict) or not axis_val:
                _fail(
                    f"{path}.{axis} é obrigatório e deve ser um objeto JSON não vazio "
                    "(tríade Taxa x Fidelidade x Acoplamento)."
                )
        _require_bool(
            node.get("scalable_integrated_source_claimed"),
            False,
            f"{path}.scalable_integrated_source_claimed",
        )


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
    _require_bool(
        front_2.get("simulation_equals_hardware"),
        False,
        "fronts.front_2_diamond_nv.simulation_equals_hardware",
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


def _reject_unprovided_doi(citation: dict[str, Any], path: str) -> None:
    if "doi" in citation:
        _fail(f"{path} não pode inventar ou declarar campo 'doi' não fornecido na auditoria.")


def _validate_front_7_time_bin(front_7: dict[str, Any]) -> None:
    if front_7.get("front_id") != "FRONT-7":
        _fail("front_7_telecom_time_bin_fusion.front_id deve ser 'FRONT-7'.")

    citation = _require_dict(
        front_7.get("citation"),
        "fronts.front_7_telecom_time_bin_fusion.citation",
    )
    _reject_unprovided_doi(citation, "fronts.front_7_telecom_time_bin_fusion.citation")
    if citation.get("authors") != "Dalidet et al.":
        _fail("Frente 7 deve citar 'Dalidet et al.'.")
    if citation.get("arxiv_id") != "2612.39941v1":
        _fail("Frente 7 exige arxiv_id == '2612.39941v1'.")

    if front_7.get("evidence_tier") != "OPTICAL_BENCH_MEASURED":
        _fail(
            "Frente 7 exige evidence_tier == 'OPTICAL_BENCH_MEASURED'; "
            f"obtido {front_7.get('evidence_tier')!r}."
        )
    _require_bool(
        front_7.get("postselected_state"),
        True,
        "fronts.front_7_telecom_time_bin_fusion.postselected_state",
    )
    _require_close(
        front_7.get("postselection_probability_pct"),
        50.0,
        "fronts.front_7_telecom_time_bin_fusion.postselection_probability_pct",
    )
    _require_bool(
        front_7.get("phase_optimized"),
        True,
        "fronts.front_7_telecom_time_bin_fusion.phase_optimized",
    )
    _require_bool(
        front_7.get("deterministic_scalable_generation"),
        False,
        "fronts.front_7_telecom_time_bin_fusion.deterministic_scalable_generation",
    )

    metrics = _require_dict(
        front_7.get("metrics"),
        "fronts.front_7_telecom_time_bin_fusion.metrics",
    )
    f_swap = _require_dict(metrics.get("f_swap_max"), "front_7.metrics.f_swap_max")
    _require_close(f_swap.get("value"), 0.90, "front_7.metrics.f_swap_max.value")
    _require_close(f_swap.get("uncertainty"), 0.02, "front_7.metrics.f_swap_max.uncertainty")

    f_ghz = _require_dict(metrics.get("f_ghz_max"), "front_7.metrics.f_ghz_max")
    _require_close(f_ghz.get("value"), 0.82, "front_7.metrics.f_ghz_max.value")
    _require_close(f_ghz.get("uncertainty"), 0.02, "front_7.metrics.f_ghz_max.uncertainty")

    _require_close(metrics.get("g_h_2_0_approx"), 0.04, "front_7.metrics.g_h_2_0_approx")


def _validate_front_8_lcos_slm(front_8: dict[str, Any]) -> None:
    if front_8.get("front_id") != "FRONT-8":
        _fail("front_8_uv_lcos_slm.front_id deve ser 'FRONT-8'.")

    citation = _require_dict(front_8.get("citation"), "fronts.front_8_uv_lcos_slm.citation")
    _reject_unprovided_doi(citation, "fronts.front_8_uv_lcos_slm.citation")
    if citation.get("authors") != "Suganthi et al.":
        _fail("Frente 8 deve citar 'Suganthi et al.'.")
    if citation.get("arxiv_id") != "2612.39902v1":
        _fail("Frente 8 exige arxiv_id == '2612.39902v1'.")

    _require_close(front_8.get("wavelength_nm"), 411.0, "fronts.front_8_uv_lcos_slm.wavelength_nm")
    _require_bool(
        front_8.get("strict_block_separation_required"),
        True,
        "fronts.front_8_uv_lcos_slm.strict_block_separation_required",
    )

    bench = _require_dict(
        front_8.get("cmos_mach_zehnder_bench"),
        "fronts.front_8_uv_lcos_slm.cmos_mach_zehnder_bench",
    )
    if bench.get("evidence_tier") != "OPTICAL_BENCH_MEASURED":
        _fail(
            "cmos_mach_zehnder_bench exige evidence_tier == 'OPTICAL_BENCH_MEASURED'; "
            f"obtido {bench.get('evidence_tier')!r}."
        )
    _require_close(
        bench.get("array_11x11_eta_pct"), 19.3, "cmos_mach_zehnder_bench.array_11x11_eta_pct"
    )
    _require_close(
        bench.get("array_33x33_fidelity"),
        0.999,
        "cmos_mach_zehnder_bench.array_33x33_fidelity",
    )
    _require_bool(
        bench.get("ion_atom_gate_fidelity_measured"),
        False,
        "fronts.front_8_uv_lcos_slm.cmos_mach_zehnder_bench.ion_atom_gate_fidelity_measured",
    )

    scale_100 = _require_dict(
        front_8.get("scale_100x100_numerical"),
        "fronts.front_8_uv_lcos_slm.scale_100x100_numerical",
    )
    if scale_100.get("evidence_tier") != "NUMERICAL_SIMULATION":
        _fail(
            "scale_100x100_numerical exige evidence_tier == 'NUMERICAL_SIMULATION'; "
            f"obtido {scale_100.get('evidence_tier')!r}."
        )
    _require_bool(
        scale_100.get("device_fabricated"),
        False,
        "fronts.front_8_uv_lcos_slm.scale_100x100_numerical.device_fabricated",
    )
    _require_bool(
        scale_100.get("experimental_measurement_claimed"),
        False,
        "fronts.front_8_uv_lcos_slm.scale_100x100_numerical.experimental_measurement_claimed",
    )
    if scale_100.get("grid_scale") != "100x100":
        _fail("scale_100x100_numerical.grid_scale deve ser '100x100'.")


def _validate_front_19_qd_gating(front_19: dict[str, Any]) -> None:
    if front_19.get("front_id") != "FRONT-19":
        _fail("front_19_qd_optical_gating.front_id deve ser 'FRONT-19'.")

    citation = _require_dict(
        front_19.get("citation"),
        "fronts.front_19_qd_optical_gating.citation",
    )
    _reject_unprovided_doi(citation, "fronts.front_19_qd_optical_gating.citation")
    if citation.get("authors") != "Gaignard et al.":
        _fail("Frente 19 deve citar 'Gaignard et al.'.")
    if citation.get("arxiv_id") != "2612.41136v1":
        _fail("Frente 19 exige arxiv_id == '2612.41136v1'.")

    if front_19.get("evidence_tier") != "OPTICAL_BENCH_MEASURED":
        _fail(
            "Frente 19 exige evidence_tier == 'OPTICAL_BENCH_MEASURED'; "
            f"obtido {front_19.get('evidence_tier')!r}."
        )
    if front_19.get("emitter_platform") != "QD InAs/GaAs":
        _fail("Frente 19 exige emitter_platform == 'QD InAs/GaAs'.")
    if front_19.get("measurement_setup") != "cryogenic_micro_pl":
        _fail("Frente 19 exige measurement_setup == 'cryogenic_micro_pl'.")
    _require_close(
        front_19.get("temperature_k"), 3.7, "fronts.front_19_qd_optical_gating.temperature_k"
    )
    _require_bool(
        front_19.get("integrated_deterministic_source"),
        False,
        "fronts.front_19_qd_optical_gating.integrated_deterministic_source",
    )

    metrics = _require_dict(front_19.get("metrics"), "fronts.front_19_qd_optical_gating.metrics")
    _require_close(metrics.get("g2_zero_max"), 0.03, "front_19.metrics.g2_zero_max")
    _require_close(
        metrics.get("hom_visibility_before"), 0.25, "front_19.metrics.hom_visibility_before"
    )
    _require_close(
        metrics.get("hom_visibility_after"), 0.59, "front_19.metrics.hom_visibility_after"
    )
    p_loss = _require_dict(metrics.get("p_loss_pct_range"), "front_19.metrics.p_loss_pct_range")
    _require_close(p_loss.get("min"), 3.0, "front_19.metrics.p_loss_pct_range.min")
    _require_close(p_loss.get("max"), 8.0, "front_19.metrics.p_loss_pct_range.max")
    _require_close(
        metrics.get("first_lens_brightness_pct_max"),
        EXPECTED_F19_FIRST_LENS_BRIGHTNESS_PCT_MAX,
        "front_19.metrics.first_lens_brightness_pct_max",
    )
    p_charge = metrics.get("p_charge_pct_range")
    if not isinstance(p_charge, list) or len(p_charge) != 2:
        _fail("front_19.metrics.p_charge_pct_range deve ser uma lista [64.0, 75.0].")
    _require_close(
        p_charge[0], EXPECTED_F19_P_CHARGE_PCT_RANGE[0], "front_19.metrics.p_charge_pct_range[0]"
    )
    _require_close(
        p_charge[1], EXPECTED_F19_P_CHARGE_PCT_RANGE[1], "front_19.metrics.p_charge_pct_range[1]"
    )

    jp_report = _require_dict(
        front_19.get("joint_product_report"),
        "fronts.front_19_qd_optical_gating.joint_product_report",
    )
    validate_joint_product_triad(
        jp_report,
        "fronts.front_19_qd_optical_gating.joint_product_report",
        is_policy=False,
    )
    jp_rate = _require_dict(
        jp_report.get("rate_or_first_lens_brightness"),
        "front_19.joint_product_report.rate_or_first_lens_brightness",
    )
    _require_close(
        jp_rate.get("first_lens_brightness_pct_max"),
        EXPECTED_F19_FIRST_LENS_BRIGHTNESS_PCT_MAX,
        "front_19.joint_product_report.rate_or_first_lens_brightness.first_lens_brightness_pct_max",
    )
    jp_charge = jp_rate.get("p_charge_pct_range")
    if not isinstance(jp_charge, list) or len(jp_charge) != 2:
        _fail(
            "front_19.joint_product_report.rate_or_first_lens_brightness.p_charge_pct_range "
            "deve ser [64.0, 75.0]."
        )
    _require_close(
        jp_charge[0],
        EXPECTED_F19_P_CHARGE_PCT_RANGE[0],
        "front_19.joint_product_report.rate_or_first_lens_brightness.p_charge_pct_range[0]",
    )
    _require_close(
        jp_charge[1],
        EXPECTED_F19_P_CHARGE_PCT_RANGE[1],
        "front_19.joint_product_report.rate_or_first_lens_brightness.p_charge_pct_range[1]",
    )

    jp_fid = _require_dict(
        jp_report.get("fidelity_or_indistinguishability"),
        "front_19.joint_product_report.fidelity_or_indistinguishability",
    )
    _require_close(
        jp_fid.get("g2_zero_max"),
        0.03,
        "front_19.joint_product_report.fidelity_or_indistinguishability.g2_zero_max",
    )
    _require_close(
        jp_fid.get("hom_visibility_before"),
        0.25,
        "front_19.joint_product_report.fidelity_or_indistinguishability.hom_visibility_before",
    )
    _require_close(
        jp_fid.get("hom_visibility_after"),
        0.59,
        "front_19.joint_product_report.fidelity_or_indistinguishability.hom_visibility_after",
    )

    jp_coup = _require_dict(
        jp_report.get("coupling_efficiency_or_loss_db"),
        "front_19.joint_product_report.coupling_efficiency_or_loss_db",
    )
    if jp_coup.get("regime") != EXPECTED_F19_COUPLING_REGIME:
        _fail(
            "front_19.joint_product_report.coupling_efficiency_or_loss_db.regime deve ser "
            f"{EXPECTED_F19_COUPLING_REGIME!r}; obtido {jp_coup.get('regime')!r}."
        )
    _require_bool(
        jp_coup.get("integrated_photonic_circuit"),
        False,
        "front_19.joint_product_report.coupling_efficiency_or_loss_db.integrated_photonic_circuit",
    )
    f20_ref = _require_dict(
        jp_coup.get("fiber_chip_coupling_reference"),
        "front_19.joint_product_report.coupling_efficiency_or_loss_db.fiber_chip_coupling_reference",
    )
    if f20_ref.get("front_key") != "front_20_si3n4_trident_coupler":
        _fail(
            "front_19.joint_product_report.coupling_efficiency_or_loss_db."
            "fiber_chip_coupling_reference.front_key deve referenciar 'front_20_si3n4_trident_coupler'."
        )
    _require_close(
        f20_ref.get("window_1045_1085_nm_loss_db_per_facet"),
        EXPECTED_F20_COUPLING_LOSSES_DB["window_1045_1085_nm"],
        "front_19.joint_product_report.fiber_chip_coupling_reference.window_1045_1085_nm_loss_db_per_facet",
    )
    _require_close(
        f20_ref.get("window_770_780_nm_loss_db_per_facet"),
        EXPECTED_F20_COUPLING_LOSSES_DB["window_770_780_nm"],
        "front_19.joint_product_report.fiber_chip_coupling_reference.window_770_780_nm_loss_db_per_facet",
    )


def _validate_front_20_trident(front_20: dict[str, Any]) -> None:
    if front_20.get("front_id") != "FRONT-20":
        _fail("front_20_si3n4_trident_coupler.front_id deve ser 'FRONT-20'.")

    citation = _require_dict(
        front_20.get("citation"),
        "fronts.front_20_si3n4_trident_coupler.citation",
    )
    _reject_unprovided_doi(citation, "fronts.front_20_si3n4_trident_coupler.citation")
    if (
        citation.get("authors") != "Xu et al."
        or citation.get("venue") != "LAM"
        or citation.get("year") != 2027
    ):
        _fail("Frente 20 deve citar 'Xu et al.', LAM 2027.")

    if front_20.get("material") != "Si3N4":
        _fail("Frente 20 exige material == 'Si3N4'.")
    _require_bool(
        front_20.get("strict_block_separation_required"),
        True,
        "fronts.front_20_si3n4_trident_coupler.strict_block_separation_required",
    )

    measured = _require_dict(
        front_20.get("lensed_fiber_narrow_window_measured"),
        "fronts.front_20_si3n4_trident_coupler.lensed_fiber_narrow_window_measured",
    )
    if measured.get("evidence_tier") != "FABRICATED_DEVICE_MEASURED":
        _fail(
            "lensed_fiber_narrow_window_measured exige evidence_tier == 'FABRICATED_DEVICE_MEASURED'; "
            f"obtido {measured.get('evidence_tier')!r}."
        )
    _require_bool(
        measured.get("device_fabricated"),
        True,
        "lensed_fiber_narrow_window_measured.device_fabricated",
    )
    if measured.get("measurement_setup") != "lensed_fiber_narrow_windows":
        _fail(
            "lensed_fiber_narrow_window_measured exige measurement_setup == 'lensed_fiber_narrow_windows'."
        )

    windows = _require_dict(
        measured.get("insertion_loss_windows_db_per_facet"),
        "lensed_fiber_narrow_window_measured.insertion_loss_windows_db_per_facet",
    )
    w_1045 = _require_dict(windows.get("window_1045_1085_nm"), "window_1045_1085_nm")
    w_1045_rng = _require_dict(
        w_1045.get("wavelength_range_nm"), "window_1045_1085_nm.wavelength_range_nm"
    )
    _require_close(w_1045_rng.get("min"), 1045.0, "window_1045_1085_nm.wavelength_range_nm.min")
    _require_close(w_1045_rng.get("max"), 1085.0, "window_1045_1085_nm.wavelength_range_nm.max")
    _require_close(w_1045.get("loss_db_per_facet"), 1.09, "window_1045_1085_nm.loss_db_per_facet")

    w_770 = _require_dict(windows.get("window_770_780_nm"), "window_770_780_nm")
    w_770_rng = _require_dict(
        w_770.get("wavelength_range_nm"), "window_770_780_nm.wavelength_range_nm"
    )
    _require_close(w_770_rng.get("min"), 770.0, "window_770_780_nm.wavelength_range_nm.min")
    _require_close(w_770_rng.get("max"), 780.0, "window_770_780_nm.wavelength_range_nm.max")
    _require_close(w_770.get("loss_db_per_facet"), 1.41, "window_770_780_nm.loss_db_per_facet")

    _require_bool(
        measured.get("packaging_qualified"),
        False,
        "lensed_fiber_narrow_window_measured.packaging_qualified",
    )
    _require_bool(
        measured.get("cpo_qualified"),
        False,
        "lensed_fiber_narrow_window_measured.cpo_qualified",
    )
    excluded = measured.get("excluded_qualification_scopes")
    if (
        not isinstance(excluded, list)
        or set(excluded) != EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F20
    ):
        _fail(
            "lensed_fiber_narrow_window_measured.excluded_qualification_scopes deve conter "
            f"exatamente {sorted(EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F20)}."
        )
    jp_axis = _require_dict(
        measured.get("joint_product_coupling_axis"),
        "lensed_fiber_narrow_window_measured.joint_product_coupling_axis",
    )
    if jp_axis.get("axis") != "coupling_efficiency_or_loss_db":
        _fail(
            "lensed_fiber_narrow_window_measured.joint_product_coupling_axis.axis deve ser "
            "'coupling_efficiency_or_loss_db'."
        )
    _require_close(
        jp_axis.get("window_1045_1085_nm_loss_db_per_facet"),
        EXPECTED_F20_COUPLING_LOSSES_DB["window_1045_1085_nm"],
        "front_20.joint_product_coupling_axis.window_1045_1085_nm_loss_db_per_facet",
    )
    _require_close(
        jp_axis.get("window_770_780_nm_loss_db_per_facet"),
        EXPECTED_F20_COUPLING_LOSSES_DB["window_770_780_nm"],
        "front_20.joint_product_coupling_axis.window_770_780_nm_loss_db_per_facet",
    )
    _require_bool(
        jp_axis.get("single_axis_optimization_prohibited"),
        True,
        "front_20.joint_product_coupling_axis.single_axis_optimization_prohibited",
    )
    _require_bool(
        jp_axis.get("fdtd_or_cryogenic_micro_pl_is_not_scalable_integrated_source"),
        True,
        "front_20.joint_product_coupling_axis.fdtd_or_cryogenic_micro_pl_is_not_scalable_integrated_source",
    )

    fdtd = _require_dict(
        front_20.get("fdtd_fau_continuous_band_numerical"),
        "fronts.front_20_si3n4_trident_coupler.fdtd_fau_continuous_band_numerical",
    )
    if fdtd.get("evidence_tier") != "NUMERICAL_FEM":
        _fail(
            "fdtd_fau_continuous_band_numerical exige evidence_tier == 'NUMERICAL_FEM'; "
            f"obtido {fdtd.get('evidence_tier')!r}."
        )
    _require_bool(
        fdtd.get("device_fabricated"),
        False,
        "fdtd_fau_continuous_band_numerical.device_fabricated",
    )
    _require_bool(
        fdtd.get("experimental_measurement_claimed"),
        False,
        "fdtd_fau_continuous_band_numerical.experimental_measurement_claimed",
    )
    _require_bool(
        fdtd.get("continuous_band_experimentally_measured"),
        False,
        "fdtd_fau_continuous_band_numerical.continuous_band_experimentally_measured",
    )


def _validate_front_25_metalens(front_25: dict[str, Any]) -> None:
    if front_25.get("front_id") != "FRONT-25":
        _fail("front_25_electrowetting_si_metalens.front_id deve ser 'FRONT-25'.")

    citation = _require_dict(
        front_25.get("citation"),
        "fronts.front_25_electrowetting_si_metalens.citation",
    )
    _reject_unprovided_doi(citation, "fronts.front_25_electrowetting_si_metalens.citation")
    if (
        citation.get("authors") != "Liu et al."
        or citation.get("venue") != "OEA"
        or citation.get("year") != 2026
    ):
        _fail("Frente 25 deve citar 'Liu et al.', OEA 2026.")

    if front_25.get("evidence_tier") != "FABRICATED_DEVICE_MEASURED":
        _fail(
            "Frente 25 exige evidence_tier == 'FABRICATED_DEVICE_MEASURED'; "
            f"obtido {front_25.get('evidence_tier')!r}."
        )
    _require_bool(
        front_25.get("device_fabricated"),
        True,
        "fronts.front_25_electrowetting_si_metalens.device_fabricated",
    )
    if front_25.get("material") != "Si":
        _fail("Frente 25 exige material == 'Si'.")
    _require_close(front_25.get("design_wavelength_nm"), 940.0, "front_25.design_wavelength_nm")
    narrow_band = _require_dict(front_25.get("narrow_band_nm"), "front_25.narrow_band_nm")
    _require_close(narrow_band.get("min"), 930.0, "front_25.narrow_band_nm.min")
    _require_close(narrow_band.get("max"), 950.0, "front_25.narrow_band_nm.max")
    _require_close(front_25.get("effective_aperture_mm"), 1.47, "front_25.effective_aperture_mm")
    _require_close(front_25.get("zoom_ratio"), 1.65, "front_25.zoom_ratio")
    _require_close(
        front_25.get("focusing_efficiency_pct"), 59.06, "front_25.focusing_efficiency_pct"
    )

    resp = _require_dict(front_25.get("response_times_ms"), "front_25.response_times_ms")
    _require_close(resp.get("rise_ms"), 75.0, "front_25.response_times_ms.rise_ms")
    _require_close(resp.get("fall_ms"), 80.0, "front_25.response_times_ms.fall_ms")

    voltage = _require_dict(
        front_25.get("voltage_cycling_range_v"), "front_25.voltage_cycling_range_v"
    )
    _require_close(voltage.get("min"), 0.0, "front_25.voltage_cycling_range_v.min")
    _require_close(voltage.get("max"), 150.0, "front_25.voltage_cycling_range_v.max")

    _require_bool(
        front_25.get("white_light_achromatic"),
        False,
        "fronts.front_25_electrowetting_si_metalens.white_light_achromatic",
    )
    _require_bool(
        front_25.get("voltage_cycling_aging_validated"),
        False,
        "fronts.front_25_electrowetting_si_metalens.voltage_cycling_aging_validated",
    )


def _validate_front_28_pv_dichroic(front_28: dict[str, Any]) -> None:
    if front_28.get("front_id") != "FRONT-28":
        _fail("front_28_pv_dichroic_optics.front_id deve ser 'FRONT-28'.")

    citation = _require_dict(
        front_28.get("citation"),
        "fronts.front_28_pv_dichroic_optics.citation",
    )
    if (
        citation.get("authors") != "Pietralunga et al."
        or citation.get("venue") != "Energies"
        or citation.get("year") != 2026
        or citation.get("volume") != 19
        or citation.get("issue") != 24
        or citation.get("article_number") != 6230
    ):
        _fail("Frente 28 deve citar 'Pietralunga et al., Energies 2026, 19(24), 6230'.")
    if citation.get("doi") != "10.3390/en19246230":
        _fail("Frente 28 exige DOI '10.3390/en19246230'.")

    _require_bool(
        front_28.get("strict_block_separation_required"),
        True,
        "fronts.front_28_pv_dichroic_optics.strict_block_separation_required",
    )
    _require_bool(
        front_28.get("ray_tracing_ideal_not_equal_bench_prism_dichroic"),
        True,
        "fronts.front_28_pv_dichroic_optics.ray_tracing_ideal_not_equal_bench_prism_dichroic",
    )
    if front_28.get("boundary_ref") != "MT50apLf6HA":
        _fail("Frente 28 exige boundary_ref == 'MT50apLf6HA'.")

    hw_refs = _require_dict(
        front_28.get("hardware_calibration_profile_refs"),
        "fronts.front_28_pv_dichroic_optics.hardware_calibration_profile_refs",
    )
    if hw_refs.get("contract_id") != "ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1":
        _fail(
            "hardware_calibration_profile_refs.contract_id deve referenciar "
            "'ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1'."
        )
    if (
        hw_refs.get("contract_ref")
        != "docs/contracts/ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json"
    ):
        _fail("Frente 28 exige referência canônica ao schema de perfis de calibração de hardware.")
    if hw_refs.get("boundary_loop_id") != "MT50apLf6HA":
        _fail("hardware_calibration_profile_refs.boundary_loop_id deve ser 'MT50apLf6HA'.")
    if hw_refs.get("domain_id") != "H03":
        _fail("hardware_calibration_profile_refs.domain_id deve ser 'H03'.")
    if hw_refs.get("evidence_classification") != "IDEAL_RAYTRACING_OR_ISC_ONLY_PV_PROTOTYPE":
        _fail(
            "hardware_calibration_profile_refs.evidence_classification deve ser "
            "'IDEAL_RAYTRACING_OR_ISC_ONLY_PV_PROTOTYPE'."
        )
    if hw_refs.get("literature_evidence_lock") != "PIETRALUNGA_2026":
        _fail(
            "hardware_calibration_profile_refs.literature_evidence_lock deve ser 'PIETRALUNGA_2026'."
        )
    if hw_refs.get("max_maturity_state") != "H3_LAB_PROTOTYPE":
        _fail("hardware_calibration_profile_refs.max_maturity_state deve ser 'H3_LAB_PROTOTYPE'.")
    _require_bool(
        hw_refs.get("h4_plus_eligible"),
        False,
        "fronts.front_28_pv_dichroic_optics.hardware_calibration_profile_refs.h4_plus_eligible",
    )
    _require_bool(
        hw_refs.get("pv_module_engineering_duplicated"),
        False,
        "fronts.front_28_pv_dichroic_optics.hardware_calibration_profile_refs.pv_module_engineering_duplicated",
    )

    # Guarda fail-closed contra duplicação de engenharia de módulo FV H03 (MT50apLf6HA)
    for forbidden_key in FORBIDDEN_DUPLICATED_H03_PV_KEYS:
        if forbidden_key in front_28 or forbidden_key in hw_refs:
            _fail(
                f"Frente 28 não deve duplicar engenharia de módulo FV H03 ({forbidden_key!r}); "
                "mantenha a referência cruzada para MT50apLf6HA."
            )

    zemax = _require_dict(
        front_28.get("zemax_ideal_raytracing_numerical"),
        "fronts.front_28_pv_dichroic_optics.zemax_ideal_raytracing_numerical",
    )
    if zemax.get("evidence_tier") != "NUMERICAL_SIMULATION":
        _fail(
            "zemax_ideal_raytracing_numerical exige evidence_tier == 'NUMERICAL_SIMULATION'; "
            f"obtido {zemax.get('evidence_tier')!r}."
        )
    if zemax.get("simulation_tool") != "ZEMAX":
        _fail("zemax_ideal_raytracing_numerical.simulation_tool deve ser 'ZEMAX'.")
    _require_bool(
        zemax.get("device_fabricated"),
        False,
        "zemax_ideal_raytracing_numerical.device_fabricated",
    )
    _require_bool(
        zemax.get("experimental_measurement_claimed"),
        False,
        "zemax_ideal_raytracing_numerical.experimental_measurement_claimed",
    )
    _require_close(
        zemax.get("opr_total_pct_min"),
        90.0,
        "zemax_ideal_raytracing_numerical.opr_total_pct_min",
    )
    if zemax.get("opr_total_notation") != "> 90%":
        _fail("zemax_ideal_raytracing_numerical.opr_total_notation deve ser '> 90%'.")
    _require_bool(
        zemax.get("promoted_as_bench_measurement"),
        False,
        "zemax_ideal_raytracing_numerical.promoted_as_bench_measurement",
    )

    bench = _require_dict(
        front_28.get("optical_bench_nbk7_corning_79800f"),
        "fronts.front_28_pv_dichroic_optics.optical_bench_nbk7_corning_79800f",
    )
    if bench.get("evidence_tier") != "OPTICAL_BENCH_MEASURED":
        _fail(
            "optical_bench_nbk7_corning_79800f exige evidence_tier == 'OPTICAL_BENCH_MEASURED'; "
            f"obtido {bench.get('evidence_tier')!r}."
        )
    _require_bool(
        bench.get("device_fabricated"),
        False,
        "optical_bench_nbk7_corning_79800f.device_fabricated",
    )
    _require_bool(
        bench.get("optical_bench_only"),
        True,
        "optical_bench_nbk7_corning_79800f.optical_bench_only",
    )
    _require_bool(
        bench.get("ray_tracing_ideal_promoted_as_bench"),
        False,
        "optical_bench_nbk7_corning_79800f.ray_tracing_ideal_promoted_as_bench",
    )
    _require_bool(
        bench.get("h03_pv_module_qualified"),
        False,
        "optical_bench_nbk7_corning_79800f.h03_pv_module_qualified",
    )
    for forbidden_key in FORBIDDEN_DUPLICATED_H03_PV_KEYS:
        if forbidden_key in bench:
            _fail(
                f"optical_bench_nbk7_corning_79800f não deve duplicar campo H03 {forbidden_key!r}."
            )

    substrates = bench.get("substrates")
    if not isinstance(substrates, list) or set(substrates) != EXPECTED_SUBSTRATES_F28:
        _fail(
            "optical_bench_nbk7_corning_79800f.substrates deve conter exatamente "
            f"{sorted(EXPECTED_SUBSTRATES_F28)}."
        )
    bench_opr = bench.get("opr_total_pct_approx")
    _require_close(
        bench_opr,
        62.0,
        "optical_bench_nbk7_corning_79800f.opr_total_pct_approx",
    )
    if float(bench_opr) >= float(zemax["opr_total_pct_min"]):
        _fail(
            "Conflação detectada na Frente 28: OPRtotal de bancada não pode igualar ou superar "
            "o limite numérico ZEMAX (> 90%)."
        )
    _require_close(
        bench.get("tir_critical_angle_deg"),
        41.81,
        "optical_bench_nbk7_corning_79800f.tir_critical_angle_deg",
    )
    _require_close(
        bench.get("dichroic_shift_nm"),
        100.0,
        "optical_bench_nbk7_corning_79800f.dichroic_shift_nm",
    )
    if bench.get("dichroic_shift_notation") != "+100 nm":
        _fail("optical_bench_nbk7_corning_79800f.dichroic_shift_notation deve ser '+100 nm'.")

    tir = _require_dict(
        bench.get("spurious_tir_limit"),
        "optical_bench_nbk7_corning_79800f.spurious_tir_limit",
    )
    _require_close(
        tir.get("theta_l_deg"),
        41.81,
        "optical_bench_nbk7_corning_79800f.spurious_tir_limit.theta_l_deg",
        tol=0.05,
    )
    _require_close(
        tir.get("opr_total_bench_pct"),
        62.0,
        "optical_bench_nbk7_corning_79800f.spurious_tir_limit.opr_total_bench_pct",
    )
    _require_close(
        tir.get("zemax_ideal_opr_min_pct"),
        90.0,
        "optical_bench_nbk7_corning_79800f.spurious_tir_limit.zemax_ideal_opr_min_pct",
    )
    if float(tir["opr_total_bench_pct"]) >= float(tir["zemax_ideal_opr_min_pct"]):
        _fail("opr_total_bench_pct deve ser estritamente inferior a zemax_ideal_opr_min_pct.")
    _require_close(
        tir.get("lambda_cut_nominal_nm"),
        805.0,
        "optical_bench_nbk7_corning_79800f.spurious_tir_limit.lambda_cut_nominal_nm",
    )
    _require_close(
        tir.get("lambda_cut_shifted_nm"),
        900.0,
        "optical_bench_nbk7_corning_79800f.spurious_tir_limit.lambda_cut_shifted_nm",
    )
    _require_close(
        tir.get("lambda_cut_shift_nm"),
        100.0,
        "optical_bench_nbk7_corning_79800f.spurious_tir_limit.lambda_cut_shift_nm",
    )

    _require_bool(
        bench.get("full_iv_curve_mpp_pce_verified"),
        False,
        "optical_bench_nbk7_corning_79800f.full_iv_curve_mpp_pce_verified",
    )
    _require_bool(
        bench.get("thermal_uv_cycling_validated"),
        False,
        "optical_bench_nbk7_corning_79800f.thermal_uv_cycling_validated",
    )
    _require_bool(
        bench.get("h4_plus_eligible"),
        False,
        "optical_bench_nbk7_corning_79800f.h4_plus_eligible",
    )
    excluded = bench.get("excluded_qualification_scopes")
    if (
        not isinstance(excluded, list)
        or set(excluded) != EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F28
    ):
        _fail(
            "optical_bench_nbk7_corning_79800f.excluded_qualification_scopes deve conter "
            f"exatamente {sorted(EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F28)}."
        )


def _validate_front_33_sr88_bogoliubov(front_33: dict[str, Any]) -> None:
    if front_33.get("front_id") != "FRONT-33":
        _fail("front_33_sr88_bogoliubov_thermometry.front_id deve ser 'FRONT-33'.")

    citation = _require_dict(
        front_33.get("citation"),
        "fronts.front_33_sr88_bogoliubov_thermometry.citation",
    )
    _reject_unprovided_doi(citation, "fronts.front_33_sr88_bogoliubov_thermometry.citation")
    if citation.get("authors") != "Kinase, Nakamura & Noguchi" or citation.get("year") != 2026:
        _fail("Frente 33 deve citar 'Kinase, Nakamura & Noguchi', 2026.")
    if citation.get("arxiv_id") != "2612.41758v1":
        _fail("Frente 33 exige arxiv_id == '2612.41758v1'.")

    if front_33.get("evidence_tier") != "OPTICAL_BENCH_MEASURED":
        _fail(
            "Frente 33 exige evidence_tier == 'OPTICAL_BENCH_MEASURED'; "
            f"obtido {front_33.get('evidence_tier')!r}."
        )
    _require_bool(
        front_33.get("optical_bench_only"),
        True,
        "fronts.front_33_sr88_bogoliubov_thermometry.optical_bench_only",
    )
    _require_bool(
        front_33.get("device_fabricated"),
        False,
        "fronts.front_33_sr88_bogoliubov_thermometry.device_fabricated",
    )
    _require_bool(
        front_33.get("authority_eligible"),
        False,
        "fronts.front_33_sr88_bogoliubov_thermometry.authority_eligible",
    )
    if front_33.get("ion_species") != "88Sr+":
        _fail("Frente 33 exige ion_species == '88Sr+'.")
    if isinstance(front_33.get("ion_count"), bool) or front_33.get("ion_count") != 1:
        _fail("Frente 33 exige exatamente ion_count == 1.")
    _require_close(
        front_33.get("transition_wavelength_nm"),
        674.0,
        "fronts.front_33_sr88_bogoliubov_thermometry.transition_wavelength_nm",
    )

    metrics = _require_dict(
        front_33.get("metrics"),
        "fronts.front_33_sr88_bogoliubov_thermometry.metrics",
    )
    sms = _require_dict(metrics.get("sms_lambda_khz"), "front_33.metrics.sms_lambda_khz")
    _require_close(sms.get("value"), 9.0, "front_33.metrics.sms_lambda_khz.value")
    _require_close(sms.get("uncertainty"), 0.8, "front_33.metrics.sms_lambda_khz.uncertainty")
    if sms.get("angular_factor") != "2pi":
        _fail("front_33.metrics.sms_lambda_khz.angular_factor deve ser '2pi'.")

    tms = _require_dict(metrics.get("tms_lambda_tm_khz"), "front_33.metrics.tms_lambda_tm_khz")
    _require_close(tms.get("value"), 6.6, "front_33.metrics.tms_lambda_tm_khz.value")
    _require_close(tms.get("uncertainty"), 1.5, "front_33.metrics.tms_lambda_tm_khz.uncertainty")
    if tms.get("angular_factor") != "2pi":
        _fail("front_33.metrics.tms_lambda_tm_khz.angular_factor deve ser '2pi'.")

    n_bar_bog = _require_dict(
        metrics.get("n_bar_a_bogoliubov"), "front_33.metrics.n_bar_a_bogoliubov"
    )
    _require_close(n_bar_bog.get("value"), 0.28, "front_33.metrics.n_bar_a_bogoliubov.value")
    _require_close(
        n_bar_bog.get("uncertainty"), 0.16, "front_33.metrics.n_bar_a_bogoliubov.uncertainty"
    )

    n_bar_ref = _require_dict(
        metrics.get("n_bar_a_reference"), "front_33.metrics.n_bar_a_reference"
    )
    _require_close(n_bar_ref.get("value"), 0.34, "front_33.metrics.n_bar_a_reference.value")
    _require_close(
        n_bar_ref.get("uncertainty"), 0.07, "front_33.metrics.n_bar_a_reference.uncertainty"
    )

    weak_lock = _require_dict(
        front_33.get("weak_regime_lock"),
        "fronts.front_33_sr88_bogoliubov_thermometry.weak_regime_lock",
    )
    _require_bool(
        weak_lock.get("r_tm_much_less_than_one"),
        True,
        "front_33.weak_regime_lock.r_tm_much_less_than_one",
    )
    _require_bool(
        weak_lock.get("expectation_ab_equals_zero"),
        True,
        "front_33.weak_regime_lock.expectation_ab_equals_zero",
    )
    if weak_lock.get("weak_regime_notation") != "r_TM << 1, <ab> = 0":
        _fail("front_33.weak_regime_lock.weak_regime_notation deve ser 'r_TM << 1, <ab> = 0'.")

    _require_bool(
        front_33.get("fault_tolerant_multi_qubit_gate"),
        False,
        "fronts.front_33_sr88_bogoliubov_thermometry.fault_tolerant_multi_qubit_gate",
    )
    _require_bool(
        front_33.get("scalable_long_chain_thermometry"),
        False,
        "fronts.front_33_sr88_bogoliubov_thermometry.scalable_long_chain_thermometry",
    )
    excluded = front_33.get("excluded_qualification_scopes")
    if (
        not isinstance(excluded, list)
        or set(excluded) != EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F33
    ):
        _fail(
            "front_33_sr88_bogoliubov_thermometry.excluded_qualification_scopes deve conter "
            f"exatamente {sorted(EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F33)}."
        )


def _validate_front_34_tflt_vis_nir_eoc(front_34: dict[str, Any]) -> None:
    if front_34.get("front_id") != "FRONT-34":
        _fail("front_34_tflt_vis_nir_eoc.front_id deve ser 'FRONT-34'.")

    citation = _require_dict(
        front_34.get("citation"),
        "fronts.front_34_tflt_vis_nir_eoc.citation",
    )
    _reject_unprovided_doi(citation, "fronts.front_34_tflt_vis_nir_eoc.citation")
    if citation.get("authors") != "Liu et al." or citation.get("year") != 2026:
        _fail("Frente 34 deve citar 'Liu et al.', 2026.")
    if citation.get("arxiv_id") != "2612.41624v1":
        _fail("Frente 34 exige arxiv_id == '2612.41624v1'.")

    if front_34.get("evidence_tier") != "FABRICATED_DEVICE_MEASURED":
        _fail(
            "Frente 34 exige evidence_tier == 'FABRICATED_DEVICE_MEASURED'; "
            f"obtido {front_34.get('evidence_tier')!r}."
        )
    _require_bool(
        front_34.get("device_fabricated"),
        True,
        "fronts.front_34_tflt_vis_nir_eoc.device_fabricated",
    )
    if front_34.get("platform") != "X-cut TFLT":
        _fail("Frente 34 exige platform == 'X-cut TFLT'.")
    if front_34.get("spectral_regime") != "vis_nir":
        _fail("Frente 34 exige spectral_regime == 'vis_nir'.")
    _require_bool(
        front_34.get("low_birefringence"),
        True,
        "fronts.front_34_tflt_vis_nir_eoc.low_birefringence",
    )
    if front_34.get("application_domain") != "electro_optic_combs":
        _fail("Frente 34 exige application_domain == 'electro_optic_combs'.")
    _require_bool(
        front_34.get("cpo_qualified"),
        False,
        "fronts.front_34_tflt_vis_nir_eoc.cpo_qualified",
    )
    _require_bool(
        front_34.get("production_eoc_qualified"),
        False,
        "fronts.front_34_tflt_vis_nir_eoc.production_eoc_qualified",
    )
    _require_bool(
        front_34.get("authority_eligible"),
        False,
        "fronts.front_34_tflt_vis_nir_eoc.authority_eligible",
    )
    excluded = front_34.get("excluded_qualification_scopes")
    if (
        not isinstance(excluded, list)
        or set(excluded) != EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F34
    ):
        _fail(
            "front_34_tflt_vis_nir_eoc.excluded_qualification_scopes deve conter "
            f"exatamente {sorted(EXPECTED_EXCLUDED_QUALIFICATION_SCOPES_F34)}."
        )


def validate_nanophotonics_devices_contract(contract: dict[str, Any]) -> None:
    """Valida fail-closed a integridade estrutural e epistêmica das Frentes 2, 4, 5, 7, 8, 19, 20, 25, 28, 33 e 34."""
    root = _require_dict(contract, "$")

    if root.get("contract_id") != EXPECTED_CONTRACT_ID:
        _fail(f"contract_id deve ser {EXPECTED_CONTRACT_ID!r}.")
    if root.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        _fail(f"schema_version deve ser {EXPECTED_SCHEMA_VERSION!r}.")
    _require_bool(root.get("authority_eligible"), False, "authority_eligible")

    taxonomy = _require_dict(root.get("evidence_tier_taxonomy"), "evidence_tier_taxonomy")
    if set(taxonomy.keys()) != ALLOWED_EVIDENCE_TIERS:
        _fail(f"evidence_tier_taxonomy deve conter exatamente {sorted(ALLOWED_EVIDENCE_TIERS)}.")
    for numerical_tier in ("NUMERICAL_FEM", "NUMERICAL_SIMULATION"):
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
    _require_bool(
        locks.get("postselected_to_deterministic_scalable_conflation_forbidden"),
        True,
        "epistemic_locks.postselected_to_deterministic_scalable_conflation_forbidden",
    )
    _require_bool(
        locks.get("cmos_bench_to_ion_gate_fidelity_conflation_forbidden"),
        True,
        "epistemic_locks.cmos_bench_to_ion_gate_fidelity_conflation_forbidden",
    )
    _require_bool(
        locks.get("lcos_100x100_numerical_to_measured_conflation_forbidden"),
        True,
        "epistemic_locks.lcos_100x100_numerical_to_measured_conflation_forbidden",
    )
    _require_bool(
        locks.get("cryo_micro_pl_to_integrated_source_conflation_forbidden"),
        True,
        "epistemic_locks.cryo_micro_pl_to_integrated_source_conflation_forbidden",
    )
    _require_bool(
        locks.get("lensed_fiber_to_fdtd_or_qualified_packaging_conflation_forbidden"),
        True,
        "epistemic_locks.lensed_fiber_to_fdtd_or_qualified_packaging_conflation_forbidden",
    )
    _require_bool(
        locks.get("narrowband_metalens_to_white_light_or_aging_conflation_forbidden"),
        True,
        "epistemic_locks.narrowband_metalens_to_white_light_or_aging_conflation_forbidden",
    )
    _require_bool(
        locks.get("zemax_raytracing_to_bench_or_qualified_pv_conflation_forbidden"),
        True,
        "epistemic_locks.zemax_raytracing_to_bench_or_qualified_pv_conflation_forbidden",
    )
    _require_bool(
        locks.get("ray_tracing_ideal_not_equal_bench_prism_dichroic"),
        True,
        "epistemic_locks.ray_tracing_ideal_not_equal_bench_prism_dichroic",
    )
    _require_bool(
        locks.get(
            "single_ion_weak_bogoliubov_to_fault_tolerant_gate_or_long_chain_conflation_forbidden"
        ),
        True,
        "epistemic_locks.single_ion_weak_bogoliubov_to_fault_tolerant_gate_or_long_chain_conflation_forbidden",
    )
    _require_bool(
        locks.get("tflt_vis_nir_eoc_research_chip_to_cpo_or_production_conflation_forbidden"),
        True,
        "epistemic_locks.tflt_vis_nir_eoc_research_chip_to_cpo_or_production_conflation_forbidden",
    )
    _require_bool(
        locks.get("qubit_source_joint_product_required"),
        True,
        "epistemic_locks.qubit_source_joint_product_required",
    )
    _require_bool(
        locks.get("single_axis_qubit_source_optimization_forbidden"),
        True,
        "epistemic_locks.single_axis_qubit_source_optimization_forbidden",
    )
    forbidden_claims = locks.get("forbidden_claims")
    if not isinstance(forbidden_claims, list) or "AUTHORITY_ELIGIBLE" not in forbidden_claims:
        _fail("epistemic_locks.forbidden_claims deve incluir 'AUTHORITY_ELIGIBLE'.")
    if (
        EXPECTED_FORBIDDEN_CLAIM_F28 not in forbidden_claims
        or EXPECTED_FORBIDDEN_CLAIM_F28_PRISM not in forbidden_claims
    ):
        _fail(
            "epistemic_locks.forbidden_claims deve conter "
            f"{EXPECTED_FORBIDDEN_CLAIM_F28!r} e {EXPECTED_FORBIDDEN_CLAIM_F28_PRISM!r}."
        )
    if (
        EXPECTED_FORBIDDEN_CLAIM_F33_GATE not in forbidden_claims
        or EXPECTED_FORBIDDEN_CLAIM_F33_LONG_CHAIN not in forbidden_claims
    ):
        _fail(
            "epistemic_locks.forbidden_claims deve conter "
            f"{EXPECTED_FORBIDDEN_CLAIM_F33_GATE!r} e {EXPECTED_FORBIDDEN_CLAIM_F33_LONG_CHAIN!r}."
        )
    if (
        EXPECTED_FORBIDDEN_CLAIM_F34_CPO not in forbidden_claims
        or EXPECTED_FORBIDDEN_CLAIM_F34_PRODUCTION not in forbidden_claims
    ):
        _fail(
            "epistemic_locks.forbidden_claims deve conter "
            f"{EXPECTED_FORBIDDEN_CLAIM_F34_CPO!r} e {EXPECTED_FORBIDDEN_CLAIM_F34_PRODUCTION!r}."
        )
    if EXPECTED_FORBIDDEN_CLAIM_JOINT_PRODUCT not in forbidden_claims:
        _fail(
            "epistemic_locks.forbidden_claims deve conter "
            f"{EXPECTED_FORBIDDEN_CLAIM_JOINT_PRODUCT!r}."
        )
    if (
        EXPECTED_FORBIDDEN_CLAIM_JOINT_PRODUCT_SCALABLE not in forbidden_claims
        or EXPECTED_FORBIDDEN_CLAIM_CRYO_FDTD_SOURCE not in forbidden_claims
    ):
        _fail(
            "epistemic_locks.forbidden_claims deve conter "
            f"{EXPECTED_FORBIDDEN_CLAIM_JOINT_PRODUCT_SCALABLE!r} e "
            f"{EXPECTED_FORBIDDEN_CLAIM_CRYO_FDTD_SOURCE!r}."
        )

    joint_lock = _require_dict(
        locks.get("joint_product_lock"),
        "epistemic_locks.joint_product_lock",
    )
    if joint_lock.get("applies_to_classification") != "physical_photonic_qubit_source":
        _fail(
            "epistemic_locks.joint_product_lock.applies_to_classification deve ser "
            "'physical_photonic_qubit_source'."
        )
    required_axes = joint_lock.get("required_axes")
    if not isinstance(required_axes, list) or set(required_axes) != set(
        EXPECTED_JOINT_PRODUCT_AXES
    ):
        _fail(
            "epistemic_locks.joint_product_lock.required_axes deve conter exatamente "
            f"{list(EXPECTED_JOINT_PRODUCT_AXES)}."
        )
    _require_bool(
        joint_lock.get("simultaneous_reporting_required"),
        True,
        "epistemic_locks.joint_product_lock.simultaneous_reporting_required",
    )
    _require_bool(
        joint_lock.get("single_axis_optimization_allowed"),
        False,
        "epistemic_locks.joint_product_lock.single_axis_optimization_allowed",
    )
    _require_bool(
        joint_lock.get("fail_closed_on_missing_axis"),
        True,
        "epistemic_locks.joint_product_lock.fail_closed_on_missing_axis",
    )
    applicable_fronts = joint_lock.get("applicable_front_ids")
    if (
        not isinstance(applicable_fronts, list)
        or set(applicable_fronts) != EXPECTED_JOINT_PRODUCT_APPLICABLE_FRONTS
    ):
        _fail(
            "epistemic_locks.joint_product_lock.applicable_front_ids deve conter exatamente "
            f"{sorted(EXPECTED_JOINT_PRODUCT_APPLICABLE_FRONTS)}."
        )

    jp_policy = _require_dict(
        root.get("physical_qubit_source_joint_product_policy"),
        "physical_qubit_source_joint_product_policy",
    )
    validate_joint_product_triad(
        jp_policy,
        "physical_qubit_source_joint_product_policy",
        is_policy=True,
    )
    policy_f20_ref = _require_dict(
        jp_policy.get("fiber_chip_coupling_reference"),
        "physical_qubit_source_joint_product_policy.fiber_chip_coupling_reference",
    )
    if policy_f20_ref.get("front_key") != "front_20_si3n4_trident_coupler":
        _fail(
            "physical_qubit_source_joint_product_policy.fiber_chip_coupling_reference.front_key "
            "deve ser 'front_20_si3n4_trident_coupler'."
        )
    _require_close(
        policy_f20_ref.get("window_1045_1085_nm_loss_db_per_facet"),
        EXPECTED_F20_COUPLING_LOSSES_DB["window_1045_1085_nm"],
        "physical_qubit_source_joint_product_policy.fiber_chip_coupling_reference.window_1045_1085_nm_loss_db_per_facet",
    )
    _require_close(
        policy_f20_ref.get("window_770_780_nm_loss_db_per_facet"),
        EXPECTED_F20_COUPLING_LOSSES_DB["window_770_780_nm"],
        "physical_qubit_source_joint_product_policy.fiber_chip_coupling_reference.window_770_780_nm_loss_db_per_facet",
    )
    _require_bool(
        policy_f20_ref.get("packaging_qualified"),
        False,
        "physical_qubit_source_joint_product_policy.fiber_chip_coupling_reference.packaging_qualified",
    )
    _require_bool(
        policy_f20_ref.get("cpo_qualified"),
        False,
        "physical_qubit_source_joint_product_policy.fiber_chip_coupling_reference.cpo_qualified",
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
    _validate_front_7_time_bin(
        _require_dict(
            fronts.get("front_7_telecom_time_bin_fusion"),
            "fronts.front_7_telecom_time_bin_fusion",
        )
    )
    _validate_front_8_lcos_slm(
        _require_dict(
            fronts.get("front_8_uv_lcos_slm"),
            "fronts.front_8_uv_lcos_slm",
        )
    )
    _validate_front_19_qd_gating(
        _require_dict(
            fronts.get("front_19_qd_optical_gating"),
            "fronts.front_19_qd_optical_gating",
        )
    )
    _validate_front_20_trident(
        _require_dict(
            fronts.get("front_20_si3n4_trident_coupler"),
            "fronts.front_20_si3n4_trident_coupler",
        )
    )
    _validate_front_25_metalens(
        _require_dict(
            fronts.get("front_25_electrowetting_si_metalens"),
            "fronts.front_25_electrowetting_si_metalens",
        )
    )
    _validate_front_28_pv_dichroic(
        _require_dict(
            fronts.get("front_28_pv_dichroic_optics"),
            "fronts.front_28_pv_dichroic_optics",
        )
    )
    _validate_front_33_sr88_bogoliubov(
        _require_dict(
            fronts.get("front_33_sr88_bogoliubov_thermometry"),
            "fronts.front_33_sr88_bogoliubov_thermometry",
        )
    )
    _validate_front_34_tflt_vis_nir_eoc(
        _require_dict(
            fronts.get("front_34_tflt_vis_nir_eoc"),
            "fronts.front_34_tflt_vis_nir_eoc",
        )
    )
    for front_key in ("front_7_telecom_time_bin_fusion", "front_19_qd_optical_gating"):
        _validate_front_joint_product_gate(
            _require_dict(fronts.get(front_key), f"fronts.{front_key}"),
            front_key,
        )


def _is_finite_positive_number(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
        and float(value) > 0.0
    )


def _is_finite_number(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
    )


def _validate_joint_product_gate_report_coherence(
    front: dict[str, Any],
    axes_reported: dict[str, Any],
    path: str,
) -> None:
    """Valida coerência cruzada fail-closed entre `joint_product_gate.axes_reported` e `joint_product_report`."""
    jp_report_raw = front.get("joint_product_report")
    if jp_report_raw is None:
        return
    jp_report = _require_dict(jp_report_raw, f"{path}.joint_product_report")

    rate_block = _require_dict(
        jp_report.get("rate_or_first_lens_brightness"),
        f"{path}.joint_product_report.rate_or_first_lens_brightness",
    )
    expected_rate_reported = any(
        _is_finite_positive_number(rate_block.get(key))
        for key in ("first_lens_brightness_pct_max", "rate", "rate_hz", "brightness_pct")
    )
    if axes_reported["rate"] is not expected_rate_reported:
        _fail(
            f"Incoerência entre {path}.joint_product_gate.axes_reported.rate "
            f"({axes_reported['rate']!r}) e {path}.joint_product_report.rate_or_first_lens_brightness "
            f"(esperado {expected_rate_reported!r})."
        )

    fid_block = _require_dict(
        jp_report.get("fidelity_or_indistinguishability"),
        f"{path}.joint_product_report.fidelity_or_indistinguishability",
    )
    expected_fidelity_reported = any(
        _is_finite_number(fid_block.get(key))
        for key in ("g2_zero_max", "hom_visibility_after", "hom_visibility_before", "fidelity")
    )
    if axes_reported["fidelity"] is not expected_fidelity_reported:
        _fail(
            f"Incoerência entre {path}.joint_product_gate.axes_reported.fidelity "
            f"({axes_reported['fidelity']!r}) e {path}.joint_product_report."
            f"fidelity_or_indistinguishability (esperado {expected_fidelity_reported!r})."
        )

    coup_block = _require_dict(
        jp_report.get("coupling_efficiency_or_loss_db"),
        f"{path}.joint_product_report.coupling_efficiency_or_loss_db",
    )
    is_integrated = coup_block.get("integrated_photonic_circuit") is True
    is_first_lens_only = coup_block.get("regime") == EXPECTED_F19_COUPLING_REGIME
    has_direct_coupling_metric = any(
        _is_finite_positive_number(coup_block.get(key))
        for key in ("coupling_efficiency", "loss_db_per_facet", "coupling_pct")
    )
    expected_coupling_reported = (
        is_integrated and not is_first_lens_only and has_direct_coupling_metric
    )
    if axes_reported["coupling"] is not expected_coupling_reported:
        _fail(
            f"Incoerência entre {path}.joint_product_gate.axes_reported.coupling "
            f"({axes_reported['coupling']!r}) e {path}.joint_product_report."
            f"coupling_efficiency_or_loss_db (esperado {expected_coupling_reported!r})."
        )


def _validate_front_joint_product_gate(front: dict[str, Any], front_key: str) -> None:
    path = f"fronts.{front_key}"
    if front.get("qubit_source_classification") != "physical_photonic_qubit_source":
        _fail(f"{path}.qubit_source_classification deve ser 'physical_photonic_qubit_source'.")
    gate = _require_dict(front.get("joint_product_gate"), f"{path}.joint_product_gate")
    req_axes = gate.get("required_axes")
    if not isinstance(req_axes, list) or set(req_axes) != set(EXPECTED_JOINT_PRODUCT_AXES):
        _fail(
            f"{path}.joint_product_gate.required_axes deve conter exatamente "
            f"{list(EXPECTED_JOINT_PRODUCT_AXES)}."
        )
    axes_reported = _require_dict(
        gate.get("axes_reported"), f"{path}.joint_product_gate.axes_reported"
    )
    if set(axes_reported.keys()) != set(EXPECTED_JOINT_PRODUCT_AXES):
        _fail(
            f"{path}.joint_product_gate.axes_reported deve declarar exatamente "
            f"{list(EXPECTED_JOINT_PRODUCT_AXES)}."
        )
    for axis in EXPECTED_JOINT_PRODUCT_AXES:
        if not isinstance(axes_reported.get(axis), bool):
            _fail(f"{path}.joint_product_gate.axes_reported.{axis} deve ser booleano.")
    _validate_joint_product_gate_report_coherence(front, axes_reported, path)
    all_reported = all(axes_reported[axis] is True for axis in EXPECTED_JOINT_PRODUCT_AXES)
    _require_bool(
        gate.get("single_axis_optimization_blocked"),
        True,
        f"{path}.joint_product_gate.single_axis_optimization_blocked",
    )
    if not all_reported:
        _require_bool(
            gate.get("joint_product_complete"),
            False,
            f"{path}.joint_product_gate.joint_product_complete",
        )
        _require_bool(
            gate.get("promotion_blocked"),
            True,
            f"{path}.joint_product_gate.promotion_blocked",
        )


def _require_finite_axis(
    value: Any,
    axis_name: str,
    *,
    min_exclusive: float | None = None,
    max_inclusive: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"Eixo de produto conjunto {axis_name!r} deve ser numérico; obtido {value!r}.")
    numeric = float(value)
    if not math.isfinite(numeric):
        _fail(f"Eixo de produto conjunto {axis_name!r} deve ser finito; obtido {value!r}.")
    if min_exclusive is not None and numeric <= min_exclusive:
        _fail(
            f"Eixo de produto conjunto {axis_name!r} deve ser > {min_exclusive}; obtido {value!r}."
        )
    if max_inclusive is not None and numeric > max_inclusive:
        _fail(
            f"Eixo de produto conjunto {axis_name!r} deve ser <= {max_inclusive}; obtido {value!r}."
        )
    return numeric


def validate_qubit_source_joint_product_payload(payload: dict[str, Any]) -> None:
    """Valida fail-closed o produto conjunto simultâneo (taxa, fidelidade, acoplamento) em fonte de qubit físico/fotônico."""
    data = _require_dict(payload, "payload")

    if (
        data.get("single_axis_optimization") is True
        or data.get("single_axis_optimization_claimed") is True
        or data.get("optimization_mode") == "single_axis"
    ):
        _fail(
            "Otimização unidimensional proibida: fonte de qubit físico/fotônico exige "
            "produto conjunto simultâneo (rate, fidelity, coupling)."
        )

    classification = data.get("qubit_source_classification")
    is_qubit_source = data.get("physical_photonic_qubit_source") is True or (
        isinstance(classification, str) and classification in QUBIT_SOURCE_CLASSIFICATIONS
    )
    if not is_qubit_source:
        return

    nested = data.get("joint_product")
    if nested is not None and not isinstance(nested, dict):
        _fail("payload.joint_product deve ser um objeto JSON quando presente.")

    resolved_axes: dict[str, Any] = {}
    missing_axes: list[str] = []
    for axis in EXPECTED_JOINT_PRODUCT_AXES:
        val = data.get(axis)
        if val is None and isinstance(nested, dict):
            val = nested.get(axis)
        if val is None:
            missing_axes.append(axis)
        else:
            resolved_axes[axis] = val

    if missing_axes:
        _fail(
            "Produto conjunto incompleto para fonte de qubit físico/fotônico: "
            f"eixo(s) ausente(s) {missing_axes}; informe simultaneamente rate, fidelity e coupling."
        )

    _require_finite_axis(resolved_axes["rate"], "rate", min_exclusive=0.0)
    _require_finite_axis(
        resolved_axes["fidelity"], "fidelity", min_exclusive=0.0, max_inclusive=1.0
    )
    _require_finite_axis(
        resolved_axes["coupling"], "coupling", min_exclusive=0.0, max_inclusive=1.0
    )


def test_canonical_nanophotonics_devices_contract_is_valid() -> None:
    """Garante que o contrato canônico publicado em disco passa na validação fail-closed."""
    contract = _load_contract()
    validate_nanophotonics_devices_contract(contract)


def test_contract_is_covered_by_contracts_guard_workflow() -> None:
    """Confirma que o contrato e esta suíte estão cobertos por contracts-guard.yml (seguro sob python3 -O)."""
    workflow_path = REPO_ROOT / ".github/workflows/contracts-guard.yml"
    workflow_text = workflow_path.read_text(encoding="utf-8")
    if "docs/contracts/**" not in workflow_text:
        _fail("contracts-guard.yml deve cobrir 'docs/contracts/**'.")
    if "test_*contract*.py" not in workflow_text:
        _fail("contracts-guard.yml deve cobrir 'test_*contract*.py'.")
    if not Path(__file__).name.startswith("test_"):
        _fail(f"Arquivo de teste deve iniciar com 'test_'; obtido {Path(__file__).name!r}.")
    if "contract" not in Path(__file__).name:
        _fail(f"Arquivo de teste deve conter 'contract' no nome; obtido {Path(__file__).name!r}.")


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

    # 1d. Frente 2 (NV): equiparar simulação FEM a hardware fabricado
    nv_sim_hw = copy.deepcopy(baseline)
    nv_sim_hw["fronts"]["front_2_diamond_nv"]["simulation_equals_hardware"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(nv_sim_hw)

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


def test_rejects_photonic_bench_and_postselected_conflation() -> None:
    """Teste consumidor obrigatório (Rodada 2): rejeita conflação de bancada e pós-seleção.

    Seguro sob `python -O` (o validador lança `ValueError("FAIL_CLOSED: ...")`
    sem depender de `assert`). Mutações adversariais que DEVEM falhar fechado:
    1. Frente 7 (Dalidet et al., arXiv:2612.39941v1): promover fusão time-bin
       pós-selecionada (50%) para `deterministic_scalable_generation=True` ou
       `FABRICATED_DEVICE_MEASURED`, ou injetar DOI inventado.
    2. Frente 8 (Suganthi et al., arXiv:2612.39902v1): equiparar bancada
       CMOS/Mach-Zehnder a fidelidade de porta quântica em íons
       (`ion_atom_gate_fidelity_measured=True`) ou promover escala `100x100`
       (`NUMERICAL_SIMULATION`) para medição experimental/fabricada.
    3. Frente 19 (Gaignard et al., arXiv:2612.41136v1): promover micro-PL
       criogênica em QD InAs/GaAs para `integrated_deterministic_source=True`
       ou `FABRICATED_DEVICE_MEASURED`.
    4. Frente 20 (Xu et al., LAM 2027): promover banda contínua FDTD/FAU
       (`NUMERICAL_FEM`) para medida experimentalmente, ou marcar empacotamento
       qualificado (`MT50apLf6HA`) / CPO (`3GLRNV1z9q4`) como validado.
    5. Frente 25 (Liu et al., OEA 2026): marcar lente zoom + metalente Si em
       940 nm (banda estreita 930-950 nm) como `white_light_achromatic=True` ou
       `voltage_cycling_aging_validated=True`.
    """
    baseline = _load_contract()
    validate_nanophotonics_devices_contract(baseline)

    # 1a. Frente 7: promover estado pós-selecionado para geração determinística escalável
    f7_deterministic = copy.deepcopy(baseline)
    f7_deterministic["fronts"]["front_7_telecom_time_bin_fusion"][
        "deterministic_scalable_generation"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f7_deterministic)

    # 1b. Frente 7: promover evidence_tier para FABRICATED_DEVICE_MEASURED
    f7_promoted = copy.deepcopy(baseline)
    f7_promoted["fronts"]["front_7_telecom_time_bin_fusion"]["evidence_tier"] = (
        "FABRICATED_DEVICE_MEASURED"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f7_promoted)

    # 1c. Frente 7: injetar DOI inventado não fornecido na auditoria
    f7_invented_doi = copy.deepcopy(baseline)
    f7_invented_doi["fronts"]["front_7_telecom_time_bin_fusion"]["citation"]["doi"] = (
        "10.0000/invented"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f7_invented_doi)

    # 2a. Frente 8: conflar bancada CMOS/Mach-Zehnder com fidelidade de porta em íons/átomos
    f8_ion_gate = copy.deepcopy(baseline)
    f8_ion_gate["fronts"]["front_8_uv_lcos_slm"]["cmos_mach_zehnder_bench"][
        "ion_atom_gate_fidelity_measured"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f8_ion_gate)

    # 2b. Frente 8: promover escala 100x100 (NUMERICAL_SIMULATION) para OPTICAL_BENCH_MEASURED
    f8_scale_promoted = copy.deepcopy(baseline)
    f8_scale_promoted["fronts"]["front_8_uv_lcos_slm"]["scale_100x100_numerical"][
        "evidence_tier"
    ] = "OPTICAL_BENCH_MEASURED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f8_scale_promoted)

    # 3a. Frente 19: promover micro-PL criogênica para fonte determinística integrada
    f19_integrated = copy.deepcopy(baseline)
    f19_integrated["fronts"]["front_19_qd_optical_gating"]["integrated_deterministic_source"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f19_integrated)

    # 3b. Frente 19: promover evidence_tier para FABRICATED_DEVICE_MEASURED
    f19_promoted = copy.deepcopy(baseline)
    f19_promoted["fronts"]["front_19_qd_optical_gating"]["evidence_tier"] = (
        "FABRICATED_DEVICE_MEASURED"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f19_promoted)

    # 4a. Frente 20: promover banda contínua FDTD/FAU (NUMERICAL_FEM) para FABRICATED_DEVICE_MEASURED
    f20_fdtd_promoted = copy.deepcopy(baseline)
    f20_fdtd_promoted["fronts"]["front_20_si3n4_trident_coupler"][
        "fdtd_fau_continuous_band_numerical"
    ]["evidence_tier"] = "FABRICATED_DEVICE_MEASURED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f20_fdtd_promoted)

    # 4b. Frente 20: alegar empacotamento qualificado (MT50apLf6HA) ou CPO (3GLRNV1z9q4)
    f20_packaging = copy.deepcopy(baseline)
    f20_packaging["fronts"]["front_20_si3n4_trident_coupler"][
        "lensed_fiber_narrow_window_measured"
    ]["packaging_qualified"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f20_packaging)

    f20_cpo = copy.deepcopy(baseline)
    f20_cpo["fronts"]["front_20_si3n4_trident_coupler"]["lensed_fiber_narrow_window_measured"][
        "cpo_qualified"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f20_cpo)

    # 4c. Frente 20: remover referência de escopo excluído (MT50apLf6HA / 3GLRNV1z9q4)
    f20_missing_scope = copy.deepcopy(baseline)
    f20_missing_scope["fronts"]["front_20_si3n4_trident_coupler"][
        "lensed_fiber_narrow_window_measured"
    ]["excluded_qualification_scopes"] = ["MT50apLf6HA"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f20_missing_scope)

    # 5a. Frente 25: alegar acromatismo em luz branca a partir da banda estreita 930-950 nm
    f25_white_light = copy.deepcopy(baseline)
    f25_white_light["fronts"]["front_25_electrowetting_si_metalens"]["white_light_achromatic"] = (
        True
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f25_white_light)

    # 5b. Frente 25: alegar envelhecimento por ciclagem 0-150 V validado
    f25_aging = copy.deepcopy(baseline)
    f25_aging["fronts"]["front_25_electrowetting_si_metalens"][
        "voltage_cycling_aging_validated"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f25_aging)

    # 1d. Frente 7: inflar probabilidade de pós-seleção ou desabilitar phase_optimized
    f7_postselection = copy.deepcopy(baseline)
    f7_postselection["fronts"]["front_7_telecom_time_bin_fusion"][
        "postselection_probability_pct"
    ] = 100.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f7_postselection)

    f7_phase = copy.deepcopy(baseline)
    f7_phase["fronts"]["front_7_telecom_time_bin_fusion"]["phase_optimized"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f7_phase)

    # 2c. Frente 8: marcar escala 100x100 numérica como fabricada
    f8_scale_fab = copy.deepcopy(baseline)
    f8_scale_fab["fronts"]["front_8_uv_lcos_slm"]["scale_100x100_numerical"][
        "device_fabricated"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f8_scale_fab)

    # 3c. Frente 19: alterar temperatura criogênica (3,7 K) para ambiente
    f19_temp = copy.deepcopy(baseline)
    f19_temp["fronts"]["front_19_qd_optical_gating"]["temperature_k"] = 300.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f19_temp)

    # 4d. Frente 20: alegar banda contínua FDTD/FAU medida experimentalmente
    f20_continuous_measured = copy.deepcopy(baseline)
    f20_continuous_measured["fronts"]["front_20_si3n4_trident_coupler"][
        "fdtd_fau_continuous_band_numerical"
    ]["continuous_band_experimentally_measured"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f20_continuous_measured)

    # 5c. Frente 25: alargar banda estreita além de 930-950 nm
    f25_band = copy.deepcopy(baseline)
    f25_band["fronts"]["front_25_electrowetting_si_metalens"]["narrow_band_nm"]["min"] = 400.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f25_band)


def test_fails_closed_when_contract_missing_or_authority_drifts(tmp_path: Path) -> None:
    """Remoção do contrato, elegibilidade de autoridade ou drift de travas/citação falha fechado."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: contrato ausente"):
        _load_contract(tmp_path)

    baseline = _load_contract()

    auth_promoted = copy.deepcopy(baseline)
    auth_promoted["authority_eligible"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(auth_promoted)

    tier_promoted = copy.deepcopy(baseline)
    tier_promoted["epistemic_locks"]["implicit_tier_promotion_allowed"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(tier_promoted)

    corrupted_citation = copy.deepcopy(baseline)
    corrupted_citation["fronts"]["front_20_si3n4_trident_coupler"]["citation"]["authors"] = ""
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(corrupted_citation)


def test_rejects_front_28_zemax_vs_bench_and_mt50_conflation() -> None:
    """Teste consumidor obrigatório (Frente 28): rejeita remoção da Frente 28 ou conflação ZEMAX vs. bancada.

    Seguro sob `python -O` (o validador lança `ValueError("FAIL_CLOSED: ...")`
    sem depender de `assert`). Mutações adversariais que DEVEM falhar fechado:
    1. Remover a entrada `front_28_pv_dichroic_optics` ou sua trava epistêmica
       (`zemax_raytracing_to_bench_or_qualified_pv_conflation_forbidden` /
       `forbidden_claims`).
    2. Promover `zemax_ideal_raytracing_numerical` (`OPRtotal > 90%`) para
       `OPTICAL_BENCH_MEASURED` ou `device_fabricated=True`.
    3. Copiar `OPRtotal` numérico ZEMAX (`> 90%`) para a bancada N-BK7/Corning
       79800F (`~62%`), ou adulterar substratos, ângulo TIR (`41.81°`) ou
       desvio dicroico (`+100 nm`).
    4. Marcar curva I-V completa/MPP/PCE, ciclagem térmica/UV ou elegibilidade
       `H4+` como validadas, remover a fronteira `MT50apLf6HA` ou corromper o
       DOI `10.3390/en19246230`.
    """
    baseline = _load_contract()
    validate_nanophotonics_devices_contract(baseline)

    # 1a. Remover a entrada da Frente 28
    missing_f28 = copy.deepcopy(baseline)
    del missing_f28["fronts"]["front_28_pv_dichroic_optics"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_f28)

    # 1b. Desativar ou remover a trava epistêmica ZEMAX != bancada
    disabled_lock = copy.deepcopy(baseline)
    disabled_lock["epistemic_locks"][
        "zemax_raytracing_to_bench_or_qualified_pv_conflation_forbidden"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(disabled_lock)

    # 1c. Remover claim proibido da Frente 28
    missing_claim = copy.deepcopy(baseline)
    missing_claim["epistemic_locks"]["forbidden_claims"] = [
        claim
        for claim in missing_claim["epistemic_locks"]["forbidden_claims"]
        if claim != EXPECTED_FORBIDDEN_CLAIM_F28
    ]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_claim)

    # 2a. Promover ray-tracing ZEMAX para OPTICAL_BENCH_MEASURED
    zemax_promoted = copy.deepcopy(baseline)
    zemax_promoted["fronts"]["front_28_pv_dichroic_optics"]["zemax_ideal_raytracing_numerical"][
        "evidence_tier"
    ] = "OPTICAL_BENCH_MEASURED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(zemax_promoted)

    # 2b. Marcar ray-tracing ZEMAX como dispositivo fabricado
    zemax_fabricated = copy.deepcopy(baseline)
    zemax_fabricated["fronts"]["front_28_pv_dichroic_optics"]["zemax_ideal_raytracing_numerical"][
        "device_fabricated"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(zemax_fabricated)

    # 3a. Copiar OPRtotal ZEMAX (> 90%) para a bancada N-BK7/Corning 79800F (~62%)
    conflated_opr = copy.deepcopy(baseline)
    conflated_opr["fronts"]["front_28_pv_dichroic_optics"]["optical_bench_nbk7_corning_79800f"][
        "opr_total_pct_approx"
    ] = 90.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(conflated_opr)

    # 3b. Omitir substrato Corning 79800F da bancada
    missing_substrate = copy.deepcopy(baseline)
    missing_substrate["fronts"]["front_28_pv_dichroic_optics"]["optical_bench_nbk7_corning_79800f"][
        "substrates"
    ] = ["N-BK7"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_substrate)

    # 3c. Adulterar ângulo crítico TIR (41.81°) ou desvio dicroico (+100 nm)
    corrupted_tir = copy.deepcopy(baseline)
    corrupted_tir["fronts"]["front_28_pv_dichroic_optics"]["optical_bench_nbk7_corning_79800f"][
        "tir_critical_angle_deg"
    ] = 45.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(corrupted_tir)

    corrupted_shift = copy.deepcopy(baseline)
    corrupted_shift["fronts"]["front_28_pv_dichroic_optics"]["optical_bench_nbk7_corning_79800f"][
        "dichroic_shift_nm"
    ] = 0.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(corrupted_shift)

    # 4a. Alegar curva I-V/MPP/PCE, ciclagem térmica/UV ou elegibilidade H4+
    for flag in (
        "full_iv_curve_mpp_pce_verified",
        "thermal_uv_cycling_validated",
        "h4_plus_eligible",
    ):
        promoted_bench = copy.deepcopy(baseline)
        promoted_bench["fronts"]["front_28_pv_dichroic_optics"][
            "optical_bench_nbk7_corning_79800f"
        ][flag] = True
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(promoted_bench)

    # 4b. Remover fronteira MT50apLf6HA
    missing_boundary = copy.deepcopy(baseline)
    missing_boundary["fronts"]["front_28_pv_dichroic_optics"]["boundary_ref"] = ""
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_boundary)

    missing_scope = copy.deepcopy(baseline)
    missing_scope["fronts"]["front_28_pv_dichroic_optics"]["optical_bench_nbk7_corning_79800f"][
        "excluded_qualification_scopes"
    ] = []
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_scope)

    # 4c. Corromper DOI 10.3390/en19246230
    corrupted_doi_f28 = copy.deepcopy(baseline)
    corrupted_doi_f28["fronts"]["front_28_pv_dichroic_optics"]["citation"]["doi"] = (
        "10.0000/invalid"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(corrupted_doi_f28)


def test_rejects_front_28_prism_dichroic_ray_tracing_and_h03_boundary_drift() -> None:
    """Teste consumidor obrigatório (Frente 28 — Pietralunga et al., Energies 2026):
    falha fechado se o payload omitir a trava `ray_tracing_ideal_not_equal_bench_prism_dichroic`,
    o limite de TIR espúria (`theta_L ~= 41,81°`, `OPRtotal ~ 62%` vs. ZEMAX `> 90%`,
    deslocamento `+100 nm` em `lambda_cut` de `805 -> 900 nm`) ou a fronteira
    `boundary_loop_id: "MT50apLf6HA"` (H03), ou se promover ray-tracing ideal como bancada.
    """
    baseline = _load_contract()
    validate_nanophotonics_devices_contract(baseline)

    # 1a. Omitir trava global ray_tracing_ideal_not_equal_bench_prism_dichroic
    missing_global_lock = copy.deepcopy(baseline)
    del missing_global_lock["epistemic_locks"]["ray_tracing_ideal_not_equal_bench_prism_dichroic"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_global_lock)

    # 1b. Omitir ou enfraquecer trava na Frente 28
    missing_front_lock = copy.deepcopy(baseline)
    del missing_front_lock["fronts"]["front_28_pv_dichroic_optics"][
        "ray_tracing_ideal_not_equal_bench_prism_dichroic"
    ]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_front_lock)

    # 1c. Remover claim proibido de prisma dicroico
    missing_prism_claim = copy.deepcopy(baseline)
    missing_prism_claim["epistemic_locks"]["forbidden_claims"] = [
        claim
        for claim in missing_prism_claim["epistemic_locks"]["forbidden_claims"]
        if claim != EXPECTED_FORBIDDEN_CLAIM_F28_PRISM
    ]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_prism_claim)

    # 2a. Omitir ou corromper limite de TIR espúria (theta_L, OPRtotal, ZEMAX, lambda_cut)
    for field in (
        "theta_l_deg",
        "opr_total_bench_pct",
        "zemax_ideal_opr_min_pct",
        "lambda_cut_nominal_nm",
        "lambda_cut_shifted_nm",
        "lambda_cut_shift_nm",
    ):
        missing_tir_field = copy.deepcopy(baseline)
        del missing_tir_field["fronts"]["front_28_pv_dichroic_optics"][
            "optical_bench_nbk7_corning_79800f"
        ]["spurious_tir_limit"][field]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(missing_tir_field)

    # 2b. OPR de bancada igualado ao ray-tracing ideal ZEMAX (> 90%) falha fechado
    inflated_opr = copy.deepcopy(baseline)
    inflated_opr["fronts"]["front_28_pv_dichroic_optics"]["optical_bench_nbk7_corning_79800f"][
        "spurious_tir_limit"
    ]["opr_total_bench_pct"] = 92.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(inflated_opr)

    # 3a. Omitir ou alterar fronteira boundary_loop_id: "MT50apLf6HA" (H03)
    missing_loop_id = copy.deepcopy(baseline)
    del missing_loop_id["fronts"]["front_28_pv_dichroic_optics"][
        "hardware_calibration_profile_refs"
    ]["boundary_loop_id"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_loop_id)

    wrong_domain = copy.deepcopy(baseline)
    wrong_domain["fronts"]["front_28_pv_dichroic_optics"]["hardware_calibration_profile_refs"][
        "domain_id"
    ] = "H04"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(wrong_domain)

    # 3b. Duplicar engenharia de módulo FV H03 dentro da Frente 28 falha fechado
    duplicated_pv = copy.deepcopy(baseline)
    duplicated_pv["fronts"]["front_28_pv_dichroic_optics"]["hardware_calibration_profile_refs"][
        "pv_module_engineering_duplicated"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(duplicated_pv)

    injected_iv_curve = copy.deepcopy(baseline)
    injected_iv_curve["fronts"]["front_28_pv_dichroic_optics"]["iv_curve"] = {"voc_v": 0.65}
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(injected_iv_curve)

    # 4a. Promover ray-tracing ideal ZEMAX para medição de bancada falha fechado
    zemax_promoted_flag = copy.deepcopy(baseline)
    zemax_promoted_flag["fronts"]["front_28_pv_dichroic_optics"][
        "zemax_ideal_raytracing_numerical"
    ]["promoted_as_bench_measurement"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(zemax_promoted_flag)

    bench_ray_tracing_flag = copy.deepcopy(baseline)
    bench_ray_tracing_flag["fronts"]["front_28_pv_dichroic_optics"][
        "optical_bench_nbk7_corning_79800f"
    ]["ray_tracing_ideal_promoted_as_bench"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(bench_ray_tracing_flag)

    # 4b. Alegar qualificação de módulo FV H03 fora de MT50apLf6HA falha fechado
    h03_qualified = copy.deepcopy(baseline)
    h03_qualified["fronts"]["front_28_pv_dichroic_optics"]["optical_bench_nbk7_corning_79800f"][
        "h03_pv_module_qualified"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(h03_qualified)


def test_rejects_front_33_weak_bogoliubov_to_multi_qubit_gate_or_long_chain_promotion() -> None:
    """Teste consumidor obrigatório (Frente 33 — Kinase, Nakamura & Noguchi, arXiv:2612.41758v1):
    rejeita fail-closed promoção de termometria de Bogoliubov em bancada com 1 íon 88Sr+ (674 nm,
    regime fraco r_TM << 1, <ab> = 0) para porta lógica multi-qubit tolerante a falhas
    (`iY9itmBSEs0`), termometria escalável em cadeias longas ou dispositivo fabricado.
    """
    baseline = _load_contract()
    validate_nanophotonics_devices_contract(baseline)

    # 1a. Remover a entrada da Frente 33
    missing_f33 = copy.deepcopy(baseline)
    del missing_f33["fronts"]["front_33_sr88_bogoliubov_thermometry"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_f33)

    # 1b. Desativar trava global ou remover claims proibidos da Frente 33
    disabled_lock = copy.deepcopy(baseline)
    disabled_lock["epistemic_locks"][
        "single_ion_weak_bogoliubov_to_fault_tolerant_gate_or_long_chain_conflation_forbidden"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(disabled_lock)

    for forbidden_claim in (
        EXPECTED_FORBIDDEN_CLAIM_F33_GATE,
        EXPECTED_FORBIDDEN_CLAIM_F33_LONG_CHAIN,
    ):
        missing_claim = copy.deepcopy(baseline)
        missing_claim["epistemic_locks"]["forbidden_claims"] = [
            claim
            for claim in missing_claim["epistemic_locks"]["forbidden_claims"]
            if claim != forbidden_claim
        ]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(missing_claim)

    # 2. Promover Frente 33 para porta lógica multi-qubit (iY9itmBSEs0), termometria escalável,
    #    dispositivo fabricado, autoridade ou remover optical_bench_only
    for field, tampered_value in (
        ("fault_tolerant_multi_qubit_gate", True),
        ("scalable_long_chain_thermometry", True),
        ("device_fabricated", True),
        ("authority_eligible", True),
        ("optical_bench_only", False),
        ("evidence_tier", "FABRICATED_DEVICE_MEASURED"),
        ("ion_count", 16),
    ):
        mutated = copy.deepcopy(baseline)
        mutated["fronts"]["front_33_sr88_bogoliubov_thermometry"][field] = tampered_value
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(mutated)

    # 3. Remover fronteira excluída iY9itmBSEs0
    missing_scope = copy.deepcopy(baseline)
    missing_scope["fronts"]["front_33_sr88_bogoliubov_thermometry"][
        "excluded_qualification_scopes"
    ] = []
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_scope)

    # 4. Enfraquecer trava de regime fraco (r_TM << 1, <ab> = 0)
    for weak_field in ("r_tm_much_less_than_one", "expectation_ab_equals_zero"):
        weak_tampered = copy.deepcopy(baseline)
        weak_tampered["fronts"]["front_33_sr88_bogoliubov_thermometry"]["weak_regime_lock"][
            weak_field
        ] = False
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(weak_tampered)

    # 5. Injetar DOI inventado não fornecido na auditoria
    invented_doi = copy.deepcopy(baseline)
    invented_doi["fronts"]["front_33_sr88_bogoliubov_thermometry"]["citation"]["doi"] = (
        "10.0000/invented"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(invented_doi)


def test_rejects_front_34_tflt_research_chip_to_cpo_or_production_promotion() -> None:
    """Teste consumidor obrigatório (Frente 34 — Liu et al., arXiv:2612.41624v1):
    rejeita fail-closed promoção do chip de pesquisa X-cut TFLT visível próximo/NIR
    para qualificação CPO (`3GLRNV1z9q4`), qualificação de produção EOC (`MT50apLf6HA`)
    ou elegibilidade de autoridade.
    """
    baseline = _load_contract()
    validate_nanophotonics_devices_contract(baseline)

    # 1a. Remover a entrada da Frente 34
    missing_f34 = copy.deepcopy(baseline)
    del missing_f34["fronts"]["front_34_tflt_vis_nir_eoc"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(missing_f34)

    # 1b. Desativar trava global ou remover claims proibidos da Frente 34
    disabled_lock = copy.deepcopy(baseline)
    disabled_lock["epistemic_locks"][
        "tflt_vis_nir_eoc_research_chip_to_cpo_or_production_conflation_forbidden"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(disabled_lock)

    for forbidden_claim in (
        EXPECTED_FORBIDDEN_CLAIM_F34_CPO,
        EXPECTED_FORBIDDEN_CLAIM_F34_PRODUCTION,
    ):
        missing_claim = copy.deepcopy(baseline)
        missing_claim["epistemic_locks"]["forbidden_claims"] = [
            claim
            for claim in missing_claim["epistemic_locks"]["forbidden_claims"]
            if claim != forbidden_claim
        ]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(missing_claim)

    # 2. Promover Frente 34 para CPO, produção EOC, autoridade ou adulterar regime/plataforma
    for field, tampered_value in (
        ("cpo_qualified", True),
        ("production_eoc_qualified", True),
        ("authority_eligible", True),
        ("device_fabricated", False),
        ("evidence_tier", "OPTICAL_BENCH_MEASURED"),
        ("low_birefringence", False),
    ):
        mutated = copy.deepcopy(baseline)
        mutated["fronts"]["front_34_tflt_vis_nir_eoc"][field] = tampered_value
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(mutated)

    # 3. Remover fronteira excluída 3GLRNV1z9q4 ou MT50apLf6HA
    for partial_scopes in (["3GLRNV1z9q4"], ["MT50apLf6HA"], []):
        missing_scope = copy.deepcopy(baseline)
        missing_scope["fronts"]["front_34_tflt_vis_nir_eoc"]["excluded_qualification_scopes"] = (
            partial_scopes
        )
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(missing_scope)

    # 4. Injetar DOI inventado não fornecido na auditoria
    invented_doi = copy.deepcopy(baseline)
    invented_doi["fronts"]["front_34_tflt_vis_nir_eoc"]["citation"]["doi"] = "10.0000/invented"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(invented_doi)


def test_rejects_missing_joint_product_axis_or_single_axis_optimization() -> None:
    """Teste consumidor obrigatório (Rodada 6 — Produto Conjunto Taxa x Fidelidade x Acoplamento):
    rejeita fail-closed sob `python3 -O` / `PYTHONOPTIMIZE=1` (sem depender de `assert`):
    - travas `epistemic_locks.joint_product_lock`, `joint_product_gate` (Frentes 7 e 19) e
      payloads de fonte de qubit físico/fotônico com eixo omitido, otimização unidimensional ou
      valores fora de domínio;
    - omissão de qualquer um dos 3 eixos em `physical_qubit_source_joint_product_policy` ou no
      `joint_product_report` da Frente 19, `single_axis_optimization_prohibited = False`,
      promoção de micro-PL criogênica/FDTD a fonte determinística escalável integrada e
      adulteração de métricas da Frente 19 ou referência de acoplamento da Frente 20.
    """
    baseline = _load_contract()
    validate_nanophotonics_devices_contract(baseline)

    # 1. Mutações no contrato: desativar travas ou omitir claim/eixo do produto conjunto
    for lock_key in (
        "qubit_source_joint_product_required",
        "single_axis_qubit_source_optimization_forbidden",
    ):
        disabled_lock = copy.deepcopy(baseline)
        disabled_lock["epistemic_locks"][lock_key] = False
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(disabled_lock)

    for required_claim in (
        EXPECTED_FORBIDDEN_CLAIM_JOINT_PRODUCT,
        EXPECTED_FORBIDDEN_CLAIM_JOINT_PRODUCT_SCALABLE,
        EXPECTED_FORBIDDEN_CLAIM_CRYO_FDTD_SOURCE,
    ):
        missing_claim = copy.deepcopy(baseline)
        missing_claim["epistemic_locks"]["forbidden_claims"] = [
            claim
            for claim in missing_claim["epistemic_locks"]["forbidden_claims"]
            if claim != required_claim
        ]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(missing_claim)

    for omitted_axis in EXPECTED_JOINT_PRODUCT_AXES:
        missing_axis = copy.deepcopy(baseline)
        missing_axis["epistemic_locks"]["joint_product_lock"]["required_axes"] = [
            axis for axis in EXPECTED_JOINT_PRODUCT_AXES if axis != omitted_axis
        ]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(missing_axis)

    single_axis_allowed = copy.deepcopy(baseline)
    single_axis_allowed["epistemic_locks"]["joint_product_lock"][
        "single_axis_optimization_allowed"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(single_axis_allowed)

    # 2. Mutações nas frentes de fonte de qubit fotônico (Frentes 7 e 19)
    for front_key in ("front_7_telecom_time_bin_fusion", "front_19_qd_optical_gating"):
        promoted_incomplete = copy.deepcopy(baseline)
        promoted_incomplete["fronts"][front_key]["joint_product_gate"]["joint_product_complete"] = (
            True
        )
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(promoted_incomplete)

        unblocked_promo = copy.deepcopy(baseline)
        unblocked_promo["fronts"][front_key]["joint_product_gate"]["promotion_blocked"] = False
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(unblocked_promo)

        unblocked_single = copy.deepcopy(baseline)
        unblocked_single["fronts"][front_key]["joint_product_gate"][
            "single_axis_optimization_blocked"
        ] = False
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(unblocked_single)

    # 2b. Coerência cruzada entre joint_product_gate.axes_reported e joint_product_report (Frente 19)
    f19_gate = baseline["fronts"]["front_19_qd_optical_gating"]["joint_product_gate"]
    _require_bool(
        f19_gate["axes_reported"].get("rate"),
        True,
        "fronts.front_19_qd_optical_gating.joint_product_gate.axes_reported.rate",
    )
    _require_bool(
        f19_gate["axes_reported"].get("fidelity"),
        True,
        "fronts.front_19_qd_optical_gating.joint_product_gate.axes_reported.fidelity",
    )
    _require_bool(
        f19_gate["axes_reported"].get("coupling"),
        False,
        "fronts.front_19_qd_optical_gating.joint_product_gate.axes_reported.coupling",
    )
    _require_bool(
        f19_gate.get("joint_product_complete"),
        False,
        "fronts.front_19_qd_optical_gating.joint_product_gate.joint_product_complete",
    )
    for axis_name, contradictory_value in (
        ("rate", False),
        ("fidelity", False),
        ("coupling", True),
    ):
        incoherent_f19 = copy.deepcopy(baseline)
        incoherent_f19["fronts"]["front_19_qd_optical_gating"]["joint_product_gate"][
            "axes_reported"
        ][axis_name] = contradictory_value
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(incoherent_f19)

    # 3. Validação de payload de fonte de qubit físico/fotônico:
    #    controle positivo com taxa, fidelidade e acoplamento simultâneos
    valid_payload = {
        "qubit_source_classification": "physical_photonic_qubit_source",
        "rate": 1.2e6,
        "fidelity": 0.94,
        "coupling": 0.72,
        "single_axis_optimization": False,
    }
    validate_qubit_source_joint_product_payload(valid_payload)

    # 4. Omissão de cada eixo individual falha fechado
    for omitted_axis in EXPECTED_JOINT_PRODUCT_AXES:
        incomplete_payload = copy.deepcopy(valid_payload)
        del incomplete_payload[omitted_axis]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_qubit_source_joint_product_payload(incomplete_payload)

    # 5. Otimização unidimensional (apenas 1 eixo informado) falha fechado
    for single_axis, sample_val in (("rate", 5.0e6), ("fidelity", 0.99), ("coupling", 0.85)):
        single_axis_payload = {
            "qubit_source_classification": "physical_photonic_qubit_source",
            single_axis: sample_val,
        }
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_qubit_source_joint_product_payload(single_axis_payload)

    # 6. Flag explícita de otimização unidimensional falha fechado mesmo com 3 eixos preenchidos
    flagged_single_axis = copy.deepcopy(valid_payload)
    flagged_single_axis["single_axis_optimization"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_qubit_source_joint_product_payload(flagged_single_axis)

    # 7. Valores fora de domínio ou não-finitos falham fechado
    for bad_field, bad_value in (
        ("rate", 0.0),
        ("rate", -10.0),
        ("rate", float("nan")),
        ("fidelity", 0.0),
        ("fidelity", 1.05),
        ("coupling", 0.0),
        ("coupling", 1.2),
        ("coupling", True),
    ):
        invalid_domain = copy.deepcopy(valid_payload)
        invalid_domain[bad_field] = bad_value
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_qubit_source_joint_product_payload(invalid_domain)

    # 8. Omissão de cada um dos 3 eixos na política global e no relatório da Frente 19
    for omitted_axis in REQUIRED_JOINT_PRODUCT_AXES:
        policy_missing_axis = copy.deepcopy(baseline)
        policy_missing_axis["physical_qubit_source_joint_product_policy"]["required_axes"] = [
            ax for ax in REQUIRED_JOINT_PRODUCT_AXES if ax != omitted_axis
        ]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(policy_missing_axis)

        f19_missing_axis = copy.deepcopy(baseline)
        del f19_missing_axis["fronts"]["front_19_qd_optical_gating"]["joint_product_report"][
            omitted_axis
        ]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_nanophotonics_devices_contract(f19_missing_axis)

    # 9. single_axis_optimization_prohibited = False (política global, Frente 19 e Frente 20)
    policy_single_axis = copy.deepcopy(baseline)
    policy_single_axis["physical_qubit_source_joint_product_policy"][
        "single_axis_optimization_prohibited"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(policy_single_axis)

    f19_single_axis = copy.deepcopy(baseline)
    f19_single_axis["fronts"]["front_19_qd_optical_gating"]["joint_product_report"][
        "single_axis_optimization_prohibited"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f19_single_axis)

    f20_single_axis = copy.deepcopy(baseline)
    f20_single_axis["fronts"]["front_20_si3n4_trident_coupler"][
        "lensed_fiber_narrow_window_measured"
    ]["joint_product_coupling_axis"]["single_axis_optimization_prohibited"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f20_single_axis)

    # 10. Promoção de micro-PL criogênica ou FDTD a fonte determinística escalável integrada
    policy_promo = copy.deepcopy(baseline)
    policy_promo["physical_qubit_source_joint_product_policy"][
        "fdtd_or_cryogenic_micro_pl_is_not_scalable_integrated_source"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(policy_promo)

    f19_promo_lock = copy.deepcopy(baseline)
    f19_promo_lock["fronts"]["front_19_qd_optical_gating"]["joint_product_report"][
        "fdtd_or_cryogenic_micro_pl_is_not_scalable_integrated_source"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f19_promo_lock)

    f19_scalable = copy.deepcopy(baseline)
    f19_scalable["fronts"]["front_19_qd_optical_gating"]["joint_product_report"][
        "scalable_integrated_source_claimed"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f19_scalable)

    f19_integrated_pic = copy.deepcopy(baseline)
    f19_integrated_pic["fronts"]["front_19_qd_optical_gating"]["joint_product_report"][
        "coupling_efficiency_or_loss_db"
    ]["integrated_photonic_circuit"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f19_integrated_pic)

    # 11. Adulteração de métricas da Frente 19 ou referência de acoplamento da Frente 20
    f19_bad_brightness = copy.deepcopy(baseline)
    f19_bad_brightness["fronts"]["front_19_qd_optical_gating"]["metrics"][
        "first_lens_brightness_pct_max"
    ] = 85.0
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f19_bad_brightness)

    f19_bad_pcharge = copy.deepcopy(baseline)
    f19_bad_pcharge["fronts"]["front_19_qd_optical_gating"]["metrics"]["p_charge_pct_range"] = [
        64.0,
        99.0,
    ]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f19_bad_pcharge)

    f20_bad_loss = copy.deepcopy(baseline)
    f20_bad_loss["physical_qubit_source_joint_product_policy"]["fiber_chip_coupling_reference"][
        "window_1045_1085_nm_loss_db_per_facet"
    ] = 0.1
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_nanophotonics_devices_contract(f20_bad_loss)
