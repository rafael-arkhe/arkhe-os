"""Validador determinístico e suíte consumidora fail-closed para ARKHE-EMW-SPINTRONICS-MAGNONICS-v0.1.

Valida diretamente do disco o contrato normativo fechado
`docs/contracts/ARKHE-EMW-SPINTRONICS-MAGNONICS-v0.1.json` utilizando apenas
a biblioteca padrão do Python + `pytest` (com verificação adicional via
`jsonschema.Draft202012Validator` quando disponível, compatível com
`.github/workflows/contracts-guard.yml`).

Cobre as Frentes 3 e 4:
- Frente 3 (Bastardis & Kachkachi, arXiv:2612.45213v1, 2026): precessão e
  nutação em nanomagnetos isolados (prolato, oblato, cilindro) e dímeros
  dipolares FeV (Phi ~ 1.33 em varsigma = d/L ~ 30, f_+ = 2.46 GHz,
  f_n1 = 4.97 GHz, f_n2 = 0.18 GHz), com declaração explícita de amortecimento
  (alpha = 0 bloqueia extrapolação experimental), calibração empírica de
  epsilon/delta contra MSP e rejeição da aproximação de dipolo pontual
  (Phi -> 1) em conjuntos densos.
- Frente 4 (Memarzadeh et al., arXiv:2612.45516v1, 2026): ondas de spin em
  nanofitas magnéticas sintéticas CoFeB (w = 200 nm, h = 5/20 nm, H_0 = 0,
  k_z = 0, platô SAF ~ 19-20 mT, Delta f = 17.28 GHz SAF vs 14.13 GHz SFM,
  não-reciprocidade G_s com modos A2/A4 e O2/O4 em d < 100 nm), bloqueando
  promoção de FEM 2D (k_z = 0) / MuMax+ 3D para FMR experimental em banda larga
  e exigindo marcação de modos propagantes (k_z != 0) como OPEN_UNRESOLVED.
"""

from __future__ import annotations

import copy
import json
import math
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EMW-SPINTRONICS-MAGNONICS-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/emw/v1/ARKHE-EMW-SPINTRONICS-MAGNONICS-v0.1.json"
)
EXPECTED_CONTRACT_ID = "ARKHE-EMW-SPINTRONICS-MAGNONICS-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.emw.spintronics.magnonics.v0.1"

FRONT3_ARXIV_ID = "arXiv:2612.45213v1"
FRONT4_ARXIV_ID = "arXiv:2612.45516v1"

EXPECTED_EVIDENCE_ORIGINS: frozenset[str] = frozenset(
    {
        "MSP_ANALYTICAL",
        "EOSP_ANALYTICAL",
        "LLG_INERTIAL_SIMULATION",
        "FEM_2D_KZ0",
        "MUMAX_PLUS_3D",
        "FMR_EXPERIMENTAL",
        "BLS_EXPERIMENTAL",
    }
)
THEORETICAL_ORIGINS: frozenset[str] = frozenset({"MSP_ANALYTICAL", "EOSP_ANALYTICAL"})
SIMULATION_ORIGINS: frozenset[str] = frozenset(
    {"LLG_INERTIAL_SIMULATION", "FEM_2D_KZ0", "MUMAX_PLUS_3D"}
)
DENSE_ASSEMBLY_REGIMES: frozenset[str] = frozenset({"DENSE_DIMER", "DENSE_ARRAY"})
REQUIRED_INVARIANT_IDS: tuple[str, ...] = (
    "EMW-SPIN-I01",
    "EMW-SPIN-I02",
    "EMW-SPIN-I03",
    "EMW-SPIN-I04",
    "EMW-SPIN-I05",
)
PLACEHOLDER_STRINGS: frozenset[str] = frozenset(
    {"", "none", "null", "n/a", "na", "tbd", "todo", "unknown", "placeholder", "-"}
)


def _load_contract() -> dict[str, Any]:
    path = REPO_ROOT / CONTRACT_REL_PATH
    if not path.is_file():
        raise FileNotFoundError(
            f"FAIL_CLOSED: contrato canônico ausente em {CONTRACT_REL_PATH.as_posix()}."
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("FAIL_CLOSED: contrato JSON raiz deve ser um objeto.")
    return data


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_valid_non_placeholder_id(value: Any, *, min_length: int = 4) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if len(stripped) < min_length:
        return False
    return stripped.lower() not in PLACEHOLDER_STRINGS


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente se todo objeto estrutural declara additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _validate_object_keys(
    obj: Any,
    *,
    required_keys: set[str],
    allowed_keys: set[str],
    path: str,
    errors: list[str],
) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"{path}: esperado objeto JSON, recebido {type(obj).__name__}")
        return False
    missing = sorted(required_keys - set(obj.keys()))
    extra = sorted(set(obj.keys()) - allowed_keys)
    for key in missing:
        errors.append(f"{path}: campo obrigatório ausente: {key}")
    for key in extra:
        errors.append(f"{path}: campo desconhecido proibido (additionalProperties=false): {key}")
    return not missing


def _validate_front3_block(
    front3: Any,
    *,
    schema: dict[str, Any],
    evidence_origin: Any,
    experimental_origins: set[str],
    authority_eligible: Any,
    zero_damping_eps: float,
    phi_point_dipole_eps: float,
    errors: list[str],
) -> None:
    """Valida invariantes EMW-SPIN-I03 e EMW-SPIN-I04 da Frente 3 (nanomagnetos e dímeros FeV)."""
    f3_def = schema["$defs"]["NanomagnetNutationFront3"]
    if not _validate_object_keys(
        front3,
        required_keys=set(f3_def["required"]),
        allowed_keys=set(f3_def["properties"].keys()),
        path="$.nanomagnet_nutation_front3",
        errors=errors,
    ):
        return

    geom = front3.get("geometry_class")
    allowed_geoms = set(f3_def["properties"]["geometry_class"]["enum"])
    if geom not in allowed_geoms:
        errors.append(f"$.nanomagnet_nutation_front3.geometry_class inválido: {geom!r}")

    regime = front3.get("assembly_regime")
    allowed_regimes = set(f3_def["properties"]["assembly_regime"]["enum"])
    if regime not in allowed_regimes:
        errors.append(f"$.nanomagnet_nutation_front3.assembly_regime inválido: {regime!r}")

    if geom == "FEV_DIPOLAR_DIMER" and regime == "ISOLATED_NANOMAGNET":
        errors.append(
            "EMW-SPIN-I04: geometria FEV_DIPOLAR_DIMER é incompatível com assembly_regime='ISOLATED_NANOMAGNET'"
        )

    mat = front3.get("material_system")
    if not isinstance(mat, str) or len(mat.strip()) < 2:
        errors.append("$.nanomagnet_nutation_front3.material_system deve ser string não-vazia")

    # EMW-SPIN-I03: amortecimento de Gilbert explícito (alpha = 0 bloqueia extrapolação experimental)
    alpha = front3.get("damping_alpha")
    if not _is_finite_number(alpha) or alpha < 0.0:
        errors.append(
            f"EMW-SPIN-I03: damping_alpha deve ser número finito >= 0, recebido {alpha!r}"
        )

    extrap_claimed = front3.get("experimental_extrapolation_claimed")
    if not isinstance(extrap_claimed, bool):
        errors.append("EMW-SPIN-I03: experimental_extrapolation_claimed deve ser bool")

    is_zero_damping = _is_finite_number(alpha) and abs(float(alpha)) <= zero_damping_eps
    if is_zero_damping:
        if extrap_claimed is True:
            errors.append(
                "EMW-SPIN-I03: regime sem amortecimento (damping_alpha == 0) bloqueia "
                "experimental_extrapolation_claimed=True"
            )
        if authority_eligible is True:
            errors.append(
                "EMW-SPIN-I03: regime sem amortecimento (damping_alpha == 0) bloqueia "
                "authority_eligible=True"
            )
        if evidence_origin in experimental_origins:
            errors.append(
                f"EMW-SPIN-I03: origem experimental {evidence_origin!r} incompatível com "
                "damping_alpha == 0"
            )

    # EMW-SPIN-I04: rejeição da aproximação de dipolo pontual (Phi -> 1) em conjuntos densos
    point_dipole = front3.get("point_dipole_approximation_used")
    if not isinstance(point_dipole, bool):
        errors.append("EMW-SPIN-I04: point_dipole_approximation_used deve ser bool")

    varsigma = front3.get("separation_ratio_varsigma")
    if varsigma is not None and (not _is_finite_number(varsigma) or varsigma <= 0.0):
        errors.append(
            f"EMW-SPIN-I04: separation_ratio_varsigma deve ser número finito > 0, recebido {varsigma!r}"
        )

    phi = front3.get("multipolar_factor_phi")
    if phi is not None and (not _is_finite_number(phi) or phi <= 0.0):
        errors.append(
            f"EMW-SPIN-I04: multipolar_factor_phi deve ser número finito > 0, recebido {phi!r}"
        )

    if regime in DENSE_ASSEMBLY_REGIMES:
        if point_dipole is True:
            errors.append(
                f"EMW-SPIN-I04: aproximação de dipolo pontual proibida em conjunto denso ({regime})"
            )
        if varsigma is None:
            errors.append(
                f"EMW-SPIN-I04: conjunto denso ({regime}) exige separation_ratio_varsigma (d/L) explícita"
            )
        if phi is None:
            errors.append(
                f"EMW-SPIN-I04: conjunto denso ({regime}) exige multipolar_factor_phi (Phi) explícito"
            )
        elif _is_finite_number(phi) and abs(float(phi) - 1.0) <= phi_point_dipole_eps:
            errors.append(
                f"EMW-SPIN-I04: fator multipolar Phi={phi} degenera para limite de dipolo pontual "
                f"(|Phi - 1| <= {phi_point_dipole_eps}) em conjunto denso ({regime})"
            )

    # Frequências características de precessão e nutação
    freq_def = schema["$defs"]["NutationFrequenciesGhz"]
    freqs = front3.get("frequencies_ghz")
    if _validate_object_keys(
        freqs,
        required_keys=set(freq_def["required"]),
        allowed_keys=set(freq_def["properties"].keys()),
        path="$.nanomagnet_nutation_front3.frequencies_ghz",
        errors=errors,
    ):
        for fname in ("precession_f_plus_ghz", "nutation_f_n1_ghz", "nutation_f_n2_ghz"):
            fval = freqs.get(fname)
            if not _is_finite_number(fval) or fval <= 0.0:
                errors.append(
                    f"EMW-SPIN-I03: frequencies_ghz.{fname} deve ser número finito > 0, recebido {fval!r}"
                )

    # EMW-SPIN-I03: calibração empírica de epsilon e delta contra MSP
    cal_def = schema["$defs"]["EpsilonDeltaMspCalibration"]
    cal = front3.get("epsilon_delta_msp_calibration")
    if _validate_object_keys(
        cal,
        required_keys=set(cal_def["required"]),
        allowed_keys=set(cal_def["properties"].keys()),
        path="$.nanomagnet_nutation_front3.epsilon_delta_msp_calibration",
        errors=errors,
    ):
        for pfield in ("epsilon_param", "delta_param"):
            pval = cal.get(pfield)
            if not _is_finite_number(pval):
                errors.append(
                    f"EMW-SPIN-I03: epsilon_delta_msp_calibration.{pfield} deve ser número finito"
                )
        calibrated = cal.get("calibrated_against_msp")
        cal_ref = cal.get("empirical_calibration_ref")
        cal_status = cal.get("calibration_status")
        if not isinstance(calibrated, bool):
            errors.append("EMW-SPIN-I03: calibrated_against_msp deve ser bool")
        allowed_statuses = set(cal_def["properties"]["calibration_status"]["enum"])
        if cal_status not in allowed_statuses:
            errors.append(f"EMW-SPIN-I03: calibration_status inválido: {cal_status!r}")

        if calibrated is True:
            if cal_status != "EMPIRICALLY_CALIBRATED_AGAINST_MSP":
                errors.append(
                    "EMW-SPIN-I03: calibrated_against_msp=True exige "
                    "calibration_status='EMPIRICALLY_CALIBRATED_AGAINST_MSP'"
                )
            if not _is_valid_non_placeholder_id(cal_ref):
                errors.append(
                    "EMW-SPIN-I03: calibrated_against_msp=True exige empirical_calibration_ref válido"
                )
        elif calibrated is False and cal_status != "UNVERIFIED_ANALYTICAL":
            errors.append(
                "EMW-SPIN-I03: calibrated_against_msp=False exige "
                "calibration_status='UNVERIFIED_ANALYTICAL'"
            )

        if (
            evidence_origin in experimental_origins
            or authority_eligible is True
            or extrap_claimed is True
        ) and (calibrated is not True or not _is_valid_non_placeholder_id(cal_ref)):
            errors.append(
                "EMW-SPIN-I03: extrapolação/validação experimental exige calibração empírica de "
                "epsilon/delta contra MSP com empirical_calibration_ref válido"
            )


def _validate_front4_block(
    front4: Any,
    *,
    schema: dict[str, Any],
    evidence_origin: Any,
    experimental_origins: set[str],
    exp_independent: Any,
    kz_zero_eps: float,
    d_threshold_nm: float,
    errors: list[str],
) -> None:
    """Valida invariante EMW-SPIN-I05 da Frente 4 (ondas de spin SAF/SFM em nanofitas CoFeB)."""
    f4_def = schema["$defs"]["SafSfmSpinWavesFront4"]
    if not _validate_object_keys(
        front4,
        required_keys=set(f4_def["required"]),
        allowed_keys=set(f4_def["properties"].keys()),
        path="$.saf_sfm_spin_waves_front4",
        errors=errors,
    ):
        return

    mat = front4.get("material_system")
    if not isinstance(mat, str) or len(mat.strip()) < 2:
        errors.append("$.saf_sfm_spin_waves_front4.material_system deve ser string não-vazia")

    mag_cfg = front4.get("magnetic_configuration")
    if mag_cfg not in set(f4_def["properties"]["magnetic_configuration"]["enum"]):
        errors.append(f"$.saf_sfm_spin_waves_front4.magnetic_configuration inválido: {mag_cfg!r}")

    for pos_field in (
        "ribbon_width_w_nm",
        "layer_thickness_h_nm",
        "spacer_or_separation_d_nm",
        "frequency_span_delta_f_ghz",
    ):
        val = front4.get(pos_field)
        if not _is_finite_number(val) or val <= 0.0:
            errors.append(
                f"EMW-SPIN-I05: saf_sfm_spin_waves_front4.{pos_field} deve ser finito > 0, "
                f"recebido {val!r}"
            )

    for nonneg_field in ("external_field_h0_mt", "wavevector_kz_rad_per_m"):
        val = front4.get(nonneg_field)
        if not _is_finite_number(val) or val < 0.0:
            errors.append(
                f"EMW-SPIN-I05: saf_sfm_spin_waves_front4.{nonneg_field} deve ser finito >= 0, "
                f"recebido {val!r}"
            )

    kz_val = front4.get("wavevector_kz_rad_per_m")
    kz_is_zero = _is_finite_number(kz_val) and abs(float(kz_val)) <= kz_zero_eps
    if evidence_origin == "FEM_2D_KZ0" and not kz_is_zero:
        errors.append(
            f"EMW-SPIN-I05: origem FEM_2D_KZ0 exige wavevector_kz_rad_per_m == 0, recebido {kz_val!r}"
        )

    # Platô SAF
    plateau = front4.get("saf_plateau_field_mt")
    if plateau is not None:
        plat_def = schema["$defs"]["SafPlateauRangeMt"]
        if _validate_object_keys(
            plateau,
            required_keys=set(plat_def["required"]),
            allowed_keys=set(plat_def["properties"].keys()),
            path="$.saf_sfm_spin_waves_front4.saf_plateau_field_mt",
            errors=errors,
        ):
            p_min = plateau.get("min_mt")
            p_max = plateau.get("max_mt")
            if not _is_finite_number(p_min) or p_min < 0.0:
                errors.append("EMW-SPIN-I05: saf_plateau_field_mt.min_mt deve ser finito >= 0")
            if not _is_finite_number(p_max) or p_max <= 0.0:
                errors.append("EMW-SPIN-I05: saf_plateau_field_mt.max_mt deve ser finito > 0")
            if _is_finite_number(p_min) and _is_finite_number(p_max) and p_min > p_max:
                errors.append(
                    f"EMW-SPIN-I05: saf_plateau_field_mt.min_mt ({p_min}) > max_mt ({p_max})"
                )

    # Não-reciprocidade G_s e modos A2/A4, O2/O4 em d < 100 nm
    gs_def = schema["$defs"]["NonReciprocityGs"]
    gs = front4.get("non_reciprocity_gs")
    if _validate_object_keys(
        gs,
        required_keys=set(gs_def["required"]),
        allowed_keys=set(gs_def["properties"].keys()),
        path="$.saf_sfm_spin_waves_front4.non_reciprocity_gs",
        errors=errors,
    ):
        if not _is_finite_number(gs.get("metric_value")):
            errors.append("EMW-SPIN-I05: non_reciprocity_gs.metric_value deve ser número finito")

        allowed_acoustic = set(gs_def["properties"]["acoustic_modes"]["items"]["enum"])
        allowed_optical = set(gs_def["properties"]["optical_modes"]["items"]["enum"])
        ac_modes = gs.get("acoustic_modes")
        op_modes = gs.get("optical_modes")

        if not isinstance(ac_modes, list) or not all(m in allowed_acoustic for m in ac_modes):
            errors.append(f"EMW-SPIN-I05: acoustic_modes inválido: {ac_modes!r}")
        if not isinstance(op_modes, list) or not all(m in allowed_optical for m in op_modes):
            errors.append(f"EMW-SPIN-I05: optical_modes inválido: {op_modes!r}")

        d_nm = front4.get("spacer_or_separation_d_nm")
        if (
            _is_finite_number(d_nm)
            and float(d_nm) < d_threshold_nm
            and isinstance(ac_modes, list)
            and isinstance(op_modes, list)
        ):
            if not {"A2", "A4"}.issubset(set(ac_modes)) or not {"O2", "O4"}.issubset(set(op_modes)):
                errors.append(
                    "EMW-SPIN-I05: em d < 100 nm, non_reciprocity_gs exige declaração dos modos "
                    "acústicos A2/A4 e ópticos O2/O4"
                )

    # Bloqueio de promoção de FEM 2D / MuMax+ 3D para FMR experimental em banda larga
    fmr_promoted = front4.get("broadband_fmr_experimental_promoted")
    if not isinstance(fmr_promoted, bool):
        errors.append("EMW-SPIN-I05: broadband_fmr_experimental_promoted deve ser bool")
    elif fmr_promoted is True and evidence_origin not in experimental_origins:
        errors.append(
            f"EMW-SPIN-I05: origem não-experimental {evidence_origin!r} não pode promover "
            "broadband_fmr_experimental_promoted=True"
        )

    # Modos propagantes (k_z != 0) devem permanecer OPEN_UNRESOLVED sob k_z = 0 ou simulação
    kz_status = front4.get("propagating_modes_kz_nonzero_status")
    allowed_kz_statuses = set(f4_def["properties"]["propagating_modes_kz_nonzero_status"]["enum"])
    if kz_status not in allowed_kz_statuses:
        errors.append(f"EMW-SPIN-I05: propagating_modes_kz_nonzero_status inválido: {kz_status!r}")
    elif kz_status != "OPEN_UNRESOLVED" and (
        evidence_origin not in experimental_origins or kz_is_zero or exp_independent is not True
    ):
        errors.append(
            "EMW-SPIN-I05: modos propagantes (k_z != 0) devem permanecer marcados como "
            "'OPEN_UNRESOLVED' quando originados de simulação/FEM 2D, com k_z == 0 ou sem "
            "replicação experimental independente"
        )


def validate_emw_spintronics_magnonics_record(
    record: Any,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """Validador determinístico fail-closed (stdlib-only) contra ARKHE-EMW-SPINTRONICS-MAGNONICS-v0.1.

    Retorna lista de violações normativas; lista vazia indica conformidade estrita.
    Não utiliza `assert`, mantendo execução fail-closed mesmo sob `python -O`.
    """
    schema = contract if contract is not None else _load_contract()
    errors: list[str] = []

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        return ["FAIL_CLOSED: contrato inválido — seção x-arkhe-contract ausente"]

    ir_align = meta.get("ir_contracts_alignment", {})
    origin_to_data_origin: dict[str, str] = dict(ir_align.get("origin_to_data_origin", {}))
    non_authority_origins: set[str] = set(ir_align.get("non_authority_origins", []))
    experimental_origins: set[str] = set(ir_align.get("experimental_origins", []))
    forbidden_solver_tokens: tuple[str, ...] = tuple(
        str(tok).lower()
        for tok in ir_align.get("forbidden_solver_instrument_tokens_for_experiment", [])
    )
    tolerances = meta.get("numerical_tolerances", {})
    phi_point_dipole_eps = float(tolerances.get("point_dipole_phi_epsilon", 0.05))
    zero_damping_eps = float(tolerances.get("zero_damping_epsilon", 1e-12))
    kz_zero_eps = float(tolerances.get("kz_zero_epsilon", 1e-12))
    d_threshold_nm = float(tolerances.get("non_reciprocity_distance_threshold_nm", 100.0))

    top_props = schema.get("properties", {})
    top_required = set(schema.get("required", []))
    if not _validate_object_keys(
        record,
        required_keys=top_required,
        allowed_keys=set(top_props.keys()),
        path="$",
        errors=errors,
    ):
        return errors

    # Constantes e identificadores raiz
    if record.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(
            f"$.schema_version: esperado {EXPECTED_SCHEMA_VERSION!r}, "
            f"recebido {record.get('schema_version')!r}"
        )
    if record.get("contract_id") != EXPECTED_CONTRACT_ID:
        errors.append(
            f"$.contract_id: esperado {EXPECTED_CONTRACT_ID!r}, "
            f"recebido {record.get('contract_id')!r}"
        )
    if record.get("reality_extension") != "RealityIR.Physical":
        errors.append(
            f"$.reality_extension: esperado 'RealityIR.Physical', "
            f"recebido {record.get('reality_extension')!r}"
        )

    id_pattern = re.compile(schema["$defs"]["NonEmptyIdentifier"]["pattern"])
    for field_name in ("record_id", "measurement_or_solver_engine"):
        val = record.get(field_name)
        if not isinstance(val, str) or not id_pattern.match(val):
            errors.append(f"$.{field_name}: identificador inválido: {val!r}")

    arxiv_pattern = re.compile(top_props["reference_arxiv_id"]["pattern"])
    ref_arxiv = record.get("reference_arxiv_id")
    if not isinstance(ref_arxiv, str) or not arxiv_pattern.match(ref_arxiv):
        errors.append(f"$.reference_arxiv_id: identificador arXiv inválido: {ref_arxiv!r}")

    front_id = record.get("front_id")
    allowed_fronts = set(top_props["front_id"]["enum"])
    if front_id not in allowed_fronts:
        errors.append(f"$.front_id: frente inválida: {front_id!r}")

    evidence_origin = record.get("evidence_origin")
    if evidence_origin not in origin_to_data_origin:
        errors.append(f"$.evidence_origin: origem fora do conjunto fechado: {evidence_origin!r}")

    data_origin = record.get("reality_compiler_data_origin")
    expected_data_origin = origin_to_data_origin.get(evidence_origin)
    if expected_data_origin is not None and data_origin != expected_data_origin:
        errors.append(
            "EMW-SPIN-I01: inconsistência de DataOrigin com evidence_origin "
            f"({evidence_origin!r} exige {expected_data_origin!r}, recebido {data_origin!r})"
        )

    provenance_tier = record.get("provenance_tier")
    authority_eligible = record.get("authority_eligible")
    if not isinstance(authority_eligible, bool):
        errors.append(
            f"$.authority_eligible: esperado bool, recebido {type(authority_eligible).__name__}"
        )

    exp_independent = record.get("experimental_replication_independent_of_reference")
    if not isinstance(exp_independent, bool):
        errors.append(
            "$.experimental_replication_independent_of_reference: esperado bool, "
            f"recebido {type(exp_independent).__name__}"
        )

    sample_fab_id = record.get("sample_fabrication_id")
    calib_ref = record.get("instrument_calibration_ref")
    engine = str(record.get("measurement_or_solver_engine", ""))

    # EMW-SPIN-I01 e EMW-SPIN-I02: fronteira VVUQ e anti-promoção
    if evidence_origin in non_authority_origins:
        if authority_eligible is not False:
            errors.append(
                f"EMW-SPIN-I01: origem não-experimental {evidence_origin!r} não pode declarar "
                "authority_eligible=True"
            )
        expected_tier = (
            "THEORETICAL_NON_AUTHORITY"
            if evidence_origin in THEORETICAL_ORIGINS
            else "SIMULATION_NON_AUTHORITY"
        )
        if provenance_tier != expected_tier:
            errors.append(
                f"EMW-SPIN-I01: origem {evidence_origin!r} exige provenance_tier={expected_tier!r}, "
                f"recebido {provenance_tier!r}"
            )
    elif evidence_origin in experimental_origins:
        if provenance_tier != "EXPERIMENTAL_VERIFIED_CANDIDATE":
            errors.append(
                "EMW-SPIN-I02: origem experimental exige "
                f"provenance_tier='EXPERIMENTAL_VERIFIED_CANDIDATE', recebido {provenance_tier!r}"
            )
        if not _is_valid_non_placeholder_id(sample_fab_id):
            errors.append(
                "EMW-SPIN-I02: origem experimental exige sample_fabrication_id válido e não-vazio"
            )
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "EMW-SPIN-I02: origem experimental exige instrument_calibration_ref válido e não-vazio"
            )
        engine_lower = engine.lower()
        matched_tokens = [tok for tok in forbidden_solver_tokens if tok in engine_lower]
        if matched_tokens:
            errors.append(
                "EMW-SPIN-I01: promoção epistêmica proibida — motor numérico/analítico "
                f"{engine!r} (tokens={matched_tokens}) rotulado como {evidence_origin!r}"
            )

    if authority_eligible is True:
        if evidence_origin not in experimental_origins:
            errors.append(
                "EMW-SPIN-I01: authority_eligible=True exige evidence_origin experimental "
                f"(FMR_EXPERIMENTAL ou BLS_EXPERIMENTAL), recebido {evidence_origin!r}"
            )
        if not _is_valid_non_placeholder_id(sample_fab_id):
            errors.append(
                "EMW-SPIN-I02: authority_eligible=True exige sample_fabrication_id válido"
            )
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "EMW-SPIN-I02: authority_eligible=True exige instrument_calibration_ref válido"
            )

    # Trava específica para estudos de referência (Frente 3 e Frente 4) sem replicação física
    ref_studies = meta.get("reference_studies", {})
    ref_arxiv_ids = {
        ref_studies.get("front3_bastardis_kachkachi_2026", {}).get("arxiv_id"),
        ref_studies.get("front4_memarzadeh_2026", {}).get("arxiv_id"),
    }
    if ref_arxiv in ref_arxiv_ids and exp_independent is False:
        if evidence_origin in experimental_origins:
            errors.append(
                f"EMW-SPIN-I01: estudo de referência {ref_arxiv} sem replicação física "
                f"independente não pode ser promovido como {evidence_origin!r}"
            )
        if authority_eligible is True:
            errors.append(
                f"EMW-SPIN-I01: estudo de referência {ref_arxiv} sem replicação física "
                "independente exige authority_eligible=False"
            )

    # Validação de vvuq_boundary
    vvuq_def = schema["$defs"]["VvuqBoundary"]
    vvuq = record.get("vvuq_boundary")
    if _validate_object_keys(
        vvuq,
        required_keys=set(vvuq_def["required"]),
        allowed_keys=set(vvuq_def["properties"].keys()),
        path="$.vvuq_boundary",
        errors=errors,
    ):
        if vvuq.get("simulation_equals_experiment") is not False:
            errors.append(
                "$.vvuq_boundary.simulation_equals_experiment deve ser estritamente False"
            )
        if vvuq.get("implicit_promotion_allowed") is not False:
            errors.append("$.vvuq_boundary.implicit_promotion_allowed deve ser estritamente False")
        calib_traceable = vvuq.get("calibration_traceable_to_physical_standard")
        if not isinstance(calib_traceable, bool):
            errors.append(
                "$.vvuq_boundary.calibration_traceable_to_physical_standard deve ser bool"
            )
        elif evidence_origin in non_authority_origins and calib_traceable is True:
            errors.append(
                "EMW-SPIN-I01: origem teórica/simulada não pode declarar "
                "calibration_traceable_to_physical_standard=True"
            )
        elif evidence_origin in experimental_origins and calib_traceable is False:
            errors.append(
                "EMW-SPIN-I02: medição experimental exige "
                "calibration_traceable_to_physical_standard=True"
            )

    # Despacho estrito por frente científica
    front3_block = record.get("nanomagnet_nutation_front3")
    front4_block = record.get("saf_sfm_spin_waves_front4")
    if front_id == "FRONT3_NANOMAGNET_NUTATION":
        if front4_block is not None:
            errors.append(
                "$.saf_sfm_spin_waves_front4 deve ser null quando front_id='FRONT3_NANOMAGNET_NUTATION'"
            )
        _validate_front3_block(
            front3_block,
            schema=schema,
            evidence_origin=evidence_origin,
            experimental_origins=experimental_origins,
            authority_eligible=authority_eligible,
            zero_damping_eps=zero_damping_eps,
            phi_point_dipole_eps=phi_point_dipole_eps,
            errors=errors,
        )
    elif front_id == "FRONT4_SAF_SFM_SPIN_WAVES":
        if front3_block is not None:
            errors.append(
                "$.nanomagnet_nutation_front3 deve ser null quando front_id='FRONT4_SAF_SFM_SPIN_WAVES'"
            )
        _validate_front4_block(
            front4_block,
            schema=schema,
            evidence_origin=evidence_origin,
            experimental_origins=experimental_origins,
            exp_independent=exp_independent,
            kz_zero_eps=kz_zero_eps,
            d_threshold_nm=d_threshold_nm,
            errors=errors,
        )

    return errors


# ---------------------------------------------------------------------------
# Fixtures canônicas (Frente 3, Frente 4 e replicação experimental FMR)
# ---------------------------------------------------------------------------


def _fixture_front3_fev_dipolar_dimer_msp() -> dict[str, Any]:
    """Fixture positiva Frente 3: dímero dipolar FeV (Bastardis & Kachkachi, arXiv:2612.45213v1)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "bastardis-2026-fev-dimer-msp-001",
        "front_id": "FRONT3_NANOMAGNET_NUTATION",
        "reference_arxiv_id": FRONT3_ARXIV_ID,
        "evidence_origin": "MSP_ANALYTICAL",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "THEORETICAL_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "MSP-Inertial-Analytical-v1",
        "experimental_replication_independent_of_reference": False,
        "nanomagnet_nutation_front3": {
            "geometry_class": "FEV_DIPOLAR_DIMER",
            "assembly_regime": "DENSE_DIMER",
            "material_system": "FeV",
            "damping_alpha": 0.0,
            "experimental_extrapolation_claimed": False,
            "separation_ratio_varsigma": 30.0,
            "multipolar_factor_phi": 1.33,
            "point_dipole_approximation_used": False,
            "frequencies_ghz": {
                "precession_f_plus_ghz": 2.46,
                "nutation_f_n1_ghz": 4.97,
                "nutation_f_n2_ghz": 0.18,
            },
            "epsilon_delta_msp_calibration": {
                "epsilon_param": 0.015,
                "delta_param": 0.042,
                "calibrated_against_msp": False,
                "empirical_calibration_ref": None,
                "calibration_status": "UNVERIFIED_ANALYTICAL",
            },
        },
        "saf_sfm_spin_waves_front4": None,
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_front3_isolated_eosp(geometry_class: str = "PROLATE_SPHEROID") -> dict[str, Any]:
    """Fixture positiva Frente 3: nanomagneto isolado (prolato/oblato/cilindro) em EOSP."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": f"bastardis-2026-isolated-{geometry_class.lower()}-eosp-001",
        "front_id": "FRONT3_NANOMAGNET_NUTATION",
        "reference_arxiv_id": FRONT3_ARXIV_ID,
        "evidence_origin": "EOSP_ANALYTICAL",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "THEORETICAL_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "EOSP-Effective-OneSpin-Analytical-v1",
        "experimental_replication_independent_of_reference": False,
        "nanomagnet_nutation_front3": {
            "geometry_class": geometry_class,
            "assembly_regime": "ISOLATED_NANOMAGNET",
            "material_system": "FeV",
            "damping_alpha": 0.01,
            "experimental_extrapolation_claimed": False,
            "separation_ratio_varsigma": None,
            "multipolar_factor_phi": None,
            "point_dipole_approximation_used": False,
            "frequencies_ghz": {
                "precession_f_plus_ghz": 2.46,
                "nutation_f_n1_ghz": 4.97,
                "nutation_f_n2_ghz": 0.18,
            },
            "epsilon_delta_msp_calibration": {
                "epsilon_param": 0.012,
                "delta_param": 0.031,
                "calibrated_against_msp": False,
                "empirical_calibration_ref": None,
                "calibration_status": "UNVERIFIED_ANALYTICAL",
            },
        },
        "saf_sfm_spin_waves_front4": None,
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_front4_cofeb_saf_fem2d() -> dict[str, Any]:
    """Fixture positiva Frente 4: nanofita sintética CoFeB SAF em FEM 2D (k_z = 0)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "memarzadeh-2026-cofeb-saf-fem2d-001",
        "front_id": "FRONT4_SAF_SFM_SPIN_WAVES",
        "reference_arxiv_id": FRONT4_ARXIV_ID,
        "evidence_origin": "FEM_2D_KZ0",
        "reality_compiler_data_origin": "simulation",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "SIMULATION_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "FEM-2D-Eigenmode-kz0-v2026",
        "experimental_replication_independent_of_reference": False,
        "nanomagnet_nutation_front3": None,
        "saf_sfm_spin_waves_front4": {
            "material_system": "CoFeB",
            "magnetic_configuration": "SAF",
            "ribbon_width_w_nm": 200.0,
            "layer_thickness_h_nm": 20.0,
            "spacer_or_separation_d_nm": 40.0,
            "external_field_h0_mt": 0.0,
            "wavevector_kz_rad_per_m": 0.0,
            "saf_plateau_field_mt": {
                "min_mt": 19.0,
                "max_mt": 20.0,
            },
            "frequency_span_delta_f_ghz": 17.28,
            "non_reciprocity_gs": {
                "metric_value": 0.42,
                "acoustic_modes": ["A2", "A4"],
                "optical_modes": ["O2", "O4"],
            },
            "broadband_fmr_experimental_promoted": False,
            "propagating_modes_kz_nonzero_status": "OPEN_UNRESOLVED",
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_front4_cofeb_sfm_mumax3d() -> dict[str, Any]:
    """Fixture positiva Frente 4: nanofita sintética CoFeB SFM em MuMax+ 3D."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "memarzadeh-2026-cofeb-sfm-mumax3d-001",
        "front_id": "FRONT4_SAF_SFM_SPIN_WAVES",
        "reference_arxiv_id": FRONT4_ARXIV_ID,
        "evidence_origin": "MUMAX_PLUS_3D",
        "reality_compiler_data_origin": "simulation",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "SIMULATION_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "MuMax+-3D-Micromagnetic-v2026",
        "experimental_replication_independent_of_reference": False,
        "nanomagnet_nutation_front3": None,
        "saf_sfm_spin_waves_front4": {
            "material_system": "CoFeB",
            "magnetic_configuration": "SFM",
            "ribbon_width_w_nm": 200.0,
            "layer_thickness_h_nm": 5.0,
            "spacer_or_separation_d_nm": 40.0,
            "external_field_h0_mt": 0.0,
            "wavevector_kz_rad_per_m": 0.0,
            "saf_plateau_field_mt": None,
            "frequency_span_delta_f_ghz": 14.13,
            "non_reciprocity_gs": {
                "metric_value": 0.19,
                "acoustic_modes": ["A2", "A4"],
                "optical_modes": ["O2", "O4"],
            },
            "broadband_fmr_experimental_promoted": False,
            "propagating_modes_kz_nonzero_status": "OPEN_UNRESOLVED",
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_independent_fmr_experimental_front3() -> dict[str, Any]:
    """Fixture positiva experimental Frente 3: medição FMR independente com alpha > 0 e calibração MSP."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "lab-fmr-fev-dimer-2026-001",
        "front_id": "FRONT3_NANOMAGNET_NUTATION",
        "reference_arxiv_id": FRONT3_ARXIV_ID,
        "evidence_origin": "FMR_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_fabrication_id": "FAB-FEV-DIMER-EBL-LOT-2026-07",
        "instrument_calibration_ref": "CAL-VNA-FMR-CPW-NIST-2026-11",
        "measurement_or_solver_engine": "Cryo-Broadband-VNA-FMR-Bench-40GHz",
        "experimental_replication_independent_of_reference": True,
        "nanomagnet_nutation_front3": {
            "geometry_class": "FEV_DIPOLAR_DIMER",
            "assembly_regime": "DENSE_DIMER",
            "material_system": "FeV",
            "damping_alpha": 0.0085,
            "experimental_extrapolation_claimed": True,
            "separation_ratio_varsigma": 30.0,
            "multipolar_factor_phi": 1.33,
            "point_dipole_approximation_used": False,
            "frequencies_ghz": {
                "precession_f_plus_ghz": 2.45,
                "nutation_f_n1_ghz": 4.94,
                "nutation_f_n2_ghz": 0.19,
            },
            "epsilon_delta_msp_calibration": {
                "epsilon_param": 0.015,
                "delta_param": 0.042,
                "calibrated_against_msp": True,
                "empirical_calibration_ref": "CAL-MSP-EPS-DELTA-FEV-2026-03",
                "calibration_status": "EMPIRICALLY_CALIBRATED_AGAINST_MSP",
            },
        },
        "saf_sfm_spin_waves_front4": None,
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


def _fixture_independent_fmr_experimental_front4() -> dict[str, Any]:
    """Fixture positiva experimental Frente 4: medição FMR/BLS independente em CoFeB SAF."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "lab-fmr-cofeb-saf-2026-001",
        "front_id": "FRONT4_SAF_SFM_SPIN_WAVES",
        "reference_arxiv_id": FRONT4_ARXIV_ID,
        "evidence_origin": "FMR_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_fabrication_id": "FAB-COFEB-SAF-RIBBON-LOT-2026-19",
        "instrument_calibration_ref": "CAL-BROADBAND-FMR-BLS-ISO17025-2026-12",
        "measurement_or_solver_engine": "Broadband-CPW-VNA-FMR-Bench-50GHz",
        "experimental_replication_independent_of_reference": True,
        "nanomagnet_nutation_front3": None,
        "saf_sfm_spin_waves_front4": {
            "material_system": "CoFeB",
            "magnetic_configuration": "SAF",
            "ribbon_width_w_nm": 200.0,
            "layer_thickness_h_nm": 20.0,
            "spacer_or_separation_d_nm": 40.0,
            "external_field_h0_mt": 0.0,
            "wavevector_kz_rad_per_m": 2.5e6,
            "saf_plateau_field_mt": {
                "min_mt": 19.1,
                "max_mt": 19.9,
            },
            "frequency_span_delta_f_ghz": 17.15,
            "non_reciprocity_gs": {
                "metric_value": 0.41,
                "acoustic_modes": ["A2", "A4"],
                "optical_modes": ["O2", "O4"],
            },
            "broadband_fmr_experimental_promoted": True,
            "propagating_modes_kz_nonzero_status": "EXPERIMENTALLY_MEASURED_INDEPENDENT",
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


# ---------------------------------------------------------------------------
# Testes consumidores obrigatórios (Guardrail 1)
# ---------------------------------------------------------------------------


def test_rejects_msp_eosp_and_fem2d_promoted_to_fmr_experimental() -> None:
    """Rejeita promoção adversarial de MSP, EOSP e FEM 2D (k_z = 0) para FMR_EXPERIMENTAL."""
    contract = _load_contract()

    # 1. MSP (Bastardis & Kachkachi, arXiv:2612.45213v1) promovido a FMR_EXPERIMENTAL
    laundered_msp = copy.deepcopy(_fixture_front3_fev_dipolar_dimer_msp())
    laundered_msp["evidence_origin"] = "FMR_EXPERIMENTAL"
    laundered_msp["reality_compiler_data_origin"] = "experiment"
    laundered_msp["provenance_tier"] = "EXPERIMENTAL_VERIFIED_CANDIDATE"
    laundered_msp["authority_eligible"] = True
    laundered_msp["sample_fabrication_id"] = "FAB-FORGED-FROM-MSP-001"
    laundered_msp["instrument_calibration_ref"] = "CAL-FORGED-FROM-MSP-001"
    laundered_msp["nanomagnet_nutation_front3"]["damping_alpha"] = 0.01
    laundered_msp["nanomagnet_nutation_front3"]["epsilon_delta_msp_calibration"] = {
        "epsilon_param": 0.015,
        "delta_param": 0.042,
        "calibrated_against_msp": True,
        "empirical_calibration_ref": "CAL-FORGED-MSP-001",
        "calibration_status": "EMPIRICALLY_CALIBRATED_AGAINST_MSP",
    }
    laundered_msp["vvuq_boundary"]["calibration_traceable_to_physical_standard"] = True
    errors_msp = validate_emw_spintronics_magnonics_record(laundered_msp, contract)
    assert errors_msp, "Promoção de MSP para FMR_EXPERIMENTAL deveria falhar fechado"
    assert any("EMW-SPIN-I01" in err for err in errors_msp)

    # 2. EOSP mascarado como bancada FMR_EXPERIMENTAL mesmo declarando replicação independente
    laundered_eosp = copy.deepcopy(_fixture_independent_fmr_experimental_front3())
    laundered_eosp["measurement_or_solver_engine"] = "EOSP-Analytical-Export-v1"
    errors_eosp = validate_emw_spintronics_magnonics_record(laundered_eosp, contract)
    assert errors_eosp, "Motor EOSP rotulado como FMR_EXPERIMENTAL deveria ser rejeitado"
    assert any("EMW-SPIN-I01" in err for err in errors_eosp)

    # 3. FEM 2D (k_z = 0) de Memarzadeh et al. (arXiv:2612.45516v1) promovido a FMR_EXPERIMENTAL
    laundered_fem2d = copy.deepcopy(_fixture_front4_cofeb_saf_fem2d())
    laundered_fem2d["evidence_origin"] = "FMR_EXPERIMENTAL"
    laundered_fem2d["reality_compiler_data_origin"] = "experiment"
    laundered_fem2d["provenance_tier"] = "EXPERIMENTAL_VERIFIED_CANDIDATE"
    laundered_fem2d["authority_eligible"] = True
    laundered_fem2d["sample_fabrication_id"] = "FAB-FORGED-FROM-FEM2D-001"
    laundered_fem2d["instrument_calibration_ref"] = "CAL-FORGED-FROM-FEM2D-001"
    laundered_fem2d["saf_sfm_spin_waves_front4"]["broadband_fmr_experimental_promoted"] = True
    laundered_fem2d["vvuq_boundary"]["calibration_traceable_to_physical_standard"] = True
    errors_fem2d = validate_emw_spintronics_magnonics_record(laundered_fem2d, contract)
    assert errors_fem2d, "Promoção de FEM 2D para FMR_EXPERIMENTAL deveria falhar fechado"
    assert any("EMW-SPIN-I01" in err for err in errors_fem2d)

    # 4. Motor FEM 2D mascarado em registro FMR_EXPERIMENTAL independente também falha fechado
    masked_fem2d = copy.deepcopy(_fixture_independent_fmr_experimental_front4())
    masked_fem2d["measurement_or_solver_engine"] = "FEM-2D-COMSOL-Sweep-v6"
    errors_masked = validate_emw_spintronics_magnonics_record(masked_fem2d, contract)
    assert errors_masked, "Motor FEM 2D rotulado como FMR_EXPERIMENTAL deveria ser rejeitado"
    assert any("EMW-SPIN-I01" in err for err in errors_masked)


def test_rejects_point_dipole_approximation_in_dense_dimers_and_zero_damping_claims() -> None:
    """Rejeita aproximação de dipolo pontual (Phi -> 1) em dímeros densos e extrapolação com alpha = 0."""
    contract = _load_contract()

    # 1. Aproximação de dipolo pontual declarada em dímero denso FeV
    bad_dipole_flag = copy.deepcopy(_fixture_front3_fev_dipolar_dimer_msp())
    bad_dipole_flag["nanomagnet_nutation_front3"]["point_dipole_approximation_used"] = True
    errors_flag = validate_emw_spintronics_magnonics_record(bad_dipole_flag, contract)
    assert errors_flag, "point_dipole_approximation_used=True em DENSE_DIMER deveria falhar fechado"
    assert any("EMW-SPIN-I04" in err for err in errors_flag)

    # 2. Fator multipolar degenerado Phi -> 1.0 em conjunto denso (mesmo com flag False)
    bad_phi_one = copy.deepcopy(_fixture_front3_fev_dipolar_dimer_msp())
    bad_phi_one["nanomagnet_nutation_front3"]["multipolar_factor_phi"] = 1.0
    errors_phi = validate_emw_spintronics_magnonics_record(bad_phi_one, contract)
    assert errors_phi, "Phi = 1.0 em DENSE_DIMER deveria ser rejeitado como dipolo pontual"
    assert any("EMW-SPIN-I04" in err for err in errors_phi)

    # 3. Amortecimento zero (alpha = 0) reivindicando extrapolação experimental
    bad_zero_alpha_extrap = copy.deepcopy(_fixture_front3_fev_dipolar_dimer_msp())
    bad_zero_alpha_extrap["nanomagnet_nutation_front3"]["damping_alpha"] = 0.0
    bad_zero_alpha_extrap["nanomagnet_nutation_front3"]["experimental_extrapolation_claimed"] = True
    errors_extrap = validate_emw_spintronics_magnonics_record(bad_zero_alpha_extrap, contract)
    assert errors_extrap, "alpha = 0 com experimental_extrapolation_claimed=True deveria falhar"
    assert any("EMW-SPIN-I03" in err for err in errors_extrap)

    # 4. Registro FMR experimental com alpha = 0 bloqueado em modo fail-closed
    bad_zero_alpha_fmr = copy.deepcopy(_fixture_independent_fmr_experimental_front3())
    bad_zero_alpha_fmr["nanomagnet_nutation_front3"]["damping_alpha"] = 0.0
    errors_fmr_alpha = validate_emw_spintronics_magnonics_record(bad_zero_alpha_fmr, contract)
    assert errors_fmr_alpha, "FMR experimental com damping_alpha=0 deveria falhar fechado"
    assert any("EMW-SPIN-I03" in err for err in errors_fmr_alpha)


# ---------------------------------------------------------------------------
# Testes de integridade estrutural, fixtures positivas e casos adversariais
# ---------------------------------------------------------------------------


def test_contract_schema_structure_closed_objects_and_reference_studies() -> None:
    """Verifica Draft 2020-12, additionalProperties=false recursivo, alinhamento ir_contracts e referências."""
    contract = _load_contract()

    assert contract["$schema"] == EXPECTED_DRAFT
    assert contract["$id"] == EXPECTED_SCHEMA_ID
    meta = contract["x-arkhe-contract"]
    assert meta["contract_id"] == EXPECTED_CONTRACT_ID
    assert meta["reality_extension"] == "RealityIR.Physical"

    closed_errors: list[str] = []
    _check_closed_objects(contract, "$", closed_errors)
    assert closed_errors == [], f"Objetos abertos detectados no schema: {closed_errors}"

    # Verifica validade sintática no Draft202012Validator quando jsonschema estiver instalado
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        Draft202012Validator = None  # type: ignore[assignment]
    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(contract)

    invariants = meta["vvuq_invariants"]
    for inv_id in REQUIRED_INVARIANT_IDS:
        assert any(inv.startswith(f"{inv_id}:") for inv in invariants), (
            f"Invariante obrigatório ausente no contrato: {inv_id}"
        )

    enum_origins = set(contract["properties"]["evidence_origin"]["enum"])
    assert enum_origins == EXPECTED_EVIDENCE_ORIGINS

    ir_align = meta["ir_contracts_alignment"]
    assert (
        ir_align["canonical_source"]
        == "rafael-arkhe/arkhe-chain/python/reality_compiler/ir_contracts.py"
    )
    assert ir_align["origin_to_data_origin"]["MSP_ANALYTICAL"] == "theoretical"
    assert ir_align["origin_to_data_origin"]["EOSP_ANALYTICAL"] == "theoretical"
    assert ir_align["origin_to_data_origin"]["FEM_2D_KZ0"] == "simulation"
    assert ir_align["origin_to_data_origin"]["MUMAX_PLUS_3D"] == "simulation"
    assert ir_align["origin_to_data_origin"]["FMR_EXPERIMENTAL"] == "experiment"
    assert ir_align["origin_to_data_origin"]["BLS_EXPERIMENTAL"] == "experiment"

    # Parâmetros canônicos de referência das Frentes 3 e 4
    f3_ref = meta["reference_studies"]["front3_bastardis_kachkachi_2026"]
    assert f3_ref["arxiv_id"] == FRONT3_ARXIV_ID
    assert f3_ref["paper_authority_eligible"] is False
    assert f3_ref["fev_dipolar_dimer"]["varsigma_d_over_l"] == pytest.approx(30.0)
    assert f3_ref["fev_dipolar_dimer"]["multipolar_factor_phi"] == pytest.approx(1.33)
    assert f3_ref["fev_dipolar_dimer"]["f_plus_ghz"] == pytest.approx(2.46)
    assert f3_ref["fev_dipolar_dimer"]["f_n1_ghz"] == pytest.approx(4.97)
    assert f3_ref["fev_dipolar_dimer"]["f_n2_ghz"] == pytest.approx(0.18)

    f4_ref = meta["reference_studies"]["front4_memarzadeh_2026"]
    assert f4_ref["arxiv_id"] == FRONT4_ARXIV_ID
    assert f4_ref["paper_authority_eligible"] is False
    assert f4_ref["cofeb_nanoribbons"]["ribbon_width_w_nm"] == pytest.approx(200.0)
    assert f4_ref["cofeb_nanoribbons"]["delta_f_saf_ghz"] == pytest.approx(17.28)
    assert f4_ref["cofeb_nanoribbons"]["delta_f_sfm_ghz"] == pytest.approx(14.13)
    assert f4_ref["cofeb_nanoribbons"]["propagating_modes_kz_nonzero_status"] == "OPEN_UNRESOLVED"


def test_front3_and_front4_reference_fixtures_pass_non_authority_and_block_promotion() -> None:
    """Valida que as fixtures das Frentes 3 e 4 passam na camada não-autoridade e no Draft202012."""
    contract = _load_contract()
    fixtures = [
        _fixture_front3_fev_dipolar_dimer_msp(),
        _fixture_front3_isolated_eosp("PROLATE_SPHEROID"),
        _fixture_front3_isolated_eosp("OBLATE_SPHEROID"),
        _fixture_front3_isolated_eosp("CYLINDER"),
        _fixture_front4_cofeb_saf_fem2d(),
        _fixture_front4_cofeb_sfm_mumax3d(),
    ]

    try:
        from jsonschema import Draft202012Validator

        validator = Draft202012Validator(contract)
    except ImportError:
        validator = None

    for fixture in fixtures:
        assert validate_emw_spintronics_magnonics_record(fixture, contract) == []
        if validator is not None:
            assert list(validator.iter_errors(fixture)) == []

        promoted = copy.deepcopy(fixture)
        promoted["authority_eligible"] = True
        errors = validate_emw_spintronics_magnonics_record(promoted, contract)
        assert errors, f"Promoção de {fixture['record_id']} para authority_eligible=True falhou"
        assert any("EMW-SPIN-I01" in err for err in errors)


def test_accepts_independent_fmr_experimental_fixtures_with_calibration_and_fabrication() -> None:
    """Aceita fixtures experimentais FMR independentes válidas nas Frentes 3 e 4."""
    contract = _load_contract()
    exp_f3 = _fixture_independent_fmr_experimental_front3()
    exp_f4 = _fixture_independent_fmr_experimental_front4()

    assert validate_emw_spintronics_magnonics_record(exp_f3, contract) == []
    assert validate_emw_spintronics_magnonics_record(exp_f4, contract) == []

    try:
        from jsonschema import Draft202012Validator

        validator = Draft202012Validator(contract)
        assert list(validator.iter_errors(exp_f3)) == []
        assert list(validator.iter_errors(exp_f4)) == []
    except ImportError:
        pass


def test_rejects_front4_mumax3d_promoted_to_broadband_fmr_and_closed_kz_nonzero_modes() -> None:
    """Rejeita promoção de MuMax+ 3D/FEM 2D a FMR banda larga e fechamento indevido de k_z != 0."""
    contract = _load_contract()

    # 1. MuMax+ 3D promovido para FMR experimental em banda larga
    bad_mumax = copy.deepcopy(_fixture_front4_cofeb_sfm_mumax3d())
    bad_mumax["saf_sfm_spin_waves_front4"]["broadband_fmr_experimental_promoted"] = True
    errors_mumax = validate_emw_spintronics_magnonics_record(bad_mumax, contract)
    assert errors_mumax
    assert any("EMW-SPIN-I05" in err for err in errors_mumax)

    # 2. FEM 2D (k_z = 0) marcando modos propagantes k_z != 0 como resolvidos/medidos
    bad_kz_closed = copy.deepcopy(_fixture_front4_cofeb_saf_fem2d())
    bad_kz_closed["saf_sfm_spin_waves_front4"]["propagating_modes_kz_nonzero_status"] = (
        "EXPERIMENTALLY_MEASURED_INDEPENDENT"
    )
    errors_kz = validate_emw_spintronics_magnonics_record(bad_kz_closed, contract)
    assert errors_kz
    assert any("EMW-SPIN-I05" in err for err in errors_kz)

    # 3. d < 100 nm sem modos A2/A4 e O2/O4 declarados
    bad_modes = copy.deepcopy(_fixture_front4_cofeb_saf_fem2d())
    bad_modes["saf_sfm_spin_waves_front4"]["non_reciprocity_gs"]["acoustic_modes"] = ["A1"]
    errors_modes = validate_emw_spintronics_magnonics_record(bad_modes, contract)
    assert errors_modes
    assert any("EMW-SPIN-I05" in err for err in errors_modes)


def test_rejects_uncalibrated_epsilon_delta_and_missing_experimental_ids() -> None:
    """Rejeita reivindicação experimental sem calibração empírica de epsilon/delta ou IDs físicos."""
    contract = _load_contract()

    # 1. FMR experimental Frente 3 sem calibração empírica de epsilon/delta contra MSP
    uncalibrated = copy.deepcopy(_fixture_independent_fmr_experimental_front3())
    uncalibrated["nanomagnet_nutation_front3"]["epsilon_delta_msp_calibration"] = {
        "epsilon_param": 0.015,
        "delta_param": 0.042,
        "calibrated_against_msp": False,
        "empirical_calibration_ref": None,
        "calibration_status": "UNVERIFIED_ANALYTICAL",
    }
    errors_cal = validate_emw_spintronics_magnonics_record(uncalibrated, contract)
    assert errors_cal
    assert any("EMW-SPIN-I03" in err for err in errors_cal)

    # 2. FMR experimental sem sample_fabrication_id e com placeholder em instrument_calibration_ref
    missing_ids = copy.deepcopy(_fixture_independent_fmr_experimental_front4())
    missing_ids["sample_fabrication_id"] = None
    missing_ids["instrument_calibration_ref"] = "N/A"
    errors_ids = validate_emw_spintronics_magnonics_record(missing_ids, contract)
    assert len(errors_ids) >= 2
    assert any("sample_fabrication_id" in err for err in errors_ids)
    assert any("instrument_calibration_ref" in err for err in errors_ids)


def test_rejects_extra_fields_and_front_block_mismatch() -> None:
    """Rejeita campos desconhecidos (additionalProperties=false) e mistura de blocos Frente 3/4."""
    contract = _load_contract()

    extra = copy.deepcopy(_fixture_front3_fev_dipolar_dimer_msp())
    extra["bypass_vvuq_check"] = True
    errors_extra = validate_emw_spintronics_magnonics_record(extra, contract)
    assert any("additionalProperties=false" in err for err in errors_extra)

    mixed = copy.deepcopy(_fixture_front3_fev_dipolar_dimer_msp())
    mixed["saf_sfm_spin_waves_front4"] = copy.deepcopy(
        _fixture_front4_cofeb_saf_fem2d()["saf_sfm_spin_waves_front4"]
    )
    errors_mixed = validate_emw_spintronics_magnonics_record(mixed, contract)
    assert any("saf_sfm_spin_waves_front4" in err for err in errors_mixed)
