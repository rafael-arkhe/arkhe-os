"""Validador fail-closed e suíte consumidora para ARKHE-EMW-THZ-PCM-AIST-v0.1.

Valida diretamente do disco o contrato canônico
`docs/contracts/ARKHE-EMW-THZ-PCM-AIST-v0.1.json` utilizando apenas a
biblioteca padrão do Python + `pytest` (compatível com
`.github/workflows/contracts-guard.yml`).

Garante:
- fechamento estrutural recursivo (`additionalProperties: false`);
- fronteira VVUQ alinhada a `arkhe-chain/python/reality_compiler/ir_contracts.py`
  (`DataOrigin.SIMULATION`/`THEORETICAL` != `DataOrigin.EXPERIMENT`,
  `FORBIDDEN_PROMOTION_SOURCES`, `SYNTHETIC_ORIGINS`, `RealityExtension.PHYSICAL`);
- classificação não-autoridade dos dois dispositivos de referência de
  Remon et al. (2026, `doi:10.1016/j.optlastec.2026.117560`):
  absorvedor MMPA (SSRR + dual C-type SSRR, AIST Ag5In5Sb60Te30 / MF2
  [MgF2, CaF2, SrF2, BaF2] / Au) e conversor de polarização cruzada
  (SRR assimétrico);
- bloqueio fail-closed de promoção epistêmica (CST/FEM/FDTD/analítico rotulado
  como VNA/THz-TDS ou `authority_eligible=true`), ausência de
  `sample_fabrication_id`/`instrument_calibration_ref`, violação de passividade
  eletromagnética e PCR fora de `[0, 1]`.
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
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EMW-THZ-PCM-AIST-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_CONTRACT_ID = "ARKHE-EMW-THZ-PCM-AIST-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.emw.thz.pcm.aist.v0.1"
REMON_2026_DOI = "10.1016/j.optlastec.2026.117560"
EXPECTED_AIST_STOICHIOMETRY = "Ag5In5Sb60Te30"
EXPECTED_MF2_DIELECTRIC_MATERIALS: tuple[str, ...] = ("MgF2", "CaF2", "SrF2", "BaF2")

EXPECTED_EVIDENCE_ORIGINS: frozenset[str] = frozenset(
    {
        "CST_FULL_WAVE",
        "FEM_FULL_WAVE",
        "FDTD_FULL_WAVE",
        "ANALYTICAL_MODEL",
        "VNA_EXPERIMENTAL",
        "THZ_TDS_EXPERIMENTAL",
    }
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


def validate_emw_thz_pcm_aist_record(
    record: Any,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """Validador fail-closed (stdlib-only) contra ARKHE-EMW-THZ-PCM-AIST-v0.1.

    Retorna uma lista de violações normativas; lista vazia significa conformidade.
    Não utiliza `assert`, mantendo execução fail-closed mesmo sob `python -O`.
    """
    schema = contract if contract is not None else _load_contract()
    errors: list[str] = []

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        return ["contrato inválido: seção x-arkhe-contract ausente"]

    ir_align = meta.get("ir_contracts_alignment", {})
    origin_to_data_origin: dict[str, str] = dict(ir_align.get("origin_to_data_origin", {}))
    non_authority_origins: set[str] = set(ir_align.get("non_authority_origins", []))
    experimental_origins: set[str] = set(ir_align.get("experimental_origins", []))
    forbidden_solver_tokens: tuple[str, ...] = tuple(
        str(tok).lower()
        for tok in ir_align.get("forbidden_solver_instrument_tokens_for_experiment", [])
    )
    tolerances = meta.get("numerical_tolerances", {})
    passivity_tol = float(tolerances.get("passivity_sum_tolerance", 0.001))
    bandwidth_tol = float(tolerances.get("bandwidth_thz_tolerance", 0.02))
    rab_tol = float(tolerances.get("rab_percent_tolerance", 0.1))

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
            f"$.schema_version: esperado {EXPECTED_SCHEMA_VERSION!r}, recebido {record.get('schema_version')!r}"
        )
    if record.get("contract_id") != EXPECTED_CONTRACT_ID:
        errors.append(
            f"$.contract_id: esperado {EXPECTED_CONTRACT_ID!r}, recebido {record.get('contract_id')!r}"
        )
    if record.get("reality_extension") != "RealityIR.Physical":
        errors.append(
            f"$.reality_extension: esperado 'RealityIR.Physical', recebido {record.get('reality_extension')!r}"
        )

    id_pattern = re.compile(schema["$defs"]["NonEmptyIdentifier"]["pattern"])
    for field_name in ("record_id", "measurement_or_solver_engine"):
        val = record.get(field_name)
        if not isinstance(val, str) or not id_pattern.match(val):
            errors.append(f"$.{field_name}: identificador inválido: {val!r}")

    doi_pattern = re.compile(top_props["reference_doi"]["pattern"])
    reference_doi = record.get("reference_doi")
    if not isinstance(reference_doi, str) or not doi_pattern.match(reference_doi):
        errors.append(f"$.reference_doi: DOI inválido: {reference_doi!r}")

    device_class = record.get("device_class")
    allowed_device_classes = set(top_props["device_class"]["enum"])
    if device_class not in allowed_device_classes:
        errors.append(f"$.device_class: classe inválida {device_class!r}")

    evidence_origin = record.get("evidence_origin")
    if evidence_origin not in origin_to_data_origin:
        errors.append(f"$.evidence_origin: origem fora do conjunto fechado: {evidence_origin!r}")

    data_origin = record.get("reality_compiler_data_origin")
    expected_data_origin = origin_to_data_origin.get(evidence_origin)
    if expected_data_origin is not None and data_origin != expected_data_origin:
        errors.append(
            "$.reality_compiler_data_origin: inconsistência VVUQ com evidence_origin "
            f"({evidence_origin!r} exige DataOrigin={expected_data_origin!r}, recebido {data_origin!r})"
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

    # Regras normativas de fronteira VVUQ (EMW-VVUQ-I01, I02, I03)
    if evidence_origin in non_authority_origins:
        if authority_eligible is not False:
            errors.append(
                f"EMW-VVUQ-I01: origem não-experimental {evidence_origin!r} não pode ter authority_eligible=True"
            )
        expected_tier = (
            "THEORETICAL_NON_AUTHORITY"
            if evidence_origin == "ANALYTICAL_MODEL"
            else "SIMULATION_NON_AUTHORITY"
        )
        if provenance_tier != expected_tier:
            errors.append(
                f"EMW-VVUQ-I01: origem {evidence_origin!r} exige provenance_tier={expected_tier!r}, "
                f"recebido {provenance_tier!r}"
            )
    elif evidence_origin in experimental_origins:
        if provenance_tier != "EXPERIMENTAL_VERIFIED_CANDIDATE":
            errors.append(
                "EMW-VVUQ-I02: origem experimental exige provenance_tier='EXPERIMENTAL_VERIFIED_CANDIDATE', "
                f"recebido {provenance_tier!r}"
            )
        if not _is_valid_non_placeholder_id(sample_fab_id):
            errors.append(
                "EMW-VVUQ-I02: origem experimental exige sample_fabrication_id válido e não-vazio"
            )
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "EMW-VVUQ-I02: origem experimental exige instrument_calibration_ref válido e não-vazio"
            )
        engine_lower = engine.lower()
        matched_solver_tokens = [tok for tok in forbidden_solver_tokens if tok in engine_lower]
        if matched_solver_tokens:
            errors.append(
                "EMW-VVUQ-I03: promoção epistêmica proibida — motor de simulação/modelo "
                f"{engine!r} (tokens={matched_solver_tokens}) rotulado como {evidence_origin!r}"
            )

    if authority_eligible is True:
        if evidence_origin not in experimental_origins:
            errors.append(
                "EMW-VVUQ-I01: authority_eligible=True exige evidence_origin experimental "
                f"(VNA_EXPERIMENTAL ou THZ_TDS_EXPERIMENTAL), recebido {evidence_origin!r}"
            )
        if not _is_valid_non_placeholder_id(sample_fab_id):
            errors.append(
                "EMW-VVUQ-I02: authority_eligible=True exige sample_fabrication_id válido"
            )
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "EMW-VVUQ-I02: authority_eligible=True exige instrument_calibration_ref válido"
            )

    # Trava específica para Remon et al. (2026) — estudo numérico sem fabricação experimental
    ref_devices = meta.get("reference_devices", {})
    if reference_doi == ref_devices.get("reference_doi") and exp_independent is False:
        if evidence_origin in experimental_origins:
            errors.append(
                "EMW-VVUQ-I03: resultados de Remon et al. (2026, doi:10.1016/j.optlastec.2026.117560) "
                "sem replicação física independente não podem ser promovidos como "
                f"{evidence_origin!r}"
            )
        if authority_eligible is True:
            errors.append(
                "EMW-VVUQ-I03: resultados numéricos de Remon et al. (2026) sem replicação física "
                "independente exigem authority_eligible=False"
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
                "EMW-VVUQ-I01: simulação/modelo analítico não pode declarar "
                "calibration_traceable_to_physical_standard=True"
            )
        elif evidence_origin in experimental_origins and calib_traceable is False:
            errors.append(
                "EMW-VVUQ-I02: medição experimental exige calibration_traceable_to_physical_standard=True"
            )

    # Validação da pilha AIST (Ag5In5Sb60Te30) / MF2 (MgF2, CaF2, SrF2, BaF2) / Au
    stack_def = schema["$defs"]["MaterialStack"]
    stack = record.get("material_stack")
    if _validate_object_keys(
        stack,
        required_keys=set(stack_def["required"]),
        allowed_keys=set(stack_def["properties"].keys()),
        path="$.material_stack",
        errors=errors,
    ):
        if stack.get("pcm_material") != "AIST":
            errors.append(
                f"$.material_stack.pcm_material deve ser 'AIST', recebido {stack.get('pcm_material')!r}"
            )
        expected_stoich = stack_def["properties"]["pcm_stoichiometry"]["const"]
        if stack.get("pcm_stoichiometry") != expected_stoich:
            errors.append(
                f"$.material_stack.pcm_stoichiometry deve ser {expected_stoich!r}, "
                f"recebido {stack.get('pcm_stoichiometry')!r}"
            )
        dielectric_enum = stack_def["properties"]["dielectric_material"].get("enum")
        if not isinstance(dielectric_enum, list) or not dielectric_enum:
            errors.append(
                "contrato inválido: $.material_stack.dielectric_material deve enumerar "
                "espaçadores MF2 específicos (MgF2, CaF2, SrF2 ou BaF2)"
            )
        else:
            allowed_dielectrics = set(dielectric_enum)
            if stack.get("dielectric_material") not in allowed_dielectrics:
                errors.append(
                    f"$.material_stack.dielectric_material deve pertencer ao enum fechado "
                    f"{sorted(allowed_dielectrics)!r} (literal genérico 'MF2' proibido), "
                    f"recebido {stack.get('dielectric_material')!r}"
                )
        if stack.get("ground_plane_material") != "Au":
            errors.append(
                f"$.material_stack.ground_plane_material deve ser 'Au', recebido {stack.get('ground_plane_material')!r}"
            )
        if (
            not isinstance(stack.get("resonator_topology"), str)
            or len(stack["resonator_topology"].strip()) < 3
        ):
            errors.append("$.material_stack.resonator_topology deve ser string não-vazia")
        if (
            not isinstance(stack.get("thermal_tuning_model"), str)
            or len(stack["thermal_tuning_model"].strip()) < 3
        ):
            errors.append("$.material_stack.thermal_tuning_model deve ser string não-vazia")
        if stack.get("phase_state") not in set(stack_def["properties"]["phase_state"]["enum"]):
            errors.append(f"$.material_stack.phase_state inválido: {stack.get('phase_state')!r}")
        for pos_field in ("period_p1_um", "pcm_thickness_t_aist1_um", "temperature_k"):
            val = stack.get(pos_field)
            if not _is_finite_number(val) or val <= 0:
                errors.append(
                    f"$.material_stack.{pos_field} deve ser número finito > 0, recebido {val!r}"
                )
        sigma_val = stack.get("sigma_aist_s_per_m")
        if not _is_finite_number(sigma_val) or sigma_val < 0:
            errors.append(
                f"$.material_stack.sigma_aist_s_per_m deve ser número finito >= 0, recebido {sigma_val!r}"
            )

    # Validação de métricas eletromagnéticas, banda, RAB, PCR, ângulo e passividade
    metrics_def = schema["$defs"]["ElectromagneticMetrics"]
    metrics = record.get("electromagnetic_metrics")
    if _validate_object_keys(
        metrics,
        required_keys=set(metrics_def["required"]),
        allowed_keys=set(metrics_def["properties"].keys()),
        path="$.electromagnetic_metrics",
        errors=errors,
    ):
        f_low = metrics.get("f_low_thz")
        f_high = metrics.get("f_high_thz")
        bw = metrics.get("bandwidth_thz")
        rab = metrics.get("rab_percent")

        if not _is_finite_number(f_low) or f_low <= 0:
            errors.append(f"$.electromagnetic_metrics.f_low_thz inválido: {f_low!r}")
        if not _is_finite_number(f_high) or f_high <= 0:
            errors.append(f"$.electromagnetic_metrics.f_high_thz inválido: {f_high!r}")
        if not _is_finite_number(bw) or bw <= 0:
            errors.append(f"$.electromagnetic_metrics.bandwidth_thz inválido: {bw!r}")
        if not _is_finite_number(rab) or not (0.0 <= rab <= 200.0):
            errors.append(f"$.electromagnetic_metrics.rab_percent fora de [0, 200]: {rab!r}")

        if _is_finite_number(f_low) and _is_finite_number(f_high) and f_low > 0 and f_high > 0:
            if f_high <= f_low:
                errors.append(
                    f"EMW-VVUQ-I05: f_high_thz ({f_high}) deve ser estritamente maior que f_low_thz ({f_low})"
                )
            else:
                expected_bw = f_high - f_low
                if _is_finite_number(bw) and abs(bw - expected_bw) > bandwidth_tol:
                    errors.append(
                        f"EMW-VVUQ-I05: bandwidth_thz ({bw}) diverge de f_high - f_low ({expected_bw:.4f})"
                    )
                expected_rab = 200.0 * expected_bw / (f_high + f_low)
                if _is_finite_number(rab) and abs(rab - expected_rab) > rab_tol:
                    errors.append(
                        f"EMW-VVUQ-I05: rab_percent ({rab}) diverge do valor analítico ({expected_rab:.2f}%)"
                    )

        theta = metrics.get("incidence_angle_deg")
        theta_max = metrics.get("max_stable_incidence_angle_deg")
        if not _is_finite_number(theta) or not (0.0 <= theta < 90.0):
            errors.append(
                f"EMW-VVUQ-I05: incidence_angle_deg deve estar em [0, 90), recebido {theta!r}"
            )
        if not _is_finite_number(theta_max) or not (0.0 <= theta_max < 90.0):
            errors.append(
                f"EMW-VVUQ-I05: max_stable_incidence_angle_deg deve estar em [0, 90), recebido {theta_max!r}"
            )

        abs_min = metrics.get("absorption_min_in_band")
        if abs_min is not None:
            if not _is_finite_number(abs_min) or not (0.0 <= abs_min <= 1.0):
                errors.append(f"EMW-VVUQ-I04: absorption_min_in_band fora de [0, 1]: {abs_min!r}")
        elif device_class == "MMPA_ABSORBER":
            errors.append("MMPA_ABSORBER exige absorption_min_in_band não-nulo")

        pcr_min = metrics.get("pcr_min_in_band")
        pcr_max = metrics.get("pcr_max_in_band")
        for pcr_name, pcr_val in (("pcr_min_in_band", pcr_min), ("pcr_max_in_band", pcr_max)):
            if pcr_val is not None and (
                not _is_finite_number(pcr_val) or not (0.0 <= pcr_val <= 1.0)
            ):
                errors.append(f"EMW-VVUQ-I04: {pcr_name} fora da faixa física [0, 1]: {pcr_val!r}")
        if device_class == "CROSS_POLARIZATION_CONVERTER" and (pcr_min is None or pcr_max is None):
            errors.append("CROSS_POLARIZATION_CONVERTER exige pcr_min_in_band e pcr_max_in_band")
        if (
            pcr_min is not None
            and pcr_max is not None
            and _is_finite_number(pcr_min)
            and _is_finite_number(pcr_max)
            and pcr_min > pcr_max
        ):
            errors.append(
                f"EMW-VVUQ-I04: pcr_min_in_band ({pcr_min}) não pode exceder pcr_max_in_band ({pcr_max})"
            )

        # Passividade eletromagnética estrita (EMW-VVUQ-I04)
        passivity_def = schema["$defs"]["PassivitySample"]
        passivity = metrics.get("passivity_sample")
        if _validate_object_keys(
            passivity,
            required_keys=set(passivity_def["required"]),
            allowed_keys=set(passivity_def["properties"].keys()),
            path="$.electromagnetic_metrics.passivity_sample",
            errors=errors,
        ):
            for pfield in (
                "reflectance",
                "transmittance",
                "absorptance",
                "s11_mag_sq",
                "s21_mag_sq",
            ):
                pval = passivity.get(pfield)
                if not _is_finite_number(pval) or not (0.0 <= pval <= 1.0):
                    errors.append(
                        f"EMW-VVUQ-I04: passivity_sample.{pfield} fora de [0, 1]: {pval!r}"
                    )
            r_val = passivity.get("reflectance")
            t_val = passivity.get("transmittance")
            a_val = passivity.get("absorptance")
            if _is_finite_number(r_val) and _is_finite_number(t_val) and _is_finite_number(a_val):
                total_energy = r_val + t_val + a_val
                if total_energy > 1.0 + passivity_tol:
                    errors.append(
                        f"EMW-VVUQ-I04: violação de passividade R + T + A = {total_energy:.4f} > 1"
                    )
            s11_sq = passivity.get("s11_mag_sq")
            s21_sq = passivity.get("s21_mag_sq")
            if _is_finite_number(s11_sq) and _is_finite_number(s21_sq):
                scatter_sum = s11_sq + s21_sq
                if scatter_sum > 1.0 + passivity_tol:
                    errors.append(
                        f"EMW-VVUQ-I04: violação de passividade |S11|^2 + |S21|^2 = {scatter_sum:.4f} > 1"
                    )

    return errors


# ---------------------------------------------------------------------------
# Fixtures canônicas (Remon et al. 2026 — simulação CST — e medição THz-TDS)
# ---------------------------------------------------------------------------


def _fixture_remon_2026_mmpa_cst() -> dict[str, Any]:
    """Fixture positiva: absorvedor MMPA de Remon et al. (2026) em simulação CST não-autoridade."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "remon-2026-mmpa-cst-001",
        "device_class": "MMPA_ABSORBER",
        "reference_doi": REMON_2026_DOI,
        "evidence_origin": "CST_FULL_WAVE",
        "reality_compiler_data_origin": "simulation",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "SIMULATION_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "CST-Studio-Suite-FullWave-2025",
        "experimental_replication_independent_of_reference": False,
        "material_stack": {
            "resonator_topology": "SSRR + dual C-type SSRR",
            "pcm_material": "AIST",
            "pcm_stoichiometry": EXPECTED_AIST_STOICHIOMETRY,
            "dielectric_material": "MgF2",
            "ground_plane_material": "Au",
            "period_p1_um": 24.0,
            "pcm_thickness_t_aist1_um": 1.8,
            "phase_state": "CRYSTALLINE",
            "temperature_k": 473.15,
            "sigma_aist_s_per_m": 150000.0,
            "thermal_tuning_model": "sigma_AIST(T)-thermal-phase-transition",
        },
        "electromagnetic_metrics": {
            "f_low_thz": 4.01,
            "f_high_thz": 10.52,
            "bandwidth_thz": 6.51,
            "rab_percent": 89.61,
            "absorption_min_in_band": 0.905,
            "pcr_min_in_band": None,
            "pcr_max_in_band": None,
            "incidence_angle_deg": 0.0,
            "max_stable_incidence_angle_deg": 40.0,
            "passivity_sample": {
                "reflectance": 0.075,
                "transmittance": 0.0,
                "absorptance": 0.925,
                "s11_mag_sq": 0.075,
                "s21_mag_sq": 0.0,
            },
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_remon_2026_pcr_cst() -> dict[str, Any]:
    """Fixture positiva: conversor de polarização cruzada (SRR assimétrico) de Remon et al. (2026)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "remon-2026-pcr-srr-cst-001",
        "device_class": "CROSS_POLARIZATION_CONVERTER",
        "reference_doi": REMON_2026_DOI,
        "evidence_origin": "CST_FULL_WAVE",
        "reality_compiler_data_origin": "simulation",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "SIMULATION_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "CST-Studio-Suite-FullWave-2025",
        "experimental_replication_independent_of_reference": False,
        "material_stack": {
            "resonator_topology": "SRR assimétrico",
            "pcm_material": "AIST",
            "pcm_stoichiometry": EXPECTED_AIST_STOICHIOMETRY,
            "dielectric_material": "MgF2",
            "ground_plane_material": "Au",
            "period_p1_um": 24.0,
            "pcm_thickness_t_aist1_um": 1.8,
            "phase_state": "AMORPHOUS",
            "temperature_k": 300.0,
            "sigma_aist_s_per_m": 10.0,
            "thermal_tuning_model": "sigma_AIST(T)-thermal-phase-transition",
        },
        "electromagnetic_metrics": {
            "f_low_thz": 2.84,
            "f_high_thz": 6.28,
            "bandwidth_thz": 3.44,
            "rab_percent": 75.44,
            "absorption_min_in_band": None,
            "pcr_min_in_band": 0.81,
            "pcr_max_in_band": 0.98,
            "incidence_angle_deg": 40.0,
            "max_stable_incidence_angle_deg": 40.0,
            "passivity_sample": {
                "reflectance": 0.91,
                "transmittance": 0.0,
                "absorptance": 0.09,
                "s11_mag_sq": 0.91,
                "s21_mag_sq": 0.0,
            },
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_independent_thz_tds_experimental() -> dict[str, Any]:
    """Fixture positiva: medição física independente THz-TDS com lote fabricado e calibração."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "lab-thz-tds-aist-mmpa-2026-001",
        "device_class": "MMPA_ABSORBER",
        "reference_doi": REMON_2026_DOI,
        "evidence_origin": "THZ_TDS_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_fabrication_id": "FAB-AIST-MGF2-AU-LOT-2026-042",
        "instrument_calibration_ref": "CAL-THZ-TDS-AU-MIRROR-ISO17025-2026-09",
        "measurement_or_solver_engine": "Menlo-TERA-K15-THz-TDS-ReflectionBench",
        "experimental_replication_independent_of_reference": True,
        "material_stack": {
            "resonator_topology": "SSRR + dual C-type SSRR",
            "pcm_material": "AIST",
            "pcm_stoichiometry": EXPECTED_AIST_STOICHIOMETRY,
            "dielectric_material": "MgF2",
            "ground_plane_material": "Au",
            "period_p1_um": 24.0,
            "pcm_thickness_t_aist1_um": 1.8,
            "phase_state": "CRYSTALLINE",
            "temperature_k": 473.15,
            "sigma_aist_s_per_m": 148000.0,
            "thermal_tuning_model": "sigma_AIST(T)-measured-four-point-probe",
        },
        "electromagnetic_metrics": {
            "f_low_thz": 4.05,
            "f_high_thz": 10.45,
            "bandwidth_thz": 6.40,
            "rab_percent": 88.28,
            "absorption_min_in_band": 0.902,
            "pcr_min_in_band": None,
            "pcr_max_in_band": None,
            "incidence_angle_deg": 10.0,
            "max_stable_incidence_angle_deg": 40.0,
            "passivity_sample": {
                "reflectance": 0.088,
                "transmittance": 0.0,
                "absorptance": 0.912,
                "s11_mag_sq": 0.088,
                "s21_mag_sq": 0.0,
            },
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


def test_rejects_generic_mf2_and_validates_aist_stoichiometry() -> None:
    """Rejeita literal genérico 'MF2' e estequiometria incorreta; aceita Ag5In5Sb60Te30 e enum MF2."""
    contract = _load_contract()

    # 1. Verifica definição fechada diretamente no JSON Schema canônico em disco
    assert EXPECTED_AIST_STOICHIOMETRY in contract["description"]
    material_stack_def = contract["$defs"]["MaterialStack"]
    assert (
        EXPECTED_AIST_STOICHIOMETRY
        in material_stack_def["properties"]["pcm_material"]["description"]
    )
    assert "pcm_stoichiometry" in material_stack_def["required"]
    assert material_stack_def["properties"]["pcm_stoichiometry"]["const"] == (
        EXPECTED_AIST_STOICHIOMETRY
    )
    dielectric_prop = material_stack_def["properties"]["dielectric_material"]
    assert "const" not in dielectric_prop
    assert dielectric_prop["enum"] == list(EXPECTED_MF2_DIELECTRIC_MATERIALS)
    assert "MF2" not in dielectric_prop["enum"]
    refs = contract["x-arkhe-contract"]["reference_devices"]
    assert refs["pcm_stoichiometry"] == EXPECTED_AIST_STOICHIOMETRY
    assert refs["dielectric_spacers"] == list(EXPECTED_MF2_DIELECTRIC_MATERIALS)
    assert "Ag3In4Sb76Te17" not in json.dumps(contract, ensure_ascii=False)

    # 2. Aceita todos os quatro fluoretos alcalino-terrosos físicos com Ag5In5Sb60Te30
    for fluoride in EXPECTED_MF2_DIELECTRIC_MATERIALS:
        valid_record = copy.deepcopy(_fixture_remon_2026_mmpa_cst())
        valid_record["material_stack"]["pcm_stoichiometry"] = EXPECTED_AIST_STOICHIOMETRY
        valid_record["material_stack"]["dielectric_material"] = fluoride
        assert validate_emw_thz_pcm_aist_record(valid_record, contract) == [], (
            f"Fluoreto físico válido {fluoride!r} deveria ser aceito"
        )

    # 3. Rejeita fail-closed o literal genérico 'MF2' e dielétricos fora do enum
    for invalid_dielectric in ("MF2", "SiO2", "BeF2", ""):
        bad_dielectric = copy.deepcopy(_fixture_remon_2026_mmpa_cst())
        bad_dielectric["material_stack"]["dielectric_material"] = invalid_dielectric
        errors = validate_emw_thz_pcm_aist_record(bad_dielectric, contract)
        assert errors, f"dielectric_material={invalid_dielectric!r} deveria falhar fechado"
        assert any("dielectric_material" in err for err in errors)

    # 4. Rejeita fail-closed estequiometria divergente (incluindo Ag3In4Sb76Te17) e campo ausente
    for bad_stoich in ("Ag3In4Sb76Te17", "Ge2Sb2Te5", ""):
        wrong_stoich = copy.deepcopy(_fixture_remon_2026_mmpa_cst())
        wrong_stoich["material_stack"]["pcm_stoichiometry"] = bad_stoich
        errors = validate_emw_thz_pcm_aist_record(wrong_stoich, contract)
        assert errors, f"pcm_stoichiometry={bad_stoich!r} deveria falhar fechado"
        assert any("pcm_stoichiometry" in err for err in errors)

    missing_stoich = copy.deepcopy(_fixture_remon_2026_mmpa_cst())
    del missing_stoich["material_stack"]["pcm_stoichiometry"]
    errors_missing = validate_emw_thz_pcm_aist_record(missing_stoich, contract)
    assert errors_missing
    assert any("pcm_stoichiometry" in err for err in errors_missing)


def test_rejects_cst_fullwave_promoted_as_thz_tds_experimental() -> None:
    """Rejeita promoção adversarial de simulação CST de Remon 2026 como THZ_TDS_EXPERIMENTAL."""
    contract = _load_contract()

    # Caso 1: tentativa direta de rotular o registro CST de Remon 2026 como THZ_TDS_EXPERIMENTAL
    laundered = copy.deepcopy(_fixture_remon_2026_mmpa_cst())
    laundered["evidence_origin"] = "THZ_TDS_EXPERIMENTAL"
    laundered["reality_compiler_data_origin"] = "experiment"
    laundered["provenance_tier"] = "EXPERIMENTAL_VERIFIED_CANDIDATE"
    laundered["authority_eligible"] = True
    laundered["sample_fabrication_id"] = "FAB-FORGED-FROM-CST-001"
    laundered["instrument_calibration_ref"] = "CAL-FORGED-FROM-CST-001"
    laundered["vvuq_boundary"]["calibration_traceable_to_physical_standard"] = True

    errors = validate_emw_thz_pcm_aist_record(laundered, contract)
    assert errors, "Promoção de simulação CST para THZ_TDS_EXPERIMENTAL deveria falhar fechado"
    assert any("EMW-VVUQ-I03" in err for err in errors)

    # Caso 2: mesmo com motor FEM/CST mascarado em replicação declarada, token de solver bloqueia
    laundered_solver = copy.deepcopy(_fixture_independent_thz_tds_experimental())
    laundered_solver["measurement_or_solver_engine"] = "CST-Studio-FullWave-Export"
    errors_solver = validate_emw_thz_pcm_aist_record(laundered_solver, contract)
    assert errors_solver, "Motor CST rotulado como THZ_TDS_EXPERIMENTAL deveria ser rejeitado"
    assert any("EMW-VVUQ-I03" in err for err in errors_solver)


def test_remon_2026_mmpa_and_pcr_fixtures_enforce_non_authority_simulation_tier() -> None:
    """Valida que os dois dispositivos de Remon 2026 passam apenas na camada simulação não-autoridade."""
    contract = _load_contract()

    mmpa = _fixture_remon_2026_mmpa_cst()
    pcr = _fixture_remon_2026_pcr_cst()

    assert validate_emw_thz_pcm_aist_record(mmpa, contract) == []
    assert validate_emw_thz_pcm_aist_record(pcr, contract) == []

    # Confirma parâmetros numéricos canônicos de Remon et al. (2026)
    assert mmpa["material_stack"]["period_p1_um"] == pytest.approx(24.0)
    assert mmpa["material_stack"]["pcm_thickness_t_aist1_um"] == pytest.approx(1.8)
    assert mmpa["electromagnetic_metrics"]["f_low_thz"] == pytest.approx(4.01)
    assert mmpa["electromagnetic_metrics"]["f_high_thz"] == pytest.approx(10.52)
    assert mmpa["electromagnetic_metrics"]["bandwidth_thz"] == pytest.approx(6.51)
    assert mmpa["electromagnetic_metrics"]["rab_percent"] == pytest.approx(89.61)
    assert mmpa["electromagnetic_metrics"]["absorption_min_in_band"] > 0.90

    assert pcr["electromagnetic_metrics"]["f_low_thz"] == pytest.approx(2.84)
    assert pcr["electromagnetic_metrics"]["f_high_thz"] == pytest.approx(6.28)
    assert pcr["electromagnetic_metrics"]["bandwidth_thz"] == pytest.approx(3.44)
    assert pcr["electromagnetic_metrics"]["pcr_min_in_band"] > 0.80
    assert pcr["electromagnetic_metrics"]["max_stable_incidence_angle_deg"] == pytest.approx(40.0)

    # Tentar promover qualquer um dos dois para authority_eligible=True falha fechado
    for fixture in (mmpa, pcr):
        promoted = copy.deepcopy(fixture)
        promoted["authority_eligible"] = True
        errors = validate_emw_thz_pcm_aist_record(promoted, contract)
        assert errors, (
            "Dispositivo de simulação CST não pode ser promovido a authority_eligible=True"
        )
        assert any("EMW-VVUQ-I01" in err for err in errors)


def test_rejects_experimental_claim_without_fabrication_and_calibration_ids() -> None:
    """Rejeita alegação experimental ou authority_eligible=True sem sample_fabrication_id e instrument_calibration_ref."""
    contract = _load_contract()

    # Sem sample_fabrication_id
    missing_fab = copy.deepcopy(_fixture_independent_thz_tds_experimental())
    missing_fab["sample_fabrication_id"] = None
    errors_fab = validate_emw_thz_pcm_aist_record(missing_fab, contract)
    assert errors_fab
    assert any("sample_fabrication_id" in err for err in errors_fab)

    # Sem instrument_calibration_ref
    missing_cal = copy.deepcopy(_fixture_independent_thz_tds_experimental())
    missing_cal["instrument_calibration_ref"] = None
    errors_cal = validate_emw_thz_pcm_aist_record(missing_cal, contract)
    assert errors_cal
    assert any("instrument_calibration_ref" in err for err in errors_cal)

    # Placeholders vazios ou 'N/A' também falham fechado
    placeholder_ids = copy.deepcopy(_fixture_independent_thz_tds_experimental())
    placeholder_ids["evidence_origin"] = "VNA_EXPERIMENTAL"
    placeholder_ids["sample_fabrication_id"] = "N/A"
    placeholder_ids["instrument_calibration_ref"] = "TBD"
    errors_placeholder = validate_emw_thz_pcm_aist_record(placeholder_ids, contract)
    assert len(errors_placeholder) >= 2
    assert any("sample_fabrication_id" in err for err in errors_placeholder)
    assert any("instrument_calibration_ref" in err for err in errors_placeholder)


# ---------------------------------------------------------------------------
# Testes adicionais de integridade do contrato e casos positivos/adversariais
# ---------------------------------------------------------------------------


def test_contract_schema_structure_and_remon_2026_reference_parameters() -> None:
    """Verifica fechamento recursivo do JSON Schema, alinhamento ir_contracts.py e referência Remon 2026."""
    contract = _load_contract()

    assert contract["$schema"] == EXPECTED_DRAFT
    assert contract["x-arkhe-contract"]["contract_id"] == EXPECTED_CONTRACT_ID
    assert contract["x-arkhe-contract"]["reality_extension"] == "RealityIR.Physical"

    closed_errors: list[str] = []
    _check_closed_objects(contract, "$", closed_errors)
    assert closed_errors == [], f"Objetos abertos detectados no schema: {closed_errors}"

    enum_origins = set(contract["properties"]["evidence_origin"]["enum"])
    assert enum_origins == EXPECTED_EVIDENCE_ORIGINS

    ir_align = contract["x-arkhe-contract"]["ir_contracts_alignment"]
    assert (
        ir_align["canonical_source"]
        == "rafael-arkhe/arkhe-chain/python/reality_compiler/ir_contracts.py"
    )
    assert set(ir_align["origin_to_data_origin"].keys()) == EXPECTED_EVIDENCE_ORIGINS
    assert ir_align["origin_to_data_origin"]["CST_FULL_WAVE"] == "simulation"
    assert ir_align["origin_to_data_origin"]["ANALYTICAL_MODEL"] == "theoretical"
    assert ir_align["origin_to_data_origin"]["THZ_TDS_EXPERIMENTAL"] == "experiment"
    assert ir_align["origin_to_data_origin"]["VNA_EXPERIMENTAL"] == "experiment"

    refs = contract["x-arkhe-contract"]["reference_devices"]
    assert refs["reference_doi"] == REMON_2026_DOI
    assert refs["paper_authority_eligible"] is False
    assert refs["mmpa_absorber"]["p1_um"] == pytest.approx(24.0)
    assert refs["mmpa_absorber"]["t_aist1_um"] == pytest.approx(1.8)
    assert refs["mmpa_absorber"]["rab_percent"] == pytest.approx(89.61)
    assert refs["cross_polarization_converter"]["max_stable_incidence_angle_deg"] == pytest.approx(
        40.0
    )


def test_accepts_independent_thz_tds_experimental_fixture_with_fabrication_and_calibration() -> (
    None
):
    """Aceita fixture positiva THz-TDS com amostra fabricada, calibração rastreável e authority_eligible=True."""
    contract = _load_contract()
    record = _fixture_independent_thz_tds_experimental()
    assert validate_emw_thz_pcm_aist_record(record, contract) == []


@pytest.mark.parametrize(
    ("origin", "expected_data_origin", "solver_name"),
    [
        ("FEM_FULL_WAVE", "simulation", "COMSOL-RF-FEM-6.2"),
        ("FDTD_FULL_WAVE", "simulation", "Lumerical-FDTD-2025"),
        ("ANALYTICAL_MODEL", "theoretical", "Equivalent-Circuit-Analytical-v1"),
    ],
)
def test_rejects_fem_fdtd_and_analytical_promoted_to_vna_or_authority(
    origin: str,
    expected_data_origin: str,
    solver_name: str,
) -> None:
    """Rejeita promoção de FEM, FDTD ou modelo analítico para autoridade ou VNA_EXPERIMENTAL."""
    contract = _load_contract()

    # 1. Tentativa de authority_eligible=True com origem numérica/analítica
    bad_auth = copy.deepcopy(_fixture_remon_2026_mmpa_cst())
    bad_auth["evidence_origin"] = origin
    bad_auth["reality_compiler_data_origin"] = expected_data_origin
    bad_auth["provenance_tier"] = (
        "THEORETICAL_NON_AUTHORITY" if origin == "ANALYTICAL_MODEL" else "SIMULATION_NON_AUTHORITY"
    )
    bad_auth["measurement_or_solver_engine"] = solver_name
    bad_auth["authority_eligible"] = True
    errors_auth = validate_emw_thz_pcm_aist_record(bad_auth, contract)
    assert errors_auth
    assert any("EMW-VVUQ-I01" in err for err in errors_auth)

    # 2. Tentativa de mascarar solver FEM/FDTD/analítico como VNA_EXPERIMENTAL
    bad_vna = copy.deepcopy(_fixture_independent_thz_tds_experimental())
    bad_vna["evidence_origin"] = "VNA_EXPERIMENTAL"
    bad_vna["measurement_or_solver_engine"] = solver_name
    errors_vna = validate_emw_thz_pcm_aist_record(bad_vna, contract)
    assert errors_vna
    assert any("EMW-VVUQ-I03" in err for err in errors_vna)


@pytest.mark.parametrize(
    ("mutator_desc", "patch"),
    [
        (
            "R+T+A > 1",
            ("passivity", {"reflectance": 0.35, "transmittance": 0.0, "absorptance": 0.72}),
        ),
        ("|S11|^2+|S21|^2 > 1", ("passivity", {"s11_mag_sq": 0.8, "s21_mag_sq": 0.3})),
        ("PCR > 1", ("pcr", {"pcr_min_in_band": 0.85, "pcr_max_in_band": 1.05})),
        ("PCR < 0", ("pcr", {"pcr_min_in_band": -0.05, "pcr_max_in_band": 0.90})),
        ("PCR NaN", ("pcr", {"pcr_min_in_band": float("nan"), "pcr_max_in_band": 0.90})),
    ],
)
def test_rejects_passivity_violation_and_out_of_range_pcr(
    mutator_desc: str,
    patch: tuple[str, dict[str, Any]],
) -> None:
    """Rejeita violações de passividade energética e valores de PCR fora de [0, 1]."""
    contract = _load_contract()
    kind, values = patch
    record = (
        copy.deepcopy(_fixture_remon_2026_mmpa_cst())
        if kind == "passivity"
        else copy.deepcopy(_fixture_remon_2026_pcr_cst())
    )
    if kind == "passivity":
        record["electromagnetic_metrics"]["passivity_sample"].update(values)
    else:
        record["electromagnetic_metrics"].update(values)

    errors = validate_emw_thz_pcm_aist_record(record, contract)
    assert errors, f"Violação física ({mutator_desc}) deveria ser rejeitada"
    assert any("EMW-VVUQ-I04" in err for err in errors)


def test_rejects_invalid_incidence_angle_bandwidth_rab_and_extra_fields() -> None:
    """Rejeita ângulo de incidência inválido, inconsistência espectral de banda/RAB e campo extra."""
    contract = _load_contract()

    # Ângulo >= 90 graus
    bad_angle = copy.deepcopy(_fixture_remon_2026_pcr_cst())
    bad_angle["electromagnetic_metrics"]["incidence_angle_deg"] = 90.0
    errors_angle = validate_emw_thz_pcm_aist_record(bad_angle, contract)
    assert any("incidence_angle_deg" in err for err in errors_angle)

    # Inconsistência entre banda e RAB
    bad_rab = copy.deepcopy(_fixture_remon_2026_mmpa_cst())
    bad_rab["electromagnetic_metrics"]["rab_percent"] = 120.0
    errors_rab = validate_emw_thz_pcm_aist_record(bad_rab, contract)
    assert any("rab_percent" in err for err in errors_rab)

    # Campo extra desconhecido rejeitado por additionalProperties=false
    extra_field = copy.deepcopy(_fixture_remon_2026_mmpa_cst())
    extra_field["unverified_bypass_flag"] = True
    errors_extra = validate_emw_thz_pcm_aist_record(extra_field, contract)
    assert any("additionalProperties=false" in err for err in errors_extra)
