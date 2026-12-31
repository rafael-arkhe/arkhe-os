"""Validador fail-closed e suíte consumidora para ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1.

Valida diretamente do disco o contrato canônico
`docs/contracts/ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1.json` utilizando a biblioteca
padrão do Python + `pytest` e `jsonschema` (compatível com
`.github/workflows/contracts-guard.yml`).

Garante:
- fechamento estrutural recursivo (`additionalProperties: false`);
- fronteira VVUQ alinhada a `arkhe-chain/python/reality_compiler/ir_contracts.py`
  (`DataOrigin.SIMULATION`/`THEORETICAL` != `DataOrigin.EXPERIMENT`,
  `FORBIDDEN_PROMOTION_SOURCES`, `SYNTHETIC_ORIGINS`, `RealityExtension.PHYSICAL`);
- bloqueio fail-closed de promoção epistêmica de simulações full-wave banda Ka
  (`CST`/`HFSS`/`FEM`/`FDTD`, ref. `doi:10.3390/s25113545`) ou proxies dielétricos
  a validação experimental de particulados ou `authority_eligible=true`;
- confinamento estrito na banda Ka (`26,5–40,0 GHz`), passividade (`|S11|^2 + |S21|^2 <= 1`),
  consistência de VSWR, eficiência de radiação/total e ganho <= diretividade.
"""

from __future__ import annotations

import copy
import json
import math
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_CONTRACT_ID = "ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.emw.kaband.mtm.antenna.v0.1"
SENSORS_2025_DOI = "10.3390/s25113545"

KA_MIN_GHZ = 26.5
KA_MAX_GHZ = 40.0

EXPECTED_EVIDENCE_ORIGINS: frozenset[str] = frozenset(
    {
        "CST_FULL_WAVE",
        "HFSS_FULL_WAVE",
        "FEM_FULL_WAVE",
        "FDTD_FULL_WAVE",
        "ANALYTICAL_MODEL",
        "VNA_EXPERIMENTAL",
        "ANECHOIC_CHAMBER_EXPERIMENTAL",
        "AEROSOL_CHAMBER_VNA_EXPERIMENTAL",
    }
)
EXPECTED_STRICT_SEPARATION_FROM: frozenset[str] = frozenset(
    {
        "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1",
        "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1",
        "ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1",
        "ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1",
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


def validate_emw_kaband_mtm_antenna_record(
    record: Any,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """Validador fail-closed (stdlib-only) contra ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1.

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
    bw_tol = float(tolerances.get("bandwidth_ghz_tolerance", 0.05))
    fbw_tol = float(tolerances.get("fractional_bandwidth_percent_tolerance", 0.2))
    vswr_tol = float(tolerances.get("vswr_tolerance", 0.05))
    gain_tol = float(tolerances.get("gain_directivity_db_tolerance", 0.1))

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

    # Identificadores e constantes raiz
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

    doi_pattern = re.compile(top_props["reference_doi"]["pattern"])
    reference_doi = record.get("reference_doi")
    if not isinstance(reference_doi, str) or not doi_pattern.match(reference_doi):
        errors.append(f"$.reference_doi: DOI inválido: {reference_doi!r}")

    evidence_origin = record.get("evidence_origin")
    if evidence_origin not in origin_to_data_origin:
        errors.append(f"$.evidence_origin: origem fora do conjunto fechado: {evidence_origin!r}")

    data_origin = record.get("reality_compiler_data_origin")
    expected_data_origin = origin_to_data_origin.get(evidence_origin)
    if expected_data_origin is not None and data_origin != expected_data_origin:
        errors.append(
            "$.reality_compiler_data_origin: inconsistência VVUQ com evidence_origin "
            f"({evidence_origin!r} exige DataOrigin={expected_data_origin!r}, "
            f"recebido {data_origin!r})"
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

    # Regras normativas de fronteira VVUQ (KA-VVUQ-I01, I02, I03)
    if evidence_origin in non_authority_origins:
        if authority_eligible is not False:
            errors.append(
                f"KA-VVUQ-I01: origem não-experimental {evidence_origin!r} não pode ter "
                "authority_eligible=True"
            )
        expected_tier = (
            "THEORETICAL_NON_AUTHORITY"
            if evidence_origin == "ANALYTICAL_MODEL"
            else "SIMULATION_NON_AUTHORITY"
        )
        if provenance_tier != expected_tier:
            errors.append(
                f"KA-VVUQ-I01: origem {evidence_origin!r} exige provenance_tier={expected_tier!r}, "
                f"recebido {provenance_tier!r}"
            )
    elif evidence_origin in experimental_origins:
        if provenance_tier != "EXPERIMENTAL_VERIFIED_CANDIDATE":
            errors.append(
                "KA-VVUQ-I02: origem experimental exige "
                "provenance_tier='EXPERIMENTAL_VERIFIED_CANDIDATE', "
                f"recebido {provenance_tier!r}"
            )
        if not _is_valid_non_placeholder_id(sample_fab_id):
            errors.append(
                "KA-VVUQ-I02: origem experimental exige sample_fabrication_id válido e não-vazio"
            )
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "KA-VVUQ-I02: origem experimental exige instrument_calibration_ref válido e "
                "não-vazio"
            )
        engine_lower = engine.lower()
        matched_solver_tokens = [tok for tok in forbidden_solver_tokens if tok in engine_lower]
        if matched_solver_tokens:
            errors.append(
                "KA-VVUQ-I03: promoção epistêmica proibida — motor de simulação/modelo "
                f"{engine!r} (tokens={matched_solver_tokens}) rotulado como {evidence_origin!r}"
            )

    if authority_eligible is True:
        if evidence_origin not in experimental_origins:
            errors.append(
                "KA-VVUQ-I01: authority_eligible=True exige evidence_origin experimental, "
                f"recebido {evidence_origin!r}"
            )
        if not _is_valid_non_placeholder_id(sample_fab_id):
            errors.append("KA-VVUQ-I02: authority_eligible=True exige sample_fabrication_id válido")
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "KA-VVUQ-I02: authority_eligible=True exige instrument_calibration_ref válido"
            )

    # Trava para estudo de referência sem replicação física independente
    ref_study = meta.get("reference_study", {})
    if reference_doi == ref_study.get("reference_doi") and exp_independent is False:
        if evidence_origin in experimental_origins:
            errors.append(
                "KA-VVUQ-I03: resultados de referência (doi:10.3390/s25113545) sem replicação "
                f"física independente não podem ser promovidos como {evidence_origin!r}"
            )
        if authority_eligible is True:
            errors.append(
                "KA-VVUQ-I03: resultados de referência (doi:10.3390/s25113545) sem replicação "
                "física independente exigem authority_eligible=False"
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
                "KA-VVUQ-I01: simulação/modelo analítico não pode declarar "
                "calibration_traceable_to_physical_standard=True"
            )
        elif evidence_origin in experimental_origins and calib_traceable is False:
            errors.append(
                "KA-VVUQ-I02: medição experimental exige "
                "calibration_traceable_to_physical_standard=True"
            )

    # Validação de antenna_design
    design_def = schema["$defs"]["AntennaDesign"]
    design = record.get("antenna_design")
    if _validate_object_keys(
        design,
        required_keys=set(design_def["required"]),
        allowed_keys=set(design_def["properties"].keys()),
        path="$.antenna_design",
        errors=errors,
    ):
        for str_field, min_len in (
            ("mtm_unit_cell_topology", 3),
            ("substrate_material", 2),
            ("metallization_material", 2),
        ):
            sval = design.get(str_field)
            if not isinstance(sval, str) or len(sval.strip()) < min_len:
                errors.append(f"$.antenna_design.{str_field} deve ser string não-vazia")
        if design.get("feed_mechanism") not in set(
            design_def["properties"]["feed_mechanism"]["enum"]
        ):
            errors.append(
                f"$.antenna_design.feed_mechanism inválido: {design.get('feed_mechanism')!r}"
            )
        for pos_field in ("substrate_permittivity_er", "substrate_thickness_mm"):
            pval = design.get(pos_field)
            if not _is_finite_number(pval) or pval <= 0:
                errors.append(
                    f"$.antenna_design.{pos_field} deve ser número finito > 0, recebido {pval!r}"
                )
        tan_d = design.get("substrate_loss_tangent")
        if not _is_finite_number(tan_d) or not (0.0 <= tan_d <= 1.0):
            errors.append(f"$.antenna_design.substrate_loss_tangent fora de [0, 1]: {tan_d!r}")

    # Validação de ka_band_metrics (KA-VVUQ-I04, KA-VVUQ-I05)
    metrics_def = schema["$defs"]["KaBandMetrics"]
    metrics = record.get("ka_band_metrics")
    if _validate_object_keys(
        metrics,
        required_keys=set(metrics_def["required"]),
        allowed_keys=set(metrics_def["properties"].keys()),
        path="$.ka_band_metrics",
        errors=errors,
    ):
        f_low = metrics.get("f_low_ghz")
        f_high = metrics.get("f_high_ghz")
        f_res = metrics.get("resonant_frequency_ghz")
        bw = metrics.get("bandwidth_ghz")
        fbw = metrics.get("fractional_bandwidth_percent")

        for fname, fval in (
            ("f_low_ghz", f_low),
            ("f_high_ghz", f_high),
            ("resonant_frequency_ghz", f_res),
        ):
            if not _is_finite_number(fval) or not (KA_MIN_GHZ <= fval <= KA_MAX_GHZ):
                errors.append(
                    f"KA-VVUQ-I04: {fname} ({fval!r}) fora da banda Ka [{KA_MIN_GHZ}, {KA_MAX_GHZ}] GHz"
                )

        if _is_finite_number(f_low) and _is_finite_number(f_high):
            if f_high <= f_low:
                errors.append(
                    f"KA-VVUQ-I04: f_high_ghz ({f_high}) deve ser estritamente maior que f_low_ghz ({f_low})"
                )
            else:
                if _is_finite_number(f_res) and not (f_low <= f_res <= f_high):
                    errors.append(
                        f"KA-VVUQ-I04: resonant_frequency_ghz ({f_res}) fora de [{f_low}, {f_high}] GHz"
                    )
                expected_bw = f_high - f_low
                if not _is_finite_number(bw) or abs(bw - expected_bw) > bw_tol:
                    errors.append(
                        f"KA-VVUQ-I04: bandwidth_ghz ({bw!r}) diverge de f_high - f_low ({expected_bw:.4f})"
                    )
                expected_fbw = 200.0 * expected_bw / (f_high + f_low)
                if not _is_finite_number(fbw) or abs(fbw - expected_fbw) > fbw_tol:
                    errors.append(
                        f"KA-VVUQ-I04: fractional_bandwidth_percent ({fbw!r}) diverge do valor "
                        f"analítico ({expected_fbw:.2f}%)"
                    )

        s11_db = metrics.get("s11_min_db")
        vswr = metrics.get("vswr_at_resonance")
        s11_sq = metrics.get("s11_mag_sq")
        s21_sq = metrics.get("s21_mag_sq")
        directivity = metrics.get("directivity_dbi")
        gain = metrics.get("realized_gain_dbi")
        rad_eff = metrics.get("radiation_efficiency")
        tot_eff = metrics.get("total_efficiency")

        if not _is_finite_number(s11_db) or s11_db > 0.0:
            errors.append(f"KA-VVUQ-I05: s11_min_db deve ser <= 0 dB em antena passiva: {s11_db!r}")
        if not _is_finite_number(vswr) or vswr < 1.0:
            errors.append(f"KA-VVUQ-I05: vswr_at_resonance deve ser >= 1,0: {vswr!r}")
        if not _is_finite_number(s11_sq) or not (0.0 <= s11_sq <= 1.0):
            errors.append(f"KA-VVUQ-I05: s11_mag_sq fora de [0, 1]: {s11_sq!r}")
        if not _is_finite_number(s21_sq) or not (0.0 <= s21_sq <= 1.0):
            errors.append(f"KA-VVUQ-I05: s21_mag_sq fora de [0, 1]: {s21_sq!r}")

        if _is_finite_number(s11_sq) and _is_finite_number(s21_sq):
            if s11_sq + s21_sq > 1.0 + passivity_tol:
                errors.append(
                    f"KA-VVUQ-I05: violação de passividade |S11|^2 + |S21|^2 = "
                    f"{s11_sq + s21_sq:.4f} > 1"
                )
            if _is_finite_number(vswr) and 0.0 <= s11_sq < 1.0:
                gamma = math.sqrt(s11_sq)
                expected_vswr = (1.0 + gamma) / (1.0 - gamma)
                if abs(vswr - expected_vswr) > vswr_tol:
                    errors.append(
                        f"KA-VVUQ-I05: vswr_at_resonance ({vswr:.3f}) inconsistente com |S11| "
                        f"(esperado {expected_vswr:.3f})"
                    )

        if not _is_finite_number(rad_eff) or not (0.0 < rad_eff <= 1.0):
            errors.append(f"KA-VVUQ-I05: radiation_efficiency fora de (0, 1]: {rad_eff!r}")
        if not _is_finite_number(tot_eff) or not (0.0 < tot_eff <= 1.0):
            errors.append(f"KA-VVUQ-I05: total_efficiency fora de (0, 1]: {tot_eff!r}")
        if (
            _is_finite_number(rad_eff)
            and _is_finite_number(tot_eff)
            and tot_eff > rad_eff + passivity_tol
        ):
            errors.append(
                f"KA-VVUQ-I05: total_efficiency ({tot_eff}) não pode exceder "
                f"radiation_efficiency ({rad_eff})"
            )
        if not _is_finite_number(directivity):
            errors.append(f"KA-VVUQ-I05: directivity_dbi inválido: {directivity!r}")
        if not _is_finite_number(gain):
            errors.append(f"KA-VVUQ-I05: realized_gain_dbi inválido: {gain!r}")
        if (
            _is_finite_number(directivity)
            and _is_finite_number(gain)
            and gain > directivity + gain_tol
        ):
            errors.append(
                f"KA-VVUQ-I05: violação de passividade — realized_gain_dbi ({gain}) excede "
                f"directivity_dbi ({directivity})"
            )

    # Validação de particulate_sensing_claim (KA-VVUQ-I03)
    part_def = schema["$defs"]["ParticulateSensingClaim"]
    part = record.get("particulate_sensing_claim")
    if _validate_object_keys(
        part,
        required_keys=set(part_def["required"]),
        allowed_keys=set(part_def["properties"].keys()),
        path="$.particulate_sensing_claim",
        errors=errors,
    ):
        claimed = part.get("claimed")
        target_cls = part.get("target_particulate_class")
        proxy_used = part.get("dielectric_proxy_used")
        freq_shift = part.get("frequency_shift_mhz")
        chamber_val = part.get("particulate_chamber_validated")
        aerosol_ref = part.get("aerosol_reference_sensor_ref")
        particulate_lot = part.get("real_particulate_reference_lot")

        if not isinstance(claimed, bool):
            errors.append("$.particulate_sensing_claim.claimed deve ser bool")
        if not isinstance(proxy_used, bool):
            errors.append("$.particulate_sensing_claim.dielectric_proxy_used deve ser bool")
        if not isinstance(chamber_val, bool):
            errors.append("$.particulate_sensing_claim.particulate_chamber_validated deve ser bool")
        if target_cls not in set(part_def["properties"]["target_particulate_class"]["enum"]):
            errors.append(
                f"$.particulate_sensing_claim.target_particulate_class inválido: {target_cls!r}"
            )
        if freq_shift is not None and not _is_finite_number(freq_shift):
            errors.append(
                f"$.particulate_sensing_claim.frequency_shift_mhz inválido: {freq_shift!r}"
            )
        if particulate_lot is not None and not isinstance(particulate_lot, str):
            errors.append(
                "$.particulate_sensing_claim.real_particulate_reference_lot deve ser string ou null"
            )

        if evidence_origin in non_authority_origins and chamber_val is True:
            errors.append(
                "KA-VVUQ-I03: origem simulada/analítica não pode declarar "
                "particulate_chamber_validated=True"
            )
        if chamber_val is True:
            if evidence_origin != "AEROSOL_CHAMBER_VNA_EXPERIMENTAL":
                errors.append(
                    "KA-VVUQ-I03: particulate_chamber_validated=True exige "
                    f"evidence_origin='AEROSOL_CHAMBER_VNA_EXPERIMENTAL', recebido {evidence_origin!r}"
                )
            if proxy_used is True:
                errors.append(
                    "KA-VVUQ-I03: proxy dielétrico simulado/substituto (dielectric_proxy_used=True) "
                    "não pode declarar particulate_chamber_validated=True"
                )
            if not _is_valid_non_placeholder_id(aerosol_ref):
                errors.append(
                    "KA-VVUQ-I03: particulate_chamber_validated=True exige "
                    "aerosol_reference_sensor_ref válido e calibrado"
                )
            if not _is_valid_non_placeholder_id(particulate_lot):
                errors.append(
                    "KA-VVUQ-I03: particulate_chamber_validated=True exige "
                    "real_particulate_reference_lot válido e não-placeholder"
                )
        if (
            evidence_origin in experimental_origins
            and claimed is True
            and (
                evidence_origin == "AEROSOL_CHAMBER_VNA_EXPERIMENTAL"
                or target_cls == "TOXIC_METAL_PARTICULATE"
            )
            and not _is_valid_non_placeholder_id(particulate_lot)
        ):
            errors.append(
                "KA-VVUQ-I03: evidência experimental de particulado de metais tóxicos/aerossol "
                "exige real_particulate_reference_lot válido e não-placeholder"
            )
        if claimed is True and authority_eligible is True and chamber_val is not True:
            errors.append(
                "KA-VVUQ-I03: reivindicação de particulados com authority_eligible=True exige "
                "particulate_chamber_validated=True"
            )

    return errors


# ---------------------------------------------------------------------------
# Fixtures canônicas (simulação banda Ka doi:10.3390/s25113545 e câmara VNA)
# ---------------------------------------------------------------------------


def _fixture_ka_band_mtm_particulate_cst() -> dict[str, Any]:
    """Fixture positiva: simulação full-wave CST banda Ka (Frente 5) em camada não-autoridade."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "sensors-2025-kaband-mtm-cst-001",
        "reference_doi": SENSORS_2025_DOI,
        "evidence_origin": "CST_FULL_WAVE",
        "reality_compiler_data_origin": "simulation",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "SIMULATION_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "CST-Studio-Suite-FullWave-2025",
        "experimental_replication_independent_of_reference": False,
        "antenna_design": {
            "mtm_unit_cell_topology": "CSRR-loaded-MTM-patch-Ka",
            "substrate_material": "Rogers-RT5880",
            "substrate_permittivity_er": 2.2,
            "substrate_loss_tangent": 0.0009,
            "substrate_thickness_mm": 0.508,
            "feed_mechanism": "MICROSTRIP_LINE",
            "metallization_material": "Copper-18um",
        },
        "ka_band_metrics": {
            "f_low_ghz": 27.4,
            "f_high_ghz": 29.6,
            "resonant_frequency_ghz": 28.5,
            "bandwidth_ghz": 2.2,
            "fractional_bandwidth_percent": 7.72,
            "s11_min_db": -22.0,
            "vswr_at_resonance": 1.173,
            "s11_mag_sq": 0.00631,
            "s21_mag_sq": 0.0,
            "directivity_dbi": 8.4,
            "realized_gain_dbi": 7.8,
            "radiation_efficiency": 0.91,
            "total_efficiency": 0.87,
        },
        "particulate_sensing_claim": {
            "claimed": True,
            "target_particulate_class": "DIELECTRIC_DUST_PROXY",
            "dielectric_proxy_used": True,
            "frequency_shift_mhz": -145.0,
            "particulate_chamber_validated": False,
            "aerosol_reference_sensor_ref": None,
            "real_particulate_reference_lot": None,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_ka_band_aerosol_chamber_vna_experimental() -> dict[str, Any]:
    """Fixture positiva: caracterização física independente em câmara de aerossol + VNA banda Ka."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "lab-kaband-mtm-aerosol-vna-2026-001",
        "reference_doi": SENSORS_2025_DOI,
        "evidence_origin": "AEROSOL_CHAMBER_VNA_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_fabrication_id": "FAB-PCB-RT5880-KA-MTM-LOT-2026-07",
        "instrument_calibration_ref": "CAL-VNA-KEYSIGHT-TRL-40GHZ-ISO17025-2026-11",
        "measurement_or_solver_engine": "Keysight-PNA-X-N5247B-AerosolChamber",
        "experimental_replication_independent_of_reference": True,
        "antenna_design": {
            "mtm_unit_cell_topology": "CSRR-loaded-MTM-patch-Ka",
            "substrate_material": "Rogers-RT5880",
            "substrate_permittivity_er": 2.2,
            "substrate_loss_tangent": 0.0009,
            "substrate_thickness_mm": 0.508,
            "feed_mechanism": "MICROSTRIP_LINE",
            "metallization_material": "Copper-18um",
        },
        "ka_band_metrics": {
            "f_low_ghz": 27.55,
            "f_high_ghz": 29.55,
            "resonant_frequency_ghz": 28.45,
            "bandwidth_ghz": 2.0,
            "fractional_bandwidth_percent": 7.01,
            "s11_min_db": -19.5,
            "vswr_at_resonance": 1.237,
            "s11_mag_sq": 0.01122,
            "s21_mag_sq": 0.0,
            "directivity_dbi": 8.1,
            "realized_gain_dbi": 7.3,
            "radiation_efficiency": 0.86,
            "total_efficiency": 0.83,
        },
        "particulate_sensing_claim": {
            "claimed": True,
            "target_particulate_class": "TOXIC_METAL_PARTICULATE",
            "dielectric_proxy_used": False,
            "frequency_shift_mhz": -118.0,
            "particulate_chamber_validated": True,
            "aerosol_reference_sensor_ref": "TSI-DustTrak-8533-CAL-2026-10",
            "real_particulate_reference_lot": "NIST-SRM-2583-PB-CD-HG-LOT-2026-04",
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


# ---------------------------------------------------------------------------
# Teste consumidor obrigatório (Guardrail 1 — PR A)
# ---------------------------------------------------------------------------


def test_rejects_simulated_ka_band_particulate_claim() -> None:
    """Rejeita promoção de simulação banda Ka / proxy dielétrico a validação de particulados."""
    contract = _load_contract()

    # Caso 1: simulação CST de doi:10.3390/s25113545 promovida como câmara de aerossol experimental
    laundered = copy.deepcopy(_fixture_ka_band_mtm_particulate_cst())
    laundered["evidence_origin"] = "AEROSOL_CHAMBER_VNA_EXPERIMENTAL"
    laundered["reality_compiler_data_origin"] = "experiment"
    laundered["provenance_tier"] = "EXPERIMENTAL_VERIFIED_CANDIDATE"
    laundered["authority_eligible"] = True
    laundered["sample_fabrication_id"] = "FAB-FORGED-FROM-CST-KA"
    laundered["instrument_calibration_ref"] = "CAL-FORGED-FROM-CST-KA"
    laundered["particulate_sensing_claim"]["particulate_chamber_validated"] = True
    laundered["particulate_sensing_claim"]["aerosol_reference_sensor_ref"] = "REF-FORGED-001"
    laundered["vvuq_boundary"]["calibration_traceable_to_physical_standard"] = True

    errors_laundered = validate_emw_kaband_mtm_antenna_record(laundered, contract)
    assert errors_laundered, "Promoção de simulação banda Ka para câmara de aerossol deve falhar"
    assert any("KA-VVUQ-I03" in err for err in errors_laundered)

    # Caso 2: simulação CST tentando declarar particulate_chamber_validated=True ou authority_eligible=True
    sim_promoted = copy.deepcopy(_fixture_ka_band_mtm_particulate_cst())
    sim_promoted["authority_eligible"] = True
    sim_promoted["particulate_sensing_claim"]["particulate_chamber_validated"] = True
    errors_sim = validate_emw_kaband_mtm_antenna_record(sim_promoted, contract)
    assert errors_sim
    assert any("KA-VVUQ-I01" in err for err in errors_sim)
    assert any("KA-VVUQ-I03" in err for err in errors_sim)

    # Caso 3: motor HFSS mascarado sob origem experimental com proxy dielétrico
    solver_masked = copy.deepcopy(_fixture_ka_band_aerosol_chamber_vna_experimental())
    solver_masked["measurement_or_solver_engine"] = "Ansys-HFSS-2025-KaBand-Export"
    solver_masked["particulate_sensing_claim"]["dielectric_proxy_used"] = True
    errors_masked = validate_emw_kaband_mtm_antenna_record(solver_masked, contract)
    assert len(errors_masked) >= 2
    assert any("KA-VVUQ-I03" in err for err in errors_masked)

    # Caso 4: reivindicação de particulados experimental sem sensor de referência de aerossol
    no_aerosol_ref = copy.deepcopy(_fixture_ka_band_aerosol_chamber_vna_experimental())
    no_aerosol_ref["particulate_sensing_claim"]["aerosol_reference_sensor_ref"] = "N/A"
    errors_no_ref = validate_emw_kaband_mtm_antenna_record(no_aerosol_ref, contract)
    assert errors_no_ref
    assert any("aerosol_reference_sensor_ref" in err for err in errors_no_ref)

    # Caso 5: evidência experimental de particulado de metais tóxicos sem real_particulate_reference_lot
    for bad_lot in (None, "TBD", "N/A"):
        no_lot = copy.deepcopy(_fixture_ka_band_aerosol_chamber_vna_experimental())
        no_lot["particulate_sensing_claim"]["real_particulate_reference_lot"] = bad_lot
        errors_no_lot = validate_emw_kaband_mtm_antenna_record(no_lot, contract)
        assert errors_no_lot
        assert any(
            "KA-VVUQ-I03" in err and "real_particulate_reference_lot" in err
            for err in errors_no_lot
        )


# ---------------------------------------------------------------------------
# Testes adicionais de integridade do schema, banda Ka e passividade
# ---------------------------------------------------------------------------


def test_contract_schema_structure_and_draft202012_compliance() -> None:
    """Verifica Draft 2020-12, fechamento recursivo e alinhamento com ir_contracts.py."""
    contract = _load_contract()

    Draft202012Validator.check_schema(contract)
    assert contract["$schema"] == EXPECTED_DRAFT
    assert contract["x-arkhe-contract"]["contract_id"] == EXPECTED_CONTRACT_ID
    assert contract["x-arkhe-contract"]["reality_extension"] == "RealityIR.Physical"
    assert (
        set(contract["x-arkhe-contract"]["strict_separation_from"])
        == EXPECTED_STRICT_SEPARATION_FROM
    )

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

    # Fixtures positivas devem passar tanto no JSON Schema quanto no validador determinístico
    validator = Draft202012Validator(contract)
    for fixture in (
        _fixture_ka_band_mtm_particulate_cst(),
        _fixture_ka_band_aerosol_chamber_vna_experimental(),
    ):
        assert list(validator.iter_errors(fixture)) == []
        assert validate_emw_kaband_mtm_antenna_record(fixture, contract) == []


@pytest.mark.parametrize(
    ("origin", "expected_data_origin", "solver_name"),
    [
        ("HFSS_FULL_WAVE", "simulation", "Ansys-HFSS-2025"),
        ("FEM_FULL_WAVE", "simulation", "COMSOL-RF-FEM-6.2"),
        ("FDTD_FULL_WAVE", "simulation", "Lumerical-FDTD-2025"),
        ("ANALYTICAL_MODEL", "theoretical", "Equivalent-Circuit-Analytical-Ka"),
    ],
)
def test_rejects_non_authority_origins_promoted_to_experiment_or_authority(
    origin: str,
    expected_data_origin: str,
    solver_name: str,
) -> None:
    """Rejeita promoção de HFSS, FEM, FDTD ou modelo analítico a autoridade ou VNA experimental."""
    contract = _load_contract()

    bad_auth = copy.deepcopy(_fixture_ka_band_mtm_particulate_cst())
    bad_auth["evidence_origin"] = origin
    bad_auth["reality_compiler_data_origin"] = expected_data_origin
    bad_auth["provenance_tier"] = (
        "THEORETICAL_NON_AUTHORITY" if origin == "ANALYTICAL_MODEL" else "SIMULATION_NON_AUTHORITY"
    )
    bad_auth["measurement_or_solver_engine"] = solver_name
    bad_auth["authority_eligible"] = True

    errors_auth = validate_emw_kaband_mtm_antenna_record(bad_auth, contract)
    assert errors_auth
    assert any("KA-VVUQ-I01" in err for err in errors_auth)

    bad_vna = copy.deepcopy(_fixture_ka_band_aerosol_chamber_vna_experimental())
    bad_vna["evidence_origin"] = "VNA_EXPERIMENTAL"
    bad_vna["particulate_sensing_claim"]["claimed"] = False
    bad_vna["particulate_sensing_claim"]["particulate_chamber_validated"] = False
    bad_vna["measurement_or_solver_engine"] = solver_name

    errors_vna = validate_emw_kaband_mtm_antenna_record(bad_vna, contract)
    assert errors_vna
    assert any("KA-VVUQ-I03" in err for err in errors_vna)


@pytest.mark.parametrize(
    ("desc", "patch", "expected_code"),
    [
        ("f_low abaixo da banda Ka", {"f_low_ghz": 24.0}, "KA-VVUQ-I04"),
        ("f_high acima da banda Ka", {"f_high_ghz": 42.0}, "KA-VVUQ-I04"),
        ("f_res fora da banda [f_low, f_high]", {"resonant_frequency_ghz": 35.0}, "KA-VVUQ-I04"),
        ("passividade |S11|^2+|S21|^2 > 1", {"s11_mag_sq": 0.7, "s21_mag_sq": 0.4}, "KA-VVUQ-I05"),
        ("ganho > diretividade", {"realized_gain_dbi": 9.5}, "KA-VVUQ-I05"),
        ("eficiência total > radiação", {"total_efficiency": 0.96}, "KA-VVUQ-I05"),
        ("VSWR < 1", {"vswr_at_resonance": 0.85}, "KA-VVUQ-I05"),
        ("S11 > 0 dB", {"s11_min_db": 1.5}, "KA-VVUQ-I05"),
    ],
)
def test_rejects_out_of_band_and_passivity_violations(
    desc: str,
    patch: dict[str, Any],
    expected_code: str,
) -> None:
    """Rejeita métricas fora da banda Ka (26,5–40 GHz) e violações de passividade."""
    contract = _load_contract()
    record = copy.deepcopy(_fixture_ka_band_mtm_particulate_cst())
    record["ka_band_metrics"].update(patch)
    errors = validate_emw_kaband_mtm_antenna_record(record, contract)
    assert errors, f"Violação ({desc}) deveria ser rejeitada"
    assert any(expected_code in err for err in errors)


def test_rejects_missing_fabrication_calibration_and_extra_fields() -> None:
    """Rejeita ausência de fabricação/calibração em experimento e campos extras proibidos."""
    contract = _load_contract()

    missing_ids = copy.deepcopy(_fixture_ka_band_aerosol_chamber_vna_experimental())
    missing_ids["sample_fabrication_id"] = "TBD"
    missing_ids["instrument_calibration_ref"] = None
    errors_ids = validate_emw_kaband_mtm_antenna_record(missing_ids, contract)
    assert any("sample_fabrication_id" in err for err in errors_ids)
    assert any("instrument_calibration_ref" in err for err in errors_ids)

    extra_field = copy.deepcopy(_fixture_ka_band_mtm_particulate_cst())
    extra_field["unverified_override"] = True
    errors_extra = validate_emw_kaband_mtm_antenna_record(extra_field, contract)
    assert any("additionalProperties=false" in err for err in errors_extra)


def test_ssot_rejects_reappearance_of_redundant_monolithic_contract() -> None:
    """Teste consumidor anti-regressão SSOT: falha fechado se o monolito duplicado reaparecer."""
    forbidden_monolith = (
        REPO_ROOT / "docs/contracts" / ("ARKHE-EMW-KABAND-" + "CORRELATED-PHASES-v0.1.json")
    )
    assert not forbidden_monolith.exists(), (
        "FAIL_CLOSED: regressão de split-brain SSOT — contrato monolítico redundante "
        f"reapareceu em {forbidden_monolith.relative_to(REPO_ROOT).as_posix()}. "
        "Frentes 5–7 devem permanecer consolidadas no par canônico modular "
        "(ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1.json + ARKHE-EMW-CORRELATED-PHASES-v0.1.json)."
    )
    assert (REPO_ROOT / CONTRACT_REL_PATH).is_file()
    assert (REPO_ROOT / "docs/contracts/ARKHE-EMW-CORRELATED-PHASES-v0.1.json").is_file()
