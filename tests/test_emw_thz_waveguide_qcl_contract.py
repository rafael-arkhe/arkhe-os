"""Validador fail-closed e suíte consumidora para ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1 (Frentes 10–11).

Valida diretamente do disco o contrato canônico
`docs/contracts/ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1.json` utilizando a biblioteca
padrão do Python + `pytest` e `jsonschema` (compatível com
`.github/workflows/contracts-guard.yml` sob `python -O`).

Garante:
- fechamento estrutural recursivo (`additionalProperties: false`);
- fronteira VVUQ alinhada a `arkhe-chain/python/reality_compiler/ir_contracts.py`
  (`DataOrigin.SIMULATION`/`THEORETICAL` != `DataOrigin.EXPERIMENT`,
  `FORBIDDEN_PROMOTION_SOURCES`, `SYNTHETIC_ORIGINS`, `RealityExtension.PHYSICAL`);
- Frente 10 (`POLYMER_THZ_WAVEGUIDE_RING`): bloqueio fail-closed de promoção de
  guias poliméricos THz, acopladores planares sintonizáveis e ressonadores em anel
  poliméricos de alto Q em `abstract-only` (sem citação completa, fator Q, perda em
  dB/cm, faixa de sintonia, espectros brutos ou tolerância de fabricação) a
  `thz_component_ready=true` ou `authority_eligible=true`, mantendo separação estrita
  do escopo óptico telecom CPO/TFLN (`3GLRNV1z9q4`);
- Frente 11 (`VO2_TUNED_THZ_QCL`): bloqueio fail-closed de promoção de simulações
  numéricas `abstract-only` de QCL THz monomodo sintonizado por VO2 (~41 GHz DBR
  assimétrico discreto, grade de saída de 2ª ordem, ~9 GHz VO2 contínuo) a epitaxia
  fabricada, operação a temperatura ambiente ou qualificação `H4+` sem medição de
  SMSR (>= 20 dB), histerese elétrica caracterizada e contenção de runaway térmico.
"""

from __future__ import annotations

import ast
import copy
import inspect
import json
import math
import re
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_CONTRACT_ID = "ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.emw.thz.waveguide.qcl.v0.1"

THZ_MIN = 0.1
THZ_MAX = 30.0
MIN_QUALIFIED_SMSR_DB = 20.0
ROOM_TEMPERATURE_K = 300.0

EXPECTED_EVIDENCE_ORIGINS: frozenset[str] = frozenset(
    {
        "ABSTRACT_ONLY_SUMMARY",
        "ABSTRACT_ONLY_NUMERICAL_SIMULATION",
        "FEM_FDTD_FULL_WAVE",
        "COUPLED_MODE_THEORY",
        "THZ_TDS_WAVEGUIDE_EXPERIMENTAL",
        "CRYOGENIC_QCL_FTIR_EXPERIMENTAL",
    }
)
EXPECTED_STRICT_SEPARATION_FROM: frozenset[str] = frozenset(
    {
        "3GLRNV1z9q4",
        "MT50apLf6HA",
        "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1",
        "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1",
        "ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1",
        "ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1",
        "OPTICAL-TELECOM-CPO-TFLN-3GLRNV1z9q4",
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


def validate_emw_thz_waveguide_qcl_record(
    record: Any,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """Validador fail-closed (stdlib-only) contra ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1.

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

    ref_pattern = re.compile(top_props["reference_id"]["pattern"])
    reference_id = record.get("reference_id")
    if not isinstance(reference_id, str) or not ref_pattern.match(reference_id):
        errors.append(f"$.reference_id: referência inválida: {reference_id!r}")

    device_front = record.get("device_front")
    if device_front not in ("POLYMER_THZ_WAVEGUIDE_RING", "VO2_TUNED_THZ_QCL"):
        errors.append(f"$.device_front inválido: {device_front!r}")

    bib = record.get("bibliographic_completeness")
    if bib not in ("ABSTRACT_ONLY", "FULL_PEER_REVIEWED_PAPER", "INDEPENDENT_LAB_REPORT"):
        errors.append(f"$.bibliographic_completeness inválido: {bib!r}")

    evidence_origin = record.get("evidence_origin")
    if evidence_origin not in origin_to_data_origin:
        errors.append(f"$.evidence_origin: origem fora do conjunto fechado: {evidence_origin!r}")

    data_origin = record.get("reality_compiler_data_origin")
    provenance_tier = record.get("provenance_tier")
    authority_eligible = record.get("authority_eligible")
    if not isinstance(authority_eligible, bool):
        errors.append("$.authority_eligible: deve ser booleano")

    if not isinstance(record.get("experimental_replication_independent_of_reference"), bool):
        errors.append("$.experimental_replication_independent_of_reference: deve ser booleano")

    expected_data_origin = origin_to_data_origin.get(str(evidence_origin))
    if expected_data_origin is not None and data_origin != expected_data_origin:
        errors.append(
            f"THZ-WQ-I01: $.reality_compiler_data_origin={data_origin!r} incompatível com "
            f"evidence_origin={evidence_origin!r} (esperado {expected_data_origin!r})"
        )

    # THZ-WQ-I01 / THZ-WQ-I02: fronteira epistêmica abstract-only/simulação vs experimento
    if bib == "ABSTRACT_ONLY" and authority_eligible is True:
        errors.append(
            "THZ-WQ-I01: bibliographic_completeness='ABSTRACT_ONLY' proíbe authority_eligible=true"
        )

    if evidence_origin in non_authority_origins:
        expected_tier = (
            "THEORETICAL_NON_AUTHORITY"
            if expected_data_origin == "theoretical"
            else "SIMULATION_NON_AUTHORITY"
        )
        if provenance_tier != expected_tier:
            errors.append(
                f"THZ-WQ-I01: $.provenance_tier deve ser {expected_tier!r} para "
                f"evidence_origin={evidence_origin!r}"
            )
        if authority_eligible is not False:
            errors.append(
                f"THZ-WQ-I01: origem não-autoritativa {evidence_origin!r} exige authority_eligible=false"
            )
    elif evidence_origin in experimental_origins:
        if provenance_tier != "EXPERIMENTAL_VERIFIED_CANDIDATE":
            errors.append(
                "THZ-WQ-I02: origem experimental exige provenance_tier='EXPERIMENTAL_VERIFIED_CANDIDATE'"
            )
        if bib == "ABSTRACT_ONLY":
            errors.append(
                "THZ-WQ-I02: origem experimental proíbe bibliographic_completeness='ABSTRACT_ONLY'"
            )
        if not _is_valid_non_placeholder_id(record.get("sample_fabrication_id")):
            errors.append(
                "THZ-WQ-I02: origem experimental exige sample_fabrication_id não-placeholder"
            )
        if not _is_valid_non_placeholder_id(record.get("instrument_calibration_ref")):
            errors.append(
                "THZ-WQ-I02: origem experimental exige instrument_calibration_ref não-placeholder"
            )
        engine_lower = str(record.get("measurement_or_solver_engine", "")).lower()
        for tok in forbidden_solver_tokens:
            if tok in engine_lower:
                errors.append(
                    f"THZ-WQ-I02: bancada experimental não pode conter token de solver "
                    f"({tok!r}) em measurement_or_solver_engine"
                )
                break

    if authority_eligible is True and evidence_origin not in experimental_origins:
        errors.append("THZ-WQ-I01: authority_eligible=true exige evidence_origin experimental")

    # Validação da Frente 10 (POLYMER_THZ_WAVEGUIDE_RING)
    pw = record.get("polymer_waveguide_parameters")
    qcl = record.get("vo2_qcl_parameters")

    if device_front == "POLYMER_THZ_WAVEGUIDE_RING":
        if qcl is not None:
            errors.append(
                "$.vo2_qcl_parameters deve ser null quando device_front='POLYMER_THZ_WAVEGUIDE_RING'"
            )
        pw_schema = schema["$defs"]["PolymerWaveguideParameters"]
        if _validate_object_keys(
            pw,
            required_keys=set(pw_schema["required"]),
            allowed_keys=set(pw_schema["properties"].keys()),
            path="$.polymer_waveguide_parameters",
            errors=errors,
        ):
            f_min = pw.get("f_min_thz")
            f_max = pw.get("f_max_thz")
            if not (_is_finite_number(f_min) and _is_finite_number(f_max)):
                errors.append("THZ-WQ-I05: f_min_thz e f_max_thz devem ser números finitos")
            elif not (THZ_MIN <= f_min < f_max <= THZ_MAX):
                errors.append(
                    f"THZ-WQ-I05: banda THz polimérica inválida [{f_min}, {f_max}] "
                    f"(exigido {THZ_MIN} <= f_min < f_max <= {THZ_MAX})"
                )

            if pw.get("optical_telecom_cpo_tfln_scope_claimed") is not False:
                errors.append(
                    "THZ-WQ-I03: guias poliméricos THz não podem reivindicar escopo óptico "
                    "telecom CPO/TFLN (3GLRNV1z9q4)"
                )

            q_val = pw.get("q_factor_measured")
            loss_val = pw.get("insertion_loss_db_per_cm")
            tuning_val = pw.get("tuning_range_ghz")
            tol_val = pw.get("fabrication_tolerance_um")
            raw_spectra = pw.get("raw_spectra_archived")
            ready = pw.get("thz_component_ready")

            if q_val is not None and (not _is_finite_number(q_val) or q_val <= 0):
                errors.append("THZ-WQ-I05: q_factor_measured deve ser finito e > 0")
            if loss_val is not None and (not _is_finite_number(loss_val) or loss_val < 0):
                errors.append("THZ-WQ-I05: insertion_loss_db_per_cm deve ser finito e >= 0")
            if tuning_val is not None and (not _is_finite_number(tuning_val) or tuning_val < 0):
                errors.append("THZ-WQ-I05: tuning_range_ghz deve ser finito e >= 0")
            if tol_val is not None and (not _is_finite_number(tol_val) or tol_val <= 0):
                errors.append("THZ-WQ-I05: fabrication_tolerance_um deve ser finito e > 0")

            if ready is True:
                if bib == "ABSTRACT_ONLY" or evidence_origin in non_authority_origins:
                    errors.append(
                        "THZ-WQ-I03: guia/ressonador polimérico THz em abstract-only ou "
                        "simulação não pode declarar thz_component_ready=true"
                    )
                if (
                    q_val is None
                    or loss_val is None
                    or tuning_val is None
                    or tol_val is None
                    or raw_spectra is not True
                ):
                    errors.append(
                        "THZ-WQ-I03: thz_component_ready=true exige q_factor_measured, "
                        "insertion_loss_db_per_cm, tuning_range_ghz, fabrication_tolerance_um "
                        "e raw_spectra_archived=true"
                    )

    # Validação da Frente 11 (VO2_TUNED_THZ_QCL)
    elif device_front == "VO2_TUNED_THZ_QCL":
        if pw is not None:
            errors.append(
                "$.polymer_waveguide_parameters deve ser null quando device_front='VO2_TUNED_THZ_QCL'"
            )
        qcl_schema = schema["$defs"]["Vo2QclParameters"]
        if _validate_object_keys(
            qcl,
            required_keys=set(qcl_schema["required"]),
            allowed_keys=set(qcl_schema["properties"].keys()),
            path="$.vo2_qcl_parameters",
            errors=errors,
        ):
            f_min = qcl.get("f_min_thz")
            f_max = qcl.get("f_max_thz")
            if not (_is_finite_number(f_min) and _is_finite_number(f_max)):
                errors.append("THZ-WQ-I05: f_min_thz e f_max_thz devem ser números finitos")
            elif not (THZ_MIN <= f_min < f_max <= THZ_MAX):
                errors.append(
                    f"THZ-WQ-I05: banda THz do QCL inválida [{f_min}, {f_max}] "
                    f"(exigido {THZ_MIN} <= f_min < f_max <= {THZ_MAX})"
                )

            dbr_ghz = qcl.get("asymmetric_dbr_discrete_tuning_ghz")
            vo2_ghz = qcl.get("vo2_continuous_tuning_ghz")
            if not _is_finite_number(dbr_ghz) or dbr_ghz < 0:
                errors.append("THZ-WQ-I05: asymmetric_dbr_discrete_tuning_ghz deve ser >= 0")
            if not _is_finite_number(vo2_ghz) or vo2_ghz < 0:
                errors.append("THZ-WQ-I05: vo2_continuous_tuning_ghz deve ser >= 0")

            epitaxy_fab = qcl.get("epitaxy_fabricated")
            wafer_id = qcl.get("epitaxy_wafer_id")
            temp_k = qcl.get("operating_temperature_k")
            rt_claimed = qcl.get("room_temperature_claimed")
            smsr = qcl.get("smsr_measured_db")
            hyst_char = qcl.get("electrical_switching_hysteresis_characterized")
            runaway_ok = qcl.get("thermal_runaway_bounded")
            h4_qual = qcl.get("h4_plus_hardware_qualified")

            if evidence_origin in non_authority_origins or bib == "ABSTRACT_ONLY":
                if epitaxy_fab is True:
                    errors.append(
                        "THZ-WQ-I04: simulação/abstract-only de QCL VO2 não pode declarar "
                        "epitaxy_fabricated=true"
                    )
                if h4_qual is True:
                    errors.append(
                        "THZ-WQ-I04: simulação/abstract-only de QCL VO2 não pode declarar "
                        "h4_plus_hardware_qualified=true"
                    )
                if rt_claimed is True:
                    errors.append(
                        "THZ-WQ-I04: simulação/abstract-only de QCL VO2 não pode declarar "
                        "room_temperature_claimed=true"
                    )

            if epitaxy_fab is True and not _is_valid_non_placeholder_id(wafer_id):
                errors.append(
                    "THZ-WQ-I04: epitaxy_fabricated=true exige epitaxy_wafer_id não-placeholder"
                )

            if rt_claimed is True and (
                epitaxy_fab is not True
                or not _is_finite_number(temp_k)
                or temp_k < ROOM_TEMPERATURE_K
            ):
                errors.append(
                    "THZ-WQ-I04: room_temperature_claimed=true exige epitaxy_fabricated=true e "
                    "operating_temperature_k >= 300 K"
                )

            if h4_qual is True:
                if (
                    epitaxy_fab is not True
                    or not _is_valid_non_placeholder_id(wafer_id)
                    or not _is_finite_number(temp_k)
                    or temp_k <= 0
                    or not _is_finite_number(smsr)
                    or smsr < MIN_QUALIFIED_SMSR_DB
                    or hyst_char is not True
                    or runaway_ok is not True
                ):
                    errors.append(
                        "THZ-WQ-I04: h4_plus_hardware_qualified=true exige epitaxy_fabricated=true, "
                        "epitaxy_wafer_id válido, operating_temperature_k > 0, "
                        "smsr_measured_db >= 20 dB, electrical_switching_hysteresis_characterized=true "
                        "e thermal_runaway_bounded=true"
                    )

    # Validação de vvuq_boundary
    vb_schema = schema["$defs"]["VvuqBoundary"]
    vb = record.get("vvuq_boundary")
    if _validate_object_keys(
        vb,
        required_keys=set(vb_schema["required"]),
        allowed_keys=set(vb_schema["properties"].keys()),
        path="$.vvuq_boundary",
        errors=errors,
    ):
        if vb.get("simulation_equals_experiment") is not False:
            errors.append("$.vvuq_boundary.simulation_equals_experiment deve ser false")
        if vb.get("implicit_promotion_allowed") is not False:
            errors.append("$.vvuq_boundary.implicit_promotion_allowed deve ser false")
        cal_trace = vb.get("calibration_traceable_to_physical_standard")
        if not isinstance(cal_trace, bool):
            errors.append(
                "$.vvuq_boundary.calibration_traceable_to_physical_standard deve ser booleano"
            )
        elif evidence_origin in non_authority_origins and cal_trace is True:
            errors.append(
                "THZ-WQ-I01: origem não-autoritativa não pode declarar "
                "calibration_traceable_to_physical_standard=true"
            )

    return errors


# ---------------------------------------------------------------------------
# Fixtures canônicas (positivas) para Frentes 10 e 11
# ---------------------------------------------------------------------------


def _fixture_front10_polymer_abstract_only() -> dict[str, Any]:
    """Registro conforme de resumo abstract-only para guia/anel polimérico THz (Frente 10)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "THZ-F10-POLYMER-ABSTRACT-001",
        "device_front": "POLYMER_THZ_WAVEGUIDE_RING",
        "reference_id": "ABSTRACT-ONLY-THZ-POLYMER-RING-2026",
        "bibliographic_completeness": "ABSTRACT_ONLY",
        "evidence_origin": "ABSTRACT_ONLY_SUMMARY",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "THEORETICAL_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "Abstract-Only-Summary-Polymer-THz",
        "experimental_replication_independent_of_reference": False,
        "polymer_waveguide_parameters": {
            "polymer_material": "TOPAS-COC",
            "structure_type": "HIGH_Q_POLYMER_RING_RESONATOR",
            "f_min_thz": 0.2,
            "f_max_thz": 1.0,
            "q_factor_measured": None,
            "insertion_loss_db_per_cm": None,
            "tuning_range_ghz": None,
            "raw_spectra_archived": False,
            "fabrication_tolerance_um": None,
            "thz_component_ready": False,
            "optical_telecom_cpo_tfln_scope_claimed": False,
        },
        "vo2_qcl_parameters": None,
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_front10_polymer_experimental_qualified() -> dict[str, Any]:
    """Registro conforme experimental para ressonador polimérico THz (Frente 10)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "THZ-F10-POLYMER-EXP-001",
        "device_front": "POLYMER_THZ_WAVEGUIDE_RING",
        "reference_id": "REF-ARKHE-THZ-POLYMER-LAB-2026",
        "bibliographic_completeness": "INDEPENDENT_LAB_REPORT",
        "evidence_origin": "THZ_TDS_WAVEGUIDE_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_fabrication_id": "FAB-TOPAS-RING-2026-10A",
        "instrument_calibration_ref": "CAL-MENLO-TERAK15-WAVEGUIDE-2026-10",
        "measurement_or_solver_engine": "Menlo-TERA-K15-FiberCoupled-THz-TDS",
        "experimental_replication_independent_of_reference": True,
        "polymer_waveguide_parameters": {
            "polymer_material": "TOPAS-COC",
            "structure_type": "HIGH_Q_POLYMER_RING_RESONATOR",
            "f_min_thz": 0.25,
            "f_max_thz": 0.85,
            "q_factor_measured": 1450.0,
            "insertion_loss_db_per_cm": 0.42,
            "tuning_range_ghz": 12.5,
            "raw_spectra_archived": True,
            "fabrication_tolerance_um": 8.0,
            "thz_component_ready": True,
            "optical_telecom_cpo_tfln_scope_claimed": False,
        },
        "vo2_qcl_parameters": None,
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


def _fixture_front11_vo2_qcl_abstract_simulation() -> dict[str, Any]:
    """Registro conforme de simulação numérica abstract-only para QCL THz VO2 (Frente 11)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "THZ-F11-VO2-QCL-SIM-001",
        "device_front": "VO2_TUNED_THZ_QCL",
        "reference_id": "ABSTRACT-ONLY-VO2-THZ-QCL-2026",
        "bibliographic_completeness": "ABSTRACT_ONLY",
        "evidence_origin": "ABSTRACT_ONLY_NUMERICAL_SIMULATION",
        "reality_compiler_data_origin": "simulation",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "SIMULATION_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "COMSOL-FEM-VO2-QCL-Abstract-Sim",
        "experimental_replication_independent_of_reference": False,
        "polymer_waveguide_parameters": None,
        "vo2_qcl_parameters": {
            "f_min_thz": 2.95,
            "f_max_thz": 3.05,
            "asymmetric_dbr_discrete_tuning_ghz": 41.0,
            "second_order_grating_output_coupler": True,
            "vo2_continuous_tuning_ghz": 9.0,
            "epitaxy_fabricated": False,
            "epitaxy_wafer_id": None,
            "operating_temperature_k": None,
            "room_temperature_claimed": False,
            "smsr_measured_db": None,
            "electrical_switching_hysteresis_characterized": False,
            "thermal_runaway_bounded": False,
            "h4_plus_hardware_qualified": False,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_front11_vo2_qcl_experimental_qualified() -> dict[str, Any]:
    """Registro conforme experimental criogênico para QCL THz VO2 (Frente 11)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "THZ-F11-VO2-QCL-EXP-001",
        "device_front": "VO2_TUNED_THZ_QCL",
        "reference_id": "REF-ARKHE-VO2-QCL-CRYO-LAB-2026",
        "bibliographic_completeness": "INDEPENDENT_LAB_REPORT",
        "evidence_origin": "CRYOGENIC_QCL_FTIR_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_fabrication_id": "FAB-GAAS-ALGAAS-QCL-VO2-2026-11",
        "instrument_calibration_ref": "CAL-BRUKER-VERTEX80V-FTIR-CRYO-2026-11",
        "measurement_or_solver_engine": "Bruker-Vertex80v-CryoFTIR-THz-QCL",
        "experimental_replication_independent_of_reference": True,
        "polymer_waveguide_parameters": None,
        "vo2_qcl_parameters": {
            "f_min_thz": 2.96,
            "f_max_thz": 3.04,
            "asymmetric_dbr_discrete_tuning_ghz": 39.5,
            "second_order_grating_output_coupler": True,
            "vo2_continuous_tuning_ghz": 8.4,
            "epitaxy_fabricated": True,
            "epitaxy_wafer_id": "WAFER-MBE-GAAS-QCL-2026-11B",
            "operating_temperature_k": 45.0,
            "room_temperature_claimed": False,
            "smsr_measured_db": 26.5,
            "electrical_switching_hysteresis_characterized": True,
            "thermal_runaway_bounded": True,
            "h4_plus_hardware_qualified": True,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


# ---------------------------------------------------------------------------
# Teste consumidor obrigatório (Guardrail Mecânico — PR B)
# ---------------------------------------------------------------------------


def test_rejects_abstract_only_polymer_waveguide_and_vo2_qcl_promotion() -> None:
    """Rejeita fail-closed promoção de guias poliméricos THz e QCL VO2 abstract-only."""
    contract = _load_contract()
    schema_validator = Draft202012Validator(contract)

    # Caso 1 (Frente 10): guia/ressonador polimérico THz abstract-only promovido a componente pronto
    poly_promoted = copy.deepcopy(_fixture_front10_polymer_abstract_only())
    poly_promoted["authority_eligible"] = True
    poly_promoted["polymer_waveguide_parameters"]["thz_component_ready"] = True

    errors_poly = validate_emw_thz_waveguide_qcl_record(poly_promoted, contract)
    assert errors_poly, "Guia polimérico THz abstract-only promovido deve ser rejeitado"
    assert any("THZ-WQ-I01" in err for err in errors_poly)
    assert any("THZ-WQ-I03" in err for err in errors_poly)
    assert list(schema_validator.iter_errors(poly_promoted))

    # Caso 2 (Frente 10): invasão do escopo óptico telecom CPO/TFLN (3GLRNV1z9q4)
    poly_cpo = copy.deepcopy(_fixture_front10_polymer_experimental_qualified())
    poly_cpo["polymer_waveguide_parameters"]["optical_telecom_cpo_tfln_scope_claimed"] = True
    errors_cpo = validate_emw_thz_waveguide_qcl_record(poly_cpo, contract)
    assert any("THZ-WQ-I03" in err for err in errors_cpo)
    assert list(schema_validator.iter_errors(poly_cpo))

    # Caso 3 (Frente 11): simulação numérica abstract-only de QCL VO2 (~41 GHz DBR / ~9 GHz VO2)
    # promovida a epitaxia fabricada, temperatura ambiente ou qualificação H4+
    qcl_promoted = copy.deepcopy(_fixture_front11_vo2_qcl_abstract_simulation())
    qcl_promoted["authority_eligible"] = True
    qcl_promoted["vo2_qcl_parameters"]["epitaxy_fabricated"] = True
    qcl_promoted["vo2_qcl_parameters"]["room_temperature_claimed"] = True
    qcl_promoted["vo2_qcl_parameters"]["h4_plus_hardware_qualified"] = True

    errors_qcl = validate_emw_thz_waveguide_qcl_record(qcl_promoted, contract)
    assert errors_qcl, "QCL VO2 abstract-only promovido a H4+/epitaxia/RT deve ser rejeitado"
    assert any("THZ-WQ-I01" in err for err in errors_qcl)
    assert any("THZ-WQ-I04" in err for err in errors_qcl)
    assert list(schema_validator.iter_errors(qcl_promoted))


# ---------------------------------------------------------------------------
# Testes adicionais de integridade, H4+, passividade e zero-assert
# ---------------------------------------------------------------------------


def test_contract_schema_structure_and_draft202012_compliance() -> None:
    """Verifica Draft 2020-12, fechamento recursivo e conformidade das fixtures positivas."""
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
    assert set(contract["properties"]["evidence_origin"]["enum"]) == EXPECTED_EVIDENCE_ORIGINS

    validator = Draft202012Validator(contract)
    for fixture in (
        _fixture_front10_polymer_abstract_only(),
        _fixture_front10_polymer_experimental_qualified(),
        _fixture_front11_vo2_qcl_abstract_simulation(),
        _fixture_front11_vo2_qcl_experimental_qualified(),
    ):
        assert list(validator.iter_errors(fixture)) == []
        assert validate_emw_thz_waveguide_qcl_record(fixture, contract) == []


def test_rejects_qcl_h4_without_smsr_hysteresis_or_thermal_runaway_bounds() -> None:
    """Rejeita H4+ em QCL VO2 experimental sem SMSR >= 20 dB, histerese ou proteção térmica."""
    contract = _load_contract()

    for patch in (
        {"smsr_measured_db": 12.0},
        {"electrical_switching_hysteresis_characterized": False},
        {"thermal_runaway_bounded": False},
        {"room_temperature_claimed": True},  # operating_temperature_k=45 K < 300 K
    ):
        bad = copy.deepcopy(_fixture_front11_vo2_qcl_experimental_qualified())
        bad["vo2_qcl_parameters"].update(patch)
        errors = validate_emw_thz_waveguide_qcl_record(bad, contract)
        assert any("THZ-WQ-I04" in err for err in errors), f"Falha esperada para patch={patch}"


def test_rejects_experimental_with_abstract_only_or_solver_spoofing_and_extra_fields() -> None:
    """Rejeita origem experimental com ABSTRACT_ONLY, token de solver ou campos extras."""
    contract = _load_contract()

    bad_bib = copy.deepcopy(_fixture_front10_polymer_experimental_qualified())
    bad_bib["bibliographic_completeness"] = "ABSTRACT_ONLY"
    errors_bib = validate_emw_thz_waveguide_qcl_record(bad_bib, contract)
    assert any("THZ-WQ-I02" in err for err in errors_bib)

    bad_engine = copy.deepcopy(_fixture_front11_vo2_qcl_experimental_qualified())
    bad_engine["measurement_or_solver_engine"] = "Lumerical-FDTD-VO2-QCL-Run"
    errors_eng = validate_emw_thz_waveguide_qcl_record(bad_engine, contract)
    assert any("THZ-WQ-I02" in err for err in errors_eng)

    extra = copy.deepcopy(_fixture_front10_polymer_abstract_only())
    extra["unverified_override"] = True
    errors_extra = validate_emw_thz_waveguide_qcl_record(extra, contract)
    assert any("additionalProperties=false" in err for err in errors_extra)


def test_validator_function_contains_zero_assert_statements() -> None:
    """Garante 0 usos de `assert` na função validadora (fail-closed sob `python -O`)."""
    source = inspect.getsource(validate_emw_thz_waveguide_qcl_record)
    tree = ast.parse(source)
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []
