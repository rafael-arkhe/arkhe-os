"""Validador fail-closed e suíte consumidora para ARKHE-EMW-KABAND-CORRELATED-PHASES-v0.1.

Valida diretamente do disco o contrato canônico
`docs/contracts/ARKHE-EMW-KABAND-CORRELATED-PHASES-v0.1.json` utilizando apenas a
biblioteca padrão do Python + `pytest` (com validação complementar via
`jsonschema.Draft202012Validator` quando disponível, compatível com
`.github/workflows/contracts-guard.yml`).

Cobre as Frentes 5, 6 e 7 mantendo separação estrita da família `ARKHE-HARDWARE-RD-*`:
- Frente 5 (`Hassan, Wongkasem & Foltz, Sensors 2025, 25(11), 3545`, `doi:10.3390/s25113545`):
  antena MTM omnidirecional em banda Ka (`26,5–40 GHz`) para detecção de metais tóxicos;
  trava `EM_SIMULATION != ANECHOIC_CHAMBER_OR_VNA_WITH_REAL_PARTICULATE`.
- Frente 6 (`Mazumdar et al., arXiv:2612.45355v1, 2026`):
  diretor nemático eletrônico e magnônico em altermagnetos C4 sem planos de espelho
  (`alpha-MnO2`); trava `THEORETICAL_BAND_MAGNON_MODEL != ARPES_OR_INS_SINGLE_CRYSTAL`.
- Frente 7 (`Yan et al., arXiv:2612.47233v1, 2026`):
  ordem de carga histerética (CDW) em grafeno romboédrico hexacamada (`N=6`, `Tc=7,6 K`,
  `B_perp=7,4 T`, `lambda_q=0,016`, supercélula `q_x ~ 1/80`); trava criogênica
  (`T <= Tc`), declaração obrigatória de omissão de ferromagnetismo (FM) competitivo e
  superestimação de `B_perp` crítico, e trava
  `GL_SK_DFT_MODEL != STM_NANOARPES_RAMAN_EXPERIMENTAL`.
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
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EMW-KABAND-CORRELATED-PHASES-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/emw/v1/ARKHE-EMW-KABAND-CORRELATED-PHASES-v0.1.json"
)
EXPECTED_CONTRACT_ID = "ARKHE-EMW-KABAND-CORRELATED-PHASES-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.emw.kaband.correlated.phases.v0.1"

HASSAN_2025_REF = "doi:10.3390/s25113545"
MAZUMDAR_2026_REF = "arXiv:2612.45355v1"
YAN_2026_REF = "arXiv:2612.47233v1"

EXPECTED_INVARIANT_IDS = (
    "EMW-KAC-I01",
    "EMW-KAC-I02",
    "EMW-KAC-I03",
    "EMW-KAC-I04",
    "EMW-KAC-I05",
)
EXPECTED_EVIDENCE_ORIGINS: frozenset[str] = frozenset(
    {
        "EM_SIMULATION",
        "ANECHOIC_CHAMBER_OR_VNA_WITH_REAL_PARTICULATE",
        "THEORETICAL_BAND_MAGNON_MODEL",
        "ARPES_OR_INS_SINGLE_CRYSTAL",
        "GL_SK_DFT_MODEL",
        "STM_NANOARPES_RAMAN_EXPERIMENTAL",
    }
)
PLACEHOLDER_STRINGS: frozenset[str] = frozenset(
    {"", "none", "null", "n/a", "na", "tbd", "todo", "unknown", "placeholder", "-"}
)

FRONT_PAYLOAD_FIELD: dict[str, str] = {
    "KA_BAND_MTM_ANTENNA": "ka_band_mtm_antenna",
    "C4_MIRRORLESS_ALTERMAGNET": "c4_mirrorless_altermagnet",
    "RHOMBOHEDRAL_HEXALAYER_GRAPHENE_CDW": "rhombohedral_graphene_cdw",
}

FORBIDDEN_SPLIT_CONTRACT_FILES: tuple[Path, ...] = (
    Path("docs/contracts/ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1.json"),
    Path("docs/contracts/ARKHE-EMW-CORRELATED-PHASES-v0.1.json"),
    Path("tests/test_emw_kaband_mtm_antenna_contract.py"),
    Path("tests/test_emw_correlated_phases_contract.py"),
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


def validate_emw_kaband_correlated_phases_record(
    record: Any,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """Validador determinístico fail-closed (stdlib-only) para Frentes 5–7.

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
    front_to_allowed_origins: dict[str, set[str]] = {
        k: set(v) for k, v in ir_align.get("front_to_allowed_origins", {}).items()
    }
    non_authority_origins: set[str] = set(ir_align.get("non_authority_origins", []))
    experimental_origins: set[str] = set(ir_align.get("experimental_origins", []))
    forbidden_solver_tokens: tuple[str, ...] = tuple(
        str(tok).lower()
        for tok in ir_align.get("forbidden_solver_instrument_tokens_for_experiment", [])
    )

    tolerances = meta.get("numerical_tolerances", {})
    ka_min_ghz = float(tolerances.get("ka_band_min_ghz", 26.5))
    ka_max_ghz = float(tolerances.get("ka_band_max_ghz", 40.0))
    passivity_tol = float(tolerances.get("passivity_tolerance", 0.001))
    vswr_tol = float(tolerances.get("vswr_tolerance", 0.05))
    gain_tol = float(tolerances.get("gain_directivity_db_tolerance", 0.1))
    max_comp_mag = float(tolerances.get("max_compensated_net_magnetization_mu_b_per_fu", 0.05))
    room_temp_k = float(tolerances.get("room_temperature_threshold_k", 300.0))
    temp_tol = float(tolerances.get("temperature_k_tolerance", 1e-6))

    ref_studies = meta.get("reference_studies", {})
    non_exp_ref_ids = {
        str(study["reference_identifier"])
        for study in ref_studies.values()
        if isinstance(study, dict) and study.get("paper_authority_eligible") is False
    }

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
            "$.reality_extension: esperado 'RealityIR.Physical', "
            f"recebido {record.get('reality_extension')!r}"
        )

    id_pattern = re.compile(schema["$defs"]["NonEmptyIdentifier"]["pattern"])
    for field_name in ("record_id", "measurement_or_solver_engine"):
        val = record.get(field_name)
        if not isinstance(val, str) or not id_pattern.match(val):
            errors.append(f"$.{field_name}: identificador inválido: {val!r}")

    ref_pattern = re.compile(top_props["reference_identifier"]["pattern"])
    reference_id = record.get("reference_identifier")
    if not isinstance(reference_id, str) or not ref_pattern.match(reference_id):
        errors.append(f"$.reference_identifier: referência inválida: {reference_id!r}")

    front_id = record.get("front_id")
    if front_id not in FRONT_PAYLOAD_FIELD:
        errors.append(f"$.front_id: frente fora do conjunto fechado: {front_id!r}")

    evidence_origin = record.get("evidence_origin")
    if evidence_origin not in origin_to_data_origin:
        errors.append(f"$.evidence_origin: origem fora do conjunto fechado: {evidence_origin!r}")

    if front_id in front_to_allowed_origins and evidence_origin in origin_to_data_origin:
        if evidence_origin not in front_to_allowed_origins[front_id]:
            errors.append(
                f"EMW-KAC-I02: origem {evidence_origin!r} incompatível com a frente {front_id!r}"
            )

    data_origin = record.get("reality_compiler_data_origin")
    expected_data_origin = origin_to_data_origin.get(evidence_origin)
    if expected_data_origin is not None and data_origin != expected_data_origin:
        errors.append(
            "EMW-KAC-I01: inconsistência VVUQ entre evidence_origin e "
            f"reality_compiler_data_origin ({evidence_origin!r} exige "
            f"{expected_data_origin!r}, recebido {data_origin!r})"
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

    sample_id = record.get("sample_or_crystal_id")
    calib_ref = record.get("instrument_calibration_ref")
    engine = str(record.get("measurement_or_solver_engine", ""))

    # EMW-KAC-I01 e EMW-KAC-I02: fronteira VVUQ e anti-promoção epistêmica
    if evidence_origin in non_authority_origins:
        if authority_eligible is not False:
            errors.append(
                f"EMW-KAC-I01: origem não-experimental {evidence_origin!r} não pode ter "
                "authority_eligible=True"
            )
        expected_tier = (
            "SIMULATION_NON_AUTHORITY"
            if expected_data_origin == "simulation"
            else "THEORETICAL_NON_AUTHORITY"
        )
        if provenance_tier != expected_tier:
            errors.append(
                f"EMW-KAC-I01: origem {evidence_origin!r} exige "
                f"provenance_tier={expected_tier!r}, recebido {provenance_tier!r}"
            )
    elif evidence_origin in experimental_origins:
        if provenance_tier != "EXPERIMENTAL_VERIFIED_CANDIDATE":
            errors.append(
                "EMW-KAC-I02: origem experimental exige "
                "provenance_tier='EXPERIMENTAL_VERIFIED_CANDIDATE', "
                f"recebido {provenance_tier!r}"
            )
        if not _is_valid_non_placeholder_id(sample_id):
            errors.append(
                "EMW-KAC-I02: origem experimental exige sample_or_crystal_id válido e não-placeholder"
            )
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "EMW-KAC-I02: origem experimental exige instrument_calibration_ref válido "
                "e não-placeholder"
            )
        engine_lower = engine.lower()
        matched_tokens = [tok for tok in forbidden_solver_tokens if tok in engine_lower]
        if matched_tokens:
            errors.append(
                "EMW-KAC-I02: promoção epistêmica proibida — motor numérico/teórico "
                f"{engine!r} (tokens={matched_tokens}) rotulado como {evidence_origin!r}"
            )

    if authority_eligible is True:
        if evidence_origin not in experimental_origins:
            errors.append(
                "EMW-KAC-I01: authority_eligible=True exige evidence_origin experimental, "
                f"recebido {evidence_origin!r}"
            )
        if not _is_valid_non_placeholder_id(sample_id):
            errors.append("EMW-KAC-I02: authority_eligible=True exige sample_or_crystal_id válido")
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "EMW-KAC-I02: authority_eligible=True exige instrument_calibration_ref válido"
            )

    # Trava contra promoção direta dos estudos puramente simulados/teóricos de referência
    if reference_id in non_exp_ref_ids and exp_independent is False:
        if evidence_origin in experimental_origins:
            errors.append(
                f"EMW-KAC-I02: resultados do estudo de referência {reference_id} sem "
                "replicação física independente não podem ser promovidos como "
                f"{evidence_origin!r}"
            )
        if authority_eligible is True:
            errors.append(
                f"EMW-KAC-I02: resultados de {reference_id} sem replicação física "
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
        if vvuq.get("model_or_simulation_equals_experiment") is not False:
            errors.append(
                "EMW-KAC-I01: vvuq_boundary.model_or_simulation_equals_experiment deve ser False"
            )
        if vvuq.get("implicit_promotion_allowed") is not False:
            errors.append("EMW-KAC-I01: vvuq_boundary.implicit_promotion_allowed deve ser False")
        calib_traceable = vvuq.get("calibration_traceable_to_physical_standard")
        if not isinstance(calib_traceable, bool):
            errors.append(
                "$.vvuq_boundary.calibration_traceable_to_physical_standard deve ser bool"
            )
        elif evidence_origin in non_authority_origins and calib_traceable is True:
            errors.append(
                "EMW-KAC-I01: simulação/modelo teórico não pode declarar "
                "calibration_traceable_to_physical_standard=True"
            )
        elif evidence_origin in experimental_origins and calib_traceable is False:
            errors.append(
                "EMW-KAC-I02: medição experimental exige "
                "calibration_traceable_to_physical_standard=True"
            )

    # Verificação de exclusividade mútua dos payloads das Frentes 5, 6 e 7
    if front_id in FRONT_PAYLOAD_FIELD:
        for other_front, field_name in FRONT_PAYLOAD_FIELD.items():
            val = record.get(field_name)
            if other_front == front_id and val is None:
                errors.append(f"$.{field_name}: payload obrigatório ausente para {front_id}")
            elif other_front != front_id and val is not None:
                errors.append(f"$.{field_name}: deve ser nulo quando front_id={front_id!r}")

    # Frente 5 — EMW-KAC-I03 (Antena MTM Banda Ka)
    if front_id == "KA_BAND_MTM_ANTENNA" and record.get("ka_band_mtm_antenna") is not None:
        ant_def = schema["$defs"]["KaBandMtmAntennaPayload"]
        ant = record["ka_band_mtm_antenna"]
        if _validate_object_keys(
            ant,
            required_keys=set(ant_def["required"]),
            allowed_keys=set(ant_def["properties"].keys()),
            path="$.ka_band_mtm_antenna",
            errors=errors,
        ):
            if (
                not isinstance(ant.get("antenna_topology"), str)
                or len(ant["antenna_topology"].strip()) < 3
            ):
                errors.append("EMW-KAC-I03: antenna_topology deve ser string não-vazia")
            if ant.get("radiation_pattern") not in set(
                ant_def["properties"]["radiation_pattern"]["enum"]
            ):
                errors.append(
                    f"EMW-KAC-I03: radiation_pattern inválido: {ant.get('radiation_pattern')!r}"
                )

            f_low = ant.get("f_low_ghz")
            f_high = ant.get("f_high_ghz")
            f_res = ant.get("resonant_frequency_ghz")
            for name, val in (
                ("f_low_ghz", f_low),
                ("f_high_ghz", f_high),
                ("resonant_frequency_ghz", f_res),
            ):
                if not _is_finite_number(val) or not (ka_min_ghz <= val <= ka_max_ghz):
                    errors.append(
                        f"EMW-KAC-I03: {name}={val!r} fora da banda Ka [{ka_min_ghz}, {ka_max_ghz}] GHz"
                    )
            if _is_finite_number(f_low) and _is_finite_number(f_high):
                if f_high <= f_low:
                    errors.append(
                        f"EMW-KAC-I03: f_high_ghz ({f_high}) deve ser > f_low_ghz ({f_low})"
                    )
                elif _is_finite_number(f_res) and not (f_low <= f_res <= f_high):
                    errors.append(
                        f"EMW-KAC-I03: resonant_frequency_ghz ({f_res}) fora de [{f_low}, {f_high}] GHz"
                    )

            rl_db = ant.get("return_loss_db")
            if not _is_finite_number(rl_db) or rl_db > passivity_tol:
                errors.append(
                    f"EMW-KAC-I03: violação de passividade return_loss_db={rl_db!r} > 0 dB"
                )
            vswr = ant.get("vswr_at_resonance")
            if not _is_finite_number(vswr) or vswr < 1.0:
                errors.append(
                    f"EMW-KAC-I03: vswr_at_resonance deve ser >= 1,0 em antena passiva: {vswr!r}"
                )
            s11_sq = ant.get("s11_mag_sq")
            if not _is_finite_number(s11_sq) or s11_sq < 0.0 or s11_sq > 1.0 + passivity_tol:
                errors.append(
                    f"EMW-KAC-I03: violação de passividade s11_mag_sq={s11_sq!r} fora de [0, 1]"
                )
            elif _is_finite_number(vswr) and 0.0 <= s11_sq < 1.0:
                gamma = math.sqrt(s11_sq)
                expected_vswr = (1.0 + gamma) / (1.0 - gamma)
                if abs(vswr - expected_vswr) > vswr_tol:
                    errors.append(
                        f"EMW-KAC-I03: vswr_at_resonance ({vswr:.3f}) inconsistente com |S11| "
                        f"(esperado {expected_vswr:.3f})"
                    )
            directivity = ant.get("directivity_dbi")
            realized_gain = ant.get("realized_gain_dbi")
            if not _is_finite_number(directivity):
                errors.append(f"EMW-KAC-I03: directivity_dbi não finito: {directivity!r}")
            if not _is_finite_number(realized_gain):
                errors.append(f"EMW-KAC-I03: realized_gain_dbi não finito: {realized_gain!r}")
            if (
                _is_finite_number(directivity)
                and _is_finite_number(realized_gain)
                and realized_gain > directivity + gain_tol
            ):
                errors.append(
                    f"EMW-KAC-I03: violação de passividade — realized_gain_dbi ({realized_gain}) "
                    f"excede directivity_dbi ({directivity}) + tolerância ({gain_tol} dB)"
                )
            if not _is_finite_number(ant.get("peak_gain_dbi")):
                errors.append(
                    f"EMW-KAC-I03: peak_gain_dbi não finito: {ant.get('peak_gain_dbi')!r}"
                )
            rad_eff = ant.get("radiation_efficiency")
            tot_eff = ant.get("total_efficiency")
            if not _is_finite_number(rad_eff) or not (0.0 < rad_eff <= 1.0):
                errors.append(f"EMW-KAC-I03: radiation_efficiency fora de (0, 1]: {rad_eff!r}")
            if not _is_finite_number(tot_eff) or not (0.0 < tot_eff <= 1.0):
                errors.append(f"EMW-KAC-I03: total_efficiency fora de (0, 1]: {tot_eff!r}")
            if _is_finite_number(rad_eff) and _is_finite_number(tot_eff) and tot_eff > rad_eff:
                errors.append(
                    f"EMW-KAC-I03: total_efficiency ({tot_eff}) não pode exceder "
                    f"radiation_efficiency ({rad_eff})"
                )

            metals = ant.get("target_toxic_metals")
            if (
                not isinstance(metals, list)
                or len(metals) == 0
                or not all(isinstance(m, str) and len(m.strip()) >= 1 for m in metals)
            ):
                errors.append(
                    "EMW-KAC-I03: target_toxic_metals deve listar ao menos um metal tóxico"
                )

            if (
                not isinstance(ant.get("particulate_sensing_medium"), str)
                or len(ant["particulate_sensing_medium"].strip()) < 3
            ):
                errors.append("EMW-KAC-I03: particulate_sensing_medium inválido")

            part_lot = ant.get("real_particulate_reference_lot")
            if evidence_origin == "ANECHOIC_CHAMBER_OR_VNA_WITH_REAL_PARTICULATE":
                if not _is_valid_non_placeholder_id(part_lot):
                    errors.append(
                        "EMW-KAC-I03: ANECHOIC_CHAMBER_OR_VNA_WITH_REAL_PARTICULATE exige "
                        "real_particulate_reference_lot válido e não-placeholder"
                    )

    # Frente 6 — EMW-KAC-I04 (Altermagnetos C4 sem espelhos)
    if (
        front_id == "C4_MIRRORLESS_ALTERMAGNET"
        and record.get("c4_mirrorless_altermagnet") is not None
    ):
        alt_def = schema["$defs"]["C4MirrorlessAltermagnetPayload"]
        alt = record["c4_mirrorless_altermagnet"]
        if _validate_object_keys(
            alt,
            required_keys=set(alt_def["required"]),
            allowed_keys=set(alt_def["properties"].keys()),
            path="$.c4_mirrorless_altermagnet",
            errors=errors,
        ):
            if (
                not isinstance(alt.get("material_formula"), str)
                or len(alt["material_formula"].strip()) < 2
            ):
                errors.append("EMW-KAC-I04: material_formula deve ser string não-vazia")
            if alt.get("symmetry_class") != "C4_MIRRORLESS":
                errors.append(
                    f"EMW-KAC-I04: symmetry_class deve ser 'C4_MIRRORLESS', "
                    f"recebido {alt.get('symmetry_class')!r}"
                )
            if alt.get("mirror_planes_absent") is not True:
                errors.append(
                    "EMW-KAC-I04: altermagneto C4 sem espelhos exige mirror_planes_absent=True"
                )
            if (
                not isinstance(alt.get("magnetic_space_group"), str)
                or len(alt["magnetic_space_group"].strip()) < 2
            ):
                errors.append("EMW-KAC-I04: magnetic_space_group inválido")

            for angle_field in (
                "electronic_nematic_director_deg",
                "magnonic_nematic_director_deg",
            ):
                ang = alt.get(angle_field)
                if not _is_finite_number(ang) or not (0.0 <= ang < 180.0):
                    errors.append(
                        f"EMW-KAC-I04: {angle_field}={ang!r} deve estar no intervalo [0, 180) graus"
                    )

            for split_field in ("spin_splitting_mev", "magnon_chirality_splitting_mev"):
                sval = alt.get(split_field)
                if not _is_finite_number(sval) or sval < 0.0:
                    errors.append(
                        f"EMW-KAC-I04: {split_field}={sval!r} deve ser número finito >= 0"
                    )

            net_mag = alt.get("net_magnetization_mu_b_per_fu")
            if not _is_finite_number(net_mag) or abs(net_mag) > max_comp_mag:
                errors.append(
                    f"EMW-KAC-I04: magnetização líquida não compensada |M_net|={net_mag!r} "
                    f"excede limite altermagnético ({max_comp_mag} mu_B/f.u.)"
                )

            meas_temp_k = alt.get("measurement_temperature_k")
            t_neel_k = alt.get("neel_temperature_k")
            if not _is_finite_number(meas_temp_k) or meas_temp_k <= 0.0:
                errors.append(
                    f"EMW-KAC-I04: measurement_temperature_k deve ser > 0 K: {meas_temp_k!r}"
                )
            if not _is_finite_number(t_neel_k) or t_neel_k <= 0.0:
                errors.append(f"EMW-KAC-I04: neel_temperature_k deve ser > 0 K: {t_neel_k!r}")

            alt_cryo_only = alt.get("cryogenic_regime_only")
            alt_rt_ready = alt.get("room_temperature_device_ready")
            if not isinstance(alt_cryo_only, bool):
                errors.append("EMW-KAC-I04: cryogenic_regime_only deve ser bool")
            if not isinstance(alt_rt_ready, bool):
                errors.append("EMW-KAC-I04: room_temperature_device_ready deve ser bool")
            elif alt_rt_ready is True:
                if alt_cryo_only is True or (
                    _is_finite_number(t_neel_k) and t_neel_k < room_temp_k
                ):
                    errors.append(
                        "EMW-KAC-I04: room_temperature_device_ready=True proibido em regime "
                        f"criogênico (cryogenic_regime_only={alt_cryo_only!r}, T_N={t_neel_k!r} K)"
                    )
                if (
                    evidence_origin not in experimental_origins
                    or not _is_finite_number(meas_temp_k)
                    or meas_temp_k < room_temp_k
                ):
                    errors.append(
                        "EMW-KAC-I04: room_temperature_device_ready=True exige evidência "
                        f"experimental direta a >= {room_temp_k:.0f} K"
                    )

            alt_cryo_ref = alt.get("cryostat_thermometry_ref")
            if evidence_origin == "ARPES_OR_INS_SINGLE_CRYSTAL" and (
                alt_cryo_only is True
                or (_is_finite_number(meas_temp_k) and meas_temp_k < room_temp_k)
            ):
                if not _is_valid_non_placeholder_id(alt_cryo_ref):
                    errors.append(
                        "EMW-KAC-I04: experimento criogênico ARPES/INS exige "
                        "cryostat_thermometry_ref válido e calibrado"
                    )

            modality = alt.get("probe_modality")
            allowed_mod = set(alt_def["properties"]["probe_modality"]["enum"])
            if modality not in allowed_mod:
                errors.append(f"EMW-KAC-I04: probe_modality inválido: {modality!r}")
            elif (
                evidence_origin == "THEORETICAL_BAND_MAGNON_MODEL"
                and modality != "THEORETICAL_BAND_MAGNON_CALCULATION"
            ):
                errors.append(
                    "EMW-KAC-I04: THEORETICAL_BAND_MAGNON_MODEL exige "
                    "probe_modality='THEORETICAL_BAND_MAGNON_CALCULATION'"
                )
            elif (
                evidence_origin == "ARPES_OR_INS_SINGLE_CRYSTAL"
                and modality == "THEORETICAL_BAND_MAGNON_CALCULATION"
            ):
                errors.append(
                    "EMW-KAC-I04: ARPES_OR_INS_SINGLE_CRYSTAL não aceita "
                    "probe_modality='THEORETICAL_BAND_MAGNON_CALCULATION'"
                )

    # Frente 7 — EMW-KAC-I05 (CDW histerética em grafeno romboédrico hexacamada)
    if (
        front_id == "RHOMBOHEDRAL_HEXALAYER_GRAPHENE_CDW"
        and record.get("rhombohedral_graphene_cdw") is not None
    ):
        cdw_def = schema["$defs"]["RhombohedralGrapheneCdwPayload"]
        cdw = record["rhombohedral_graphene_cdw"]
        if _validate_object_keys(
            cdw,
            required_keys=set(cdw_def["required"]),
            allowed_keys=set(cdw_def["properties"].keys()),
            path="$.rhombohedral_graphene_cdw",
            errors=errors,
        ):
            if cdw.get("stacking_order") != "RHOMBOHEDRAL_ABCABC":
                errors.append(
                    "EMW-KAC-I05: stacking_order deve ser 'RHOMBOHEDRAL_ABCABC', "
                    f"recebido {cdw.get('stacking_order')!r}"
                )
            layers = cdw.get("layer_count")
            if isinstance(layers, bool) or layers != 6:
                errors.append(
                    f"EMW-KAC-I05: grafeno romboédrico hexacamada exige layer_count=6, recebido {layers!r}"
                )

            temp_k = cdw.get("temperature_k")
            tc_k = cdw.get("critical_temperature_tc_k")
            cdw_active = cdw.get("cdw_phase_claimed_active")
            if not _is_finite_number(temp_k) or temp_k <= 0.0:
                errors.append(f"EMW-KAC-I05: temperature_k inválido: {temp_k!r}")
            if not _is_finite_number(tc_k) or not (0.0 < tc_k <= 30.0):
                errors.append(
                    f"EMW-KAC-I05: critical_temperature_tc_k={tc_k!r} fora do regime criogênico (0, 30] K"
                )
            if not isinstance(cdw_active, bool):
                errors.append("EMW-KAC-I05: cdw_phase_claimed_active deve ser bool")
            elif (
                cdw_active is True
                and _is_finite_number(temp_k)
                and _is_finite_number(tc_k)
                and temp_k > tc_k + temp_tol
            ):
                errors.append(
                    f"EMW-KAC-I05: violação de regime criogênico — fase CDW ativa reivindicada "
                    f"em T={temp_k} K > Tc={tc_k} K"
                )

            if not isinstance(cdw.get("hysteretic_switching_claimed"), bool):
                errors.append("EMW-KAC-I05: hysteretic_switching_claimed deve ser bool")

            b_perp = cdw.get("critical_b_perp_t")
            if not _is_finite_number(b_perp) or b_perp <= 0.0:
                errors.append(f"EMW-KAC-I05: critical_b_perp_t deve ser > 0, recebido {b_perp!r}")

            lambda_q = cdw.get("electron_phonon_coupling_lambda_q")
            if not _is_finite_number(lambda_q) or not (0.0 < lambda_q <= 1.0):
                errors.append(
                    f"EMW-KAC-I05: electron_phonon_coupling_lambda_q={lambda_q!r} fora de (0, 1]"
                )

            qx_recip = cdw.get("supercell_wavevector_qx_reciprocal")
            if not _is_finite_number(qx_recip) or qx_recip <= 1.0:
                errors.append(
                    "EMW-KAC-I05: supercell_wavevector_qx_reciprocal deve ser > 1, "
                    f"recebido {qx_recip!r}"
                )

            fm_omitted = cdw.get("competing_fm_omitted")
            overest_disclosed = cdw.get("critical_b_perp_overestimation_disclosed")
            if not isinstance(fm_omitted, bool):
                errors.append("EMW-KAC-I05: competing_fm_omitted deve ser bool")
            if not isinstance(overest_disclosed, bool):
                errors.append("EMW-KAC-I05: critical_b_perp_overestimation_disclosed deve ser bool")

            if fm_omitted is True and overest_disclosed is not True:
                errors.append(
                    "EMW-KAC-I05: omissão de ferromagnetismo (FM) competitivo exige "
                    "critical_b_perp_overestimation_disclosed=True"
                )
            if (
                reference_id == YAN_2026_REF
                and exp_independent is False
                and (fm_omitted is not True or overest_disclosed is not True)
            ):
                errors.append(
                    "EMW-KAC-I05: modelo GL/SK/DFT de Yan et al. (arXiv:2612.47233v1) exige "
                    "competing_fm_omitted=True e critical_b_perp_overestimation_disclosed=True"
                )

            cdw_cryo_only = cdw.get("cryogenic_regime_only")
            cdw_rt_ready = cdw.get("room_temperature_device_ready")
            if cdw_cryo_only is not True:
                errors.append(
                    "EMW-KAC-I05: CDW em grafeno romboédrico hexacamada exige "
                    "cryogenic_regime_only=True"
                )
            if cdw_rt_ready is not False:
                errors.append(
                    "EMW-KAC-I05: regime criogênico da CDW proíbe "
                    "room_temperature_device_ready=True"
                )

            cdw_cryo_ref = cdw.get("cryostat_thermometry_ref")
            if evidence_origin == "STM_NANOARPES_RAMAN_EXPERIMENTAL":
                if not _is_valid_non_placeholder_id(cdw_cryo_ref):
                    errors.append(
                        "EMW-KAC-I05: experimento criogênico CDW exige cryostat_thermometry_ref "
                        "válido e calibrado"
                    )

            modality = cdw.get("probe_modality")
            allowed_mod = set(cdw_def["properties"]["probe_modality"]["enum"])
            if modality not in allowed_mod:
                errors.append(f"EMW-KAC-I05: probe_modality inválido: {modality!r}")
            elif evidence_origin == "GL_SK_DFT_MODEL" and modality != "GL_SK_DFT_MODEL_CALCULATION":
                errors.append(
                    "EMW-KAC-I05: GL_SK_DFT_MODEL exige "
                    "probe_modality='GL_SK_DFT_MODEL_CALCULATION'"
                )
            elif (
                evidence_origin == "STM_NANOARPES_RAMAN_EXPERIMENTAL"
                and modality == "GL_SK_DFT_MODEL_CALCULATION"
            ):
                errors.append(
                    "EMW-KAC-I05: STM_NANOARPES_RAMAN_EXPERIMENTAL não aceita "
                    "probe_modality='GL_SK_DFT_MODEL_CALCULATION'"
                )

    return errors


# ---------------------------------------------------------------------------
# Fixtures canônicas (Frentes 5, 6 e 7 — não-autoridade e experimental independente)
# ---------------------------------------------------------------------------


def _fixture_front5_hassan_2025_em_simulation() -> dict[str, Any]:
    """Frente 5: simulação EM não-autoridade de Hassan, Wongkasem & Foltz (Sensors 2025)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "hassan-2025-kaband-mtm-sim-001",
        "front_id": "KA_BAND_MTM_ANTENNA",
        "reference_identifier": HASSAN_2025_REF,
        "evidence_origin": "EM_SIMULATION",
        "reality_compiler_data_origin": "simulation",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "SIMULATION_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_or_crystal_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "HFSS-FullWave-KaBand-2025",
        "experimental_replication_independent_of_reference": False,
        "ka_band_mtm_antenna": {
            "antenna_topology": "Omnidirectional-MTM-UnitCell-KaBand",
            "radiation_pattern": "OMNIDIRECTIONAL",
            "f_low_ghz": 26.5,
            "f_high_ghz": 40.0,
            "resonant_frequency_ghz": 33.2,
            "return_loss_db": -22.5,
            "vswr_at_resonance": 1.162,
            "s11_mag_sq": 0.0056,
            "directivity_dbi": 5.4,
            "realized_gain_dbi": 4.8,
            "peak_gain_dbi": 4.8,
            "radiation_efficiency": 0.90,
            "total_efficiency": 0.87,
            "target_toxic_metals": ["Pb", "Hg", "Cd"],
            "particulate_sensing_medium": "Simulated-dielectric-particulate-aerosol-model",
            "real_particulate_reference_lot": None,
        },
        "c4_mirrorless_altermagnet": None,
        "rhombohedral_graphene_cdw": None,
        "vvuq_boundary": {
            "model_or_simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_front5_independent_vna_particulate_experimental() -> dict[str, Any]:
    """Frente 5: medição independente em câmara anecoica/VNA com lote real de particulado."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "lab-vna-kaband-mtm-particulate-2026-001",
        "front_id": "KA_BAND_MTM_ANTENNA",
        "reference_identifier": HASSAN_2025_REF,
        "evidence_origin": "ANECHOIC_CHAMBER_OR_VNA_WITH_REAL_PARTICULATE",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_or_crystal_id": "FAB-KABAND-MTM-ROGERS5880-LOT-2026-07",
        "instrument_calibration_ref": "CAL-VNA-PNAX-TRL-26P5-40GHZ-ISO17025-2026",
        "measurement_or_solver_engine": "Keysight-PNA-X-N5247B-AnechoicBench",
        "experimental_replication_independent_of_reference": True,
        "ka_band_mtm_antenna": {
            "antenna_topology": "Omnidirectional-MTM-UnitCell-KaBand",
            "radiation_pattern": "OMNIDIRECTIONAL",
            "f_low_ghz": 27.1,
            "f_high_ghz": 39.4,
            "resonant_frequency_ghz": 33.45,
            "return_loss_db": -19.8,
            "vswr_at_resonance": 1.228,
            "s11_mag_sq": 0.0105,
            "directivity_dbi": 4.9,
            "realized_gain_dbi": 4.2,
            "peak_gain_dbi": 4.2,
            "radiation_efficiency": 0.88,
            "total_efficiency": 0.85,
            "target_toxic_metals": ["Pb", "Cd"],
            "particulate_sensing_medium": "Certified-Pb-Cd-particulate-suspension-cell",
            "real_particulate_reference_lot": "NIST-SRM-2709a-PB-CD-LOT-2026-03",
        },
        "c4_mirrorless_altermagnet": None,
        "rhombohedral_graphene_cdw": None,
        "vvuq_boundary": {
            "model_or_simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


def _fixture_front6_mazumdar_2026_band_magnon_model() -> dict[str, Any]:
    """Frente 6: modelo teórico não-autoridade de Mazumdar et al. (arXiv:2612.45355v1)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "mazumdar-2026-alpha-mno2-nematic-model-001",
        "front_id": "C4_MIRRORLESS_ALTERMAGNET",
        "reference_identifier": MAZUMDAR_2026_REF,
        "evidence_origin": "THEORETICAL_BAND_MAGNON_MODEL",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "THEORETICAL_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_or_crystal_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "DFT-LinearSpinWave-TightBinding-2026",
        "experimental_replication_independent_of_reference": False,
        "ka_band_mtm_antenna": None,
        "c4_mirrorless_altermagnet": {
            "material_formula": "alpha-MnO2",
            "symmetry_class": "C4_MIRRORLESS",
            "mirror_planes_absent": True,
            "magnetic_space_group": "I4/m'",
            "electronic_nematic_director_deg": 27.5,
            "magnonic_nematic_director_deg": 61.0,
            "spin_splitting_mev": 145.0,
            "magnon_chirality_splitting_mev": 18.4,
            "net_magnetization_mu_b_per_fu": 0.0,
            "measurement_temperature_k": 10.0,
            "neel_temperature_k": 24.5,
            "cryogenic_regime_only": True,
            "room_temperature_device_ready": False,
            "cryostat_thermometry_ref": None,
            "probe_modality": "THEORETICAL_BAND_MAGNON_CALCULATION",
        },
        "rhombohedral_graphene_cdw": None,
        "vvuq_boundary": {
            "model_or_simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_front6_independent_arpes_ins_experimental() -> dict[str, Any]:
    """Frente 6: medição experimental independente ARPES/INS em monocristal de alpha-MnO2."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "lab-arpes-ins-alpha-mno2-2026-001",
        "front_id": "C4_MIRRORLESS_ALTERMAGNET",
        "reference_identifier": MAZUMDAR_2026_REF,
        "evidence_origin": "ARPES_OR_INS_SINGLE_CRYSTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_or_crystal_id": "SC-ALPHA-MNO2-FLUX-BATCH-2026-11",
        "instrument_calibration_ref": "CAL-BEAMLINE-ARPES-INS-AU-FERMI-2026-Q4",
        "measurement_or_solver_engine": "Synchrotron-ARPES-and-TOF-INS-Endstation",
        "experimental_replication_independent_of_reference": True,
        "ka_band_mtm_antenna": None,
        "c4_mirrorless_altermagnet": {
            "material_formula": "alpha-MnO2",
            "symmetry_class": "C4_MIRRORLESS",
            "mirror_planes_absent": True,
            "magnetic_space_group": "I4/m'",
            "electronic_nematic_director_deg": 29.2,
            "magnonic_nematic_director_deg": 58.7,
            "spin_splitting_mev": 132.0,
            "magnon_chirality_splitting_mev": 16.1,
            "net_magnetization_mu_b_per_fu": 0.004,
            "measurement_temperature_k": 10.0,
            "neel_temperature_k": 24.5,
            "cryogenic_regime_only": True,
            "room_temperature_device_ready": False,
            "cryostat_thermometry_ref": "CAL-LAKESHORE-CERNOX-CX1050-2026-09",
            "probe_modality": "ARPES_AND_INS_SINGLE_CRYSTAL",
        },
        "rhombohedral_graphene_cdw": None,
        "vvuq_boundary": {
            "model_or_simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


def _fixture_front7_yan_2026_gl_sk_dft_model() -> dict[str, Any]:
    """Frente 7: modelo GL/SK/DFT não-autoridade de Yan et al. (arXiv:2612.47233v1)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "yan-2026-rhombohedral-6lg-cdw-model-001",
        "front_id": "RHOMBOHEDRAL_HEXALAYER_GRAPHENE_CDW",
        "reference_identifier": YAN_2026_REF,
        "evidence_origin": "GL_SK_DFT_MODEL",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "THEORETICAL_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_or_crystal_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "Ginzburg-Landau-Slater-Koster-DFT-2026",
        "experimental_replication_independent_of_reference": False,
        "ka_band_mtm_antenna": None,
        "c4_mirrorless_altermagnet": None,
        "rhombohedral_graphene_cdw": {
            "stacking_order": "RHOMBOHEDRAL_ABCABC",
            "layer_count": 6,
            "temperature_k": 4.2,
            "critical_temperature_tc_k": 7.6,
            "cdw_phase_claimed_active": True,
            "hysteretic_switching_claimed": True,
            "critical_b_perp_t": 7.4,
            "electron_phonon_coupling_lambda_q": 0.016,
            "supercell_wavevector_qx_reciprocal": 80.0,
            "competing_fm_omitted": True,
            "critical_b_perp_overestimation_disclosed": True,
            "cryogenic_regime_only": True,
            "room_temperature_device_ready": False,
            "cryostat_thermometry_ref": None,
            "probe_modality": "GL_SK_DFT_MODEL_CALCULATION",
        },
        "vvuq_boundary": {
            "model_or_simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_front7_independent_stm_cryo_experimental() -> dict[str, Any]:
    """Frente 7: medição criogênica independente STM/nano-ARPES/Raman em 6LG romboédrico."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "lab-stm-cryo-6lg-cdw-2026-001",
        "front_id": "RHOMBOHEDRAL_HEXALAYER_GRAPHENE_CDW",
        "reference_identifier": YAN_2026_REF,
        "evidence_origin": "STM_NANOARPES_RAMAN_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_or_crystal_id": "HBN-6LG-RHOMBO-DEV-2026-019",
        "instrument_calibration_ref": "CAL-CRYO-STM-1P8K-HALL-MAGNET-2026",
        "measurement_or_solver_engine": "Unisoku-USM1300-CryoSTM-NanoARPES",
        "experimental_replication_independent_of_reference": True,
        "ka_band_mtm_antenna": None,
        "c4_mirrorless_altermagnet": None,
        "rhombohedral_graphene_cdw": {
            "stacking_order": "RHOMBOHEDRAL_ABCABC",
            "layer_count": 6,
            "temperature_k": 2.0,
            "critical_temperature_tc_k": 7.6,
            "cdw_phase_claimed_active": True,
            "hysteretic_switching_claimed": True,
            "critical_b_perp_t": 5.8,
            "electron_phonon_coupling_lambda_q": 0.016,
            "supercell_wavevector_qx_reciprocal": 80.0,
            "competing_fm_omitted": False,
            "critical_b_perp_overestimation_disclosed": True,
            "cryogenic_regime_only": True,
            "room_temperature_device_ready": False,
            "cryostat_thermometry_ref": "CAL-LAKESHORE-RUO2-RX102A-2026-08",
            "probe_modality": "STM_NANOARPES_RAMAN_COMBINED",
        },
        "vvuq_boundary": {
            "model_or_simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


# ---------------------------------------------------------------------------
# Teste consumidor obrigatório (Guardrail 1)
# ---------------------------------------------------------------------------


def test_rejects_unverified_ka_band_altermagnet_and_cdw_experimental_promotions() -> None:
    """Rejeita promoção experimental indevida nas Frentes 5 (Ka-band), 6 (altermagneto) e 7 (CDW)."""
    contract = _load_contract()

    # Frente 5: EM_SIMULATION de Hassan et al. (2025) promovida a ANECHOIC_CHAMBER_OR_VNA_WITH_REAL_PARTICULATE
    laundered_f5 = copy.deepcopy(_fixture_front5_hassan_2025_em_simulation())
    laundered_f5["evidence_origin"] = "ANECHOIC_CHAMBER_OR_VNA_WITH_REAL_PARTICULATE"
    laundered_f5["reality_compiler_data_origin"] = "experiment"
    laundered_f5["provenance_tier"] = "EXPERIMENTAL_VERIFIED_CANDIDATE"
    laundered_f5["authority_eligible"] = True
    laundered_f5["sample_or_crystal_id"] = "FAB-FORGED-KABAND-001"
    laundered_f5["instrument_calibration_ref"] = "CAL-FORGED-VNA-001"
    laundered_f5["ka_band_mtm_antenna"]["real_particulate_reference_lot"] = "LOT-FORGED-PB-001"
    laundered_f5["vvuq_boundary"]["calibration_traceable_to_physical_standard"] = True
    errors_f5 = validate_emw_kaband_correlated_phases_record(laundered_f5, contract)
    assert errors_f5, "Promoção de EM_SIMULATION para VNA/particulado real deve falhar fechado"
    assert any("EMW-KAC-I02" in err for err in errors_f5)

    # Frente 5 (mascaramento de solver): motor HFSS/CST rotulado como medição experimental independente
    solver_f5 = copy.deepcopy(_fixture_front5_independent_vna_particulate_experimental())
    solver_f5["measurement_or_solver_engine"] = "HFSS-FullWave-KaBand-Export"
    errors_f5_solver = validate_emw_kaband_correlated_phases_record(solver_f5, contract)
    assert errors_f5_solver
    assert any("EMW-KAC-I02" in err for err in errors_f5_solver)

    # Frente 6: THEORETICAL_BAND_MAGNON_MODEL de Mazumdar et al. (2026) promovido a ARPES_OR_INS_SINGLE_CRYSTAL
    laundered_f6 = copy.deepcopy(_fixture_front6_mazumdar_2026_band_magnon_model())
    laundered_f6["evidence_origin"] = "ARPES_OR_INS_SINGLE_CRYSTAL"
    laundered_f6["reality_compiler_data_origin"] = "experiment"
    laundered_f6["provenance_tier"] = "EXPERIMENTAL_VERIFIED_CANDIDATE"
    laundered_f6["authority_eligible"] = True
    laundered_f6["sample_or_crystal_id"] = "SC-FORGED-MNO2-001"
    laundered_f6["instrument_calibration_ref"] = "CAL-FORGED-ARPES-001"
    laundered_f6["c4_mirrorless_altermagnet"]["probe_modality"] = "ARPES_SINGLE_CRYSTAL"
    laundered_f6["vvuq_boundary"]["calibration_traceable_to_physical_standard"] = True
    errors_f6 = validate_emw_kaband_correlated_phases_record(laundered_f6, contract)
    assert errors_f6, "Promoção de modelo teórico para ARPES/INS deve falhar fechado"
    assert any("EMW-KAC-I02" in err for err in errors_f6)

    # Frente 6 (mascaramento de solver): motor DFT/SpinWave rotulado como ARPES/INS independente
    solver_f6 = copy.deepcopy(_fixture_front6_independent_arpes_ins_experimental())
    solver_f6["measurement_or_solver_engine"] = "VASP-DFT-Spin-Wave-Export"
    errors_f6_solver = validate_emw_kaband_correlated_phases_record(solver_f6, contract)
    assert errors_f6_solver
    assert any("EMW-KAC-I02" in err for err in errors_f6_solver)

    # Frente 7: GL_SK_DFT_MODEL de Yan et al. (2026) promovido a STM_NANOARPES_RAMAN_EXPERIMENTAL
    laundered_f7 = copy.deepcopy(_fixture_front7_yan_2026_gl_sk_dft_model())
    laundered_f7["evidence_origin"] = "STM_NANOARPES_RAMAN_EXPERIMENTAL"
    laundered_f7["reality_compiler_data_origin"] = "experiment"
    laundered_f7["provenance_tier"] = "EXPERIMENTAL_VERIFIED_CANDIDATE"
    laundered_f7["authority_eligible"] = True
    laundered_f7["sample_or_crystal_id"] = "DEV-FORGED-6LG-001"
    laundered_f7["instrument_calibration_ref"] = "CAL-FORGED-STM-001"
    laundered_f7["rhombohedral_graphene_cdw"]["probe_modality"] = "STM_CRYO"
    laundered_f7["vvuq_boundary"]["calibration_traceable_to_physical_standard"] = True
    errors_f7 = validate_emw_kaband_correlated_phases_record(laundered_f7, contract)
    assert errors_f7, "Promoção de GL_SK_DFT_MODEL para STM/nano-ARPES/Raman deve falhar fechado"
    assert any("EMW-KAC-I02" in err for err in errors_f7)

    # Frente 7 (mascaramento de solver): motor Slater-Koster/DFT rotulado como STM independente
    solver_f7 = copy.deepcopy(_fixture_front7_independent_stm_cryo_experimental())
    solver_f7["measurement_or_solver_engine"] = "Slater-Koster-DFT-Ginzburg-Landau-Export"
    errors_f7_solver = validate_emw_kaband_correlated_phases_record(solver_f7, contract)
    assert errors_f7_solver
    assert any("EMW-KAC-I02" in err for err in errors_f7_solver)


# ---------------------------------------------------------------------------
# Integridade estrutural do schema e conformidade das fixtures positivas
# ---------------------------------------------------------------------------


def test_contract_schema_structure_invariants_and_strict_hardware_rd_separation() -> None:
    """Valida Draft 2020-12, fechamento recursivo, EMW-KAC-I01..I05 e separação de HARDWARE-RD."""
    contract = _load_contract()

    assert contract["$schema"] == EXPECTED_DRAFT
    assert contract["$id"] == EXPECTED_SCHEMA_ID

    closed_errors: list[str] = []
    _check_closed_objects(contract, "$", closed_errors)
    assert closed_errors == [], f"Objetos abertos detectados no schema: {closed_errors}"

    meta = contract["x-arkhe-contract"]
    assert meta["contract_id"] == EXPECTED_CONTRACT_ID
    assert meta["reality_extension"] == "RealityIR.Physical"
    assert any(entry.startswith("ARKHE-HARDWARE-RD-") for entry in meta["strict_separation_from"])
    assert "ARKHE-HARDWARE-RD" not in meta["contract_id"]

    inv_ids = tuple(item["id"] for item in meta["vvuq_invariants"])
    assert inv_ids == EXPECTED_INVARIANT_IDS

    enum_origins = set(contract["properties"]["evidence_origin"]["enum"])
    assert enum_origins == EXPECTED_EVIDENCE_ORIGINS

    ir_align = meta["ir_contracts_alignment"]
    assert (
        ir_align["canonical_source"]
        == "rafael-arkhe/arkhe-chain/python/reality_compiler/ir_contracts.py"
    )
    assert set(ir_align["origin_to_data_origin"].keys()) == EXPECTED_EVIDENCE_ORIGINS

    refs = meta["reference_studies"]
    assert refs["front_5_ka_band_mtm_antenna"]["reference_identifier"] == HASSAN_2025_REF
    assert refs["front_5_ka_band_mtm_antenna"]["paper_authority_eligible"] is False
    assert refs["front_6_c4_mirrorless_altermagnet"]["reference_identifier"] == MAZUMDAR_2026_REF
    assert refs["front_6_c4_mirrorless_altermagnet"]["paper_authority_eligible"] is False
    f7_ref = refs["front_7_rhombohedral_hexalayer_graphene_cdw"]
    assert f7_ref["reference_identifier"] == YAN_2026_REF
    assert f7_ref["paper_authority_eligible"] is False
    assert f7_ref["layer_count"] == 6
    assert f7_ref["critical_temperature_tc_k"] == pytest.approx(7.6)
    assert f7_ref["critical_b_perp_t"] == pytest.approx(7.4)
    assert f7_ref["electron_phonon_coupling_lambda_q"] == pytest.approx(0.016)
    assert f7_ref["supercell_wavevector_qx_reciprocal"] == 80

    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        Draft202012Validator = None  # type: ignore[assignment]

    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(contract)


def test_reference_non_authority_and_independent_experimental_fixtures_pass() -> None:
    """Aceita fixtures canônicas das Frentes 5–7 e bloqueia authority_eligible=True em não-autoridade."""
    contract = _load_contract()

    non_authority_fixtures = (
        _fixture_front5_hassan_2025_em_simulation(),
        _fixture_front6_mazumdar_2026_band_magnon_model(),
        _fixture_front7_yan_2026_gl_sk_dft_model(),
    )
    experimental_fixtures = (
        _fixture_front5_independent_vna_particulate_experimental(),
        _fixture_front6_independent_arpes_ins_experimental(),
        _fixture_front7_independent_stm_cryo_experimental(),
    )

    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        Draft202012Validator = None  # type: ignore[assignment]

    validator = Draft202012Validator(contract) if Draft202012Validator is not None else None

    for fixture in (*non_authority_fixtures, *experimental_fixtures):
        assert validate_emw_kaband_correlated_phases_record(fixture, contract) == []
        if validator is not None:
            schema_errors = list(validator.iter_errors(fixture))
            assert schema_errors == [], f"Schema rejeitou fixture válida: {schema_errors}"

    for fixture in non_authority_fixtures:
        promoted = copy.deepcopy(fixture)
        promoted["authority_eligible"] = True
        errors = validate_emw_kaband_correlated_phases_record(promoted, contract)
        assert errors
        assert any("EMW-KAC-I01" in err for err in errors)


# ---------------------------------------------------------------------------
# Casos negativos específicos por frente (EMW-KAC-I03, I04, I05)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("desc", "patch"),
    [
        ("f_low abaixo da banda Ka", {"f_low_ghz": 24.0}),
        ("f_high acima da banda Ka", {"f_high_ghz": 42.5}),
        ("f_high <= f_low", {"f_low_ghz": 35.0, "f_high_ghz": 32.0}),
        (
            "ressonância fora da banda",
            {"f_low_ghz": 30.0, "f_high_ghz": 36.0, "resonant_frequency_ghz": 28.0},
        ),
        ("violação passividade |S11|^2 > 1", {"s11_mag_sq": 1.05}),
        ("violação passividade return_loss_db > 0", {"return_loss_db": 1.5}),
        ("VSWR < 1", {"vswr_at_resonance": 0.85}),
        ("VSWR inconsistente com |S11|", {"vswr_at_resonance": 2.4}),
        ("total_efficiency > radiation_efficiency", {"total_efficiency": 0.95}),
        ("radiation_efficiency > 1", {"radiation_efficiency": 1.05}),
        ("total_efficiency <= 0", {"total_efficiency": 0.0}),
        ("realized_gain_dbi > directivity_dbi + tol", {"realized_gain_dbi": 5.8}),
    ],
)
def test_rejects_front5_out_of_kaband_and_passivity_violations(
    desc: str,
    patch: dict[str, Any],
) -> None:
    """Frente 5: rejeita frequências fora de 26,5–40 GHz e violações de passividade."""
    contract = _load_contract()
    record = copy.deepcopy(_fixture_front5_hassan_2025_em_simulation())
    record["ka_band_mtm_antenna"].update(patch)
    errors = validate_emw_kaband_correlated_phases_record(record, contract)
    assert errors, f"Violação Frente 5 ({desc}) deveria falhar fechado"
    assert any("EMW-KAC-I03" in err for err in errors)


def test_rejects_front5_experimental_without_real_particulate_lot() -> None:
    """Frente 5: rejeita medição VNA/câmara anecoica sem lote de particulado real."""
    contract = _load_contract()
    for bad_lot in (None, "N/A", "TBD"):
        record = copy.deepcopy(_fixture_front5_independent_vna_particulate_experimental())
        record["ka_band_mtm_antenna"]["real_particulate_reference_lot"] = bad_lot
        errors = validate_emw_kaband_correlated_phases_record(record, contract)
        assert errors
        assert any(
            "EMW-KAC-I03" in err and "real_particulate_reference_lot" in err for err in errors
        )


def test_rejects_front6_mirror_planes_invalid_directors_and_cross_front_origin() -> None:
    """Frente 6: rejeita planos de espelho presentes, diretores nemáticos inválidos e origem cruzada."""
    contract = _load_contract()

    # Planos de espelho presentes violam altermagneto C4 sem espelhos
    bad_mirror = copy.deepcopy(_fixture_front6_mazumdar_2026_band_magnon_model())
    bad_mirror["c4_mirrorless_altermagnet"]["mirror_planes_absent"] = False
    errors_mirror = validate_emw_kaband_correlated_phases_record(bad_mirror, contract)
    assert any("EMW-KAC-I04" in err for err in errors_mirror)

    # Diretor nemático fora de [0, 180) ou NaN
    bad_angles = copy.deepcopy(_fixture_front6_mazumdar_2026_band_magnon_model())
    bad_angles["c4_mirrorless_altermagnet"]["electronic_nematic_director_deg"] = 180.0
    bad_angles["c4_mirrorless_altermagnet"]["magnonic_nematic_director_deg"] = float("nan")
    errors_angles = validate_emw_kaband_correlated_phases_record(bad_angles, contract)
    assert any("electronic_nematic_director_deg" in err for err in errors_angles)
    assert any("magnonic_nematic_director_deg" in err for err in errors_angles)

    # Origem experimental de outra frente atribuída à Frente 6
    cross_origin = copy.deepcopy(_fixture_front6_independent_arpes_ins_experimental())
    cross_origin["evidence_origin"] = "STM_NANOARPES_RAMAN_EXPERIMENTAL"
    errors_cross = validate_emw_kaband_correlated_phases_record(cross_origin, contract)
    assert any("EMW-KAC-I02" in err for err in errors_cross)

    # Magnetização líquida não compensada |M_net| > 0,05 mu_B/f.u.
    for bad_mag in (0.08, -0.12):
        ferromagnetic = copy.deepcopy(_fixture_front6_mazumdar_2026_band_magnon_model())
        ferromagnetic["c4_mirrorless_altermagnet"]["net_magnetization_mu_b_per_fu"] = bad_mag
        errors_mag = validate_emw_kaband_correlated_phases_record(ferromagnetic, contract)
        assert any("EMW-KAC-I04" in err and "|M_net|" in err for err in errors_mag)

    # Alegação room_temperature_device_ready=True em regime criogênico na Frente 6
    rt_alt = copy.deepcopy(_fixture_front6_independent_arpes_ins_experimental())
    rt_alt["c4_mirrorless_altermagnet"]["room_temperature_device_ready"] = True
    errors_rt_alt = validate_emw_kaband_correlated_phases_record(rt_alt, contract)
    assert any(
        "EMW-KAC-I04" in err and "room_temperature_device_ready" in err for err in errors_rt_alt
    )

    # Experimento criogênico ARPES/INS sem cryostat_thermometry_ref válido
    for bad_thermo in (None, "N/A", "TBD"):
        no_thermo = copy.deepcopy(_fixture_front6_independent_arpes_ins_experimental())
        no_thermo["c4_mirrorless_altermagnet"]["cryostat_thermometry_ref"] = bad_thermo
        errors_thermo = validate_emw_kaband_correlated_phases_record(no_thermo, contract)
        assert any(
            "EMW-KAC-I04" in err and "cryostat_thermometry_ref" in err for err in errors_thermo
        )


def test_rejects_front7_cryogenic_regime_violation_and_undisclosed_fm_omission() -> None:
    """Frente 7: rejeita CDW ativa em T > Tc, omissão de FM não declarada e layer_count != 6."""
    contract = _load_contract()

    # Trava criogênica: temperatura ambiente (300 K) com CDW ativa reivindicada
    room_temp = copy.deepcopy(_fixture_front7_yan_2026_gl_sk_dft_model())
    room_temp["rhombohedral_graphene_cdw"]["temperature_k"] = 300.0
    errors_rt = validate_emw_kaband_correlated_phases_record(room_temp, contract)
    assert any("EMW-KAC-I05" in err and "criogênico" in err for err in errors_rt)

    # Trava criogênica: T = 7.7 K > Tc = 7.6 K com CDW ativa reivindicada
    above_tc = copy.deepcopy(_fixture_front7_independent_stm_cryo_experimental())
    above_tc["rhombohedral_graphene_cdw"]["temperature_k"] = 7.7
    errors_tc = validate_emw_kaband_correlated_phases_record(above_tc, contract)
    assert any("EMW-KAC-I05" in err and "criogênico" in err for err in errors_tc)

    # Acima de Tc com cdw_phase_claimed_active=False (estado normal desordenado) é aceito
    normal_state = copy.deepcopy(_fixture_front7_independent_stm_cryo_experimental())
    normal_state["rhombohedral_graphene_cdw"]["temperature_k"] = 12.0
    normal_state["rhombohedral_graphene_cdw"]["cdw_phase_claimed_active"] = False
    normal_state["rhombohedral_graphene_cdw"]["hysteretic_switching_claimed"] = False
    assert validate_emw_kaband_correlated_phases_record(normal_state, contract) == []

    # Omissão de FM competitivo sem declaração de superestimação de B_perp crítico
    undisclosed_fm = copy.deepcopy(_fixture_front7_yan_2026_gl_sk_dft_model())
    undisclosed_fm["rhombohedral_graphene_cdw"]["critical_b_perp_overestimation_disclosed"] = False
    errors_fm = validate_emw_kaband_correlated_phases_record(undisclosed_fm, contract)
    assert any("EMW-KAC-I05" in err for err in errors_fm)

    # Modelo de referência Yan et al. (2026) negando omissão de FM sem replicação independente
    denied_fm = copy.deepcopy(_fixture_front7_yan_2026_gl_sk_dft_model())
    denied_fm["rhombohedral_graphene_cdw"]["competing_fm_omitted"] = False
    errors_denied = validate_emw_kaband_correlated_phases_record(denied_fm, contract)
    assert any("EMW-KAC-I05" in err for err in errors_denied)

    # Número de camadas divergente de N=6
    wrong_layers = copy.deepcopy(_fixture_front7_yan_2026_gl_sk_dft_model())
    wrong_layers["rhombohedral_graphene_cdw"]["layer_count"] = 5
    errors_layers = validate_emw_kaband_correlated_phases_record(wrong_layers, contract)
    assert any("EMW-KAC-I05" in err and "layer_count=6" in err for err in errors_layers)

    # Extrapolação room_temperature_device_ready=True ou cryogenic_regime_only=False na Frente 7
    rt_cdw = copy.deepcopy(_fixture_front7_independent_stm_cryo_experimental())
    rt_cdw["rhombohedral_graphene_cdw"]["cryogenic_regime_only"] = False
    rt_cdw["rhombohedral_graphene_cdw"]["room_temperature_device_ready"] = True
    errors_rt_cdw = validate_emw_kaband_correlated_phases_record(rt_cdw, contract)
    assert any(
        "EMW-KAC-I05" in err and "room_temperature_device_ready" in err for err in errors_rt_cdw
    )
    assert any("EMW-KAC-I05" in err and "cryogenic_regime_only" in err for err in errors_rt_cdw)

    # Experimento criogênico CDW sem cryostat_thermometry_ref válido
    for bad_thermo in (None, "N/A", "TBD"):
        no_thermo = copy.deepcopy(_fixture_front7_independent_stm_cryo_experimental())
        no_thermo["rhombohedral_graphene_cdw"]["cryostat_thermometry_ref"] = bad_thermo
        errors_thermo = validate_emw_kaband_correlated_phases_record(no_thermo, contract)
        assert any(
            "EMW-KAC-I05" in err and "cryostat_thermometry_ref" in err for err in errors_thermo
        )


def test_rejects_missing_or_placeholder_physical_ids_and_extra_properties() -> None:
    """Rejeita IDs físicos ausentes/placeholder em experimento e campos extras (additionalProperties=false)."""
    contract = _load_contract()

    missing_ids = copy.deepcopy(_fixture_front6_independent_arpes_ins_experimental())
    missing_ids["sample_or_crystal_id"] = "N/A"
    missing_ids["instrument_calibration_ref"] = None
    errors_ids = validate_emw_kaband_correlated_phases_record(missing_ids, contract)
    assert any("sample_or_crystal_id" in err for err in errors_ids)
    assert any("instrument_calibration_ref" in err for err in errors_ids)

    extra_root = copy.deepcopy(_fixture_front5_hassan_2025_em_simulation())
    extra_root["unverified_bypass_flag"] = True
    errors_root = validate_emw_kaband_correlated_phases_record(extra_root, contract)
    assert any("additionalProperties=false" in err for err in errors_root)

    extra_nested = copy.deepcopy(_fixture_front7_yan_2026_gl_sk_dft_model())
    extra_nested["rhombohedral_graphene_cdw"]["room_temp_extrapolation"] = True
    errors_nested = validate_emw_kaband_correlated_phases_record(extra_nested, contract)
    assert any("additionalProperties=false" in err for err in errors_nested)


def test_fail_closed_prevents_reintroduction_of_removed_split_contracts() -> None:
    """Impede fail-closed a reintrodução dos 4 arquivos modulares removidos de #771 (SSOT único)."""
    reintroduced = [
        rel_path.as_posix()
        for rel_path in FORBIDDEN_SPLIT_CONTRACT_FILES
        if (REPO_ROOT / rel_path).exists()
    ]
    assert reintroduced == [], (
        "FAIL_CLOSED: split-brain SSOT detectado nas Frentes 5–7 — os arquivos "
        f"{reintroduced} não podem coexistir com {CONTRACT_REL_PATH.as_posix()}."
    )
