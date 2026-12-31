"""Validador fail-closed e suíte consumidora para ARKHE-EMW-CORRELATED-PHASES-v0.1.

Valida diretamente do disco o contrato canônico
`docs/contracts/ARKHE-EMW-CORRELATED-PHASES-v0.1.json` utilizando a biblioteca
padrão do Python + `pytest` e `jsonschema` (compatível com
`.github/workflows/contracts-guard.yml`).

Garante:
- fechamento estrutural recursivo (`additionalProperties: false`);
- fronteira VVUQ alinhada a `arkhe-chain/python/reality_compiler/ir_contracts.py`
  (`DataOrigin.SIMULATION`/`THEORETICAL` != `DataOrigin.EXPERIMENT`,
  `FORBIDDEN_PROMOTION_SOURCES`, `SYNTHETIC_ORIGINS`, `RealityExtension.PHYSICAL`);
- bloqueio fail-closed de promoção de predições DFT+SOC/teóricas de altermagnetos C4
  sem espelhos (`arXiv:2612.45355v1`) e CDW histerética criogênica em grafeno
  romboédrico hexacamada (`arXiv:2612.47233v1`) a espectroscopia verificada ou
  `authority_eligible=true`;
- invariantes físicos de simetria C4T sem espelhos, magnetização compensada,
  histerese bidirecional em grafeno romboédrico hexacamada e confinamento criogênico.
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
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EMW-CORRELATED-PHASES-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_CONTRACT_ID = "ARKHE-EMW-CORRELATED-PHASES-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.emw.correlated.phases.v0.1"
ALTERMAGNET_REF_ID = "arXiv:2612.45355v1"
CDW_HEXALAYER_REF_ID = "arXiv:2612.47233v1"

EXPECTED_EVIDENCE_ORIGINS: frozenset[str] = frozenset(
    {
        "DFT_SOC_CALCULATION",
        "HARTREE_FOCK_MODEL",
        "TIGHT_BINDING_MODEL",
        "SYMMETRY_GROUP_ANALYSIS",
        "MEAN_FIELD_THEORY",
        "GL_SK_DFT_MODEL",
        "SPIN_ARPES_EXPERIMENTAL",
        "XMCD_XMLD_EXPERIMENTAL",
        "NEUTRON_DIFFRACTION_EXPERIMENTAL",
        "CRYOGENIC_STM_STS_EXPERIMENTAL",
        "NANOSQUID_MAGNETOMETRY_EXPERIMENTAL",
        "CRYOGENIC_TRANSPORT_EXPERIMENTAL",
        "STM_NANOARPES_RAMAN_EXPERIMENTAL",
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


def validate_emw_correlated_phases_record(
    record: Any,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """Validador fail-closed (stdlib-only) contra ARKHE-EMW-CORRELATED-PHASES-v0.1.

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
    max_comp_mag = float(tolerances.get("max_compensated_net_magnetization_mu_b_per_fu", 0.05))
    max_cryo_cdw_k = float(tolerances.get("max_cryogenic_cdw_temperature_k", 20.0))
    room_temp_k = float(tolerances.get("room_temperature_threshold_k", 300.0))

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

    ref_pattern = re.compile(top_props["reference_id"]["pattern"])
    reference_id = record.get("reference_id")
    if not isinstance(reference_id, str) or not ref_pattern.match(reference_id):
        errors.append(f"$.reference_id: referência científica inválida: {reference_id!r}")

    phase_class = record.get("phase_class")
    allowed_phase_classes = set(top_props["phase_class"]["enum"])
    if phase_class not in allowed_phase_classes:
        errors.append(f"$.phase_class: classe de fase inválida: {phase_class!r}")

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

    spectroscopy_verified = record.get("spectroscopy_verified")
    if not isinstance(spectroscopy_verified, bool):
        errors.append(
            "$.spectroscopy_verified: esperado bool, "
            f"recebido {type(spectroscopy_verified).__name__}"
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

    # Regras normativas de fronteira VVUQ (CP-VVUQ-I01, I02, I03)
    if evidence_origin in non_authority_origins:
        if authority_eligible is not False:
            errors.append(
                f"CP-VVUQ-I01: origem teórica/computacional {evidence_origin!r} não pode ter "
                "authority_eligible=True"
            )
        if spectroscopy_verified is not False:
            errors.append(
                f"CP-VVUQ-I01: origem teórica/computacional {evidence_origin!r} não pode declarar "
                "spectroscopy_verified=True"
            )
        expected_tier = (
            "SIMULATION_NON_AUTHORITY"
            if expected_data_origin == "simulation"
            else "THEORETICAL_NON_AUTHORITY"
        )
        if provenance_tier != expected_tier:
            errors.append(
                f"CP-VVUQ-I01: origem {evidence_origin!r} exige provenance_tier={expected_tier!r}, "
                f"recebido {provenance_tier!r}"
            )
    elif evidence_origin in experimental_origins:
        if provenance_tier != "EXPERIMENTAL_VERIFIED_CANDIDATE":
            errors.append(
                "CP-VVUQ-I02: origem experimental exige "
                "provenance_tier='EXPERIMENTAL_VERIFIED_CANDIDATE', "
                f"recebido {provenance_tier!r}"
            )
        if not _is_valid_non_placeholder_id(sample_fab_id):
            errors.append(
                "CP-VVUQ-I02: origem experimental exige sample_fabrication_id válido e não-vazio"
            )
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "CP-VVUQ-I02: origem experimental exige instrument_calibration_ref válido e "
                "não-vazio"
            )
        engine_lower = engine.lower()
        matched_solver_tokens = [tok for tok in forbidden_solver_tokens if tok in engine_lower]
        if matched_solver_tokens:
            errors.append(
                "CP-VVUQ-I03: promoção epistêmica proibida — motor DFT/teórico "
                f"{engine!r} (tokens={matched_solver_tokens}) rotulado como {evidence_origin!r}"
            )

    if authority_eligible is True:
        if evidence_origin not in experimental_origins:
            errors.append(
                "CP-VVUQ-I01: authority_eligible=True exige evidence_origin experimental, "
                f"recebido {evidence_origin!r}"
            )
        if spectroscopy_verified is not True:
            errors.append("CP-VVUQ-I02: authority_eligible=True exige spectroscopy_verified=True")
        if not _is_valid_non_placeholder_id(sample_fab_id):
            errors.append("CP-VVUQ-I02: authority_eligible=True exige sample_fabrication_id válido")
        if not _is_valid_non_placeholder_id(calib_ref):
            errors.append(
                "CP-VVUQ-I02: authority_eligible=True exige instrument_calibration_ref válido"
            )

    # Trava para estudos de referência (arXiv:2612.45355v1 e arXiv:2612.47233v1)
    ref_studies = meta.get("reference_studies", {})
    tracked_refs = {
        str(entry.get("reference_id"))
        for entry in ref_studies.values()
        if isinstance(entry, dict) and entry.get("reference_id")
    }
    if reference_id in tracked_refs and exp_independent is False:
        if evidence_origin in experimental_origins or spectroscopy_verified is True:
            errors.append(
                f"CP-VVUQ-I03: estudo de referência ({reference_id}) sem replicação experimental "
                "independente não pode ser promovido a espectroscopia verificada ou origem "
                f"experimental ({evidence_origin!r})"
            )
        if authority_eligible is True:
            errors.append(
                f"CP-VVUQ-I03: estudo de referência ({reference_id}) sem replicação experimental "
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
                "CP-VVUQ-I01: cálculo DFT/teórico não pode declarar "
                "calibration_traceable_to_physical_standard=True"
            )
        elif evidence_origin in experimental_origins and calib_traceable is False:
            errors.append(
                "CP-VVUQ-I02: medição experimental exige "
                "calibration_traceable_to_physical_standard=True"
            )

    # Validação de regime_boundary (CP-VVUQ-I06)
    regime_def = schema["$defs"]["RegimeBoundary"]
    regime = record.get("regime_boundary")
    meas_temp_k: float | None = None
    room_temp_ready: bool | None = None
    if _validate_object_keys(
        regime,
        required_keys=set(regime_def["required"]),
        allowed_keys=set(regime_def["properties"].keys()),
        path="$.regime_boundary",
        errors=errors,
    ):
        t_val = regime.get("measurement_temperature_k")
        if not _is_finite_number(t_val) or t_val <= 0:
            errors.append(
                f"$.regime_boundary.measurement_temperature_k deve ser > 0 K, recebido {t_val!r}"
            )
        else:
            meas_temp_k = float(t_val)

        cryo_only = regime.get("cryogenic_regime_only")
        rt_ready = regime.get("room_temperature_device_ready")
        if not isinstance(cryo_only, bool):
            errors.append("$.regime_boundary.cryogenic_regime_only deve ser bool")
        if not isinstance(rt_ready, bool):
            errors.append("$.regime_boundary.room_temperature_device_ready deve ser bool")
        else:
            room_temp_ready = rt_ready
            if cryo_only is True and rt_ready is True:
                errors.append(
                    "CP-VVUQ-I06: regime estritamente criogênico não pode declarar "
                    "room_temperature_device_ready=True"
                )
            if rt_ready is True and (
                evidence_origin not in experimental_origins
                or meas_temp_k is None
                or meas_temp_k < room_temp_k
            ):
                errors.append(
                    "CP-VVUQ-I06: room_temperature_device_ready=True exige evidência experimental "
                    f"direta a >= {room_temp_k:.0f} K"
                )

    # Validação por classe de fase (Frente 6 vs Frente 7)
    alt_params = record.get("altermagnet_c4_parameters")
    cdw_params = record.get("cryogenic_cdw_parameters")

    if phase_class == "ALTERMAGNET_C4_MIRRORLESS":
        if alt_params is None:
            errors.append(
                "CP-VVUQ-I04: ALTERMAGNET_C4_MIRRORLESS exige altermagnet_c4_parameters não-nulo"
            )
        if cdw_params is not None:
            errors.append(
                "CP-VVUQ-I04: ALTERMAGNET_C4_MIRRORLESS exige cryogenic_cdw_parameters=None"
            )
    elif phase_class == "HYSTERETIC_CDW_RHOMBOHEDRAL_HEXALAYER":
        if cdw_params is None:
            errors.append(
                "CP-VVUQ-I05: HYSTERETIC_CDW_RHOMBOHEDRAL_HEXALAYER exige "
                "cryogenic_cdw_parameters não-nulo"
            )
        if alt_params is not None:
            errors.append(
                "CP-VVUQ-I05: HYSTERETIC_CDW_RHOMBOHEDRAL_HEXALAYER exige "
                "altermagnet_c4_parameters=None"
            )

    # Frente 6 — Altermagneto C4 sem espelhos (CP-VVUQ-I04)
    if alt_params is not None:
        alt_def = schema["$defs"]["AltermagnetC4Parameters"]
        if _validate_object_keys(
            alt_params,
            required_keys=set(alt_def["required"]),
            allowed_keys=set(alt_def["properties"].keys()),
            path="$.altermagnet_c4_parameters",
            errors=errors,
        ):
            if alt_params.get("mirror_planes_present") is not False:
                errors.append(
                    "CP-VVUQ-I04: altermagneto C4 sem espelhos exige mirror_planes_present=False"
                )
            if alt_params.get("c4t_symmetry_protected") is not True:
                errors.append(
                    "CP-VVUQ-I04: altermagneto C4 sem espelhos exige c4t_symmetry_protected=True"
                )
            if alt_params.get("spin_splitting_channel") not in set(
                alt_def["properties"]["spin_splitting_channel"]["enum"]
            ):
                errors.append(
                    "CP-VVUQ-I04: spin_splitting_channel inválido: "
                    f"{alt_params.get('spin_splitting_channel')!r}"
                )
            splitting = alt_params.get("spin_splitting_mev")
            if not _is_finite_number(splitting) or splitting < 0:
                errors.append(f"CP-VVUQ-I04: spin_splitting_mev deve ser >= 0: {splitting!r}")
            net_mag = alt_params.get("net_magnetization_mu_b_per_fu")
            if not _is_finite_number(net_mag) or abs(net_mag) > max_comp_mag:
                errors.append(
                    f"CP-VVUQ-I04: magnetização líquida não compensada |M_net|={net_mag!r} "
                    f"excede limite altermagnético ({max_comp_mag} mu_B/f.u.)"
                )
            t_neel = alt_params.get("neel_temperature_k")
            ordered = alt_params.get("ordered_phase_claimed")
            if not _is_finite_number(t_neel) or t_neel <= 0:
                errors.append(f"CP-VVUQ-I04: neel_temperature_k deve ser > 0 K: {t_neel!r}")
            else:
                if ordered is True and meas_temp_k is not None and meas_temp_k >= t_neel:
                    errors.append(
                        f"CP-VVUQ-I04: ordem altermagnética reivindicada a {meas_temp_k} K >= "
                        f"T_N ({t_neel} K)"
                    )
                if room_temp_ready is True and t_neel < room_temp_k:
                    errors.append(
                        f"CP-VVUQ-I06: room_temperature_device_ready=True proibido para "
                        f"T_N={t_neel} K < {room_temp_k:.0f} K"
                    )

    # Frente 7 — CDW histerética criogênica em grafeno romboédrico hexacamada (CP-VVUQ-I05)
    if cdw_params is not None:
        cdw_def = schema["$defs"]["CryogenicCdwParameters"]
        if _validate_object_keys(
            cdw_params,
            required_keys=set(cdw_def["required"]),
            allowed_keys=set(cdw_def["properties"].keys()),
            path="$.cryogenic_cdw_parameters",
            errors=errors,
        ):
            if cdw_params.get("graphene_layer_count") != 6:
                errors.append(
                    "CP-VVUQ-I05: grafeno romboédrico hexacamada exige graphene_layer_count=6, "
                    f"recebido {cdw_params.get('graphene_layer_count')!r}"
                )
            if cdw_params.get("stacking_order") != "RHOMBOHEDRAL_ABCABC":
                errors.append(
                    "CP-VVUQ-I05: stacking_order deve ser 'RHOMBOHEDRAL_ABCABC', "
                    f"recebido {cdw_params.get('stacking_order')!r}"
                )
            t_cdw = cdw_params.get("cdw_transition_temperature_k")
            cdw_claimed = cdw_params.get("cdw_order_claimed")
            if not _is_finite_number(t_cdw) or not (0.0 < t_cdw <= max_cryo_cdw_k):
                errors.append(
                    f"CP-VVUQ-I05: cdw_transition_temperature_k ({t_cdw!r}) fora do regime "
                    f"criogênico (0, {max_cryo_cdw_k}] K"
                )
            else:
                if cdw_claimed is True and meas_temp_k is not None and meas_temp_k >= t_cdw:
                    errors.append(
                        f"CP-VVUQ-I05: ordem CDW reivindicada a {meas_temp_k} K >= "
                        f"T_CDW ({t_cdw} K)"
                    )
                if room_temp_ready is True:
                    errors.append(
                        "CP-VVUQ-I06: CDW criogênica em grafeno hexacamada não pode declarar "
                        "room_temperature_device_ready=True"
                    )
            if meas_temp_k is not None and meas_temp_k > max_cryo_cdw_k:
                errors.append(
                    f"CP-VVUQ-I05: measurement_temperature_k ({meas_temp_k} K) excede teto "
                    f"criogênico CDW ({max_cryo_cdw_k} K)"
                )

            hyst_obs = cdw_params.get("hysteresis_loop_observed")
            sweeps = cdw_params.get("displacement_field_sweep_directions")
            hyst_width = cdw_params.get("hysteresis_width_v_per_nm")
            if not isinstance(hyst_obs, bool):
                errors.append("CP-VVUQ-I05: hysteresis_loop_observed deve ser bool")
            if not isinstance(sweeps, list):
                errors.append("CP-VVUQ-I05: displacement_field_sweep_directions deve ser lista")
            if not _is_finite_number(hyst_width) or hyst_width < 0:
                errors.append(f"CP-VVUQ-I05: hysteresis_width_v_per_nm inválido: {hyst_width!r}")
            if hyst_obs is True:
                if not isinstance(sweeps, list) or set(sweeps) != {"FORWARD", "REVERSE"}:
                    errors.append(
                        "CP-VVUQ-I05: histerese CDW exige varreduras bidirecionais "
                        "['FORWARD', 'REVERSE']"
                    )
                if not _is_finite_number(hyst_width) or hyst_width <= 0:
                    errors.append(
                        "CP-VVUQ-I05: hysteresis_loop_observed=True exige "
                        "hysteresis_width_v_per_nm > 0"
                    )

            b_perp = cdw_params.get("critical_b_perp_t")
            if not _is_finite_number(b_perp) or b_perp <= 0.0:
                errors.append(f"CP-VVUQ-I05: critical_b_perp_t deve ser > 0 T, recebido {b_perp!r}")

            lambda_q = cdw_params.get("electron_phonon_coupling_lambda_q")
            if not _is_finite_number(lambda_q) or not (0.0 < lambda_q <= 1.0):
                errors.append(
                    f"CP-VVUQ-I05: electron_phonon_coupling_lambda_q={lambda_q!r} fora de (0, 1]"
                )

            qx_recip = cdw_params.get("supercell_wavevector_qx_reciprocal")
            if not _is_finite_number(qx_recip) or qx_recip <= 1.0:
                errors.append(
                    "CP-VVUQ-I05: supercell_wavevector_qx_reciprocal deve ser > 1, "
                    f"recebido {qx_recip!r}"
                )

            fm_omitted = cdw_params.get("competitive_fm_omitted")
            overest_disclosed = cdw_params.get("critical_b_perp_overestimation_disclosed")
            if not isinstance(fm_omitted, bool):
                errors.append("CP-VVUQ-I05: competitive_fm_omitted deve ser bool")
            if not isinstance(overest_disclosed, bool):
                errors.append("CP-VVUQ-I05: critical_b_perp_overestimation_disclosed deve ser bool")
            if fm_omitted is True and overest_disclosed is not True:
                errors.append(
                    "CP-VVUQ-I05: omissão de ferromagnetismo (FM) competitivo exige "
                    "critical_b_perp_overestimation_disclosed=True"
                )
            if (
                reference_id == CDW_HEXALAYER_REF_ID
                and exp_independent is False
                and (fm_omitted is not True or overest_disclosed is not True)
            ):
                errors.append(
                    "CP-VVUQ-I05: modelo teórico de Yan et al. (arXiv:2612.47233v1) exige "
                    "competitive_fm_omitted=True e critical_b_perp_overestimation_disclosed=True"
                )

            cryo_ref = cdw_params.get("cryostat_thermometry_ref")
            if evidence_origin in experimental_origins and not _is_valid_non_placeholder_id(
                cryo_ref
            ):
                errors.append(
                    "CP-VVUQ-I05: experimento criogênico CDW exige cryostat_thermometry_ref "
                    "válido e calibrado"
                )

    return errors


# ---------------------------------------------------------------------------
# Fixtures canônicas (Frente 6: altermagneto C4; Frente 7: CDW hexacamada)
# ---------------------------------------------------------------------------


def _fixture_altermagnet_c4_dft_soc() -> dict[str, Any]:
    """Fixture positiva: predição DFT+SOC de altermagneto C4 sem espelhos (não-autoridade)."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "arxiv-2612-45355-alt-c4-dft-001",
        "phase_class": "ALTERMAGNET_C4_MIRRORLESS",
        "reference_id": ALTERMAGNET_REF_ID,
        "evidence_origin": "DFT_SOC_CALCULATION",
        "reality_compiler_data_origin": "simulation",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "SIMULATION_NON_AUTHORITY",
        "authority_eligible": False,
        "spectroscopy_verified": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "VASP-6.4.3-PAW-PBE-SOC",
        "experimental_replication_independent_of_reference": False,
        "altermagnet_c4_parameters": {
            "material_formula": "Mn2Te2O-C4-candidate",
            "spin_space_group": "P4/m-mirrorless-C4T",
            "mirror_planes_present": False,
            "c4t_symmetry_protected": True,
            "spin_splitting_channel": "D_WAVE",
            "spin_splitting_mev": 185.0,
            "net_magnetization_mu_b_per_fu": 0.0,
            "neel_temperature_k": 140.0,
            "ordered_phase_claimed": True,
        },
        "cryogenic_cdw_parameters": None,
        "regime_boundary": {
            "measurement_temperature_k": 10.0,
            "cryogenic_regime_only": True,
            "room_temperature_device_ready": False,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_cdw_hexalayer_hartree_fock() -> dict[str, Any]:
    """Fixture positiva: modelo Hartree-Fock de CDW histerética em grafeno hexacamada."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "arxiv-2612-47233-cdw-6l-hf-001",
        "phase_class": "HYSTERETIC_CDW_RHOMBOHEDRAL_HEXALAYER",
        "reference_id": CDW_HEXALAYER_REF_ID,
        "evidence_origin": "HARTREE_FOCK_MODEL",
        "reality_compiler_data_origin": "simulation",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "SIMULATION_NON_AUTHORITY",
        "authority_eligible": False,
        "spectroscopy_verified": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "SelfConsistent-HartreeFock-6L-ABCABC-v1",
        "experimental_replication_independent_of_reference": False,
        "altermagnet_c4_parameters": None,
        "cryogenic_cdw_parameters": {
            "graphene_layer_count": 6,
            "stacking_order": "RHOMBOHEDRAL_ABCABC",
            "encapsulation_dielectric": "hBN-dual-gated",
            "cdw_transition_temperature_k": 4.2,
            "cdw_order_claimed": True,
            "hysteresis_loop_observed": True,
            "displacement_field_sweep_directions": ["FORWARD", "REVERSE"],
            "hysteresis_width_v_per_nm": 0.08,
            "critical_b_perp_t": 7.4,
            "electron_phonon_coupling_lambda_q": 0.016,
            "supercell_wavevector_qx_reciprocal": 80.0,
            "competitive_fm_omitted": True,
            "critical_b_perp_overestimation_disclosed": True,
            "cryostat_thermometry_ref": None,
        },
        "regime_boundary": {
            "measurement_temperature_k": 0.3,
            "cryogenic_regime_only": True,
            "room_temperature_device_ready": False,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_cdw_hexalayer_yan_2026_gl_sk_dft() -> dict[str, Any]:
    """Fixture positiva: modelo GL/SK/DFT de Yan et al. (arXiv:2612.47233v1) em não-autoridade."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "arxiv-2612-47233-cdw-6l-gl-sk-dft-001",
        "phase_class": "HYSTERETIC_CDW_RHOMBOHEDRAL_HEXALAYER",
        "reference_id": CDW_HEXALAYER_REF_ID,
        "evidence_origin": "GL_SK_DFT_MODEL",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "THEORETICAL_NON_AUTHORITY",
        "authority_eligible": False,
        "spectroscopy_verified": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "GinzburgLandau-SlaterKoster-DFT-Supercell-80x1",
        "experimental_replication_independent_of_reference": False,
        "altermagnet_c4_parameters": None,
        "cryogenic_cdw_parameters": {
            "graphene_layer_count": 6,
            "stacking_order": "RHOMBOHEDRAL_ABCABC",
            "encapsulation_dielectric": "hBN-dual-gated",
            "cdw_transition_temperature_k": 7.6,
            "cdw_order_claimed": True,
            "hysteresis_loop_observed": True,
            "displacement_field_sweep_directions": ["FORWARD", "REVERSE"],
            "hysteresis_width_v_per_nm": 0.075,
            "critical_b_perp_t": 7.4,
            "electron_phonon_coupling_lambda_q": 0.016,
            "supercell_wavevector_qx_reciprocal": 80.0,
            "competitive_fm_omitted": True,
            "critical_b_perp_overestimation_disclosed": True,
            "cryostat_thermometry_ref": None,
        },
        "regime_boundary": {
            "measurement_temperature_k": 4.2,
            "cryogenic_regime_only": True,
            "room_temperature_device_ready": False,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_altermagnet_c4_spin_arpes_experimental() -> dict[str, Any]:
    """Fixture positiva: replicação experimental independente via Spin-ARPES."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "lab-spinarpes-alt-c4-2026-001",
        "phase_class": "ALTERMAGNET_C4_MIRRORLESS",
        "reference_id": ALTERMAGNET_REF_ID,
        "evidence_origin": "SPIN_ARPES_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "spectroscopy_verified": True,
        "sample_fabrication_id": "CRYSTAL-C4-ALT-FLUX-LOT-2026-03",
        "instrument_calibration_ref": "CAL-SLS-COPHEE-SPINARPES-AU-EF-2026-10",
        "measurement_or_solver_engine": "SLS-COPHEE-SpinARPES-Endstation",
        "experimental_replication_independent_of_reference": True,
        "altermagnet_c4_parameters": {
            "material_formula": "Mn2Te2O-C4-single-crystal",
            "spin_space_group": "P4/m-mirrorless-C4T",
            "mirror_planes_present": False,
            "c4t_symmetry_protected": True,
            "spin_splitting_channel": "D_WAVE",
            "spin_splitting_mev": 162.0,
            "net_magnetization_mu_b_per_fu": 0.004,
            "neel_temperature_k": 135.0,
            "ordered_phase_claimed": True,
        },
        "cryogenic_cdw_parameters": None,
        "regime_boundary": {
            "measurement_temperature_k": 20.0,
            "cryogenic_regime_only": True,
            "room_temperature_device_ready": False,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


def _fixture_cdw_hexalayer_cryo_stm_experimental() -> dict[str, Any]:
    """Fixture positiva: replicação experimental independente via Cryo-STM/STS."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "lab-cryostm-cdw-6l-2026-001",
        "phase_class": "HYSTERETIC_CDW_RHOMBOHEDRAL_HEXALAYER",
        "reference_id": CDW_HEXALAYER_REF_ID,
        "evidence_origin": "CRYOGENIC_STM_STS_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "spectroscopy_verified": True,
        "sample_fabrication_id": "DEV-HBN-6L-ABCABC-EXFOL-2026-14",
        "instrument_calibration_ref": "CAL-UNISOKU-STM-AU111-TIP-2026-11",
        "measurement_or_solver_engine": "Unisoku-USM1300-Dilution-STM-STS",
        "experimental_replication_independent_of_reference": True,
        "altermagnet_c4_parameters": None,
        "cryogenic_cdw_parameters": {
            "graphene_layer_count": 6,
            "stacking_order": "RHOMBOHEDRAL_ABCABC",
            "encapsulation_dielectric": "hBN-dual-gated",
            "cdw_transition_temperature_k": 3.8,
            "cdw_order_claimed": True,
            "hysteresis_loop_observed": True,
            "displacement_field_sweep_directions": ["FORWARD", "REVERSE"],
            "hysteresis_width_v_per_nm": 0.065,
            "critical_b_perp_t": 5.2,
            "electron_phonon_coupling_lambda_q": 0.016,
            "supercell_wavevector_qx_reciprocal": 80.0,
            "competitive_fm_omitted": False,
            "critical_b_perp_overestimation_disclosed": True,
            "cryostat_thermometry_ref": "CAL-LAKESHORE-RUO2-RX102A-2026-08",
        },
        "regime_boundary": {
            "measurement_temperature_k": 0.25,
            "cryogenic_regime_only": True,
            "room_temperature_device_ready": False,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


# ---------------------------------------------------------------------------
# Teste consumidor obrigatório (Guardrail 1 — PR B)
# ---------------------------------------------------------------------------


def test_rejects_unverified_altermagnet_and_cdw_spectroscopy_claim() -> None:
    """Rejeita alegação espectroscópica não verificada para altermagnetos C4 e CDW criogênica."""
    contract = _load_contract()

    # Caso 1 (Frente 6): DFT+SOC de arXiv:2612.45355v1 promovido como Spin-ARPES verificado
    alt_laundered = copy.deepcopy(_fixture_altermagnet_c4_dft_soc())
    alt_laundered["evidence_origin"] = "SPIN_ARPES_EXPERIMENTAL"
    alt_laundered["reality_compiler_data_origin"] = "experiment"
    alt_laundered["provenance_tier"] = "EXPERIMENTAL_VERIFIED_CANDIDATE"
    alt_laundered["authority_eligible"] = True
    alt_laundered["spectroscopy_verified"] = True
    alt_laundered["sample_fabrication_id"] = "FAB-FORGED-FROM-DFT"
    alt_laundered["instrument_calibration_ref"] = "CAL-FORGED-FROM-DFT"
    alt_laundered["vvuq_boundary"]["calibration_traceable_to_physical_standard"] = True

    errors_alt = validate_emw_correlated_phases_record(alt_laundered, contract)
    assert errors_alt, "Promoção de DFT+SOC para Spin-ARPES deveria falhar fechado"
    assert any("CP-VVUQ-I03" in err for err in errors_alt)

    # Caso 2 (Frente 6): solver VASP mascarado sob SPIN_ARPES_EXPERIMENTAL
    alt_solver_masked = copy.deepcopy(_fixture_altermagnet_c4_spin_arpes_experimental())
    alt_solver_masked["measurement_or_solver_engine"] = "VASP-Wannier90-SpinTexture-Export"
    errors_alt_solver = validate_emw_correlated_phases_record(alt_solver_masked, contract)
    assert errors_alt_solver
    assert any("CP-VVUQ-I03" in err for err in errors_alt_solver)

    # Caso 3 (Frente 7): Hartree-Fock de arXiv:2612.47233v1 promovido como Cryo-STM/STS verificado
    cdw_laundered = copy.deepcopy(_fixture_cdw_hexalayer_hartree_fock())
    cdw_laundered["evidence_origin"] = "CRYOGENIC_STM_STS_EXPERIMENTAL"
    cdw_laundered["reality_compiler_data_origin"] = "experiment"
    cdw_laundered["provenance_tier"] = "EXPERIMENTAL_VERIFIED_CANDIDATE"
    cdw_laundered["authority_eligible"] = True
    cdw_laundered["spectroscopy_verified"] = True
    cdw_laundered["sample_fabrication_id"] = "FAB-FORGED-FROM-HF"
    cdw_laundered["instrument_calibration_ref"] = "CAL-FORGED-FROM-HF"
    cdw_laundered["cryogenic_cdw_parameters"]["cryostat_thermometry_ref"] = "CAL-FORGED-CRYO"
    cdw_laundered["vvuq_boundary"]["calibration_traceable_to_physical_standard"] = True

    errors_cdw = validate_emw_correlated_phases_record(cdw_laundered, contract)
    assert errors_cdw, "Promoção de modelo Hartree-Fock para Cryo-STM/STS deveria falhar fechado"
    assert any("CP-VVUQ-I03" in err for err in errors_cdw)

    # Caso 4 (Frente 7): experimento Cryo-STM sem termometria criogênica calibrada
    cdw_no_thermo = copy.deepcopy(_fixture_cdw_hexalayer_cryo_stm_experimental())
    cdw_no_thermo["cryogenic_cdw_parameters"]["cryostat_thermometry_ref"] = "N/A"
    errors_thermo = validate_emw_correlated_phases_record(cdw_no_thermo, contract)
    assert errors_thermo
    assert any("cryostat_thermometry_ref" in err for err in errors_thermo)

    # Caso 5 (Frente 7): modelo GL/SK/DFT mascarado sob STM_NANOARPES_RAMAN_EXPERIMENTAL
    gl_masked = copy.deepcopy(_fixture_cdw_hexalayer_cryo_stm_experimental())
    gl_masked["evidence_origin"] = "STM_NANOARPES_RAMAN_EXPERIMENTAL"
    gl_masked["measurement_or_solver_engine"] = "GinzburgLandau-SlaterKoster-DFT-Supercell-80x1"
    errors_gl_masked = validate_emw_correlated_phases_record(gl_masked, contract)
    assert errors_gl_masked
    assert any("CP-VVUQ-I03" in err for err in errors_gl_masked)


# ---------------------------------------------------------------------------
# Testes adicionais de integridade, simetria C4, histerese CDW e regime térmico
# ---------------------------------------------------------------------------


def test_contract_schema_structure_and_draft202012_compliance() -> None:
    """Verifica Draft 2020-12, fechamento recursivo e aceitação das 4 fixtures canônicas."""
    contract = _load_contract()

    Draft202012Validator.check_schema(contract)
    assert contract["$schema"] == EXPECTED_DRAFT
    assert contract["x-arkhe-contract"]["contract_id"] == EXPECTED_CONTRACT_ID
    assert contract["x-arkhe-contract"]["reality_extension"] == "RealityIR.Physical"
    assert (
        set(contract["x-arkhe-contract"]["strict_separation_from"])
        == EXPECTED_STRICT_SEPARATION_FROM
    )

    cdw_ref = contract["x-arkhe-contract"]["reference_studies"][
        "hysteretic_cdw_rhombohedral_hexalayer"
    ]
    assert cdw_ref["critical_temperature_tc_k"] == 7.6
    assert cdw_ref["critical_b_perp_t"] == 7.4
    assert cdw_ref["electron_phonon_coupling_lambda_q"] == 0.016
    assert cdw_ref["supercell_wavevector_qx_reciprocal"] == 80
    assert cdw_ref["competitive_fm_omitted_in_reference"] is True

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

    validator = Draft202012Validator(contract)
    for fixture in (
        _fixture_altermagnet_c4_dft_soc(),
        _fixture_cdw_hexalayer_hartree_fock(),
        _fixture_cdw_hexalayer_yan_2026_gl_sk_dft(),
        _fixture_altermagnet_c4_spin_arpes_experimental(),
        _fixture_cdw_hexalayer_cryo_stm_experimental(),
    ):
        assert list(validator.iter_errors(fixture)) == []
        assert validate_emw_correlated_phases_record(fixture, contract) == []


@pytest.mark.parametrize(
    ("origin", "expected_data_origin", "engine_name"),
    [
        ("DFT_SOC_CALCULATION", "simulation", "Quantum-Espresso-7.3-SOC"),
        ("HARTREE_FOCK_MODEL", "simulation", "Hartree-Fock-MeanField-v2"),
        ("TIGHT_BINDING_MODEL", "theoretical", "Tight-Binding-C4T-v1"),
        ("SYMMETRY_GROUP_ANALYSIS", "theoretical", "Symmetry-Group-SpinSpace-v1"),
        ("MEAN_FIELD_THEORY", "theoretical", "Mean-Field-CDW-v1"),
        ("GL_SK_DFT_MODEL", "theoretical", "GinzburgLandau-SlaterKoster-DFT-Supercell-80x1"),
    ],
)
def test_rejects_theoretical_and_dft_origins_claiming_spectroscopy_or_authority(
    origin: str,
    expected_data_origin: str,
    engine_name: str,
) -> None:
    """Rejeita promoção de origens teóricas/computacionais a spectroscopy_verified ou authority."""
    contract = _load_contract()
    record = copy.deepcopy(_fixture_altermagnet_c4_dft_soc())
    record["evidence_origin"] = origin
    record["reality_compiler_data_origin"] = expected_data_origin
    record["provenance_tier"] = (
        "SIMULATION_NON_AUTHORITY"
        if expected_data_origin == "simulation"
        else "THEORETICAL_NON_AUTHORITY"
    )
    record["measurement_or_solver_engine"] = engine_name
    record["authority_eligible"] = True
    record["spectroscopy_verified"] = True

    errors = validate_emw_correlated_phases_record(record, contract)
    assert len(errors) >= 2
    assert any("CP-VVUQ-I01" in err for err in errors)


def test_rejects_altermagnet_c4_symmetry_magnetization_and_temperature_violations() -> None:
    """Rejeita planos de espelho, perda de C4T, magnetização não-compensada e T >= T_N."""
    contract = _load_contract()

    with_mirrors = copy.deepcopy(_fixture_altermagnet_c4_dft_soc())
    with_mirrors["altermagnet_c4_parameters"]["mirror_planes_present"] = True
    assert any(
        "CP-VVUQ-I04" in e for e in validate_emw_correlated_phases_record(with_mirrors, contract)
    )

    no_c4t = copy.deepcopy(_fixture_altermagnet_c4_dft_soc())
    no_c4t["altermagnet_c4_parameters"]["c4t_symmetry_protected"] = False
    assert any("CP-VVUQ-I04" in e for e in validate_emw_correlated_phases_record(no_c4t, contract))

    ferromagnetic = copy.deepcopy(_fixture_altermagnet_c4_dft_soc())
    ferromagnetic["altermagnet_c4_parameters"]["net_magnetization_mu_b_per_fu"] = 0.85
    assert any(
        "CP-VVUQ-I04" in e for e in validate_emw_correlated_phases_record(ferromagnetic, contract)
    )

    above_tn = copy.deepcopy(_fixture_altermagnet_c4_dft_soc())
    above_tn["regime_boundary"]["measurement_temperature_k"] = 180.0
    assert any(
        "CP-VVUQ-I04" in e for e in validate_emw_correlated_phases_record(above_tn, contract)
    )


def test_rejects_cdw_hexalayer_hysteresis_and_cryogenic_regime_violations() -> None:
    """Rejeita contagem de camadas inválida, histerese unidirecional e alegação room-temperature."""
    contract = _load_contract()

    wrong_layers = copy.deepcopy(_fixture_cdw_hexalayer_hartree_fock())
    wrong_layers["cryogenic_cdw_parameters"]["graphene_layer_count"] = 5
    assert any(
        "CP-VVUQ-I05" in e for e in validate_emw_correlated_phases_record(wrong_layers, contract)
    )

    one_way_hyst = copy.deepcopy(_fixture_cdw_hexalayer_hartree_fock())
    one_way_hyst["cryogenic_cdw_parameters"]["displacement_field_sweep_directions"] = ["FORWARD"]
    assert any(
        "CP-VVUQ-I05" in e for e in validate_emw_correlated_phases_record(one_way_hyst, contract)
    )

    room_temp_cdw = copy.deepcopy(_fixture_cdw_hexalayer_cryo_stm_experimental())
    room_temp_cdw["regime_boundary"]["cryogenic_regime_only"] = False
    room_temp_cdw["regime_boundary"]["room_temperature_device_ready"] = True
    assert any(
        "CP-VVUQ-I06" in e for e in validate_emw_correlated_phases_record(room_temp_cdw, contract)
    )

    room_temp_alt = copy.deepcopy(_fixture_altermagnet_c4_spin_arpes_experimental())
    room_temp_alt["regime_boundary"]["cryogenic_regime_only"] = False
    room_temp_alt["regime_boundary"]["room_temperature_device_ready"] = True
    assert any(
        "CP-VVUQ-I06" in e for e in validate_emw_correlated_phases_record(room_temp_alt, contract)
    )

    extra_field = copy.deepcopy(_fixture_altermagnet_c4_dft_soc())
    extra_field["unverified_bypass"] = True
    assert any(
        "additionalProperties=false" in e
        for e in validate_emw_correlated_phases_record(extra_field, contract)
    )


def test_rejects_front7_yan_2026_fm_omission_and_coupling_violations() -> None:
    """Rejeita omissão não divulgada de FM competitivo, lambda_q/q_x/B_perp inválidos na Frente 7."""
    contract = _load_contract()
    validator = Draft202012Validator(contract)

    # Omissão de FM competitivo sem divulgação de superestimação de B_perp crítico
    undisclosed_fm = copy.deepcopy(_fixture_cdw_hexalayer_yan_2026_gl_sk_dft())
    undisclosed_fm["cryogenic_cdw_parameters"]["critical_b_perp_overestimation_disclosed"] = False
    assert list(validator.iter_errors(undisclosed_fm))
    errors_fm = validate_emw_correlated_phases_record(undisclosed_fm, contract)
    assert any("CP-VVUQ-I05" in err for err in errors_fm)

    # Estudo de referência Yan et al. (arXiv:2612.47233v1) negando omissão de FM competitivo
    denied_fm = copy.deepcopy(_fixture_cdw_hexalayer_yan_2026_gl_sk_dft())
    denied_fm["cryogenic_cdw_parameters"]["competitive_fm_omitted"] = False
    errors_denied = validate_emw_correlated_phases_record(denied_fm, contract)
    assert any("CP-VVUQ-I05" in err for err in errors_denied)

    # Acoplamento lambda_q fora de (0, 1]
    bad_lambda = copy.deepcopy(_fixture_cdw_hexalayer_yan_2026_gl_sk_dft())
    bad_lambda["cryogenic_cdw_parameters"]["electron_phonon_coupling_lambda_q"] = 0.0
    assert any(
        "CP-VVUQ-I05" in err for err in validate_emw_correlated_phases_record(bad_lambda, contract)
    )

    # Supercélula DFT com período recíproco <= 1
    bad_qx = copy.deepcopy(_fixture_cdw_hexalayer_yan_2026_gl_sk_dft())
    bad_qx["cryogenic_cdw_parameters"]["supercell_wavevector_qx_reciprocal"] = 1.0
    assert any(
        "CP-VVUQ-I05" in err for err in validate_emw_correlated_phases_record(bad_qx, contract)
    )

    # Campo crítico B_perp <= 0 T
    bad_bperp = copy.deepcopy(_fixture_cdw_hexalayer_yan_2026_gl_sk_dft())
    bad_bperp["cryogenic_cdw_parameters"]["critical_b_perp_t"] = 0.0
    assert any(
        "CP-VVUQ-I05" in err for err in validate_emw_correlated_phases_record(bad_bperp, contract)
    )
