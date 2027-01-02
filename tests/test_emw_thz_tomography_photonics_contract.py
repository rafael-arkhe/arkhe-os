"""Validador fail-closed e suíte consumidora para ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1.

Valida diretamente do disco o contrato SSOT fechado da 6ª família canônica do loop
`jAXBUDt-oNI` (`docs/contracts/ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1.json`),
cobrindo as Frentes 9–11 (Tomografia & Fotônica THz) e os invariantes fail-closed
`THZ-TP-I01..I06` sob `python -O`.
"""

from __future__ import annotations

import ast
import copy
import json
import math
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_CONTRACT_ID = "ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.emw.thz.tomography.photonics.v0.1"

IDENTIFIER_REGEX = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:/+-]{2,}\Z")

METALLIC_ALLOWED_MECHANISMS: frozenset[str] = frozenset({"geometric_resonance", "spoof_spp"})
DIELECTRIC_ALLOWED_MECHANISMS: frozenset[str] = frozenset(
    {"mie", "fabry_perot", "huygens", "q_bic"}
)
FORBIDDEN_THZ_METALLIC_MECHANISMS: frozenset[str] = frozenset({"optical_lspr", "optical_spp"})

METALLIC_MATERIALS: frozenset[str] = frozenset({"Au", "Cu", "Al", "Ag", "METALLIC_CONDUCTOR"})
DIELECTRIC_MATERIALS: frozenset[str] = frozenset(
    {"Si", "GaAs", "TiO2", "CERAMIC", "POLYMER_DIELECTRIC"}
)

DL_CT_ARCHITECTURES: frozenset[str] = frozenset({"CNN_PGD", "X_CTRENET", "HYBRID_UNROLLED_DL_CT"})
REQUIRED_SEPARATION_LOOPS: frozenset[str] = frozenset({"3GLRNV1z9q4", "MT50apLf6HA"})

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


def validate_emw_thz_tomography_photonics_record(
    record: Any,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """Validador fail-closed (stdlib-only, zero assert, regex \\A...\\Z + fullmatch).

    Retorna lista de violações normativas de `THZ-TP-I01..I06`; lista vazia indica conformidade.
    """
    schema = contract if contract is not None else _load_contract()
    errors: list[str] = []

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        return ["contrato inválido: seção x-arkhe-contract ausente"]

    ir_align = meta.get("ir_contracts_alignment", {})
    origin_to_data_origin: dict[str, str] = dict(ir_align.get("origin_to_data_origin", {}))
    non_authority_origins: set[str] = set(ir_align.get("non_authority_origins", []))
    abstract_or_review_origins: set[str] = set(ir_align.get("abstract_or_review_origins", []))
    experimental_origins: set[str] = set(ir_align.get("experimental_origins", []))
    forbidden_solver_tokens: tuple[str, ...] = tuple(
        str(tok).lower()
        for tok in ir_align.get("forbidden_solver_instrument_tokens_for_experiment", [])
    )
    mandatory_gaps_by_front: dict[str, list[str]] = dict(
        meta.get("mandatory_disclosed_gaps_by_front", {})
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
            "$.reality_extension: esperado 'RealityIR.Physical', "
            f"recebido {record.get('reality_extension')!r}"
        )

    for field_name in ("record_id", "measurement_or_solver_engine"):
        val = record.get(field_name)
        if not isinstance(val, str) or IDENTIFIER_REGEX.fullmatch(val) is None:
            errors.append(f"$.{field_name}: identificador inválido: {val!r}")

    front_id = record.get("front_id")
    allowed_fronts = set(top_props["front_id"]["enum"])
    if front_id not in allowed_fronts:
        errors.append(f"$.front_id: frente inválida {front_id!r}")

    evidence_origin = record.get("evidence_origin")
    if evidence_origin not in origin_to_data_origin:
        errors.append(f"$.evidence_origin: origem fora do conjunto fechado: {evidence_origin!r}")

    data_origin = record.get("reality_compiler_data_origin")
    expected_data_origin = origin_to_data_origin.get(evidence_origin)
    if expected_data_origin is not None and data_origin != expected_data_origin:
        errors.append(
            "$.reality_compiler_data_origin: inconsistência com evidence_origin "
            f"({evidence_origin!r} exige {expected_data_origin!r}, recebido {data_origin!r})"
        )

    authority_eligible = record.get("authority_eligible")
    component_qualified = record.get("component_qualified")
    if not isinstance(authority_eligible, bool):
        errors.append("$.authority_eligible: esperado bool")
    if not isinstance(component_qualified, bool):
        errors.append("$.component_qualified: esperado bool")

    # THZ-TP-I04: bloqueio NARRATIVE_REVIEW / ABSTRACT_ONLY / simulações
    if evidence_origin in non_authority_origins:
        if authority_eligible is not False:
            errors.append(f"THZ-TP-I04: origem {evidence_origin!r} proíbe authority_eligible=true")
        if component_qualified is not False:
            errors.append(f"THZ-TP-I04: origem {evidence_origin!r} proíbe component_qualified=true")

    disclosed_gaps = record.get("disclosed_gaps")
    if not isinstance(disclosed_gaps, list) or not all(
        isinstance(item, str) and len(item.strip()) >= 3 for item in disclosed_gaps
    ):
        errors.append("$.disclosed_gaps: esperado lista de strings não-vazias")
        disclosed_gaps_set: set[str] = set()
    else:
        disclosed_gaps_set = set(disclosed_gaps)
        if len(disclosed_gaps_set) != len(disclosed_gaps):
            errors.append("$.disclosed_gaps: itens duplicados proibidos")

    if evidence_origin in abstract_or_review_origins and isinstance(front_id, str):
        required_gaps = set(mandatory_gaps_by_front.get(front_id, []))
        missing_gaps = sorted(required_gaps - disclosed_gaps_set)
        if missing_gaps:
            errors.append(
                f"THZ-TP-I04: registro {evidence_origin} na frente {front_id} omitiu lacunas "
                f"obrigatórias em disclosed_gaps: {missing_gaps}"
            )

    if evidence_origin in experimental_origins:
        if record.get("provenance_tier") != "EXPERIMENTAL_VERIFIED_CANDIDATE":
            errors.append(
                "THZ-TP-I04: origem experimental exige provenance_tier='EXPERIMENTAL_VERIFIED_CANDIDATE'"
            )
        if not _is_valid_non_placeholder_id(record.get("sample_fabrication_id")):
            errors.append("THZ-TP-I04: origem experimental exige sample_fabrication_id válido")
        if not _is_valid_non_placeholder_id(record.get("instrument_calibration_ref")):
            errors.append("THZ-TP-I04: origem experimental exige instrument_calibration_ref válido")
        engine_lower = str(record.get("measurement_or_solver_engine", "")).lower()
        matched_tokens = [tok for tok in forbidden_solver_tokens if tok in engine_lower]
        if matched_tokens:
            errors.append(
                "THZ-TP-I04: origem experimental não pode usar solver/revisão como instrumento: "
                f"{matched_tokens}"
            )

    # THZ-TP-I01: Terminologia física THz
    phys = record.get("physics_terminology")
    if isinstance(phys, dict):
        mat_class = phys.get("structure_material_class")
        mat_id = phys.get("material_identity")
        mech = phys.get("resonance_mechanism")
        band = phys.get("operating_band_thz")

        if mech in FORBIDDEN_THZ_METALLIC_MECHANISMS:
            errors.append(
                f"THZ-TP-I01: mecanismo óptico proibido em THz: {mech!r} "
                "(usar geometric_resonance ou spoof_spp para metais)"
            )
        if mat_class == "METALLIC":
            if mat_id not in METALLIC_MATERIALS:
                errors.append(f"THZ-TP-I01: material {mat_id!r} incompatível com classe METALLIC")
            if mech not in METALLIC_ALLOWED_MECHANISMS:
                errors.append(
                    f"THZ-TP-I01: estrutura metálica THz exige geometric_resonance ou spoof_spp; "
                    f"recebido {mech!r}"
                )
        elif mat_class == "DIELECTRIC":
            if mat_id not in DIELECTRIC_MATERIALS:
                errors.append(f"THZ-TP-I01: material {mat_id!r} incompatível com classe DIELECTRIC")
            if mech not in DIELECTRIC_ALLOWED_MECHANISMS:
                errors.append(
                    "THZ-TP-I01: estrutura dielétrica THz exige mie, fabry_perot, huygens ou q_bic; "
                    f"recebido {mech!r}"
                )
        else:
            errors.append(f"THZ-TP-I01: structure_material_class inválido: {mat_class!r}")

        if (
            not isinstance(band, list)
            or len(band) != 2
            or not _is_finite_number(band[0])
            or not _is_finite_number(band[1])
            or band[0] <= 0.0
            or band[1] <= band[0]
        ):
            errors.append(
                f"THZ-TP-I01: operating_band_thz exige [f_min, f_max] com 0 < f_min < f_max; recebido {band!r}"
            )
    else:
        errors.append("THZ-TP-I01: physics_terminology deve ser objeto")

    # THZ-TP-I02: Separação de modalidades tomográficas (Frente 9)
    tomo = record.get("tomography_modality")
    if front_id == "FRONT_9_THZ_TOMOGRAPHY_METASURFACE" and not isinstance(tomo, dict):
        errors.append("THZ-TP-I02: Frente 9 exige objeto tomography_modality")
    if isinstance(tomo, dict):
        phys_mech = tomo.get("physical_mechanism")
        decl_mod = tomo.get("declared_modality")
        optics_type = tomo.get("optics_physical_type")
        decl_optics = tomo.get("declared_optics_class")
        f_min_ghz = tomo.get("freq_min_ghz")
        f_max_ghz = tomo.get("freq_max_ghz")

        if phys_mech == "CHROMATIC_CONFOCAL_AXIAL_MULTIPLEXING" and decl_mod == "radon_thz_ct":
            errors.append(
                "THZ-TP-I02: multiplexação axial confocal cromática (175–525 GHz) "
                "não pode ser classificada como radon_thz_ct"
            )
        if (
            phys_mech == "CHROMATIC_CONFOCAL_AXIAL_MULTIPLEXING"
            and decl_mod != "chromatic_confocal_depth_sectioning"
        ):
            errors.append(
                "THZ-TP-I02: multiplexação axial confocal cromática exige "
                "declared_modality='chromatic_confocal_depth_sectioning'"
            )
        if (
            optics_type in ("PLANAR_DIFFRACTIVE_LENS", "META_WAVEGUIDE")
            and decl_optics == "subwavelength_metasurface"
        ):
            errors.append(
                f"THZ-TP-I02: {optics_type} não pode ser classificado como subwavelength_metasurface"
            )
        if (
            not _is_finite_number(f_min_ghz)
            or not _is_finite_number(f_max_ghz)
            or f_min_ghz <= 0.0
            or f_max_ghz <= f_min_ghz
        ):
            errors.append(
                "THZ-TP-I02: freq_min_ghz e freq_max_ghz exigem 0 < freq_min_ghz < freq_max_ghz"
            )

    # THZ-TP-I03: Governança DL-CT (Frente 9)
    dl_ct = record.get("dl_ct_governance")
    if isinstance(dl_ct, dict):
        arch = dl_ct.get("pipeline_architecture")
        if arch in DL_CT_ARCHITECTURES:
            for flag in (
                "uncertainty_quantification",
                "ood_detection",
                "physics_constraints_enforced",
                "human_in_the_loop_required",
            ):
                if dl_ct.get(flag) is not True:
                    errors.append(f"THZ-TP-I03: pipeline {arch} exige {flag}=true")
        if (
            evidence_origin == "NARRATIVE_REVIEW" or dl_ct.get("simple_phantom_or_poc_only") is True
        ) and dl_ct.get("clinical_or_industrial_qualified") is not False:
            errors.append(
                "THZ-TP-I03: clinical_or_industrial_qualified deve ser false para revisão narrativa "
                "ou phantoms simples/PoC"
            )

    # THZ-TP-I05: Fronteiras de não-duplicação
    scope = record.get("scope_boundary")
    if isinstance(scope, dict):
        sep = scope.get("strict_separation_from")
        if not isinstance(sep, list):
            errors.append("THZ-TP-I05: scope_boundary.strict_separation_from deve ser lista")
        else:
            missing_sep = sorted(REQUIRED_SEPARATION_LOOPS - set(sep))
            if missing_sep:
                errors.append(
                    f"THZ-TP-I05: strict_separation_from omitiu fronteiras obrigatórias: {missing_sep}"
                )
        if scope.get("telecom_cpo_tfln_excluded") is not True:
            errors.append("THZ-TP-I05: telecom_cpo_tfln_excluded deve ser true (3GLRNV1z9q4)")
        if scope.get("hardware_h4_plus_qualification_excluded") is not True:
            errors.append(
                "THZ-TP-I05: hardware_h4_plus_qualification_excluded deve ser true (MT50apLf6HA)"
            )
    else:
        errors.append("THZ-TP-I05: scope_boundary deve ser objeto")

    return errors


# ---------------------------------------------------------------------------
# Fixtures canônicas das Frentes 9, 10 e 11
# ---------------------------------------------------------------------------


def _make_front_9_narrative_review_record() -> dict[str, Any]:
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "thz-tp-f9-sun-zhang-jing-01",
        "front_id": "FRONT_9_THZ_TOMOGRAPHY_METASURFACE",
        "reference_citation": "Sun, Zhang & Jing — Narrative Review on THz Metasurface Tomography",
        "evidence_origin": "NARRATIVE_REVIEW",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "NARRATIVE_REVIEW_NON_AUTHORITY",
        "authority_eligible": False,
        "component_qualified": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "narrative-review-sun-zhang-jing",
        "physics_terminology": {
            "structure_material_class": "DIELECTRIC",
            "material_identity": "Si",
            "resonance_mechanism": "mie",
            "operating_band_thz": [0.175, 0.525],
        },
        "tomography_modality": {
            "physical_mechanism": "CHROMATIC_CONFOCAL_AXIAL_MULTIPLEXING",
            "declared_modality": "chromatic_confocal_depth_sectioning",
            "optics_physical_type": "PLANAR_DIFFRACTIVE_LENS",
            "declared_optics_class": "planar_diffractive_lens",
            "freq_min_ghz": 175.0,
            "freq_max_ghz": 525.0,
        },
        "dl_ct_governance": {
            "pipeline_architecture": "CNN_PGD",
            "uncertainty_quantification": True,
            "ood_detection": True,
            "physics_constraints_enforced": True,
            "human_in_the_loop_required": True,
            "simple_phantom_or_poc_only": True,
            "clinical_or_industrial_qualified": False,
        },
        "polymer_waveguide_parameters": None,
        "vo2_qcl_parameters": None,
        "disclosed_gaps": [
            "simple_phantoms_and_poc_only",
            "no_clinical_or_industrial_qualification",
        ],
        "scope_boundary": {
            "strict_separation_from": ["3GLRNV1z9q4", "MT50apLf6HA"],
            "telecom_cpo_tfln_excluded": True,
            "hardware_h4_plus_qualification_excluded": True,
        },
    }


def _make_front_10_polymer_abstract_record() -> dict[str, Any]:
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "thz-tp-f10-polymer-ring-abstract-01",
        "front_id": "FRONT_10_THZ_POLYMER_WAVEGUIDE_RING",
        "reference_citation": "ABSTRACT_ONLY — THz polymer waveguides and high-Q ring resonators",
        "evidence_origin": "ABSTRACT_ONLY",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "ABSTRACT_ONLY_NON_AUTHORITY",
        "authority_eligible": False,
        "component_qualified": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "abstract-only-polymer-thz",
        "physics_terminology": {
            "structure_material_class": "DIELECTRIC",
            "material_identity": "POLYMER_DIELECTRIC",
            "resonance_mechanism": "fabry_perot",
            "operating_band_thz": [0.22, 0.33],
        },
        "tomography_modality": None,
        "dl_ct_governance": None,
        "polymer_waveguide_parameters": {
            "component_type": "HIGH_Q_POLYMER_RING_RESONATOR",
            "q_factor_reported": None,
            "insertion_loss_db_per_cm_reported": None,
            "polymer_tolerances_reported": False,
            "full_bibliographic_citation_present": False,
        },
        "vo2_qcl_parameters": None,
        "disclosed_gaps": [
            "full_bibliographic_citation",
            "q_factor_values",
            "insertion_loss_db_per_cm",
            "polymer_fabrication_tolerances",
        ],
        "scope_boundary": {
            "strict_separation_from": ["3GLRNV1z9q4", "MT50apLf6HA"],
            "telecom_cpo_tfln_excluded": True,
            "hardware_h4_plus_qualification_excluded": True,
        },
    }


def _make_front_11_vo2_qcl_abstract_record() -> dict[str, Any]:
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "thz-tp-f11-vo2-qcl-abstract-01",
        "front_id": "FRONT_11_THZ_VO2_QCL",
        "reference_citation": "ABSTRACT_ONLY — VO2-tuned single-mode THz QCL with asymmetric DBR",
        "evidence_origin": "ABSTRACT_ONLY",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "ABSTRACT_ONLY_NON_AUTHORITY",
        "authority_eligible": False,
        "component_qualified": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "abstract-only-vo2-qcl-sim",
        "physics_terminology": {
            "structure_material_class": "METALLIC",
            "material_identity": "Au",
            "resonance_mechanism": "geometric_resonance",
            "operating_band_thz": [2.8, 3.2],
        },
        "tomography_modality": None,
        "dl_ct_governance": None,
        "polymer_waveguide_parameters": None,
        "vo2_qcl_parameters": {
            "discrete_dbr_tuning_ghz": 41.0,
            "vo2_continuous_tuning_ghz": 9.0,
            "second_order_grating_outcoupler": True,
            "output_power_and_smsr_measured": False,
            "spectral_linewidth_measured": False,
            "vo2_electrical_thermal_cycling_tested": False,
            "full_bibliographic_citation_present": False,
        },
        "disclosed_gaps": [
            "full_bibliographic_citation",
            "output_power_and_smsr",
            "spectral_linewidth",
            "vo2_electrical_thermal_cycling",
        ],
        "scope_boundary": {
            "strict_separation_from": ["3GLRNV1z9q4", "MT50apLf6HA"],
            "telecom_cpo_tfln_excluded": True,
            "hardware_h4_plus_qualification_excluded": True,
        },
    }


# ---------------------------------------------------------------------------
# Guardrail 1: Teste consumidor obrigatório
# ---------------------------------------------------------------------------


def test_rejects_optical_lspr_claim_on_metallic_thz_and_abstract_only_promotion() -> None:
    """Rejeita fail-closed optical_lspr em metal THz (THZ-TP-I01) e promoção ABSTRACT_ONLY (THZ-TP-I04)."""
    schema = _load_contract()
    validator = Draft202012Validator(schema)

    # 1. Rejeita atribuição de optical_lspr e optical_spp em estrutura metálica THz
    for forbidden_mech in ("optical_lspr", "optical_spp"):
        bad_metallic = _make_front_11_vo2_qcl_abstract_record()
        bad_metallic["physics_terminology"]["structure_material_class"] = "METALLIC"
        bad_metallic["physics_terminology"]["material_identity"] = "Au"
        bad_metallic["physics_terminology"]["resonance_mechanism"] = forbidden_mech

        schema_errors = list(validator.iter_errors(bad_metallic))
        semantic_errors = validate_emw_thz_tomography_photonics_record(bad_metallic, schema)
        if not schema_errors:
            pytest.fail(f"Schema deveria rejeitar {forbidden_mech!r} em metal THz (THZ-TP-I01).")
        if not any("THZ-TP-I01" in err for err in semantic_errors):
            pytest.fail(
                f"Validador deveria apontar THZ-TP-I01 para {forbidden_mech!r}: {semantic_errors}"
            )

    # 2. Rejeita promoção de ABSTRACT_ONLY (Frente 10 e Frente 11) para authority_eligible ou component_qualified
    for base_record in (
        _make_front_10_polymer_abstract_record(),
        _make_front_11_vo2_qcl_abstract_record(),
    ):
        for field in ("authority_eligible", "component_qualified"):
            promoted = copy.deepcopy(base_record)
            promoted[field] = True
            schema_errors = list(validator.iter_errors(promoted))
            semantic_errors = validate_emw_thz_tomography_photonics_record(promoted, schema)
            if not schema_errors:
                pytest.fail(f"Schema deveria rejeitar {field}=True em ABSTRACT_ONLY (THZ-TP-I04).")
            if not any("THZ-TP-I04" in err for err in semantic_errors):
                pytest.fail(
                    f"Validador deveria apontar THZ-TP-I04 para {field}=True: {semantic_errors}"
                )


# ---------------------------------------------------------------------------
# Testes estruturais e de conformidade Draft 2020-12
# ---------------------------------------------------------------------------


def test_schema_draft_2020_12_and_recursive_closed_world() -> None:
    """Valida meta-schema Draft 2020-12, additionalProperties=false recursivo e metadados SSOT."""
    schema = _load_contract()
    Draft202012Validator.check_schema(schema)

    if schema.get("$schema") != EXPECTED_DRAFT:
        pytest.fail(f"$schema inesperado: {schema.get('$schema')!r}")

    closed_errors: list[str] = []
    _check_closed_objects(schema, "$", closed_errors)
    if closed_errors:
        pytest.fail(f"Objetos abertos detectados no schema: {closed_errors}")

    meta = schema["x-arkhe-contract"]
    if meta["contract_id"] != EXPECTED_CONTRACT_ID:
        pytest.fail(f"contract_id inesperado: {meta['contract_id']!r}")
    if meta["loop_id"] != "jAXBUDt-oNI":
        pytest.fail(f"loop_id inesperado: {meta['loop_id']!r}")
    if meta["contract_family_index"] != 6 or meta["contract_family_total"] != 6:
        pytest.fail("Família contratual deve registrar 6/6.")

    separation = set(meta["strict_separation_from"])
    if not REQUIRED_SEPARATION_LOOPS.issubset(separation):
        pytest.fail(f"strict_separation_from incompleto: {separation}")


def test_valid_canonical_records_for_fronts_9_10_11_pass() -> None:
    """Registros canônicos conformes das Frentes 9, 10 e 11 passam no schema e no validador."""
    schema = _load_contract()
    validator = Draft202012Validator(schema)

    for record in (
        _make_front_9_narrative_review_record(),
        _make_front_10_polymer_abstract_record(),
        _make_front_11_vo2_qcl_abstract_record(),
    ):
        schema_errors = [err.message for err in validator.iter_errors(record)]
        semantic_errors = validate_emw_thz_tomography_photonics_record(record, schema)
        if schema_errors:
            pytest.fail(
                f"Registro válido falhou no schema ({record['record_id']}): {schema_errors}"
            )
        if semantic_errors:
            pytest.fail(
                f"Registro válido falhou no validador ({record['record_id']}): {semantic_errors}"
            )


# ---------------------------------------------------------------------------
# Testes adversariais para THZ-TP-I01..I06
# ---------------------------------------------------------------------------


def test_thz_tp_i01_enforces_metallic_vs_dielectric_mechanisms() -> None:
    """THZ-TP-I01: metais exigem geometric_resonance/spoof_spp; dielétricos exigem mie/fabry_perot/huygens/q_bic."""
    schema = _load_contract()
    validator = Draft202012Validator(schema)

    # Dielétrico usando spoof_spp deve falhar
    bad_diel = _make_front_9_narrative_review_record()
    bad_diel["physics_terminology"]["structure_material_class"] = "DIELECTRIC"
    bad_diel["physics_terminology"]["material_identity"] = "GaAs"
    bad_diel["physics_terminology"]["resonance_mechanism"] = "spoof_spp"
    if not list(validator.iter_errors(bad_diel)):
        pytest.fail("Schema deveria rejeitar spoof_spp em dielétrico GaAs.")
    if not any(
        "THZ-TP-I01" in err
        for err in validate_emw_thz_tomography_photonics_record(bad_diel, schema)
    ):
        pytest.fail("Validador deveria apontar THZ-TP-I01 para spoof_spp em dielétrico.")

    # Metálico usando mie deve falhar
    bad_metal = _make_front_11_vo2_qcl_abstract_record()
    bad_metal["physics_terminology"]["structure_material_class"] = "METALLIC"
    bad_metal["physics_terminology"]["material_identity"] = "Au"
    bad_metal["physics_terminology"]["resonance_mechanism"] = "mie"
    if not list(validator.iter_errors(bad_metal)):
        pytest.fail("Schema deveria rejeitar mie em estrutura metálica Au.")
    if not any(
        "THZ-TP-I01" in err
        for err in validate_emw_thz_tomography_photonics_record(bad_metal, schema)
    ):
        pytest.fail("Validador deveria apontar THZ-TP-I01 para mie em metal.")

    # Combinações dielétricas válidas (Si, GaAs, TiO2, CERAMIC) com mie/fabry_perot/huygens/q_bic passam
    for mat_id, mech in (
        ("Si", "mie"),
        ("GaAs", "fabry_perot"),
        ("TiO2", "huygens"),
        ("CERAMIC", "q_bic"),
    ):
        ok_rec = _make_front_9_narrative_review_record()
        ok_rec["physics_terminology"]["material_identity"] = mat_id
        ok_rec["physics_terminology"]["resonance_mechanism"] = mech
        if list(validator.iter_errors(ok_rec)) or validate_emw_thz_tomography_photonics_record(
            ok_rec, schema
        ):
            pytest.fail(f"Combinação dielétrica válida rejeitada: ({mat_id}, {mech})")


def test_thz_tp_i02_blocks_chromatic_confocal_as_radon_and_diffractive_as_metasurface() -> None:
    """THZ-TP-I02: proíbe confocal cromática (175-525 GHz) como radon_thz_ct e lentes/meta-guias como metassuperfície."""
    schema = _load_contract()
    validator = Draft202012Validator(schema)

    # Confocal cromática classificada como radon_thz_ct
    bad_radon = _make_front_9_narrative_review_record()
    bad_radon["tomography_modality"]["physical_mechanism"] = "CHROMATIC_CONFOCAL_AXIAL_MULTIPLEXING"
    bad_radon["tomography_modality"]["declared_modality"] = "radon_thz_ct"
    if not list(validator.iter_errors(bad_radon)):
        pytest.fail("Schema deveria rejeitar confocal cromática como radon_thz_ct.")
    if not any(
        "THZ-TP-I02" in err
        for err in validate_emw_thz_tomography_photonics_record(bad_radon, schema)
    ):
        pytest.fail(
            "Validador deveria apontar THZ-TP-I02 para confocal cromática como radon_thz_ct."
        )

    # Lente difrativa plana e meta-guia classificados como subwavelength_metasurface
    for optics_type in ("PLANAR_DIFFRACTIVE_LENS", "META_WAVEGUIDE"):
        bad_optics = _make_front_9_narrative_review_record()
        bad_optics["tomography_modality"]["optics_physical_type"] = optics_type
        bad_optics["tomography_modality"]["declared_optics_class"] = "subwavelength_metasurface"
        if not list(validator.iter_errors(bad_optics)):
            pytest.fail(f"Schema deveria rejeitar {optics_type} como subwavelength_metasurface.")
        if not any(
            "THZ-TP-I02" in err
            for err in validate_emw_thz_tomography_photonics_record(bad_optics, schema)
        ):
            pytest.fail(
                f"Validador deveria apontar THZ-TP-I02 para {optics_type} como subwavelength_metasurface."
            )


def test_thz_tp_i03_enforces_dl_ct_governance_and_blocks_narrative_clinical_qualification() -> None:
    """THZ-TP-I03: CNN-PGD/X-CTReNet exige UQ, OOD, physics_constraints e HITL; proíbe qualificação clínica em revisão/phantom."""
    schema = _load_contract()
    validator = Draft202012Validator(schema)

    for arch in ("CNN_PGD", "X_CTRENET"):
        for required_flag in (
            "uncertainty_quantification",
            "ood_detection",
            "physics_constraints_enforced",
            "human_in_the_loop_required",
        ):
            bad_dl = _make_front_9_narrative_review_record()
            bad_dl["dl_ct_governance"]["pipeline_architecture"] = arch
            bad_dl["dl_ct_governance"][required_flag] = False
            if not list(validator.iter_errors(bad_dl)):
                pytest.fail(f"Schema deveria rejeitar {arch} com {required_flag}=False.")
            if not any(
                "THZ-TP-I03" in err
                for err in validate_emw_thz_tomography_photonics_record(bad_dl, schema)
            ):
                pytest.fail(
                    f"Validador deveria apontar THZ-TP-I03 para {arch} com {required_flag}=False."
                )

    bad_clinical = _make_front_9_narrative_review_record()
    bad_clinical["dl_ct_governance"]["clinical_or_industrial_qualified"] = True
    if not list(validator.iter_errors(bad_clinical)):
        pytest.fail(
            "Schema deveria rejeitar clinical_or_industrial_qualified=True em NARRATIVE_REVIEW."
        )
    if not any(
        "THZ-TP-I03" in err
        for err in validate_emw_thz_tomography_photonics_record(bad_clinical, schema)
    ):
        pytest.fail(
            "Validador deveria apontar THZ-TP-I03 para qualificação clínica em revisão narrativa."
        )


def test_thz_tp_i04_blocks_missing_mandatory_disclosed_gaps_and_narrative_promotion() -> None:
    """THZ-TP-I04: omissão de lacunas obrigatórias em Frentes 9, 10 ou 11 falha fechado."""
    schema = _load_contract()

    for base_record in (
        _make_front_9_narrative_review_record(),
        _make_front_10_polymer_abstract_record(),
        _make_front_11_vo2_qcl_abstract_record(),
    ):
        incomplete = copy.deepcopy(base_record)
        incomplete["disclosed_gaps"] = incomplete["disclosed_gaps"][:-1]
        errors = validate_emw_thz_tomography_photonics_record(incomplete, schema)
        if not any("THZ-TP-I04" in err for err in errors):
            pytest.fail(
                f"Validador deveria bloquear omissão de lacuna em {base_record['front_id']}: {errors}"
            )


def test_thz_tp_i05_enforces_strict_separation_from_3glrnv1z9q4_and_mt50aplf6ha() -> None:
    """THZ-TP-I05: proíbe omitir 3GLRNV1z9q4 ou MT50apLf6HA de scope_boundary.strict_separation_from."""
    schema = _load_contract()
    validator = Draft202012Validator(schema)

    for omitted in ("3GLRNV1z9q4", "MT50apLf6HA"):
        bad_scope = _make_front_10_polymer_abstract_record()
        bad_scope["scope_boundary"]["strict_separation_from"] = [
            item
            for item in bad_scope["scope_boundary"]["strict_separation_from"]
            if item != omitted
        ]
        if not list(validator.iter_errors(bad_scope)):
            pytest.fail(f"Schema deveria rejeitar omissão de {omitted} em strict_separation_from.")
        if not any(
            "THZ-TP-I05" in err
            for err in validate_emw_thz_tomography_photonics_record(bad_scope, schema)
        ):
            pytest.fail(f"Validador deveria apontar THZ-TP-I05 ao omitir {omitted}.")


def test_thz_tp_i06_zero_assert_and_no_dollar_anchored_regex_in_validator() -> None:
    """THZ-TP-I06: verifica via AST que o validador tem 0 assert e 0 regex ancorada com $."""
    source = Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)

    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    if assert_lines:
        pytest.fail(f"THZ-TP-I06 violado: encontrados statements assert nas linhas {assert_lines}")

    if IDENTIFIER_REGEX.pattern.endswith("$") or not (
        IDENTIFIER_REGEX.pattern.startswith(r"\A") and IDENTIFIER_REGEX.pattern.endswith(r"\Z")
    ):
        pytest.fail(
            f"THZ-TP-I06 violado: regex deve usar \\A...\\Z, obtido {IDENTIFIER_REGEX.pattern!r}"
        )
    if IDENTIFIER_REGEX.fullmatch("valid-id-01\n") is not None:
        pytest.fail(
            "THZ-TP-I06 violado: trailing newline deve ser rejeitado por \\A...\\Z + fullmatch"
        )


def test_ssot_rejects_reappearance_of_removed_modular_pair() -> None:
    """Teste consumidor anti-regressão SSOT: falha fechado se o par modular removido reaparecer."""
    if not (REPO_ROOT / CONTRACT_REL_PATH).is_file():
        pytest.fail(
            f"FAIL_CLOSED: contrato monolítico canônico ausente em {CONTRACT_REL_PATH.as_posix()}."
        )
    forbidden_modular_files = (
        REPO_ROOT / "docs/contracts" / ("ARKHE-EMW-THZ-" + "TOMOGRAPHY-v0.1.json"),
        REPO_ROOT / "docs/contracts" / ("ARKHE-EMW-THZ-" + "WAVEGUIDE-QCL-v0.1.json"),
        REPO_ROOT / "tests" / ("test_emw_thz_" + "tomography_contract.py"),
        REPO_ROOT / "tests" / ("test_emw_thz_" + "waveguide_qcl_contract.py"),
    )
    for forbidden_path in forbidden_modular_files:
        if forbidden_path.exists():
            pytest.fail(
                "FAIL_CLOSED: regressão de split-brain SSOT — arquivo do par modular removido "
                f"reapareceu em {forbidden_path.relative_to(REPO_ROOT).as_posix()}. "
                "As Frentes 9–11 devem permanecer consolidadas no contrato monolítico único "
                "(ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1.json)."
            )
