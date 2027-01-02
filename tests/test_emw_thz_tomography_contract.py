"""Validador fail-closed e suíte consumidora para ARKHE-EMW-THZ-TOMOGRAPHY-v0.1 (Frente 9).

Valida diretamente do disco o contrato canônico
`docs/contracts/ARKHE-EMW-THZ-TOMOGRAPHY-v0.1.json` utilizando a biblioteca
padrão do Python + `pytest` e `jsonschema` (compatível com
`.github/workflows/contracts-guard.yml` sob `python -O`).

Garante:
- fechamento estrutural recursivo (`additionalProperties: false`);
- fronteira VVUQ alinhada a `arkhe-chain/python/reality_compiler/ir_contracts.py`
  (`DataOrigin.SIMULATION`/`THEORETICAL` != `DataOrigin.EXPERIMENT`,
  `FORBIDDEN_PROMOTION_SOURCES`, `SYNTHETIC_ORIGINS`, `RealityExtension.PHYSICAL`);
- terminologia física THz exata (ressonâncias geométricas / spoof SPPs em estruturas
  metálicas THz, proibindo `OPTICAL_LSPR`/`OPTICAL_SPP`; modos Mie, Fabry-Pérot,
  Huygens e q-BIC em metassuperfícies dielétricas);
- separação modal e taxonômica estrita (confocal cromático != Radon THz-CT; lentes
  difrativas planares e meta-guias != metassuperfícies de meta-átomos subcomprimento
  de onda);
- contenção fail-closed de reconstrução por aprendizado profundo (`CNN-PGD`,
  `X-CTReNet`) exigindo UQ + OOD + consistência física + HITL + divulgação de risco
  de alucinação;
- bloqueio de prontidão clínica/industrial para revisões narrativas, fantomas simples,
  elementos banda estreita, arranjos PoC 2x2 e análogos ópticos em 780 nm.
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

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EMW-THZ-TOMOGRAPHY-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_CONTRACT_ID = "ARKHE-EMW-THZ-TOMOGRAPHY-v0.1"
EXPECTED_SCHEMA_VERSION = "arkhe.emw.thz.tomography.v0.1"

THZ_MIN = 0.1
THZ_MAX = 30.0

EXPECTED_EVIDENCE_ORIGINS: frozenset[str] = frozenset(
    {
        "CST_FULL_WAVE",
        "COMSOL_FEM_FULL_WAVE",
        "FDTD_FULL_WAVE",
        "DL_RECONSTRUCTION_SIMULATED",
        "ANALYTICAL_OPTICAL_MODEL",
        "NARRATIVE_REVIEW_SYNTHESIS",
        "THZ_TDS_TOMOGRAPHY_EXPERIMENTAL",
        "THZ_CW_RADON_CT_EXPERIMENTAL",
        "THZ_CHROMATIC_CONFOCAL_EXPERIMENTAL",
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
    }
)
EXPECTED_EMW_THZ_CONTRACT_FILES: frozenset[str] = frozenset(
    {
        "ARKHE-EMW-THZ-PCM-AIST-v0.1.json",
        "ARKHE-EMW-THZ-TOMOGRAPHY-v0.1.json",
        "ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1.json",
    }
)
FORBIDDEN_MONOLITHIC_THZ_CONTRACT = Path(
    "docs/contracts/ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1.json"
)
METALLIC_ALLOWED_MODES: frozenset[str] = frozenset({"GEOMETRIC_RESONANCE", "SPOOF_SPP"})
DIELECTRIC_ALLOWED_MODES: frozenset[str] = frozenset(
    {"DIELECTRIC_MIE", "FABRY_PEROT", "HUYGENS", "Q_BIC"}
)
NON_QUALIFIED_DEMO_SCOPES: frozenset[str] = frozenset(
    {
        "SIMPLE_PHANTOM",
        "POC_2X2_ARRAY",
        "OPTICAL_ANALOGUE_780NM",
        "NARROWBAND_BENCH_ELEMENT",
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


def validate_emw_thz_tomography_record(
    record: Any,
    contract: dict[str, Any] | None = None,
) -> list[str]:
    """Validador fail-closed (stdlib-only) contra ARKHE-EMW-THZ-TOMOGRAPHY-v0.1.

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
        errors.append(f"$.reference_id: identificador de referência inválido: {reference_id!r}")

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
            f"THZ-TOMO-I01: $.reality_compiler_data_origin={data_origin!r} incompatível com "
            f"evidence_origin={evidence_origin!r} (esperado {expected_data_origin!r})"
        )

    # THZ-TOMO-I01 / THZ-TOMO-I02: separação estrita simulação/teoria vs experimento
    if evidence_origin in non_authority_origins:
        expected_tier = (
            "THEORETICAL_NON_AUTHORITY"
            if expected_data_origin == "theoretical"
            else "SIMULATION_NON_AUTHORITY"
        )
        if provenance_tier != expected_tier:
            errors.append(
                f"THZ-TOMO-I01: $.provenance_tier deve ser {expected_tier!r} para "
                f"evidence_origin={evidence_origin!r}"
            )
        if authority_eligible is not False:
            errors.append(
                f"THZ-TOMO-I01: origem não-autoritativa {evidence_origin!r} exige "
                "authority_eligible=false"
            )
    elif evidence_origin in experimental_origins:
        if provenance_tier != "EXPERIMENTAL_VERIFIED_CANDIDATE":
            errors.append(
                "THZ-TOMO-I02: origem experimental exige "
                "provenance_tier='EXPERIMENTAL_VERIFIED_CANDIDATE'"
            )
        if not _is_valid_non_placeholder_id(record.get("sample_fabrication_id")):
            errors.append(
                "THZ-TOMO-I02: origem experimental exige sample_fabrication_id não-placeholder"
            )
        if not _is_valid_non_placeholder_id(record.get("instrument_calibration_ref")):
            errors.append(
                "THZ-TOMO-I02: origem experimental exige instrument_calibration_ref não-placeholder"
            )
        engine_lower = str(record.get("measurement_or_solver_engine", "")).lower()
        for tok in forbidden_solver_tokens:
            if tok in engine_lower:
                errors.append(
                    f"THZ-TOMO-I02: bancada experimental não pode conter token de solver "
                    f"numérico ({tok!r}) em measurement_or_solver_engine"
                )
                break

    if authority_eligible is True and evidence_origin not in experimental_origins:
        errors.append("THZ-TOMO-I01: authority_eligible=true exige evidence_origin experimental")

    # Validação de metasurface_physics (THZ-TOMO-I03 e THZ-TOMO-I04)
    mp_schema = schema["$defs"]["MetasurfacePhysics"]
    mp = record.get("metasurface_physics")
    if _validate_object_keys(
        mp,
        required_keys=set(mp_schema["required"]),
        allowed_keys=set(mp_schema["properties"].keys()),
        path="$.metasurface_physics",
        errors=errors,
    ):
        structure_class = mp.get("structure_class")
        taxonomy = mp.get("optical_element_taxonomy")
        claimed_meta = mp.get("claimed_as_subwavelength_metasurface")
        resonance = mp.get("resonance_mechanism")
        f_min = mp.get("operating_band_thz_min")
        f_max = mp.get("operating_band_thz_max")

        if structure_class == "METALLIC_THZ" and resonance not in METALLIC_ALLOWED_MODES:
            errors.append(
                f"THZ-TOMO-I04: estrutura metálica THz exige GEOMETRIC_RESONANCE ou SPOOF_SPP; "
                f"mecanismo inválido {resonance!r} (OPTICAL_LSPR/OPTICAL_SPP proibidos em THz)"
            )
        elif structure_class == "DIELECTRIC_THZ" and resonance not in DIELECTRIC_ALLOWED_MODES:
            errors.append(
                f"THZ-TOMO-I04: metassuperfície dielétrica THz exige DIELECTRIC_MIE, "
                f"FABRY_PEROT, HUYGENS ou Q_BIC; recebido {resonance!r}"
            )
        elif structure_class not in ("METALLIC_THZ", "DIELECTRIC_THZ"):
            errors.append(f"$.metasurface_physics.structure_class inválido: {structure_class!r}")

        if taxonomy in ("PLANAR_DIFFRACTIVE_LENS", "META_WAVEGUIDE") and claimed_meta is True:
            errors.append(
                f"THZ-TOMO-I03: {taxonomy} não pode declarar "
                "claimed_as_subwavelength_metasurface=true"
            )

        if not (_is_finite_number(f_min) and _is_finite_number(f_max)):
            errors.append("$.metasurface_physics: operating_band_thz_min/max devem ser finitos")
        elif not (THZ_MIN <= f_min < f_max <= THZ_MAX):
            errors.append(
                f"$.metasurface_physics: banda THz inválida [{f_min}, {f_max}] "
                f"(exigido {THZ_MIN} <= f_min < f_max <= {THZ_MAX} THz)"
            )

    # Validação de tomography_modality (THZ-TOMO-I03 e THZ-TOMO-I06)
    tm_schema = schema["$defs"]["TomographyModality"]
    tm = record.get("tomography_modality")
    if _validate_object_keys(
        tm,
        required_keys=set(tm_schema["required"]),
        allowed_keys=set(tm_schema["properties"].keys()),
        path="$.tomography_modality",
        errors=errors,
    ):
        phys_mode = tm.get("physical_acquisition_mode")
        claimed_mode = tm.get("claimed_modality")
        demo_scope = tm.get("demonstration_scope")
        clinical_ready = tm.get("clinical_or_industrial_ct_ready")

        if phys_mode == "CHROMATIC_CONFOCAL_DEPTH_SECTIONING" and claimed_mode == "RADON_THZ_CT":
            errors.append(
                "THZ-TOMO-I03: seccionamento axial por confocal cromático "
                "(CHROMATIC_CONFOCAL_DEPTH_SECTIONING) não pode ser promovido a RADON_THZ_CT"
            )
        elif phys_mode != claimed_mode:
            errors.append(
                f"THZ-TOMO-I03: physical_acquisition_mode={phys_mode!r} diverge de "
                f"claimed_modality={claimed_mode!r}"
            )

        if demo_scope in NON_QUALIFIED_DEMO_SCOPES:
            if clinical_ready is True:
                errors.append(
                    f"THZ-TOMO-I06: demonstration_scope={demo_scope!r} não permite "
                    "clinical_or_industrial_ct_ready=true"
                )
            if authority_eligible is True:
                errors.append(
                    f"THZ-TOMO-I06: demonstration_scope={demo_scope!r} não permite "
                    "authority_eligible=true"
                )

        if evidence_origin in non_authority_origins and clinical_ready is True:
            errors.append(
                f"THZ-TOMO-I01: origem não-autoritativa {evidence_origin!r} não pode declarar "
                "clinical_or_industrial_ct_ready=true"
            )

    # Validação de deep_learning_reconstruction (THZ-TOMO-I05)
    dl_schema = schema["$defs"]["DeepLearningReconstruction"]
    dl = record.get("deep_learning_reconstruction")
    if _validate_object_keys(
        dl,
        required_keys=set(dl_schema["required"]),
        allowed_keys=set(dl_schema["properties"].keys()),
        path="$.deep_learning_reconstruction",
        errors=errors,
    ):
        dl_used = dl.get("used")
        arch = dl.get("architecture_family")
        if dl_used is True:
            if arch == "NONE":
                errors.append(
                    "THZ-TOMO-I05: deep_learning_reconstruction.used=true exige "
                    "architecture_family != 'NONE'"
                )
            required_controls = (
                "uncertainty_quantification_present",
                "ood_detection_enabled",
                "physics_consistency_constraint_enforced",
                "human_in_the_loop_review_required",
                "hallucination_risk_disclosed",
            )
            missing_controls = [ctrl for ctrl in required_controls if dl.get(ctrl) is not True]
            if missing_controls:
                errors.append(
                    "THZ-TOMO-I05: reconstrução por aprendizado profundo sem contenção "
                    f"(unbounded DL-CT) rejeitada; controles ausentes/falsos: {missing_controls}"
                )
        elif dl_used is False and arch != "NONE":
            errors.append(
                "THZ-TOMO-I05: deep_learning_reconstruction.used=false exige "
                "architecture_family='NONE'"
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
                "THZ-TOMO-I01: origem não-autoritativa não pode declarar "
                "calibration_traceable_to_physical_standard=true"
            )

    return errors


# ---------------------------------------------------------------------------
# Fixtures canônicas (positivas) para Frente 9
# ---------------------------------------------------------------------------


def _fixture_thz_tomography_narrative_review_bounded() -> dict[str, Any]:
    """Registro conforme de revisão narrativa com confocal cromático e DL-CT contido."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "THZ-TOMO-F9-REVIEW-001",
        "reference_id": "REF-THZ-METASURFACE-TOMOGRAPHY-REVIEW-2026",
        "evidence_origin": "NARRATIVE_REVIEW_SYNTHESIS",
        "reality_compiler_data_origin": "theoretical",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "THEORETICAL_NON_AUTHORITY",
        "authority_eligible": False,
        "sample_fabrication_id": None,
        "instrument_calibration_ref": None,
        "measurement_or_solver_engine": "Narrative-Review-THz-Metasurface-2026",
        "experimental_replication_independent_of_reference": False,
        "metasurface_physics": {
            "structure_class": "DIELECTRIC_THZ",
            "material_system": "High-Resistivity-Si",
            "optical_element_taxonomy": "SUBWAVELENGTH_META_ATOM_METASURFACE",
            "claimed_as_subwavelength_metasurface": True,
            "resonance_mechanism": "DIELECTRIC_MIE",
            "operating_band_thz_min": 0.3,
            "operating_band_thz_max": 1.8,
        },
        "tomography_modality": {
            "physical_acquisition_mode": "CHROMATIC_CONFOCAL_DEPTH_SECTIONING",
            "claimed_modality": "CHROMATIC_CONFOCAL_DEPTH_SECTIONING",
            "demonstration_scope": "SIMPLE_PHANTOM",
            "clinical_or_industrial_ct_ready": False,
        },
        "deep_learning_reconstruction": {
            "used": True,
            "architecture_family": "CNN_PGD",
            "uncertainty_quantification_present": True,
            "ood_detection_enabled": True,
            "physics_consistency_constraint_enforced": True,
            "human_in_the_loop_review_required": True,
            "hallucination_risk_disclosed": True,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": False,
        },
    }


def _fixture_thz_radon_ct_experimental_qualified() -> dict[str, Any]:
    """Registro conforme de bancada THz-TDS Radon CT experimental qualificada."""
    return {
        "schema_version": EXPECTED_SCHEMA_VERSION,
        "contract_id": EXPECTED_CONTRACT_ID,
        "record_id": "THZ-TOMO-F9-EXP-RADON-001",
        "reference_id": "REF-ARKHE-THZ-RADON-CT-LAB-2026",
        "evidence_origin": "THZ_TDS_TOMOGRAPHY_EXPERIMENTAL",
        "reality_compiler_data_origin": "experiment",
        "reality_extension": "RealityIR.Physical",
        "provenance_tier": "EXPERIMENTAL_VERIFIED_CANDIDATE",
        "authority_eligible": True,
        "sample_fabrication_id": "FAB-HRSI-METASURFACE-2026-09A",
        "instrument_calibration_ref": "CAL-MENLO-TERAK15-GOLD-MIRROR-2026-09",
        "measurement_or_solver_engine": "Menlo-TERA-K15-MultiAngle-THz-CT",
        "experimental_replication_independent_of_reference": True,
        "metasurface_physics": {
            "structure_class": "METALLIC_THZ",
            "material_system": "Au-Polyimide-THz",
            "optical_element_taxonomy": "SUBWAVELENGTH_META_ATOM_METASURFACE",
            "claimed_as_subwavelength_metasurface": True,
            "resonance_mechanism": "SPOOF_SPP",
            "operating_band_thz_min": 0.4,
            "operating_band_thz_max": 1.2,
        },
        "tomography_modality": {
            "physical_acquisition_mode": "RADON_THZ_CT",
            "claimed_modality": "RADON_THZ_CT",
            "demonstration_scope": "QUALIFIED_MULTI_ANGLE_THZ_CT",
            "clinical_or_industrial_ct_ready": True,
        },
        "deep_learning_reconstruction": {
            "used": False,
            "architecture_family": "NONE",
            "uncertainty_quantification_present": False,
            "ood_detection_enabled": False,
            "physics_consistency_constraint_enforced": False,
            "human_in_the_loop_review_required": False,
            "hallucination_risk_disclosed": False,
        },
        "vvuq_boundary": {
            "simulation_equals_experiment": False,
            "implicit_promotion_allowed": False,
            "calibration_traceable_to_physical_standard": True,
        },
    }


# ---------------------------------------------------------------------------
# Teste consumidor obrigatório (Guardrail Mecânico — PR A)
# ---------------------------------------------------------------------------


def test_rejects_chromatic_confocal_as_radon_ct_and_unbounded_dl_ct() -> None:
    """Rejeita fail-closed confocal cromático como Radon THz-CT e DL-CT sem contenção."""
    contract = _load_contract()
    schema_validator = Draft202012Validator(contract)

    # Caso 1: seccionamento confocal cromático promovido indevidamente a RADON_THZ_CT
    confocal_as_radon = copy.deepcopy(_fixture_thz_tomography_narrative_review_bounded())
    confocal_as_radon["tomography_modality"]["physical_acquisition_mode"] = (
        "CHROMATIC_CONFOCAL_DEPTH_SECTIONING"
    )
    confocal_as_radon["tomography_modality"]["claimed_modality"] = "RADON_THZ_CT"

    errors_confocal = validate_emw_thz_tomography_record(confocal_as_radon, contract)
    assert errors_confocal, "Confocal cromático rotulado como Radon THz-CT deve ser rejeitado"
    assert any("THZ-TOMO-I03" in err for err in errors_confocal)
    assert list(schema_validator.iter_errors(confocal_as_radon)), (
        "Schema Draft 2020-12 também deve rejeitar confocal cromático como RADON_THZ_CT"
    )

    # Caso 2: reconstrução DL (CNN-PGD / X-CTReNet) sem UQ, OOD, restrição física ou HITL
    for arch_family in ("CNN_PGD", "X_CTRENET"):
        for missing_ctrl in (
            "uncertainty_quantification_present",
            "ood_detection_enabled",
            "physics_consistency_constraint_enforced",
            "human_in_the_loop_review_required",
            "hallucination_risk_disclosed",
        ):
            unbounded_dl = copy.deepcopy(_fixture_thz_tomography_narrative_review_bounded())
            unbounded_dl["deep_learning_reconstruction"]["used"] = True
            unbounded_dl["deep_learning_reconstruction"]["architecture_family"] = arch_family
            unbounded_dl["deep_learning_reconstruction"][missing_ctrl] = False

            errors_dl = validate_emw_thz_tomography_record(unbounded_dl, contract)
            assert errors_dl, f"DL-CT ({arch_family}) sem {missing_ctrl} deve ser rejeitado"
            assert any("THZ-TOMO-I05" in err for err in errors_dl)
            assert list(schema_validator.iter_errors(unbounded_dl)), (
                f"Schema Draft 2020-12 deve rejeitar DL-CT ({arch_family}) sem {missing_ctrl}"
            )


# ---------------------------------------------------------------------------
# Testes adicionais de integridade, terminologia THz e fronteira de prontidão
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
        _fixture_thz_tomography_narrative_review_bounded(),
        _fixture_thz_radon_ct_experimental_qualified(),
    ):
        assert list(validator.iter_errors(fixture)) == []
        assert validate_emw_thz_tomography_record(fixture, contract) == []


@pytest.mark.parametrize("forbidden_mode", ["OPTICAL_LSPR", "OPTICAL_SPP"])
def test_rejects_optical_lspr_spp_on_metallic_thz_structures(forbidden_mode: str) -> None:
    """Rejeita terminologia óptica LSPR/SPP em estruturas metálicas THz (THZ-TOMO-I04)."""
    contract = _load_contract()
    record = copy.deepcopy(_fixture_thz_radon_ct_experimental_qualified())
    record["metasurface_physics"]["structure_class"] = "METALLIC_THZ"
    record["metasurface_physics"]["resonance_mechanism"] = forbidden_mode

    errors = validate_emw_thz_tomography_record(record, contract)
    assert any("THZ-TOMO-I04" in err for err in errors)
    assert list(Draft202012Validator(contract).iter_errors(record))


@pytest.mark.parametrize("non_meta_taxonomy", ["PLANAR_DIFFRACTIVE_LENS", "META_WAVEGUIDE"])
def test_rejects_planar_diffractive_lens_or_meta_waveguide_as_metasurface(
    non_meta_taxonomy: str,
) -> None:
    """Rejeita rotulagem de lente difrativa planar ou meta-guia como metassuperfície subwavelength."""
    contract = _load_contract()
    record = copy.deepcopy(_fixture_thz_tomography_narrative_review_bounded())
    record["metasurface_physics"]["optical_element_taxonomy"] = non_meta_taxonomy
    record["metasurface_physics"]["claimed_as_subwavelength_metasurface"] = True

    errors = validate_emw_thz_tomography_record(record, contract)
    assert any("THZ-TOMO-I03" in err for err in errors)
    assert list(Draft202012Validator(contract).iter_errors(record))


@pytest.mark.parametrize(
    "scope",
    [
        "SIMPLE_PHANTOM",
        "POC_2X2_ARRAY",
        "OPTICAL_ANALOGUE_780NM",
        "NARROWBAND_BENCH_ELEMENT",
    ],
)
def test_rejects_poc_phantom_and_780nm_analogue_clinical_or_authority_promotion(
    scope: str,
) -> None:
    """Rejeita prontidão clínica/industrial ou autoridade para PoC 2x2, fantoma ou análogo 780 nm."""
    contract = _load_contract()
    record = copy.deepcopy(_fixture_thz_radon_ct_experimental_qualified())
    record["tomography_modality"]["demonstration_scope"] = scope
    record["tomography_modality"]["clinical_or_industrial_ct_ready"] = True
    record["authority_eligible"] = True

    errors = validate_emw_thz_tomography_record(record, contract)
    assert any("THZ-TOMO-I06" in err for err in errors)
    assert list(Draft202012Validator(contract).iter_errors(record))


def test_rejects_solver_spoofing_in_experiment_and_extra_fields() -> None:
    """Rejeita tokens de solver em bancada experimental e campos extras (additionalProperties=false)."""
    contract = _load_contract()

    spoofed = copy.deepcopy(_fixture_thz_radon_ct_experimental_qualified())
    spoofed["measurement_or_solver_engine"] = "COMSOL-FEM-THz-Tomography-Export"
    errors_spoof = validate_emw_thz_tomography_record(spoofed, contract)
    assert any("THZ-TOMO-I02" in err for err in errors_spoof)

    extra = copy.deepcopy(_fixture_thz_tomography_narrative_review_bounded())
    extra["unverified_bypass"] = True
    errors_extra = validate_emw_thz_tomography_record(extra, contract)
    assert any("additionalProperties=false" in err for err in errors_extra)


def test_emw_thz_ssot_uniqueness_and_no_monolithic_split_brain() -> None:
    """Garante unicidade SSOT de ARKHE-EMW-THZ-*.json sem retorno do monolítico (#1016).

    Executa fail-closed via `pytest.fail` (sem `assert`) para manter proteção ativa sob `python -O`.
    """
    monolithic_path = REPO_ROOT / FORBIDDEN_MONOLITHIC_THZ_CONTRACT
    if monolithic_path.exists():
        pytest.fail(
            "FAIL_CLOSED: split-brain detectado — contrato monolítico órfão "
            f"{FORBIDDEN_MONOLITHIC_THZ_CONTRACT.as_posix()} não deve existir em docs/contracts/."
        )

    contracts_dir = REPO_ROOT / "docs/contracts"
    found_files = frozenset(p.name for p in contracts_dir.glob("ARKHE-EMW-THZ-*.json"))
    if found_files != EXPECTED_EMW_THZ_CONTRACT_FILES:
        pytest.fail(
            "FAIL_CLOSED: conjunto de schemas ARKHE-EMW-THZ-*.json divergiu do SSOT modular. "
            f"Esperado={sorted(EXPECTED_EMW_THZ_CONTRACT_FILES)}, "
            f"encontrado={sorted(found_files)}."
        )


def test_validator_function_contains_zero_assert_statements() -> None:
    """Garante 0 usos de `assert` na função validadora (fail-closed sob `python -O`)."""
    source = inspect.getsource(validate_emw_thz_tomography_record)
    tree = ast.parse(source)
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []
