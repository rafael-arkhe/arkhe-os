"""Validador determinístico e suíte consumidora fail-closed para ARKHE-EMW-MULTISCALE-ABSORBER-v0.1.

Valida o contrato normativo em `docs/contracts/ARKHE-EMW-MULTISCALE-ABSORBER-v0.1.json`
e aplica verificação física e epistêmica em três escalas acopladas de absorvedores EMW
e compósitos funcionais:
1. Escala atômica / estrutura eletrônica (defeitos, vacâncias, dopagem, fase, sigma);
2. Escala microestrutural (vias de dissipação, epsilon_r(omega), mu_r(omega), impedância);
3. Escala macroscópica / metaestruturas (geometria, modulação ativa, S11/S21, A(omega), RL, RAB).

Invariantes obrigatórios:
- EMW-I01: passividade |S11(omega)|^2 + |S21(omega)|^2 <= 1 + epsilon_num;
- EMW-I02: absorção limitada A(omega) = 1 - |S11|^2 - |S21|^2 em [0, 1];
- EMW-I03: limite integral banda-espessura de Rozanov para absorvedores não-magnéticos (mu_r = 1);
- EMW-I04: acoplamento de incerteza (uncertainty_budget) e proveniência (evidence_origin)
  entre escalas, bloqueando promoção de simulação/modelo teórico a validação experimental;
- EMW-I05: separação entre amostra de bancada dispersa em parafina (PARAFFIN_LAB_COMPOSITE,
  ex.: FCN@CAs em VNA, doi:10.1016/j.jallcom.2026.193449) e revestimento estrutural qualificado
  em ambiente operacional (ciclo térmico, umidade, oxidação e tolerâncias industriais;
  qualificação industrial H05/HW-I01..I20 remetida a MT50apLf6HA).
"""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-EMW-MULTISCALE-ABSORBER-v0.1.json")
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/ARKHE-EMW-MULTISCALE-ABSORBER-v0.1.json"
CONTRACT_ID = "ARKHE-EMW-MULTISCALE-ABSORBER-v0.1"
SCHEMA_VERSION = "arkhe.emw.multiscale.absorber.v0.1"
SPEED_OF_LIGHT_MM_GHZ = 299.792458  # c em mm * GHz (exatamente 299792458 m/s)
ROZANOV_PREFACTOR = 2.0 * (math.pi**2)

NON_EXPERIMENTAL_ORIGINS = frozenset({"THEORETICAL", "SIMULATION"})
EXPERIMENTAL_ORIGINS = frozenset({"VNA_EXPERIMENTAL", "THZ_TDS_EXPERIMENTAL"})
ALL_EVIDENCE_ORIGINS = NON_EXPERIMENTAL_ORIGINS | EXPERIMENTAL_ORIGINS
ALLOWED_GEOMETRY_TYPES = frozenset(
    {
        "HOMOGENEOUS_SLAB",
        "MULTILAYER_GRADIENT",
        "PERIODIC_METAMATERIAL",
        "HYBRID_METASTRUCTURE",
    }
)
ALLOWED_ACTIVE_MECHANISMS = frozenset({"NONE", "THERMAL", "ELECTRICAL", "PCM", "OPTICAL"})
ALLOWED_ROZANOV_BASES = frozenset({"NONE", "MAGNETIC_PERMEABILITY", "ACTIVE_MODULATION"})
ALLOWED_VALIDATION_LEVELS = frozenset(
    {
        "THEORETICAL_MODEL",
        "NUMERICAL_SIMULATION",
        "EXPERIMENTAL_VNA",
        "EXPERIMENTAL_THZ_TDS",
        "OPERATIONAL_QUALIFIED_COMPONENT",
    }
)
ALLOWED_TEST_MATRIX_TYPES = frozenset(
    {
        "UNSPECIFIED_SIMULATION",
        "PARAFFIN_LAB_COMPOSITE",
        "EPOXY_LAB_COUPON",
        "STRUCTURAL_COATING_QUALIFIED",
    }
)
NON_STRUCTURAL_TEST_MATRICES = frozenset(
    {
        "UNSPECIFIED_SIMULATION",
        "PARAFFIN_LAB_COMPOSITE",
        "EPOXY_LAB_COUPON",
    }
)
ENVIRONMENTAL_QUALIFICATION_KEYS = frozenset(
    {
        "thermal_cycling_qualified",
        "humidity_qualified",
        "oxidation_resistance_qualified",
        "industrial_tolerance_qualified",
    }
)
REQUIRED_SCALES = (
    "atomic_electronic",
    "microstructural",
    "macroscopic_metastructure",
)
REQUIRED_TRANSITIONS = (
    ("atomic_electronic", "microstructural"),
    ("microstructural", "macroscopic_metastructure"),
)
REQUIRED_INVARIANT_IDS = ("EMW-I01", "EMW-I02", "EMW-I03", "EMW-I04", "EMW-I05")


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente que todo objeto estrutural declara additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def validate_contract_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Valida a integridade estrutural e normativa do contrato JSON Schema em modo fail-closed."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato ausente em {CONTRACT_REL_PATH.as_posix()}")

    schema = json.loads(contract_path.read_text(encoding="utf-8"))
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        errors.append("bloco x-arkhe-contract ausente ou inválido")
    else:
        if meta.get("contract_id") != CONTRACT_ID:
            errors.append(f"x-arkhe-contract.contract_id divergente: {meta.get('contract_id')!r}")
        if tuple(meta.get("scales", [])) != REQUIRED_SCALES:
            errors.append(f"x-arkhe-contract.scales divergente: {meta.get('scales')!r}")
        inv_ids = {item.get("id") for item in meta.get("invariants", []) if isinstance(item, dict)}
        for inv_id in REQUIRED_INVARIANT_IDS:
            if inv_id not in inv_ids:
                errors.append(f"invariante obrigatório ausente no contrato: {inv_id}")

    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        Draft202012Validator = None  # type: ignore[assignment]

    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(schema)

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: contrato inválido:\n - {joined}")

    return schema


def compute_rozanov_integral_mm(frequency_response: list[dict[str, Any]]) -> float:
    """Calcula a integral de Rozanov int_{lambda_min}^{lambda_max} (-ln|S11(lambda)|) d_lambda em mm."""
    lambda_points: list[tuple[float, float]] = []
    for sample in frequency_response:
        freq_ghz = float(sample["frequency_ghz"])
        s11_mag = max(float(sample["s11_mag"]), 1e-12)
        wavelength_mm = SPEED_OF_LIGHT_MM_GHZ / freq_ghz
        integrand = -math.log(s11_mag)
        lambda_points.append((wavelength_mm, integrand))

    lambda_points.sort(key=lambda item: item[0])
    integral = 0.0
    for idx in range(len(lambda_points) - 1):
        lam_a, val_a = lambda_points[idx]
        lam_b, val_b = lambda_points[idx + 1]
        integral += 0.5 * (val_a + val_b) * (lam_b - lam_a)
    return integral


def _validate_exact_keys(
    obj: Any,
    required_keys: frozenset[str],
    context: str,
    errors: list[str],
) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"{context}: esperado objeto JSON")
        return False
    actual_keys = set(obj.keys())
    missing = sorted(required_keys - actual_keys)
    extra = sorted(actual_keys - required_keys)
    if missing:
        errors.append(f"{context}: campos obrigatórios ausentes: {missing}")
    if extra:
        errors.append(f"{context}: campos desconhecidos não permitidos: {extra}")
    return not missing and not extra


def validate_emw_multiscale_absorber(
    payload: dict[str, Any],
    *,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Valida um descritor de absorvedor EMW em 3 escalas sob regime fail-closed."""
    validate_contract_schema(repo_root)
    errors: list[str] = []

    top_keys = frozenset(
        {
            "schema_version",
            "contract_id",
            "design_id",
            "atomic_electronic_scale",
            "microstructural_scale",
            "macroscopic_metastructure_scale",
            "scale_transitions",
            "epistemic_governance",
        }
    )
    if not _validate_exact_keys(payload, top_keys, "raiz", errors):
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: estrutura raiz inválida:\n - {joined}")

    if payload["schema_version"] != SCHEMA_VERSION:
        errors.append(f"schema_version inválido: {payload['schema_version']!r}")
    if payload["contract_id"] != CONTRACT_ID:
        errors.append(f"contract_id inválido: {payload['contract_id']!r}")
    if not isinstance(payload["design_id"], str) or len(payload["design_id"].strip()) < 3:
        errors.append("design_id deve ser string com pelo menos 3 caracteres")

    # Governança epistêmica e tolerância numérica
    gov = payload["epistemic_governance"]
    gov_keys = frozenset(
        {
            "claimed_validation_level",
            "experimental_promotion_authorized",
            "test_matrix_type",
            "environmental_qualification",
            "operational_qualification_authorized",
            "numerical_tolerance_epsilon",
        }
    )
    epsilon_num = 1e-6
    env_qual_valid = False
    if _validate_exact_keys(gov, gov_keys, "epistemic_governance", errors):
        if gov["claimed_validation_level"] not in ALLOWED_VALIDATION_LEVELS:
            errors.append(
                f"epistemic_governance.claimed_validation_level inválido: "
                f"{gov['claimed_validation_level']!r}"
            )
        if not isinstance(gov["experimental_promotion_authorized"], bool):
            errors.append("epistemic_governance.experimental_promotion_authorized deve ser bool")
        if gov["test_matrix_type"] not in ALLOWED_TEST_MATRIX_TYPES:
            errors.append(
                f"epistemic_governance.test_matrix_type inválido: {gov['test_matrix_type']!r}"
            )
        if not isinstance(gov["operational_qualification_authorized"], bool):
            errors.append("epistemic_governance.operational_qualification_authorized deve ser bool")
        env_qual = gov["environmental_qualification"]
        if _validate_exact_keys(
            env_qual,
            ENVIRONMENTAL_QUALIFICATION_KEYS,
            "epistemic_governance.environmental_qualification",
            errors,
        ):
            if not all(isinstance(env_qual[k], bool) for k in ENVIRONMENTAL_QUALIFICATION_KEYS):
                errors.append(
                    "epistemic_governance.environmental_qualification deve conter apenas booleanos"
                )
            else:
                env_qual_valid = True
        eps = gov["numerical_tolerance_epsilon"]
        if not _is_finite_number(eps) or eps < 0.0 or eps > 1e-3:
            errors.append(
                "epistemic_governance.numerical_tolerance_epsilon deve estar em [0, 1e-3]"
            )
        else:
            epsilon_num = float(eps)

    # Escala 1: atômica / estrutura eletrônica
    atomic = payload["atomic_electronic_scale"]
    atomic_keys = frozenset(
        {
            "material_system",
            "defect_engineering",
            "electronic_properties",
            "evidence_origin",
            "provenance_ref",
        }
    )
    if _validate_exact_keys(atomic, atomic_keys, "atomic_electronic_scale", errors):
        if not isinstance(atomic["material_system"], str) or len(atomic["material_system"]) < 2:
            errors.append("atomic_electronic_scale.material_system inválido")
        if atomic["evidence_origin"] not in ALL_EVIDENCE_ORIGINS:
            errors.append(
                f"atomic_electronic_scale.evidence_origin inválido: {atomic['evidence_origin']!r}"
            )
        if not isinstance(atomic["provenance_ref"], str) or len(atomic["provenance_ref"]) < 3:
            errors.append("atomic_electronic_scale.provenance_ref inválido")

        defects = atomic["defect_engineering"]
        defect_keys = frozenset(
            {
                "vacancy_concentration_cm3",
                "dopant_species",
                "doping_atomic_percent",
                "phase_state",
            }
        )
        if _validate_exact_keys(
            defects, defect_keys, "atomic_electronic_scale.defect_engineering", errors
        ):
            if (
                not _is_finite_number(defects["vacancy_concentration_cm3"])
                or defects["vacancy_concentration_cm3"] < 0
            ):
                errors.append("vacancy_concentration_cm3 deve ser número finito >= 0")
            if not isinstance(defects["dopant_species"], list) or not all(
                isinstance(s, str) and len(s) >= 1 for s in defects["dopant_species"]
            ):
                errors.append("dopant_species deve ser lista de strings não vazias")
            if (
                not _is_finite_number(defects["doping_atomic_percent"])
                or not 0 <= defects["doping_atomic_percent"] <= 100
            ):
                errors.append("doping_atomic_percent deve estar em [0, 100]")
            if not isinstance(defects["phase_state"], str) or len(defects["phase_state"]) < 2:
                errors.append("phase_state inválido")

        elec = atomic["electronic_properties"]
        elec_keys = frozenset({"effective_conductivity_s_m", "band_gap_ev", "carrier_density_cm3"})
        if _validate_exact_keys(
            elec, elec_keys, "atomic_electronic_scale.electronic_properties", errors
        ):
            for field in ("effective_conductivity_s_m", "band_gap_ev", "carrier_density_cm3"):
                if not _is_finite_number(elec[field]) or elec[field] < 0:
                    errors.append(
                        f"atomic_electronic_scale.electronic_properties.{field} deve ser >= 0"
                    )

    # Escala 2: microestrutural
    micro = payload["microstructural_scale"]
    micro_keys = frozenset(
        {
            "dissipation_mechanisms",
            "constitutive_parameters",
            "impedance_matching",
            "evidence_origin",
            "provenance_ref",
        }
    )
    is_nonmagnetic = True
    static_mu_s = 1.0
    magnetic_loss_enabled = False
    if _validate_exact_keys(micro, micro_keys, "microstructural_scale", errors):
        if micro["evidence_origin"] not in ALL_EVIDENCE_ORIGINS:
            errors.append(
                f"microstructural_scale.evidence_origin inválido: {micro['evidence_origin']!r}"
            )
        if not isinstance(micro["provenance_ref"], str) or len(micro["provenance_ref"]) < 3:
            errors.append("microstructural_scale.provenance_ref inválido")

        diss = micro["dissipation_mechanisms"]
        diss_keys = frozenset(
            {
                "conductive_loss",
                "dipolar_polarization",
                "interfacial_polarization",
                "magnetic_loss",
            }
        )
        if _validate_exact_keys(
            diss, diss_keys, "microstructural_scale.dissipation_mechanisms", errors
        ):
            if not all(isinstance(diss[k], bool) for k in diss_keys):
                errors.append("dissipation_mechanisms deve conter apenas booleanos")
            elif not any(diss[k] for k in diss_keys):
                errors.append(
                    "microstructural_scale: ao menos uma via de dissipação deve estar ativa"
                )
            magnetic_loss_enabled = bool(diss["magnetic_loss"])

        constit = micro["constitutive_parameters"]
        constit_keys = frozenset(
            {
                "complex_permittivity_samples",
                "complex_permeability_samples",
                "is_nonmagnetic",
                "static_permeability_mu_s",
            }
        )
        if _validate_exact_keys(
            constit, constit_keys, "microstructural_scale.constitutive_parameters", errors
        ):
            if not isinstance(constit["is_nonmagnetic"], bool):
                errors.append("constitutive_parameters.is_nonmagnetic deve ser booleano")
            else:
                is_nonmagnetic = constit["is_nonmagnetic"]

            mu_s = constit["static_permeability_mu_s"]
            if not _is_finite_number(mu_s) or mu_s < 1.0:
                errors.append("constitutive_parameters.static_permeability_mu_s deve ser >= 1.0")
            else:
                static_mu_s = float(mu_s)

            eps_samples = constit["complex_permittivity_samples"]
            if not isinstance(eps_samples, list) or len(eps_samples) < 2:
                errors.append("complex_permittivity_samples deve conter ao menos 2 amostras")
            else:
                eps_sample_keys = frozenset({"frequency_ghz", "eps_real", "eps_imag"})
                for idx, sample in enumerate(eps_samples):
                    if _validate_exact_keys(
                        sample, eps_sample_keys, f"complex_permittivity_samples[{idx}]", errors
                    ):
                        if (
                            not _is_finite_number(sample["frequency_ghz"])
                            or sample["frequency_ghz"] <= 0
                        ):
                            errors.append(f"complex_permittivity_samples[{idx}].frequency_ghz <= 0")
                        if not _is_finite_number(sample["eps_real"]):
                            errors.append(f"complex_permittivity_samples[{idx}].eps_real inválido")
                        if not _is_finite_number(sample["eps_imag"]) or sample["eps_imag"] < 0:
                            errors.append(
                                f"complex_permittivity_samples[{idx}].eps_imag negativo em meio passivo"
                            )

            mu_samples = constit["complex_permeability_samples"]
            if not isinstance(mu_samples, list) or len(mu_samples) < 2:
                errors.append("complex_permeability_samples deve conter ao menos 2 amostras")
            else:
                mu_sample_keys = frozenset({"frequency_ghz", "mu_real", "mu_imag"})
                for idx, sample in enumerate(mu_samples):
                    if _validate_exact_keys(
                        sample, mu_sample_keys, f"complex_permeability_samples[{idx}]", errors
                    ):
                        if (
                            not _is_finite_number(sample["frequency_ghz"])
                            or sample["frequency_ghz"] <= 0
                        ):
                            errors.append(f"complex_permeability_samples[{idx}].frequency_ghz <= 0")
                        if not _is_finite_number(sample["mu_real"]):
                            errors.append(f"complex_permeability_samples[{idx}].mu_real inválido")
                        if not _is_finite_number(sample["mu_imag"]) or sample["mu_imag"] < 0:
                            errors.append(
                                f"complex_permeability_samples[{idx}].mu_imag negativo em meio passivo"
                            )
                        if is_nonmagnetic and (
                            abs(float(sample["mu_real"]) - 1.0) > epsilon_num
                            or abs(float(sample["mu_imag"])) > epsilon_num
                        ):
                            errors.append(
                                f"complex_permeability_samples[{idx}]: meio declarado não-magnético "
                                "exige mu_r = 1 + j0"
                            )

            if is_nonmagnetic:
                if abs(static_mu_s - 1.0) > epsilon_num:
                    errors.append("meio não-magnético exige static_permeability_mu_s == 1.0")
                if magnetic_loss_enabled:
                    errors.append(
                        "inconsistência física: is_nonmagnetic=true não pode declarar magnetic_loss=true"
                    )

        imp = micro["impedance_matching"]
        imp_keys = frozenset(
            {
                "normalized_input_impedance_abs_min",
                "normalized_input_impedance_abs_max",
                "matching_criterion_met",
            }
        )
        if _validate_exact_keys(imp, imp_keys, "microstructural_scale.impedance_matching", errors):
            z_min = imp["normalized_input_impedance_abs_min"]
            z_max = imp["normalized_input_impedance_abs_max"]
            if not _is_finite_number(z_min) or z_min < 0:
                errors.append("normalized_input_impedance_abs_min deve ser >= 0")
            if not _is_finite_number(z_max) or z_max < 0:
                errors.append("normalized_input_impedance_abs_max deve ser >= 0")
            if _is_finite_number(z_min) and _is_finite_number(z_max) and z_min > z_max:
                errors.append(
                    "normalized_input_impedance_abs_min > normalized_input_impedance_abs_max"
                )
            if not isinstance(imp["matching_criterion_met"], bool):
                errors.append("matching_criterion_met deve ser booleano")

    # Escala 3: macroscópica / metaestruturas
    macro = payload["macroscopic_metastructure_scale"]
    macro_keys = frozenset(
        {
            "geometry_type",
            "total_thickness_mm",
            "metal_backed",
            "active_modulation",
            "rozanov_justification",
            "frequency_response",
            "broadband_metrics",
            "evidence_origin",
            "provenance_ref",
        }
    )
    rozanov_integral_mm = 0.0
    rozanov_bound_mm = 0.0
    max_power_sum = 0.0
    min_absorption = 1.0
    max_absorption = 0.0

    if _validate_exact_keys(macro, macro_keys, "macroscopic_metastructure_scale", errors):
        if macro["geometry_type"] not in ALLOWED_GEOMETRY_TYPES:
            errors.append(f"geometry_type inválido: {macro['geometry_type']!r}")
        thickness_mm = macro["total_thickness_mm"]
        if not _is_finite_number(thickness_mm) or thickness_mm <= 0:
            errors.append("total_thickness_mm deve ser estritamente positivo")
            thickness_mm = 0.0
        if not isinstance(macro["metal_backed"], bool):
            errors.append("metal_backed deve ser booleano")
        if macro["evidence_origin"] not in ALL_EVIDENCE_ORIGINS:
            errors.append(
                f"macroscopic_metastructure_scale.evidence_origin inválido: "
                f"{macro['evidence_origin']!r}"
            )
        if not isinstance(macro["provenance_ref"], str) or len(macro["provenance_ref"]) < 3:
            errors.append("macroscopic_metastructure_scale.provenance_ref inválido")

        active_mod = macro["active_modulation"]
        active_keys = frozenset({"enabled", "mechanism", "external_power_budget_mw"})
        active_enabled = False
        active_mechanism = "NONE"
        if _validate_exact_keys(
            active_mod, active_keys, "macroscopic_metastructure_scale.active_modulation", errors
        ):
            if not isinstance(active_mod["enabled"], bool):
                errors.append("active_modulation.enabled deve ser booleano")
            else:
                active_enabled = active_mod["enabled"]
            active_mechanism = str(active_mod["mechanism"])
            if active_mechanism not in ALLOWED_ACTIVE_MECHANISMS:
                errors.append(f"active_modulation.mechanism inválido: {active_mechanism!r}")
            power_mw = active_mod["external_power_budget_mw"]
            if not _is_finite_number(power_mw) or power_mw < 0:
                errors.append("active_modulation.external_power_budget_mw deve ser >= 0")
            if active_enabled and active_mechanism == "NONE":
                errors.append("active_modulation.enabled=true exige mechanism != 'NONE'")
            if not active_enabled and active_mechanism != "NONE":
                errors.append("active_modulation.enabled=false exige mechanism == 'NONE'")

        roz_just = macro["rozanov_justification"]
        roz_keys = frozenset({"exemption_claimed", "exemption_basis", "rationale"})
        exemption_claimed = False
        exemption_basis = "NONE"
        rationale = ""
        if _validate_exact_keys(
            roz_just, roz_keys, "macroscopic_metastructure_scale.rozanov_justification", errors
        ):
            if not isinstance(roz_just["exemption_claimed"], bool):
                errors.append("rozanov_justification.exemption_claimed deve ser booleano")
            else:
                exemption_claimed = roz_just["exemption_claimed"]
            exemption_basis = str(roz_just["exemption_basis"])
            if exemption_basis not in ALLOWED_ROZANOV_BASES:
                errors.append(
                    f"rozanov_justification.exemption_basis inválido: {exemption_basis!r}"
                )
            rationale = str(roz_just["rationale"]) if isinstance(roz_just["rationale"], str) else ""

            if exemption_claimed:
                if exemption_basis == "NONE" or len(rationale.strip()) < 5:
                    errors.append(
                        "rozanov_justification.exemption_claimed=true exige exemption_basis "
                        "explícita e rationale técnico"
                    )
                if exemption_basis == "MAGNETIC_PERMEABILITY" and (
                    is_nonmagnetic or not magnetic_loss_enabled or static_mu_s <= 1.0
                ):
                    errors.append(
                        "ROZANOV_BOUND_VIOLATION: isenção MAGNETIC_PERMEABILITY inconsistente com "
                        "absorvedor não-magnético ou static_permeability_mu_s <= 1.0"
                    )
                if exemption_basis == "ACTIVE_MODULATION" and not active_enabled:
                    errors.append(
                        "ROZANOV_BOUND_VIOLATION: isenção ACTIVE_MODULATION exige "
                        "active_modulation.enabled=true"
                    )
            elif exemption_basis != "NONE":
                errors.append("rozanov_justification.exemption_claimed=false exige basis == 'NONE'")

        # EMW-I01 (Passividade) e EMW-I02 (Absorção limitada)
        freq_resp = macro["frequency_response"]
        if not isinstance(freq_resp, list) or len(freq_resp) < 2:
            errors.append("frequency_response deve conter ao menos 2 pontos espectrais")
        else:
            sample_keys = frozenset(
                {"frequency_ghz", "s11_mag", "s21_mag", "absorption", "reflection_loss_db"}
            )
            prev_freq: float | None = None
            valid_samples = True
            for idx, sample in enumerate(freq_resp):
                if not _validate_exact_keys(
                    sample, sample_keys, f"frequency_response[{idx}]", errors
                ):
                    valid_samples = False
                    continue

                f_ghz = sample["frequency_ghz"]
                s11 = sample["s11_mag"]
                s21 = sample["s21_mag"]
                declared_abs = sample["absorption"]
                rl_db = sample["reflection_loss_db"]

                if not all(_is_finite_number(v) for v in (f_ghz, s11, s21, declared_abs, rl_db)):
                    errors.append(f"frequency_response[{idx}]: valores numéricos não finitos")
                    valid_samples = False
                    continue

                f_ghz_f = float(f_ghz)
                s11_f = float(s11)
                s21_f = float(s21)
                declared_abs_f = float(declared_abs)
                rl_db_f = float(rl_db)

                if f_ghz_f <= 0:
                    errors.append(f"frequency_response[{idx}].frequency_ghz deve ser > 0")
                    valid_samples = False
                if prev_freq is not None and f_ghz_f <= prev_freq:
                    errors.append(
                        f"frequency_response[{idx}].frequency_ghz deve ser estritamente crescente"
                    )
                    valid_samples = False
                prev_freq = f_ghz_f

                if s11_f < 0.0 or s21_f < 0.0:
                    errors.append(
                        f"PASSIVITY_VIOLATION: frequency_response[{idx}] contém |S11| ou |S21| negativo"
                    )
                    valid_samples = False

                power_sum = (s11_f**2) + (s21_f**2)
                max_power_sum = max(max_power_sum, power_sum)
                if power_sum > 1.0 + epsilon_num:
                    errors.append(
                        f"PASSIVITY_VIOLATION: frequency_response[{idx}] em {f_ghz_f} GHz tem "
                        f"|S11|^2 + |S21|^2 = {power_sum:.6f} > 1 + {epsilon_num}"
                    )

                computed_abs = 1.0 - power_sum
                if computed_abs < -epsilon_num or computed_abs > 1.0 + epsilon_num:
                    errors.append(
                        f"UNBOUNDED_ABSORPTION: frequency_response[{idx}] tem A(omega) = "
                        f"{computed_abs:.6f} fora de [0, 1]"
                    )
                if declared_abs_f < 0.0 or declared_abs_f > 1.0:
                    errors.append(
                        f"UNBOUNDED_ABSORPTION: frequency_response[{idx}].absorption declarado = "
                        f"{declared_abs_f:.6f} fora de [0, 1]"
                    )
                if abs(declared_abs_f - computed_abs) > epsilon_num:
                    errors.append(
                        f"UNBOUNDED_ABSORPTION: frequency_response[{idx}] divergência entre "
                        f"absorption declarado ({declared_abs_f:.6f}) e 1-|S11|^2-|S21|^2 ({computed_abs:.6f})"
                    )
                if rl_db_f > epsilon_num:
                    errors.append(
                        f"PASSIVITY_VIOLATION: frequency_response[{idx}].reflection_loss_db = "
                        f"{rl_db_f:.6f} > 0 dB"
                    )

                min_absorption = min(min_absorption, declared_abs_f)
                max_absorption = max(max_absorption, declared_abs_f)

            # EMW-I03: Verificação determinística do limite físico de Rozanov
            if valid_samples and thickness_mm > 0:
                rozanov_integral_mm = compute_rozanov_integral_mm(freq_resp)
                nonmagnetic_bound_mm = ROZANOV_PREFACTOR * float(thickness_mm)

                if active_enabled and exemption_claimed and exemption_basis == "ACTIVE_MODULATION":
                    rozanov_bound_mm = math.inf
                elif (
                    not is_nonmagnetic
                    and magnetic_loss_enabled
                    and static_mu_s > 1.0
                    and exemption_claimed
                    and exemption_basis == "MAGNETIC_PERMEABILITY"
                ):
                    rozanov_bound_mm = ROZANOV_PREFACTOR * static_mu_s * float(thickness_mm)
                    if rozanov_integral_mm > rozanov_bound_mm * (1.0 + epsilon_num):
                        errors.append(
                            f"ROZANOV_BOUND_VIOLATION: integral espectral {rozanov_integral_mm:.3f} mm "
                            f"excede limite magnético 2*pi^2*mu_s*d = {rozanov_bound_mm:.3f} mm"
                        )
                else:
                    rozanov_bound_mm = nonmagnetic_bound_mm
                    if rozanov_integral_mm > nonmagnetic_bound_mm * (1.0 + epsilon_num):
                        errors.append(
                            f"ROZANOV_BOUND_VIOLATION: absorvedor não-magnético/passivo de espessura "
                            f"{thickness_mm} mm viola limite de Rozanov "
                            f"(integral={rozanov_integral_mm:.3f} mm > 2*pi^2*d={nonmagnetic_bound_mm:.3f} mm) "
                            "sem justificativa magnética ou ativa explícita"
                        )

        bm = macro["broadband_metrics"]
        bm_keys = frozenset(
            {
                "min_reflection_loss_db",
                "effective_absorption_bandwidth_ghz",
                "relative_absorption_bandwidth",
                "mean_absorption",
            }
        )
        if _validate_exact_keys(
            bm, bm_keys, "macroscopic_metastructure_scale.broadband_metrics", errors
        ):
            if (
                not _is_finite_number(bm["min_reflection_loss_db"])
                or bm["min_reflection_loss_db"] > 0
            ):
                errors.append("broadband_metrics.min_reflection_loss_db deve ser <= 0")
            if (
                not _is_finite_number(bm["effective_absorption_bandwidth_ghz"])
                or bm["effective_absorption_bandwidth_ghz"] < 0
            ):
                errors.append("broadband_metrics.effective_absorption_bandwidth_ghz deve ser >= 0")
            if (
                not _is_finite_number(bm["relative_absorption_bandwidth"])
                or not 0 <= bm["relative_absorption_bandwidth"] <= 2
            ):
                errors.append(
                    "broadband_metrics.relative_absorption_bandwidth deve estar em [0, 2]"
                )
            if not _is_finite_number(bm["mean_absorption"]) or not 0 <= bm["mean_absorption"] <= 1:
                errors.append("broadband_metrics.mean_absorption deve estar em [0, 1]")

    # EMW-I04: Transições de escala com uncertainty_budget e evidence_origin obrigatórios
    transitions = payload["scale_transitions"]
    if not isinstance(transitions, list):
        errors.append("scale_transitions deve ser lista")
    else:
        seen_pairs: list[tuple[str, str]] = []
        trans_keys = frozenset(
            {
                "from_scale",
                "to_scale",
                "coupling_model",
                "uncertainty_budget",
                "evidence_origin",
            }
        )
        ub_keys = frozenset(
            {
                "relative_uncertainty_percent",
                "confidence_level",
                "dominant_error_sources",
                "propagated_to_next_scale",
            }
        )
        for idx, trans in enumerate(transitions):
            if not _validate_exact_keys(trans, trans_keys, f"scale_transitions[{idx}]", errors):
                continue
            pair = (str(trans["from_scale"]), str(trans["to_scale"]))
            seen_pairs.append(pair)
            if (
                not isinstance(trans["coupling_model"], str)
                or len(trans["coupling_model"].strip()) < 3
            ):
                errors.append(f"scale_transitions[{idx}].coupling_model inválido")
            if trans["evidence_origin"] not in ALL_EVIDENCE_ORIGINS:
                errors.append(
                    f"scale_transitions[{idx}].evidence_origin inválido: {trans['evidence_origin']!r}"
                )
            ub = trans["uncertainty_budget"]
            if _validate_exact_keys(
                ub, ub_keys, f"scale_transitions[{idx}].uncertainty_budget", errors
            ):
                rel_u = ub["relative_uncertainty_percent"]
                if not _is_finite_number(rel_u) or rel_u <= 0 or rel_u > 100:
                    errors.append(
                        f"CROSS_SCALE_UNCERTAINTY_VIOLATION: scale_transitions[{idx}] "
                        "relative_uncertainty_percent deve estar em (0, 100]"
                    )
                conf = ub["confidence_level"]
                if not _is_finite_number(conf) or not (0.0 < conf < 1.0):
                    errors.append(
                        f"CROSS_SCALE_UNCERTAINTY_VIOLATION: scale_transitions[{idx}] "
                        "confidence_level deve estar em (0, 1)"
                    )
                sources = ub["dominant_error_sources"]
                if (
                    not isinstance(sources, list)
                    or len(sources) == 0
                    or not all(isinstance(s, str) and len(s.strip()) >= 2 for s in sources)
                ):
                    errors.append(
                        f"CROSS_SCALE_UNCERTAINTY_VIOLATION: scale_transitions[{idx}] "
                        "dominant_error_sources não pode ser vazio"
                    )
                if ub["propagated_to_next_scale"] is not True:
                    errors.append(
                        f"CROSS_SCALE_UNCERTAINTY_VIOLATION: scale_transitions[{idx}] "
                        "propagated_to_next_scale deve ser true"
                    )

        for req_pair in REQUIRED_TRANSITIONS:
            if req_pair not in seen_pairs:
                errors.append(
                    f"CROSS_SCALE_UNCERTAINTY_VIOLATION: transição obrigatória ausente "
                    f"{req_pair[0]} -> {req_pair[1]}"
                )
        if len(seen_pairs) != len(REQUIRED_TRANSITIONS):
            errors.append(
                f"CROSS_SCALE_UNCERTAINTY_VIOLATION: esperadas exatamente {len(REQUIRED_TRANSITIONS)} "
                f"transições de escala, obtidas {len(seen_pairs)}"
            )

    # EMW-I04 (anti-promoção epistêmica): bloqueia simulação/teoria promovida a experimento
    # EMW-I05 (parafina de bancada != revestimento estrutural qualificado em ambiente operacional)
    if isinstance(gov, dict) and isinstance(macro, dict):
        claimed = gov.get("claimed_validation_level")
        promo_auth = gov.get("experimental_promotion_authorized")
        test_matrix_type = gov.get("test_matrix_type")
        op_auth = gov.get("operational_qualification_authorized")
        env_qual = gov.get("environmental_qualification")
        macro_origin = macro.get("evidence_origin")

        if claimed == "EXPERIMENTAL_VNA" and macro_origin != "VNA_EXPERIMENTAL":
            errors.append(
                f"EPISTEMIC_PROMOTION_BLOCKED: claimed_validation_level='EXPERIMENTAL_VNA' "
                f"rejeitado para evidência macroscópica de origem {macro_origin!r}"
            )
        if claimed == "EXPERIMENTAL_THZ_TDS" and macro_origin != "THZ_TDS_EXPERIMENTAL":
            errors.append(
                f"EPISTEMIC_PROMOTION_BLOCKED: claimed_validation_level='EXPERIMENTAL_THZ_TDS' "
                f"rejeitado para evidência macroscópica de origem {macro_origin!r}"
            )
        if promo_auth is True and (
            claimed
            not in {
                "EXPERIMENTAL_VNA",
                "EXPERIMENTAL_THZ_TDS",
                "OPERATIONAL_QUALIFIED_COMPONENT",
            }
            or macro_origin not in EXPERIMENTAL_ORIGINS
        ):
            errors.append(
                "EPISTEMIC_PROMOTION_BLOCKED: experimental_promotion_authorized=true exige "
                "evidência macroscópica experimental (VNA_EXPERIMENTAL ou THZ_TDS_EXPERIMENTAL)"
            )
        if claimed in {"THEORETICAL_MODEL", "NUMERICAL_SIMULATION"} and promo_auth is True:
            errors.append(
                "EPISTEMIC_PROMOTION_BLOCKED: modelo teórico/simulado não pode autorizar "
                "promoção experimental"
            )

        # EMW-I05: bloqueio fail-closed de promoção a qualificação operacional
        # (qualificação industrial H05/HW-I01..I20 remetida a MT50apLf6HA).
        claims_operational = op_auth is True or claimed == "OPERATIONAL_QUALIFIED_COMPONENT"
        if claims_operational:
            if macro_origin not in EXPERIMENTAL_ORIGINS or promo_auth is not True:
                errors.append(
                    "OPERATIONAL_QUALIFICATION_BLOCKED (EMW-I05): qualificação operacional "
                    "exige evidência macroscópica experimental (VNA_EXPERIMENTAL ou "
                    "THZ_TDS_EXPERIMENTAL) com experimental_promotion_authorized=true"
                )
            if test_matrix_type != "STRUCTURAL_COATING_QUALIFIED":
                errors.append(
                    f"OPERATIONAL_QUALIFICATION_BLOCKED (EMW-I05): matriz de ensaio "
                    f"{test_matrix_type!r} (amostra de bancada/parafina ou simulação) não pode "
                    "ser promovida a revestimento estrutural qualificado em ambiente operacional "
                    "(qualificação industrial H05/HW-I01..I20 remetida a MT50apLf6HA)"
                )
            if env_qual_valid and isinstance(env_qual, dict):
                missing_env = sorted(k for k in ENVIRONMENTAL_QUALIFICATION_KEYS if not env_qual[k])
                if missing_env:
                    errors.append(
                        f"OPERATIONAL_QUALIFICATION_BLOCKED (EMW-I05): qualificação ambiental/"
                        f"industrial incompleta; requisitos ausentes: {missing_env}"
                    )
            if claimed == "OPERATIONAL_QUALIFIED_COMPONENT" and op_auth is not True:
                errors.append(
                    "OPERATIONAL_QUALIFICATION_BLOCKED (EMW-I05): claimed_validation_level="
                    "'OPERATIONAL_QUALIFIED_COMPONENT' exige operational_qualification_authorized=true"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {CONTRACT_ID}:\n - {joined}")

    return {
        "contract_id": CONTRACT_ID,
        "rozanov_integral_mm": rozanov_integral_mm,
        "rozanov_bound_mm": rozanov_bound_mm,
        "max_power_sum": max_power_sum,
        "min_absorption": min_absorption,
        "max_absorption": max_absorption,
        "claimed_validation_level": gov["claimed_validation_level"],
        "test_matrix_type": gov["test_matrix_type"],
        "operational_qualification_authorized": gov["operational_qualification_authorized"],
    }


def _valid_nonmagnetic_simulated_absorber() -> dict[str, Any]:
    """Retorna absorvedor EMW não-magnético válido em 3 escalas (X-band, 2.5 mm, simulado)."""
    # Em 8-12 GHz: lambda em [24.98, 37.47] mm (delta_lambda ~ 12.49 mm).
    # Com |S11| = 0.25 (RL ~ -12.04 dB, A = 0.9375, metal-backed |S21| = 0):
    # Integral de Rozanov ~ 17.32 mm <= 2*pi^2 * 2.5 mm (~ 49.35 mm).
    s11 = 0.25
    s21 = 0.0
    absorption = 1.0 - (s11**2) - (s21**2)
    rl_db = 20.0 * math.log10(s11)
    freqs = [8.0, 9.0, 10.0, 11.0, 12.0]
    return {
        "schema_version": SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "design_id": "emw-mxene-rgo-xband-001",
        "atomic_electronic_scale": {
            "material_system": "N_doped_Ti3C2Tx_MXene_rGO",
            "defect_engineering": {
                "vacancy_concentration_cm3": 1.2e19,
                "dopant_species": ["N", "O"],
                "doping_atomic_percent": 4.5,
                "phase_state": "crystalline_heterophase",
            },
            "electronic_properties": {
                "effective_conductivity_s_m": 420.0,
                "band_gap_ev": 0.18,
                "carrier_density_cm3": 3.4e20,
            },
            "evidence_origin": "SIMULATION",
            "provenance_ref": "dft:vasp-pbe-ti3c2tx-v1",
        },
        "microstructural_scale": {
            "dissipation_mechanisms": {
                "conductive_loss": True,
                "dipolar_polarization": True,
                "interfacial_polarization": True,
                "magnetic_loss": False,
            },
            "constitutive_parameters": {
                "complex_permittivity_samples": [
                    {"frequency_ghz": 8.0, "eps_real": 11.2, "eps_imag": 4.1},
                    {"frequency_ghz": 10.0, "eps_real": 10.4, "eps_imag": 3.8},
                    {"frequency_ghz": 12.0, "eps_real": 9.8, "eps_imag": 3.5},
                ],
                "complex_permeability_samples": [
                    {"frequency_ghz": 8.0, "mu_real": 1.0, "mu_imag": 0.0},
                    {"frequency_ghz": 10.0, "mu_real": 1.0, "mu_imag": 0.0},
                    {"frequency_ghz": 12.0, "mu_real": 1.0, "mu_imag": 0.0},
                ],
                "is_nonmagnetic": True,
                "static_permeability_mu_s": 1.0,
            },
            "impedance_matching": {
                "normalized_input_impedance_abs_min": 0.78,
                "normalized_input_impedance_abs_max": 1.19,
                "matching_criterion_met": True,
            },
            "evidence_origin": "SIMULATION",
            "provenance_ref": "emt:maxwell-garnett-nrw-001",
        },
        "macroscopic_metastructure_scale": {
            "geometry_type": "MULTILAYER_GRADIENT",
            "total_thickness_mm": 2.5,
            "metal_backed": True,
            "active_modulation": {
                "enabled": False,
                "mechanism": "NONE",
                "external_power_budget_mw": 0.0,
            },
            "rozanov_justification": {
                "exemption_claimed": False,
                "exemption_basis": "NONE",
                "rationale": "",
            },
            "frequency_response": [
                {
                    "frequency_ghz": f,
                    "s11_mag": s11,
                    "s21_mag": s21,
                    "absorption": absorption,
                    "reflection_loss_db": rl_db,
                }
                for f in freqs
            ],
            "broadband_metrics": {
                "min_reflection_loss_db": rl_db,
                "effective_absorption_bandwidth_ghz": 4.0,
                "relative_absorption_bandwidth": 0.4,
                "mean_absorption": absorption,
            },
            "evidence_origin": "SIMULATION",
            "provenance_ref": "fullwave:fem-floquet-xband-001",
        },
        "scale_transitions": [
            {
                "from_scale": "atomic_electronic",
                "to_scale": "microstructural",
                "coupling_model": "Maxwell-Garnett_and_Debye_effective_medium",
                "uncertainty_budget": {
                    "relative_uncertainty_percent": 6.5,
                    "confidence_level": 0.95,
                    "dominant_error_sources": [
                        "functional_exchange_correlation_dft",
                        "interface_defect_dispersion",
                    ],
                    "propagated_to_next_scale": True,
                },
                "evidence_origin": "SIMULATION",
            },
            {
                "from_scale": "microstructural",
                "to_scale": "macroscopic_metastructure",
                "coupling_model": "full_wave_FEM_multilayer_transfer_matrix",
                "uncertainty_budget": {
                    "relative_uncertainty_percent": 4.2,
                    "confidence_level": 0.95,
                    "dominant_error_sources": [
                        "mesh_discretization",
                        "layer_thickness_tolerance",
                    ],
                    "propagated_to_next_scale": True,
                },
                "evidence_origin": "SIMULATION",
            },
        ],
        "epistemic_governance": {
            "claimed_validation_level": "NUMERICAL_SIMULATION",
            "experimental_promotion_authorized": False,
            "test_matrix_type": "UNSPECIFIED_SIMULATION",
            "environmental_qualification": {
                "thermal_cycling_qualified": False,
                "humidity_qualified": False,
                "oxidation_resistance_qualified": False,
                "industrial_tolerance_qualified": False,
            },
            "operational_qualification_authorized": False,
            "numerical_tolerance_epsilon": 1e-6,
        },
    }


def test_contract_schema_structure_and_closed_objects() -> None:
    """Valida que o contrato JSON Schema Draft 2020-12 existe, é fechado e declara os invariantes."""
    schema = validate_contract_schema(REPO_ROOT)
    assert schema["x-arkhe-contract"]["contract_id"] == CONTRACT_ID
    assert tuple(schema["x-arkhe-contract"]["scales"]) == REQUIRED_SCALES


def test_valid_three_scale_emw_absorber_passes() -> None:
    """Aceita projetos válidos em 3 escalas (simulado, experimental VNA e isenções justificadas)."""
    sim_payload = _valid_nonmagnetic_simulated_absorber()
    sim_result = validate_emw_multiscale_absorber(sim_payload)
    assert sim_result["max_power_sum"] <= 1.0 + 1e-6
    assert sim_result["rozanov_integral_mm"] <= sim_result["rozanov_bound_mm"]
    assert sim_result["claimed_validation_level"] == "NUMERICAL_SIMULATION"

    # Caso experimental VNA legítimo em amostra de bancada dispersa em parafina
    vna_payload = copy.deepcopy(sim_payload)
    vna_payload["macroscopic_metastructure_scale"]["evidence_origin"] = "VNA_EXPERIMENTAL"
    vna_payload["macroscopic_metastructure_scale"]["provenance_ref"] = "vna:keysight-n5242b-run42"
    vna_payload["epistemic_governance"]["claimed_validation_level"] = "EXPERIMENTAL_VNA"
    vna_payload["epistemic_governance"]["experimental_promotion_authorized"] = True
    vna_payload["epistemic_governance"]["test_matrix_type"] = "PARAFFIN_LAB_COMPOSITE"
    vna_payload["epistemic_governance"]["operational_qualification_authorized"] = False
    vna_result = validate_emw_multiscale_absorber(vna_payload)
    assert vna_result["claimed_validation_level"] == "EXPERIMENTAL_VNA"
    assert vna_result["test_matrix_type"] == "PARAFFIN_LAB_COMPOSITE"
    assert vna_result["operational_qualification_authorized"] is False

    # Caso magnético com justificativa explícita (mu_s = 6.0 aumenta teto de Rozanov)
    mag_payload = copy.deepcopy(sim_payload)
    mag_payload["microstructural_scale"]["dissipation_mechanisms"]["magnetic_loss"] = True
    mag_payload["microstructural_scale"]["constitutive_parameters"]["is_nonmagnetic"] = False
    mag_payload["microstructural_scale"]["constitutive_parameters"]["static_permeability_mu_s"] = (
        6.0
    )
    mag_payload["microstructural_scale"]["constitutive_parameters"][
        "complex_permeability_samples"
    ] = [
        {"frequency_ghz": 8.0, "mu_real": 2.4, "mu_imag": 0.9},
        {"frequency_ghz": 10.0, "mu_real": 2.1, "mu_imag": 0.8},
        {"frequency_ghz": 12.0, "mu_real": 1.8, "mu_imag": 0.7},
    ]
    mag_payload["macroscopic_metastructure_scale"]["total_thickness_mm"] = 0.6
    mag_payload["macroscopic_metastructure_scale"]["rozanov_justification"] = {
        "exemption_claimed": True,
        "exemption_basis": "MAGNETIC_PERMEABILITY",
        "rationale": "Compósito ferrítico-carbono com mu_s = 6.0 e perda magnética medida.",
    }
    mag_result = validate_emw_multiscale_absorber(mag_payload)
    assert mag_result["rozanov_integral_mm"] <= mag_result["rozanov_bound_mm"]

    # Caso com modulação ativa PCM explícita (VO2 reconfigurável)
    active_payload = copy.deepcopy(sim_payload)
    active_payload["macroscopic_metastructure_scale"]["total_thickness_mm"] = 0.4
    active_payload["macroscopic_metastructure_scale"]["active_modulation"] = {
        "enabled": True,
        "mechanism": "PCM",
        "external_power_budget_mw": 120.0,
    }
    active_payload["macroscopic_metastructure_scale"]["rozanov_justification"] = {
        "exemption_claimed": True,
        "exemption_basis": "ACTIVE_MODULATION",
        "rationale": "Metaestrutura ativa baseada em transição de fase VO2 com sintonia térmica.",
    }
    active_result = validate_emw_multiscale_absorber(active_payload)
    assert math.isinf(active_result["rozanov_bound_mm"])


def test_rejects_passivity_violation_and_unbounded_absorption() -> None:
    """Rejeita violações de passividade (|S11|^2 + |S21|^2 > 1 + eps) e absorção fora de [0, 1]."""
    # Caso 1: |S11|^2 + |S21|^2 = 0.8^2 + 0.7^2 = 1.13 > 1 (viola passividade e A < 0)
    passivity_violation = _valid_nonmagnetic_simulated_absorber()
    passivity_violation["macroscopic_metastructure_scale"]["frequency_response"][2]["s11_mag"] = 0.8
    passivity_violation["macroscopic_metastructure_scale"]["frequency_response"][2]["s21_mag"] = 0.7
    passivity_violation["macroscopic_metastructure_scale"]["frequency_response"][2][
        "absorption"
    ] = -0.13
    with pytest.raises(ValueError, match="PASSIVITY_VIOLATION"):
        validate_emw_multiscale_absorber(passivity_violation)

    # Caso 2: absorção declarada > 1.0 ou divergente de 1 - |S11|^2 - |S21|^2
    unbounded_abs = _valid_nonmagnetic_simulated_absorber()
    unbounded_abs["macroscopic_metastructure_scale"]["frequency_response"][1]["absorption"] = 1.05
    with pytest.raises(ValueError, match="UNBOUNDED_ABSORPTION"):
        validate_emw_multiscale_absorber(unbounded_abs)

    # Caso 3: absorção declarada inconsistente com S11/S21
    inconsistent_abs = _valid_nonmagnetic_simulated_absorber()
    inconsistent_abs["macroscopic_metastructure_scale"]["frequency_response"][0]["absorption"] = 0.5
    with pytest.raises(ValueError, match="UNBOUNDED_ABSORPTION"):
        validate_emw_multiscale_absorber(inconsistent_abs)


def test_rejects_missing_cross_scale_uncertainty_or_simulated_as_vna() -> None:
    """Rejeita ausência de incerteza entre escalas e promoção de simulação/teoria a experimento VNA."""
    # Caso 1: transição de escala ausente (falta microstructural -> macroscopic_metastructure)
    missing_transition = _valid_nonmagnetic_simulated_absorber()
    missing_transition["scale_transitions"] = [missing_transition["scale_transitions"][0]]
    with pytest.raises(ValueError, match="CROSS_SCALE_UNCERTAINTY_VIOLATION"):
        validate_emw_multiscale_absorber(missing_transition)

    # Caso 2: incerteza não propagada para a próxima escala
    unpropagated = _valid_nonmagnetic_simulated_absorber()
    unpropagated["scale_transitions"][1]["uncertainty_budget"]["propagated_to_next_scale"] = False
    with pytest.raises(ValueError, match="CROSS_SCALE_UNCERTAINTY_VIOLATION"):
        validate_emw_multiscale_absorber(unpropagated)

    # Caso 3: promoção indevida de SIMULATION para EXPERIMENTAL_VNA
    sim_as_vna = _valid_nonmagnetic_simulated_absorber()
    sim_as_vna["macroscopic_metastructure_scale"]["evidence_origin"] = "SIMULATION"
    sim_as_vna["epistemic_governance"]["claimed_validation_level"] = "EXPERIMENTAL_VNA"
    sim_as_vna["epistemic_governance"]["experimental_promotion_authorized"] = True
    with pytest.raises(ValueError, match="EPISTEMIC_PROMOTION_BLOCKED"):
        validate_emw_multiscale_absorber(sim_as_vna)

    # Caso 4: promoção indevida de THEORETICAL para EXPERIMENTAL_THZ_TDS
    theory_as_thz = _valid_nonmagnetic_simulated_absorber()
    theory_as_thz["macroscopic_metastructure_scale"]["evidence_origin"] = "THEORETICAL"
    theory_as_thz["epistemic_governance"]["claimed_validation_level"] = "EXPERIMENTAL_THZ_TDS"
    theory_as_thz["epistemic_governance"]["experimental_promotion_authorized"] = True
    with pytest.raises(ValueError, match="EPISTEMIC_PROMOTION_BLOCKED"):
        validate_emw_multiscale_absorber(theory_as_thz)


def test_flags_nonmagnetic_rozanov_bound_violation() -> None:
    """Sinaliza/rejeita absorvedor não-magnético que viola o limite integral de Rozanov sem justificativa."""
    # Banda 2-18 GHz (lambda em [16.66, 149.90] mm, delta_lambda ~ 133.24 mm)
    # com |S11| = 0.05 (RL ~ -26 dB) e espessura d = 0.5 mm:
    # Integral de Rozanov ~ 399.1 mm >> 2*pi^2 * 0.5 mm (~ 9.87 mm).
    payload = _valid_nonmagnetic_simulated_absorber()
    s11 = 0.05
    s21 = 0.0
    absorption = 1.0 - (s11**2)
    rl_db = 20.0 * math.log10(s11)
    payload["macroscopic_metastructure_scale"]["total_thickness_mm"] = 0.5
    payload["macroscopic_metastructure_scale"]["frequency_response"] = [
        {
            "frequency_ghz": f,
            "s11_mag": s11,
            "s21_mag": s21,
            "absorption": absorption,
            "reflection_loss_db": rl_db,
        }
        for f in (2.0, 6.0, 10.0, 14.0, 18.0)
    ]
    with pytest.raises(ValueError, match="ROZANOV_BOUND_VIOLATION"):
        validate_emw_multiscale_absorber(payload)

    # Justificativa magnética falsa em absorvedor declarado não-magnético também deve ser rejeitada
    fake_magnetic = copy.deepcopy(payload)
    fake_magnetic["macroscopic_metastructure_scale"]["rozanov_justification"] = {
        "exemption_claimed": True,
        "exemption_basis": "MAGNETIC_PERMEABILITY",
        "rationale": "Tentativa inválida de isenção magnética com is_nonmagnetic=true.",
    }
    with pytest.raises(ValueError, match="ROZANOV_BOUND_VIOLATION"):
        validate_emw_multiscale_absorber(fake_magnetic)


def test_fails_closed_when_contract_or_scale_missing(tmp_path: Path) -> None:
    """Falha fechado quando o arquivo de contrato ou qualquer uma das 3 escalas está ausente."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: contrato ausente"):
        validate_emw_multiscale_absorber(
            _valid_nonmagnetic_simulated_absorber(), repo_root=tmp_path
        )

    missing_scale = _valid_nonmagnetic_simulated_absorber()
    del missing_scale["atomic_electronic_scale"]
    with pytest.raises(ValueError, match="atomic_electronic_scale"):
        validate_emw_multiscale_absorber(missing_scale)


def test_paraffin_lab_composite_blocks_operational_qualification_promotion() -> None:
    """Guardrail EMW-I05: bloqueia promoção de VNA em parafina de bancada (FCN@CAs) a qualificação operacional."""
    from jsonschema import Draft202012Validator, ValidationError

    schema = validate_contract_schema(REPO_ROOT)
    validator = Draft202012Validator(schema)

    # 1) Amostra FCN@CAs (doi:10.1016/j.jallcom.2026.193449) medida em VNA coaxial dispersa em parafina:
    # válida como evidência experimental de bancada (operational_qualification_authorized=False).
    fcn_cas_paraffin = _valid_nonmagnetic_simulated_absorber()
    fcn_cas_paraffin["design_id"] = "fcn-cas-paraffin-vna-frente8"
    fcn_cas_paraffin["atomic_electronic_scale"]["material_system"] = (
        "FCN@CAs_multimetal_carbon_aerogel"
    )
    fcn_cas_paraffin["macroscopic_metastructure_scale"]["evidence_origin"] = "VNA_EXPERIMENTAL"
    fcn_cas_paraffin["macroscopic_metastructure_scale"]["provenance_ref"] = (
        "vna:coaxial-paraffin-doi:10.1016/j.jallcom.2026.193449"
    )
    fcn_cas_paraffin["epistemic_governance"]["claimed_validation_level"] = "EXPERIMENTAL_VNA"
    fcn_cas_paraffin["epistemic_governance"]["experimental_promotion_authorized"] = True
    fcn_cas_paraffin["epistemic_governance"]["test_matrix_type"] = "PARAFFIN_LAB_COMPOSITE"
    fcn_cas_paraffin["epistemic_governance"]["operational_qualification_authorized"] = False

    validator.validate(fcn_cas_paraffin)
    bench_result = validate_emw_multiscale_absorber(fcn_cas_paraffin)
    assert bench_result["test_matrix_type"] == "PARAFFIN_LAB_COMPOSITE"
    assert bench_result["operational_qualification_authorized"] is False

    # 2) Tentativa de promover FCN@CAs em parafina a qualificação operacional falha fail-closed (EMW-I05)
    # tanto no JSON Schema Draft 2020-12 quanto no validador Python, mesmo forjando flags ambientais.
    promoted_paraffin = copy.deepcopy(fcn_cas_paraffin)
    promoted_paraffin["epistemic_governance"]["operational_qualification_authorized"] = True
    promoted_paraffin["epistemic_governance"]["environmental_qualification"] = {
        "thermal_cycling_qualified": True,
        "humidity_qualified": True,
        "oxidation_resistance_qualified": True,
        "industrial_tolerance_qualified": True,
    }
    with pytest.raises(ValidationError):
        validator.validate(promoted_paraffin)
    with pytest.raises(ValueError, match="OPERATIONAL_QUALIFICATION_BLOCKED.*EMW-I05"):
        validate_emw_multiscale_absorber(promoted_paraffin)

    # 3) Tentativa de reivindicar OPERATIONAL_QUALIFIED_COMPONENT com matriz de parafina falha fail-closed.
    claimed_operational_paraffin = copy.deepcopy(fcn_cas_paraffin)
    claimed_operational_paraffin["epistemic_governance"]["claimed_validation_level"] = (
        "OPERATIONAL_QUALIFIED_COMPONENT"
    )
    with pytest.raises(ValidationError):
        validator.validate(claimed_operational_paraffin)
    with pytest.raises(ValueError, match="OPERATIONAL_QUALIFICATION_BLOCKED.*EMW-I05"):
        validate_emw_multiscale_absorber(claimed_operational_paraffin)

    # 4) Revestimento estrutural com qualificação ambiental incompleta também é bloqueado.
    incomplete_structural = copy.deepcopy(fcn_cas_paraffin)
    incomplete_structural["epistemic_governance"]["test_matrix_type"] = (
        "STRUCTURAL_COATING_QUALIFIED"
    )
    incomplete_structural["epistemic_governance"]["claimed_validation_level"] = (
        "OPERATIONAL_QUALIFIED_COMPONENT"
    )
    incomplete_structural["epistemic_governance"]["operational_qualification_authorized"] = True
    incomplete_structural["epistemic_governance"]["environmental_qualification"] = {
        "thermal_cycling_qualified": True,
        "humidity_qualified": True,
        "oxidation_resistance_qualified": False,
        "industrial_tolerance_qualified": True,
    }
    with pytest.raises(ValidationError):
        validator.validate(incomplete_structural)
    with pytest.raises(ValueError, match="oxidation_resistance_qualified"):
        validate_emw_multiscale_absorber(incomplete_structural)

    # 5) Revestimento estrutural apenas simulado não pode autorizar qualificação operacional.
    sim_structural = _valid_nonmagnetic_simulated_absorber()
    sim_structural["epistemic_governance"]["test_matrix_type"] = "STRUCTURAL_COATING_QUALIFIED"
    sim_structural["epistemic_governance"]["environmental_qualification"] = {
        "thermal_cycling_qualified": True,
        "humidity_qualified": True,
        "oxidation_resistance_qualified": True,
        "industrial_tolerance_qualified": True,
    }
    sim_structural["epistemic_governance"]["operational_qualification_authorized"] = True
    with pytest.raises(ValidationError):
        validator.validate(sim_structural)
    with pytest.raises(ValueError, match="OPERATIONAL_QUALIFICATION_BLOCKED.*EMW-I05"):
        validate_emw_multiscale_absorber(sim_structural)

    # 6) Matriz fora do enum falha fail-closed no JSON Schema e no validador Python.
    invalid_matrix = copy.deepcopy(fcn_cas_paraffin)
    invalid_matrix["epistemic_governance"]["test_matrix_type"] = "UNKNOWN_MATRIX"
    with pytest.raises(ValidationError):
        validator.validate(invalid_matrix)
    with pytest.raises(ValueError, match="test_matrix_type inválido"):
        validate_emw_multiscale_absorber(invalid_matrix)

    # 7) Revestimento estrutural com VNA experimental e todas as 4 qualificações ambientais aprovadas passa.
    qualified_structural = copy.deepcopy(incomplete_structural)
    qualified_structural["epistemic_governance"]["environmental_qualification"][
        "oxidation_resistance_qualified"
    ] = True
    validator.validate(qualified_structural)
    op_result = validate_emw_multiscale_absorber(qualified_structural)
    assert op_result["test_matrix_type"] == "STRUCTURAL_COATING_QUALIFIED"
    assert op_result["operational_qualification_authorized"] is True
    assert op_result["claimed_validation_level"] == "OPERATIONAL_QUALIFIED_COMPONENT"
