"""Suíte consumidora fail-closed para ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2.schema.json` publicado em
paralelo ao `v0.1` congelado, usando `pytest` + `jsonschema` (`Draft202012Validator`
com `FormatChecker` RFC 3339 estrito e `referencing.Registry` offline):
- fechamento recursivo de objetos estruturais (`additionalProperties: false`);
- coexistência paralela sem mutação de `ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.schema.json`;
- desacoplamento do domínio não-CIS via `device_domain` (`CIS_INTEGRATED_DEVICE`
  exige `chip_electrical_photoresponse_measured: true`, enquanto dispositivos
  fabricados não-CIS exigem `chip_electrical_photoresponse_measured: false`);
- travas epistêmicas fail-closed `post_selected_regime` e `optical_bench_only`
  (proibindo promoção para `HOMOLOGATED` e bloqueando alegação de fotoresposta CIS
  em bancada óptica);
- fronteira imutável de não-duplicação `MT50apLf6HA` ao lado de `Reality Compiler`
  (`yCnepnbMC1c`), `Fotônica CPO` (`3GLRNV1z9q4`) e `Computação Quântica`
  (`iY9itmBSEs0`);
- composição somente leitura com `AOS-PROVENANCE-001.schema.json`, disciplina VVUQ
  (`RealityIR.Physical`, `RealityIR.Quantum`) e `authority_eligible: false`.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_V02_REL_PATH = Path("docs/contracts/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2.schema.json")
SCHEMA_V01_REL_PATH = Path("docs/contracts/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_V02_ID = (
    "https://arkhe.computer/schemas/exp-qnp/v0.2/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2.schema.json"
)
EXPECTED_SCHEMA_V01_ID = (
    "https://arkhe.computer/schemas/exp-qnp/v0.1/ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1.schema.json"
)
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_EVIDENCE_TIERS: tuple[str, ...] = (
    "LITERATURE_REVIEW",
    "ANALYTICAL_MODEL",
    "NUMERICAL_FEM",
    "TEST_SUBSTRATE_OPTICAL",
    "FABRICATED_DEVICE_MEASURED",
)
EXPECTED_DEVICE_DOMAINS: tuple[str, ...] = (
    "NOT_APPLICABLE_NON_FABRICATED",
    "CIS_INTEGRATED_DEVICE",
    "NON_CIS_FABRICATED_PHOTONIC_DEVICE",
    "NON_CIS_OPTICAL_BENCH_APPARATUS",
)
EXPECTED_BOUNDARY_LOOP_IDS: dict[str, str] = {
    "reality_compiler_loop_id": "yCnepnbMC1c",
    "fotonica_cpo_loop_id": "3GLRNV1z9q4",
    "computacao_quantica_loop_id": "iY9itmBSEs0",
    "hardware_rd_loop_id": "MT50apLf6HA",
}


def _build_strict_format_checker() -> FormatChecker:
    """Constroi FormatChecker com validação RFC 3339 UTC estrita para date-time."""
    checker = FormatChecker()

    @checker.checks("date-time")
    def _check_strict_rfc3339_utc(value: object) -> bool:
        if not isinstance(value, str) or not value.endswith("Z"):
            return False
        try:
            datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError:
            return False
        return True

    return checker


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente se objetos estruturais declaram additionalProperties: false."""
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


def _load_v02_validator(
    repo_root: Path,
) -> tuple[dict[str, Any], Draft202012Validator]:
    """Carrega o schema v0.2 e compõe AOS-PROVENANCE-001 em Registry estritamente offline."""
    schema_path = repo_root / SCHEMA_V02_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema v0.2 ausente: {SCHEMA_V02_REL_PATH.as_posix()}")

    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}"
        )

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    provenance_schema = json.loads(provenance_path.read_text(encoding="utf-8"))

    Draft202012Validator.check_schema(schema)

    registry = Registry().with_resources(
        [
            (EXPECTED_PROVENANCE_REF, Resource.from_contents(provenance_schema)),
            (EXPECTED_SCHEMA_V02_ID, Resource.from_contents(schema)),
        ]
    )
    validator = Draft202012Validator(
        schema,
        registry=registry,
        format_checker=_build_strict_format_checker(),
    )
    return schema, validator


def _valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-exp-qnp-v02-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "exp-qnp-v02-runner-01",
        "independent_verifier_identity_ref": "exp-qnp-v02-independent-verifier-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R2",
        "recorded_at_utc": "2026-12-31T10:00:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_provenance_v04() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.4."""
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-exp-qnp-v02-0002",
        "artifact_digest": "blake3:" + "b" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGEST_INTACT", "SIGNATURE_VERIFIED_BY_TRUSTED_ANCHOR"],
            "excluded_claims": ["DEVICE_FABRICATION_NOT_IMPLIED_BY_PROVENANCE"],
            "trust_anchor_ref": "arkhe-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2026-12-31T10:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _base_v02_record(
    *,
    evidence_tier: str,
    device_domain: str,
    protocol_homologation_status: str,
    device_fabricated: bool,
    experimental_snr_measured: bool,
    chip_electrical_photoresponse_measured: bool,
    post_selected_regime: bool,
    optical_bench_only: bool,
    summary: str,
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Constrói registro completo válido para o contrato v0.2."""
    return {
        "schema_version": "arkhe.exp_qnp.evidence.v0.2",
        "contract_id": "ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2",
        "evidence_id": f"exp-qnp-v02-{evidence_tier.lower()}-{device_domain.lower()}-001",
        "evidence_tier": evidence_tier,
        "device_domain": device_domain,
        "protocol_homologation_status": protocol_homologation_status,
        "authority_eligible": False,
        "device_fabricated": device_fabricated,
        "experimental_snr_measured": experimental_snr_measured,
        "chip_electrical_photoresponse_measured": chip_electrical_photoresponse_measured,
        "post_selected_regime": post_selected_regime,
        "optical_bench_only": optical_bench_only,
        "artifact_digest": "sha256:" + "a" * 64,
        "summary": summary,
        "vvuq_discipline": {
            "specification_id": "REALITY-COMPILER-ARCHITECTURE-v0.1-draft",
            "canonical_contract_path": "rafael-arkhe/arkhe-chain/python/reality_compiler/ir_contracts.py",
            "reality_ir_extensions": ["RealityIR.Physical", "RealityIR.Quantum"],
            "uncertainty_quantified": True,
            "approximations_declared": True,
        },
        "boundary_non_duplication": {
            "reality_compiler_loop_id": "yCnepnbMC1c",
            "replaces_reality_compiler": False,
            "fotonica_cpo_loop_id": "3GLRNV1z9q4",
            "replaces_fotonica_cpo": False,
            "computacao_quantica_loop_id": "iY9itmBSEs0",
            "replaces_computacao_quantica": False,
            "hardware_rd_loop_id": "MT50apLf6HA",
            "replaces_hardware_rd": False,
        },
        "provenance": provenance if provenance is not None else _valid_provenance_v01(),
        "recorded_at_utc": "2026-12-31T10:15:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_literature_review_record() -> dict[str, Any]:
    return _base_v02_record(
        evidence_tier="LITERATURE_REVIEW",
        device_domain="NOT_APPLICABLE_NON_FABRICATED",
        protocol_homologation_status="NOT_HOMOLOGATED",
        device_fabricated=False,
        experimental_snr_measured=False,
        chip_electrical_photoresponse_measured=False,
        post_selected_regime=False,
        optical_bench_only=False,
        summary="Revisão bibliográfica de nanofotônica quântica; protocolo não homologado.",
    )


def _valid_analytical_model_record() -> dict[str, Any]:
    return _base_v02_record(
        evidence_tier="ANALYTICAL_MODEL",
        device_domain="NOT_APPLICABLE_NON_FABRICATED",
        protocol_homologation_status="NOT_HOMOLOGATED",
        device_fabricated=False,
        experimental_snr_measured=False,
        chip_electrical_photoresponse_measured=False,
        post_selected_regime=False,
        optical_bench_only=False,
        summary="Modelo analítico acoplado com aproximações físicas declaradas.",
    )


def _valid_numerical_fem_record() -> dict[str, Any]:
    return _base_v02_record(
        evidence_tier="NUMERICAL_FEM",
        device_domain="NOT_APPLICABLE_NON_FABRICATED",
        protocol_homologation_status="NOT_HOMOLOGATED",
        device_fabricated=False,
        experimental_snr_measured=False,
        chip_electrical_photoresponse_measured=False,
        post_selected_regime=False,
        optical_bench_only=False,
        summary="Simulação numérica FEM em malha convergente sem fabricação física.",
    )


def _valid_test_substrate_optical_record() -> dict[str, Any]:
    return _base_v02_record(
        evidence_tier="TEST_SUBSTRATE_OPTICAL",
        device_domain="NOT_APPLICABLE_NON_FABRICATED",
        protocol_homologation_status="BENCH_PRELIMINARY",
        device_fabricated=False,
        experimental_snr_measured=True,
        chip_electrical_photoresponse_measured=False,
        post_selected_regime=False,
        optical_bench_only=True,
        summary="Caracterização óptica em substrato de quartzo em bancada óptica isolada.",
        provenance=_valid_provenance_v04(),
    )


def _valid_cis_fabricated_record() -> dict[str, Any]:
    return _base_v02_record(
        evidence_tier="FABRICATED_DEVICE_MEASURED",
        device_domain="CIS_INTEGRATED_DEVICE",
        protocol_homologation_status="HOMOLOGATED",
        device_fabricated=True,
        experimental_snr_measured=True,
        chip_electrical_photoresponse_measured=True,
        post_selected_regime=False,
        optical_bench_only=False,
        summary="Dispositivo CIS integrado fabricado com fotoresposta elétrica medida em chip.",
        provenance=_valid_provenance_v04(),
    )


def _valid_non_cis_fabricated_photonic_record() -> dict[str, Any]:
    return _base_v02_record(
        evidence_tier="FABRICATED_DEVICE_MEASURED",
        device_domain="NON_CIS_FABRICATED_PHOTONIC_DEVICE",
        protocol_homologation_status="HOMOLOGATED",
        device_fabricated=True,
        experimental_snr_measured=True,
        chip_electrical_photoresponse_measured=False,
        post_selected_regime=False,
        optical_bench_only=False,
        summary=(
            "Dispositivo fotônico fabricado não-CIS (laje PhC BIC) medido experimentalmente "
            "sem fotoresposta elétrica de chip CIS."
        ),
        provenance=_valid_provenance_v04(),
    )


def _valid_non_cis_optical_bench_post_selected_record() -> dict[str, Any]:
    return _base_v02_record(
        evidence_tier="FABRICATED_DEVICE_MEASURED",
        device_domain="NON_CIS_OPTICAL_BENCH_APPARATUS",
        protocol_homologation_status="INDEPENDENTLY_REPRODUCED",
        device_fabricated=True,
        experimental_snr_measured=True,
        chip_electrical_photoresponse_measured=False,
        post_selected_regime=True,
        optical_bench_only=True,
        summary=(
            "Aparato de bancada óptica não-CIS em regime pós-selecionado por coincidência, "
            "com trava impedindo promoção para HOMOLOGATED."
        ),
        provenance=_valid_provenance_v04(),
    )


def validate_exp_qnp_evidence_v02_contract(repo_root: Path) -> None:
    """Valida a estrutura fechada do schema v0.2, fronteira MT50apLf6HA e vetores positivos."""
    schema, validator = _load_v02_validator(repo_root)
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_V02_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    contract = schema.get("x-arkhe-contract", {})
    if contract.get("contract_id") != "ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2":
        errors.append("x-arkhe-contract.contract_id divergente")
    if contract.get("parallel_frozen_baseline") != EXPECTED_SCHEMA_V01_ID:
        errors.append(
            "x-arkhe-contract.parallel_frozen_baseline deve apontar para o v0.1 congelado"
        )

    vvuq_meta = contract.get("vvuq_discipline_ref", {})
    if vvuq_meta.get("extensions") != ["RealityIR.Physical", "RealityIR.Quantum"]:
        errors.append(
            "x-arkhe-contract.vvuq_discipline_ref.extensions deve referenciar "
            "RealityIR.Physical e RealityIR.Quantum"
        )

    hardware_rd_meta = contract.get("boundary_non_duplication", {}).get("hardware_rd", {})
    if (
        hardware_rd_meta.get("loop_id") != "MT50apLf6HA"
        or hardware_rd_meta.get("replaces_loop") is not False
    ):
        errors.append(
            "x-arkhe-contract.boundary_non_duplication.hardware_rd deve fixar "
            "loop_id='MT50apLf6HA' e replaces_loop=false"
        )

    props = schema.get("properties", {})
    actual_tiers = tuple(props.get("evidence_tier", {}).get("enum", []))
    if actual_tiers != EXPECTED_EVIDENCE_TIERS:
        errors.append(
            f"evidence_tier.enum divergente: esperado {EXPECTED_EVIDENCE_TIERS}, obtido {actual_tiers}"
        )

    actual_domains = tuple(props.get("device_domain", {}).get("enum", []))
    if actual_domains != EXPECTED_DEVICE_DOMAINS:
        errors.append(
            f"device_domain.enum divergente: esperado {EXPECTED_DEVICE_DOMAINS}, obtido {actual_domains}"
        )

    if props.get("authority_eligible", {}).get("const") is not False:
        errors.append("properties.authority_eligible deve declarar const: false")

    for lock_field in ("post_selected_regime", "optical_bench_only"):
        if props.get(lock_field, {}).get("type") != "boolean":
            errors.append(f"properties.{lock_field} deve declarar type: boolean")

    provenance_ref = props.get("provenance", {}).get("$ref")
    if provenance_ref != EXPECTED_PROVENANCE_REF:
        errors.append(
            f"properties.provenance.$ref deve apontar para {EXPECTED_PROVENANCE_REF}, "
            f"obtido {provenance_ref!r}"
        )

    boundary_def = schema.get("$defs", {}).get("BoundaryNonDuplication", {})
    boundary_props = boundary_def.get("properties", {})
    for field_name, expected_loop_id in EXPECTED_BOUNDARY_LOOP_IDS.items():
        actual_const = boundary_props.get(field_name, {}).get("const")
        if actual_const != expected_loop_id:
            errors.append(
                f"$defs.BoundaryNonDuplication.properties.{field_name}.const divergente: "
                f"esperado {expected_loop_id!r}, obtido {actual_const!r}"
            )
    if boundary_props.get("replaces_hardware_rd", {}).get("const") is not False:
        errors.append(
            "$defs.BoundaryNonDuplication.properties.replaces_hardware_rd deve declarar const: false"
        )

    for positive_record in (
        _valid_literature_review_record(),
        _valid_analytical_model_record(),
        _valid_numerical_fem_record(),
        _valid_test_substrate_optical_record(),
        _valid_cis_fabricated_record(),
        _valid_non_cis_fabricated_photonic_record(),
        _valid_non_cis_optical_bench_post_selected_record(),
    ):
        record_errors = list(validator.iter_errors(positive_record))
        if record_errors:
            errors.append(
                f"vetor positivo {positive_record['evidence_id']} rejeitado: "
                f"{record_errors[0].message}"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2:\n - {joined}"
        )


def test_exp_qnp_v02_enforces_mt50_boundary_and_non_cis_devices() -> None:
    """Teste consumidor obrigatório: valida MT50apLf6HA, domínio não-CIS e travas pós-seleção/bancada."""
    validate_exp_qnp_evidence_v02_contract(REPO_ROOT)
    _, validator = _load_v02_validator(REPO_ROOT)

    negative_vectors: list[
        tuple[str, Callable[[], dict[str, Any]], Callable[[dict[str, Any]], None]]
    ] = [
        (
            "hardware_rd_loop_id_missing",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc["boundary_non_duplication"].pop("hardware_rd_loop_id"),
        ),
        (
            "hardware_rd_loop_id_tampered",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__(
                "hardware_rd_loop_id", "TAMPERED-MT50"
            ),
        ),
        (
            "hardware_rd_replaces_true_forbidden",
            _valid_non_cis_optical_bench_post_selected_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__("replaces_hardware_rd", True),
        ),
        (
            "boundary_replaces_reality_compiler",
            _valid_literature_review_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__(
                "replaces_reality_compiler", True
            ),
        ),
        (
            "boundary_replaces_fotonica_cpo",
            _valid_numerical_fem_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__("replaces_fotonica_cpo", True),
        ),
        (
            "boundary_replaces_computacao_quantica",
            _valid_analytical_model_record,
            lambda doc: doc["boundary_non_duplication"].__setitem__(
                "replaces_computacao_quantica", True
            ),
        ),
        (
            "non_cis_photonic_claims_cis_electrical_photoresponse",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("chip_electrical_photoresponse_measured", True),
        ),
        (
            "non_cis_optical_bench_claims_cis_electrical_photoresponse",
            _valid_non_cis_optical_bench_post_selected_record,
            lambda doc: doc.__setitem__("chip_electrical_photoresponse_measured", True),
        ),
        (
            "non_cis_optical_bench_apparatus_denies_optical_bench_only",
            _valid_non_cis_optical_bench_post_selected_record,
            lambda doc: doc.__setitem__("optical_bench_only", False),
        ),
        (
            "cis_integrated_device_without_cis_photoresponse",
            _valid_cis_fabricated_record,
            lambda doc: doc.__setitem__("chip_electrical_photoresponse_measured", False),
        ),
        (
            "cis_integrated_device_marked_optical_bench_only",
            _valid_cis_fabricated_record,
            lambda doc: doc.__setitem__("optical_bench_only", True),
        ),
        (
            "fabricated_device_with_non_fabricated_domain",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("device_domain", "NOT_APPLICABLE_NON_FABRICATED"),
        ),
        (
            "fem_simulation_claims_non_cis_fabricated_domain",
            _valid_numerical_fem_record,
            lambda doc: doc.__setitem__("device_domain", "NON_CIS_FABRICATED_PHOTONIC_DEVICE"),
        ),
        (
            "post_selected_regime_promoted_to_homologated",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("post_selected_regime", True),
        ),
        (
            "optical_bench_only_promoted_to_homologated",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("optical_bench_only", True),
        ),
        (
            "test_substrate_optical_denies_optical_bench_only",
            _valid_test_substrate_optical_record,
            lambda doc: doc.__setitem__("optical_bench_only", False),
        ),
        (
            "numerical_fem_marked_optical_bench_only",
            _valid_numerical_fem_record,
            lambda doc: doc.__setitem__("optical_bench_only", True),
        ),
        (
            "authority_eligible_true_forbidden",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("authority_eligible", True),
        ),
        (
            "vvuq_uncertainty_unquantified",
            _valid_numerical_fem_record,
            lambda doc: doc["vvuq_discipline"].__setitem__("uncertainty_quantified", False),
        ),
        (
            "provenance_v01_allows_self_verification",
            _valid_numerical_fem_record,
            lambda doc: doc["provenance"].__setitem__("self_verification_allowed", True),
        ),
        (
            "provenance_v04_integrity_implies_trust",
            _valid_non_cis_optical_bench_post_selected_record,
            lambda doc: doc["provenance"]["scope_of_assertion"].__setitem__(
                "integrity_implies_trust", True
            ),
        ),
        (
            "unknown_additional_property_rejected",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("undeclared_claim", "silent-promotion"),
        ),
        (
            "invalid_rfc3339_utc_timestamp_rejected",
            _valid_literature_review_record,
            lambda doc: doc.__setitem__("recorded_at_utc", "2026-02-30T10:00:00Z"),
        ),
        (
            "artifact_digest_all_zero_sha256_rejected",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("artifact_digest", "sha256:" + "0" * 64),
        ),
        (
            "artifact_digest_all_zero_blake3_rejected",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("artifact_digest", "blake3:" + "0" * 64),
        ),
        (
            "artifact_digest_trailing_newline_rejected",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("artifact_digest", "sha256:" + "a" * 64 + "\n"),
        ),
        (
            "evidence_id_trailing_newline_rejected",
            _valid_non_cis_fabricated_photonic_record,
            lambda doc: doc.__setitem__("evidence_id", f"{doc['evidence_id']}\n"),
        ),
    ]

    for label, factory, mutator in negative_vectors:
        candidate = copy.deepcopy(factory())
        mutator(candidate)
        validation_errors = list(validator.iter_errors(candidate))
        if not validation_errors:
            raise AssertionError(
                f"FAIL_CLOSED: vetor negativo deveria ser rejeitado pelo schema v0.2 ({label})"
            )


def test_v01_frozen_coexists_with_v02_without_breaking_backward_compatibility() -> None:
    """Confirma congelamento estrito de v0.1 e conformidade dos consumidores com v0.2."""
    v01_path = REPO_ROOT / SCHEMA_V01_REL_PATH
    v02_path = REPO_ROOT / SCHEMA_V02_REL_PATH
    if not v01_path.is_file():
        raise AssertionError("FAIL_CLOSED: schema v0.1 congelado ausente")
    if not v02_path.is_file():
        raise AssertionError("FAIL_CLOSED: schema v0.2 ausente")

    v01_schema = json.loads(v01_path.read_text(encoding="utf-8"))
    v02_schema = json.loads(v02_path.read_text(encoding="utf-8"))

    if v01_schema["$id"] != EXPECTED_SCHEMA_V01_ID:
        raise AssertionError(
            f"FAIL_CLOSED: $id divergente em v0.1: {v01_schema['$id']!r} != {EXPECTED_SCHEMA_V01_ID!r}"
        )
    if v02_schema["$id"] != EXPECTED_SCHEMA_V02_ID:
        raise AssertionError(
            f"FAIL_CLOSED: $id divergente em v0.2: {v02_schema['$id']!r} != {EXPECTED_SCHEMA_V02_ID!r}"
        )
    if v01_schema["properties"]["schema_version"]["const"] != "arkhe.exp_qnp.evidence.v0.1":
        raise AssertionError(
            "FAIL_CLOSED: schema_version.const divergente em v0.1: "
            f"{v01_schema['properties']['schema_version']['const']!r}"
        )
    if v02_schema["properties"]["schema_version"]["const"] != "arkhe.exp_qnp.evidence.v0.2":
        raise AssertionError(
            "FAIL_CLOSED: schema_version.const divergente em v0.2: "
            f"{v02_schema['properties']['schema_version']['const']!r}"
        )
    if v02_schema["x-arkhe-contract"]["parallel_frozen_baseline"] != EXPECTED_SCHEMA_V01_ID:
        raise AssertionError(
            "FAIL_CLOSED: parallel_frozen_baseline divergente em v0.2: "
            f"{v02_schema['x-arkhe-contract']['parallel_frozen_baseline']!r}"
        )

    v01_boundary_props = v01_schema["$defs"]["BoundaryNonDuplication"]["properties"]
    v02_boundary_props = v02_schema["$defs"]["BoundaryNonDuplication"]["properties"]
    for forbidden_v01_boundary in (
        "hardware_rd_loop_id",
        "replaces_hardware_rd",
        "mt50_boundary_loop_id",
        "replaces_mt50_boundary",
    ):
        if forbidden_v01_boundary in v01_boundary_props:
            raise AssertionError(
                f"FAIL_CLOSED: propriedade proibida encontrada em v0.1 BoundaryNonDuplication: "
                f"{forbidden_v01_boundary}"
            )
    if "hardware_rd" in v01_schema["x-arkhe-contract"]["boundary_non_duplication"]:
        raise AssertionError(
            "FAIL_CLOSED: hardware_rd não pode constar em v0.1 boundary_non_duplication"
        )
    if "mt50_boundary" in v01_schema["x-arkhe-contract"]["boundary_non_duplication"]:
        raise AssertionError(
            "FAIL_CLOSED: mt50_boundary não pode constar em v0.1 boundary_non_duplication"
        )

    for forbidden_v01_prop in (
        "device_domain",
        "post_selected_regime",
        "deterministic_scalable_generation",
        "optical_bench_only",
        "quantum_gate_fidelity_measured",
    ):
        if forbidden_v01_prop in v01_schema["properties"]:
            raise AssertionError(
                f"FAIL_CLOSED: propriedade proibida encontrada no schema v0.1 congelado: "
                f"{forbidden_v01_prop}"
            )

    if "hardware_rd_loop_id" not in v02_boundary_props:
        raise AssertionError(
            "FAIL_CLOSED: hardware_rd_loop_id ausente em v0.2 BoundaryNonDuplication"
        )
    if "replaces_hardware_rd" not in v02_boundary_props:
        raise AssertionError(
            "FAIL_CLOSED: replaces_hardware_rd ausente em v0.2 BoundaryNonDuplication"
        )
    if "mt50_boundary_loop_id" in v02_boundary_props:
        raise AssertionError(
            "FAIL_CLOSED: mt50_boundary_loop_id legado não pode constar em v0.2 BoundaryNonDuplication"
        )
    if "replaces_mt50_boundary" in v02_boundary_props:
        raise AssertionError(
            "FAIL_CLOSED: replaces_mt50_boundary legado não pode constar em v0.2 BoundaryNonDuplication"
        )
    if "device_domain" not in v02_schema["properties"]:
        raise AssertionError("FAIL_CLOSED: device_domain ausente em v0.2 properties")
    if "post_selected_regime" not in v02_schema["properties"]:
        raise AssertionError("FAIL_CLOSED: post_selected_regime ausente em v0.2 properties")
    if "optical_bench_only" not in v02_schema["properties"]:
        raise AssertionError("FAIL_CLOSED: optical_bench_only ausente em v0.2 properties")

    # Nenhum contrato consumidor ARKHE-EXP-* pode permanecer apontando para v0.1 congelado.
    for contract_path in sorted((REPO_ROOT / "docs/contracts").glob("ARKHE-EXP-*.json")):
        if contract_path.name.endswith(".schema.json"):
            continue
        raw_text = contract_path.read_text(encoding="utf-8")
        if "ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1" in raw_text:
            raise AssertionError(
                f"FAIL_CLOSED: consumidor ainda referencia v0.1 congelado: {contract_path.name}"
            )

    expected_v02_consumers = (
        REPO_ROOT / "docs/contracts/ARKHE-EXP-TEM-ENTANGLEMENT-CONTRACT-v0.1.json",
        REPO_ROOT / "docs/contracts/ARKHE-EXP-QNP-THEORY-SIM-BENCH-REGISTRY-v0.1.json",
        REPO_ROOT / "docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.md",
    )
    for consumer_path in expected_v02_consumers:
        content = consumer_path.read_text(encoding="utf-8")
        if "ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.2" not in content:
            raise AssertionError(
                f"FAIL_CLOSED: consumidor não migrado para v0.2: {consumer_path.name}"
            )
        if "ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1" in content:
            raise AssertionError(
                f"FAIL_CLOSED: referência residual a v0.1 encontrada em {consumer_path.name}"
            )


def test_fails_closed_when_v02_schema_missing(tmp_path: Path) -> None:
    """Ausência do arquivo de schema v0.2 deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match=r"FAIL_CLOSED: schema v0\.2 ausente"):
        validate_exp_qnp_evidence_v02_contract(tmp_path)


def test_fails_closed_when_mt50_boundary_removed_from_schema(tmp_path: Path) -> None:
    """Remoção ou adulteração da fronteira MT50apLf6HA no schema v0.2 deve falhar fechado."""
    target = tmp_path / SCHEMA_V02_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / SCHEMA_V02_REL_PATH).read_text(encoding="utf-8"))
    schema["$defs"]["BoundaryNonDuplication"]["properties"]["hardware_rd_loop_id"]["const"] = (
        "WRONG-LOOP"
    )
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"hardware_rd_loop_id\.const"):
        validate_exp_qnp_evidence_v02_contract(tmp_path)


def test_fails_closed_when_provenance_ref_tampered(tmp_path: Path) -> None:
    """Remoção ou adulteração do $ref para AOS-PROVENANCE-001.schema.json deve falhar fechado."""
    target = tmp_path / SCHEMA_V02_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / SCHEMA_V02_REL_PATH).read_text(encoding="utf-8"))
    schema["properties"]["provenance"] = {"type": "object", "additionalProperties": False}
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"properties\.provenance\.\$ref"):
        validate_exp_qnp_evidence_v02_contract(tmp_path)


def test_exp_qnp_v02_rejects_all_zero_digests_and_newline_injection() -> None:
    """Rejeita digests todo-zero e quebras de linha finais/embutidas (compatível com python3 -O)."""
    _, validator = _load_v02_validator(REPO_ROOT)

    # Controle positivo: sha256 e blake3 válidos de 71 caracteres e evidence_id limpo.
    for valid_digest in ("sha256:" + "a" * 64, "blake3:" + "b" * 64):
        positive = copy.deepcopy(_valid_non_cis_fabricated_photonic_record())
        positive["artifact_digest"] = valid_digest
        positive["evidence_id"] = "FRONT-20"
        positive_errors = list(validator.iter_errors(positive))
        if positive_errors:
            raise AssertionError(
                f"FAIL_CLOSED: controle positivo rejeitado ({valid_digest}): "
                f"{positive_errors[0].message}"
            )

    negative_vectors: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
        (
            "artifact_digest_sha256_all_zero",
            lambda doc: doc.__setitem__("artifact_digest", "sha256:" + "0" * 64),
        ),
        (
            "artifact_digest_blake3_all_zero",
            lambda doc: doc.__setitem__("artifact_digest", "blake3:" + "0" * 64),
        ),
        (
            "artifact_digest_sha256_trailing_newline",
            lambda doc: doc.__setitem__("artifact_digest", "sha256:" + "a" * 64 + "\n"),
        ),
        (
            "artifact_digest_blake3_trailing_newline",
            lambda doc: doc.__setitem__("artifact_digest", "blake3:" + "b" * 64 + "\n"),
        ),
        (
            "evidence_id_trailing_lf",
            lambda doc: doc.__setitem__("evidence_id", "FRONT-20\n"),
        ),
        (
            "evidence_id_trailing_cr",
            lambda doc: doc.__setitem__("evidence_id", "FRONT-20\r"),
        ),
    ]

    for label, mutator in negative_vectors:
        candidate = copy.deepcopy(_valid_non_cis_fabricated_photonic_record())
        mutator(candidate)
        validation_errors = list(validator.iter_errors(candidate))
        if not validation_errors:
            raise AssertionError(
                f"FAIL_CLOSED: vetor negativo deveria ser rejeitado pelo schema v0.2 ({label})"
            )
