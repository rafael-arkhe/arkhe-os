"""Suíte consumidora fail-closed para ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-CONTRACT-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-CONTRACT-v0.1.schema.json`
(executado por `.github/workflows/contracts-guard.yml`), garantindo:
- controles de custódia além da assinatura (`signature_alone_sufficient: false`,
  `integrity_implies_trust: false`, `signature_valid_implies_physical_truth: false`);
- custódia de chaves em hardware (HSM/TPM/RoT) com `exportable_private_key_allowed: false` e
  `revocation_checked: true`;
- lacre físico evidenciador de violação (`BROKEN`/`UNVERIFIED` impede `CUSTODY_VERIFIED_IN_SCOPE`),
  testemunha de controle dual disjunta do assinante e controles anti-*cherry-picking*;
- composição estritamente somente leitura com `docs/contracts/AOS-PROVENANCE-001.schema.json`
  (v0.1 `AOS-EFFECT-HASH-1` e v0.4 separação ortogonal `integrity` vs `trust`);
- travas imutáveis de Fase 0 (`IMPLEMENTATION=NOT_AUTHORIZED`, `PHYSICAL_TESTS=NOT_AUTHORIZED`,
  `FREEZE=NOT_AUTHORIZED`, `authority_eligible=false`).
"""

from __future__ import annotations

import copy
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

try:
    from jsonschema import Draft202012Validator, FormatChecker
    from referencing import Registry, Resource
except ImportError:  # pragma: no cover - fallback stdlib quando jsonschema não está instalado
    Draft202012Validator = None  # type: ignore[assignment]
    FormatChecker = None  # type: ignore[assignment]
    Registry = None  # type: ignore[assignment]
    Resource = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_arkhe_hardware_contracts as hw_verifier  # noqa: E402

SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-CONTRACT-v0.1.schema.json"
)
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-CONTRACT-v0.1.schema.json"
)
EXPECTED_PROVENANCE_ID = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_PQC_POLICY_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `PYTHONOPTIMIZE=1` (`-O`)."""
    if not condition:
        raise AssertionError(message)


def _parse_strict_rfc3339_utc(value: str) -> datetime | None:
    if not isinstance(value, str) or not value.endswith("Z"):
        return None
    if not re.match(
        r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
        r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z$",
        value,
    ):
        return None
    base_ts = value[:-1].split(".", 1)[0]
    try:
        return datetime.fromisoformat(base_ts + "+00:00")
    except ValueError:
        return None


def _load_schemas() -> tuple[dict[str, Any], dict[str, Any]]:
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    prov_schema = json.loads((REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    return schema, prov_schema


def _validate_record(
    schema: dict[str, Any], prov_schema: dict[str, Any], record: dict[str, Any]
) -> list[str]:
    errors: list[str] = []

    if Draft202012Validator is not None and Registry is not None and Resource is not None:
        registry = Registry().with_resource(
            EXPECTED_PROVENANCE_ID, Resource.from_contents(prov_schema)
        )
        validator = Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())
        for err in validator.iter_errors(record):
            path = ".".join(str(p) for p in err.absolute_path) or "$"
            errors.append(f"{path}: {err.message}")
    else:
        for req in schema.get("required", []):
            if req not in record:
                errors.append(f"$: campo obrigatório ausente: {req}")
        for key in record:
            if key not in schema.get("properties", {}):
                errors.append(f"$: campo adicional proibido: {key}")
        for const_key in (
            "schema_version",
            "contract_id",
            "IMPLEMENTATION",
            "PHYSICAL_TESTS",
            "FREEZE",
            "authority_eligible",
            "self_verification_allowed",
            "signature_alone_sufficient",
            "integrity_implies_trust",
            "signature_valid_implies_physical_truth",
        ):
            expected = schema["properties"][const_key]["const"]
            if record.get(const_key) != expected:
                errors.append(f"$.{const_key}: divergente de const {expected!r}")
        cc = record.get("custody_controls_beyond_signature", {})
        if cc.get("seal_integrity_status") in {"BROKEN", "UNVERIFIED"}:
            if cc.get("custody_chain_continuous") is not False:
                errors.append("$.custody_controls_beyond_signature: lacre violado exige false")
            if cc.get("custody_verdict") == "CUSTODY_VERIFIED_IN_SCOPE":
                errors.append("$.custody_controls_beyond_signature: lacre violado não verifica")
        if cc.get("custody_verdict") == "CUSTODY_VERIFIED_IN_SCOPE":
            if cc.get("seal_integrity_status") != "INTACT":
                errors.append("$.custody_controls_beyond_signature: exige lacre INTACT")
        se = record.get("signature_envelope", {})
        if se.get("exportable_private_key_allowed") is not False:
            errors.append("$.signature_envelope.exportable_private_key_allowed deve ser false")
        if se.get("revocation_checked") is not True:
            errors.append("$.signature_envelope.revocation_checked deve ser true")
        for field_name, val in (
            ("dual_control_witness_entity_id", cc.get("dual_control_witness_entity_id", "")),
            (
                "attestation_verifier_entity_id",
                record.get("hardware_attestation", {}).get("attestation_verifier_entity_id", ""),
            ),
        ):
            if re.search(r"(^|[^A-Za-z0-9])[Aa][Aa][Cc][Aa]($|[^A-Za-z0-9])", str(val)):
                errors.append(f"$.{field_name} proíbe AACA")
        cppc = cc.get("cherry_picking_prevention_controls", [])
        if isinstance(cppc, list) and len(cppc) != len(set(cppc)):
            errors.append(
                "$.custody_controls_beyond_signature.cherry_picking_prevention_controls: "
                "itens duplicados proibidos (uniqueItems: true)"
            )
        soa = (
            record.get("provenance_composition", {})
            .get("integrity_trust_assessment", {})
            .get("scope_of_assertion", {})
        )
        for claim_field in ("asserted_claims", "excluded_claims"):
            claims = soa.get(claim_field, [])
            if isinstance(claims, list) and len(claims) != len(set(claims)):
                errors.append(
                    "$.provenance_composition.integrity_trust_assessment.scope_of_assertion."
                    f"{claim_field}: itens duplicados proibidos (uniqueItems: true)"
                )

    # Invariantes cross-field obrigatórios (sempre executados)
    se = record.get("signature_envelope", {})
    ha = record.get("hardware_attestation", {})
    cc = record.get("custody_controls_beyond_signature", {})
    pc = record.get("provenance_composition", {})

    if _parse_strict_rfc3339_utc(record.get("recorded_at_utc", "")) is None:
        errors.append("$.recorded_at_utc: RFC 3339 UTC estrito inválido")
    if _parse_strict_rfc3339_utc(se.get("signed_at_utc", "")) is None:
        errors.append("$.signature_envelope.signed_at_utc: RFC 3339 UTC estrito inválido")
    else:
        pqc_decision = hw_verifier.evaluate_hardware_signature_pqc_policy(
            str(se.get("signature_profile", "")),
            str(se.get("signed_at_utc", "")),
            operation="sign",
            usage_mode="standard",
        )
        if not pqc_decision.allowed:
            errors.append(
                f"$.signature_envelope: {pqc_decision.rejection_code} ({pqc_decision.detail})"
            )

    signer = se.get("signer_entity_id")
    if signer == cc.get("dual_control_witness_entity_id"):
        errors.append("$.custody_controls_beyond_signature: testemunha dual deve ser disjunta")
    if signer == ha.get("attestation_verifier_entity_id"):
        errors.append("$.hardware_attestation: verificador de atestação deve ser disjunto")

    ehc = pc.get("effect_hash_chain_record", {})
    if ehc.get("executor_identity_ref") == ehc.get("independent_verifier_identity_ref"):
        errors.append(
            "$.provenance_composition.effect_hash_chain_record: "
            "executor_identity_ref == independent_verifier_identity_ref"
        )

    return errors


def _make_valid_record() -> dict[str, Any]:
    aos_refs = {
        "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
        "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
        "recovery_contract_id": (
            "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
        ),
    }
    return {
        "schema_version": "arkhe.hardware.signature_and_attestation.v0.1",
        "contract_id": "ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-CONTRACT-v0.1",
        "attestation_record_id": "hsac-h01-2026-001",
        "domain_id": "H01",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "PHYSICAL_TESTS": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
        "authority_eligible": False,
        "self_verification_allowed": False,
        "signature_alone_sufficient": False,
        "integrity_implies_trust": False,
        "signature_valid_implies_physical_truth": False,
        "signature_envelope": {
            "signature_profile": "COSE_SIGN1_ED25519_PURE",
            "canonicalization_profile": "AOS-CBOR-C14N-1",
            "key_custody_level": "HSM_FIPS_140_3",
            "key_id": "hsm-lab-key-2026-ed25519-01",
            "signer_entity_id": "lab-acquisition-station-01",
            "payload_digest": "sha256:" + "a" * 64,
            "external_aad": "ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-v0.1",
            "signature_hex": "b" * 128,
            "signed_at_utc": "2026-02-01T15:00:00Z",
            "revocation_checked": True,
            "exportable_private_key_allowed": False,
        },
        "hardware_attestation": {
            "attestation_type": "PHASE_0_SPEC_DECLARATION_ONLY",
            "instrument_identity_id": "inst-oscilloscope-h01-sn9981",
            "firmware_digest": "sha256:" + "c" * 64,
            "attestation_evidence_digest": "sha256:" + "d" * 64,
            "attestation_verifier_entity_id": "independent-attestation-auditor-02",
            "disjoint_verifier_rule": "signer_entity_id != attestation_verifier_entity_id",
        },
        "custody_controls_beyond_signature": {
            "sample_id": "sample-h01-wafer-lot-07",
            "physical_sample_seal_id": "SEAL-TAMPER-2026-0042",
            "seal_integrity_status": "INTACT",
            "custody_handoff_log_digest": "sha256:" + "e" * 64,
            "custody_chain_continuous": True,
            "dual_control_witness_entity_id": "human-custody-witness-05",
            "raw_capture_immutability_enforced": True,
            "append_only_sequence_monotonic": True,
            "external_time_anchor_type": "AOS_PROVENANCE_ANCHOR",
            "external_time_anchor_digest": "sha256:" + "f" * 64,
            "cherry_picking_prevention_controls": [
                "FULL_RAW_CAPTURE_ARCHIVED",
                "MONOTONIC_RUN_COUNTER",
                "FAILED_RUNS_PRESERVED",
            ],
            "custody_verdict": "CUSTODY_VERIFIED_IN_SCOPE",
        },
        "provenance_composition": {
            "effect_hash_chain_record": {
                "schema_version": "aos.ucf.provenance.v0.1",
                "contract_id": "AOS-PROVENANCE-001",
                "provenance_record_id": "prov-hsac-v01-001",
                "hash_chain_profile": "AOS-EFFECT-HASH-1",
                "previous_record_digest": "sha256:" + "1" * 64,
                "current_record_digest": "sha256:" + "2" * 64,
                "external_checkpoint_digest": "sha256:" + "3" * 64,
                "executor_identity_ref": "lab-acquisition-station-01",
                "independent_verifier_identity_ref": "independent-attestation-auditor-02",
                "self_verification_allowed": False,
                "fail_closed_on_fork_or_wal_corruption": True,
                "wal_tail_truncation_audit_required": True,
                "risk_tier": "R2",
                "recorded_at_utc": "2026-02-01T15:01:00Z",
                "immutable_contract_refs": aos_refs,
            },
            "integrity_trust_assessment": {
                "schema_version": "aos.ucf.provenance.v0.4",
                "contract_id": "AOS-PROVENANCE-001",
                "provenance_record_id": "prov-hsac-v04-001",
                "artifact_digest": "sha256:" + "a" * 64,
                "integrity": "INTACT",
                "trust": "NO_ANCHOR",
                "scope_of_assertion": {
                    "asserted_claims": [
                        "Integridade criptográfica do envelope e da cadeia de custódia em Fase 0."
                    ],
                    "excluded_claims": [
                        "Validação física, homologação industrial ou confiança de âncora externa."
                    ],
                    "trust_anchor_ref": None,
                    "integrity_implies_trust": False,
                },
                "evaluated_at_utc": "2026-02-01T15:02:00Z",
                "immutable_contract_refs": aos_refs,
            },
        },
        "recorded_at_utc": "2026-02-01T15:03:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_ID,
            "hw_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-HW-001.schema.json",
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
            "pqc_transition_policy_contract_id": EXPECTED_PQC_POLICY_ID,
        },
    }


def test_schema_metadata_and_readonly_provenance_composition() -> None:
    schema, prov_schema = _load_schemas()
    _require(
        schema["$schema"] == EXPECTED_DRAFT,
        'Falha de asserção de contrato: schema["$schema"] == EXPECTED_DRAFT',
    )
    _require(
        schema["$id"] == EXPECTED_SCHEMA_ID,
        'Falha de asserção de contrato: schema["$id"] == EXPECTED_SCHEMA_ID',
    )
    _require(
        schema["additionalProperties"] is False,
        'Falha de asserção de contrato: schema["additionalProperties"] is False',
    )
    _require(
        prov_schema["$id"] == EXPECTED_PROVENANCE_ID,
        'Falha de asserção de contrato: prov_schema["$id"] == EXPECTED_PROVENANCE_ID',
    )
    _require(
        schema["x-arkhe-contract"]["immutable_contract_refs"]["pqc_transition_policy"]
        == EXPECTED_PQC_POLICY_ID,
        "Falha de asserção de contrato: immutable_contract_refs.pqc_transition_policy "
        "deve referenciar AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
    )
    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(schema)


def test_valid_signature_attestation_and_custody_record_passes() -> None:
    schema, prov_schema = _load_schemas()
    record = _make_valid_record()
    _require(
        _validate_record(schema, prov_schema, record) == [],
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, record) == []",
    )


def test_broken_seal_cannot_claim_verified_custody() -> None:
    schema, prov_schema = _load_schemas()
    record = _make_valid_record()
    record["custody_controls_beyond_signature"]["seal_integrity_status"] = "BROKEN"
    record["custody_controls_beyond_signature"]["custody_verdict"] = "CUSTODY_VERIFIED_IN_SCOPE"
    _require(
        _validate_record(schema, prov_schema, record),
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, record)",
    )

    # Mas transição fail-closed para QUARANTINED com custody_chain_continuous=False é aceita
    quarantined = _make_valid_record()
    quarantined["custody_controls_beyond_signature"]["seal_integrity_status"] = "BROKEN"
    quarantined["custody_controls_beyond_signature"]["custody_chain_continuous"] = False
    quarantined["custody_controls_beyond_signature"]["custody_verdict"] = "QUARANTINED"
    _require(
        _validate_record(schema, prov_schema, quarantined) == [],
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, quarantined) == []",
    )


def test_dual_control_witness_and_attestation_verifier_must_be_disjoint_and_non_aaca() -> None:
    schema, prov_schema = _load_schemas()

    same_witness = _make_valid_record()
    same_witness["custody_controls_beyond_signature"]["dual_control_witness_entity_id"] = (
        same_witness["signature_envelope"]["signer_entity_id"]
    )
    _require(
        _validate_record(schema, prov_schema, same_witness),
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, same_witness)",
    )

    same_verifier = _make_valid_record()
    same_verifier["hardware_attestation"]["attestation_verifier_entity_id"] = same_verifier[
        "signature_envelope"
    ]["signer_entity_id"]
    _require(
        _validate_record(schema, prov_schema, same_verifier),
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, same_verifier)",
    )

    aaca_witness = _make_valid_record()
    aaca_witness["custody_controls_beyond_signature"]["dual_control_witness_entity_id"] = (
        "AACA-witness-01"
    )
    _require(
        _validate_record(schema, prov_schema, aaca_witness),
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, aaca_witness)",
    )


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("signature_alone_sufficient", True),
        ("integrity_implies_trust", True),
        ("signature_valid_implies_physical_truth", True),
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("PHYSICAL_TESTS", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
        ("authority_eligible", True),
        ("self_verification_allowed", True),
    ],
)
def test_custody_and_phase0_invariants_cannot_be_weakened(field: str, bad_value: Any) -> None:
    schema, prov_schema = _load_schemas()
    record = copy.deepcopy(_make_valid_record())
    record[field] = bad_value
    _require(
        _validate_record(schema, prov_schema, record),
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, record)",
    )


def test_exportable_key_or_unchecked_revocation_fails_closed() -> None:
    schema, prov_schema = _load_schemas()

    exp_key = _make_valid_record()
    exp_key["signature_envelope"]["exportable_private_key_allowed"] = True
    _require(
        _validate_record(schema, prov_schema, exp_key),
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, exp_key)",
    )

    no_rev = _make_valid_record()
    no_rev["signature_envelope"]["revocation_checked"] = False
    _require(
        _validate_record(schema, prov_schema, no_rev),
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, no_rev)",
    )


def test_fallback_unique_items_custody_and_provenance_claims_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercita explicitamente o ramo fallback stdlib para uniqueItems em controles de custódia e claims."""
    monkeypatch.setattr(sys.modules[__name__], "Draft202012Validator", None)
    schema, prov_schema = _load_schemas()

    valid = _make_valid_record()
    _require(
        _validate_record(schema, prov_schema, valid) == [],
        "Falha de asserção de contrato: _validate_record(schema, prov_schema, valid) == []",
    )

    dup_controls = _make_valid_record()
    dup_controls["custody_controls_beyond_signature"]["cherry_picking_prevention_controls"] = [
        "FULL_RAW_CAPTURE_ARCHIVED",
        "FULL_RAW_CAPTURE_ARCHIVED",
    ]
    err_ctrl = _validate_record(schema, prov_schema, dup_controls)
    _require(
        any(
            "$.custody_controls_beyond_signature.cherry_picking_prevention_controls" in err
            and "uniqueItems: true" in err
            for err in err_ctrl
        ),
        "FAIL_CLOSED: fallback deveria rejeitar cherry_picking_prevention_controls duplicados; "
        f"erros={err_ctrl}",
    )

    dup_asserted = _make_valid_record()
    dup_asserted["provenance_composition"]["integrity_trust_assessment"]["scope_of_assertion"][
        "asserted_claims"
    ] = ["Claim duplicado.", "Claim duplicado."]
    err_asserted = _validate_record(schema, prov_schema, dup_asserted)
    _require(
        any("asserted_claims" in err and "uniqueItems: true" in err for err in err_asserted),
        f"FAIL_CLOSED: fallback deveria rejeitar asserted_claims duplicados; erros={err_asserted}",
    )

    dup_excluded = _make_valid_record()
    dup_excluded["provenance_composition"]["integrity_trust_assessment"]["scope_of_assertion"][
        "excluded_claims"
    ] = ["Exclusão duplicada.", "Exclusão duplicada."]
    err_excluded = _validate_record(schema, prov_schema, dup_excluded)
    _require(
        any("excluded_claims" in err and "uniqueItems: true" in err for err in err_excluded),
        f"FAIL_CLOSED: fallback deveria rejeitar excluded_claims duplicados; erros={err_excluded}",
    )


def test_pqc_cutoff_2028_rejects_pure_ed25519_signing_fail_closed() -> None:
    """Valida trava fail-closed de corte 2028-01-01 (AOS-PQC-TRANSITION-POLICY-v0.1)."""
    schema, prov_schema = _load_schemas()

    for post_cutoff_ts in ("2028-01-01T00:00:00.000000000Z", "2028-01-01T00:00:00Z"):
        pure_ed25519_post = _make_valid_record()
        pure_ed25519_post["signature_envelope"]["signature_profile"] = "COSE_SIGN1_ED25519_PURE"
        pure_ed25519_post["signature_envelope"]["signed_at_utc"] = post_cutoff_ts
        errors = _validate_record(schema, prov_schema, pure_ed25519_post)
        _require(
            bool(errors),
            "FAIL_CLOSED: assinatura Ed25519 pura pós-2028-01-01 deve ser rejeitada "
            f"(signed_at_utc={post_cutoff_ts!r}).",
        )
        _require(
            any("ED25519_SIGN_DISALLOWED_POST_2028" in err for err in errors),
            f"Esperado código ED25519_SIGN_DISALLOWED_POST_2028; erros={errors}",
        )

        decision = hw_verifier.evaluate_hardware_signature_pqc_policy(
            "COSE_SIGN1_ED25519_PURE",
            post_cutoff_ts,
            operation="sign",
            usage_mode="standard",
        )
        _require(not decision.allowed, "evaluate_hardware_signature_pqc_policy deve bloquear sign")
        _require(
            decision.rejection_code == "ED25519_SIGN_DISALLOWED_POST_2028",
            f"Código de rejeição inesperado: {decision.rejection_code!r}",
        )

    for allowed_profile in ("HYBRID_ED25519_ML_DSA_65", "ML_DSA_65_FIPS_204"):
        pqc_post = _make_valid_record()
        pqc_post["signature_envelope"]["signature_profile"] = allowed_profile
        pqc_post["signature_envelope"]["signed_at_utc"] = "2028-01-01T00:00:00.000000000Z"
        pqc_errors = _validate_record(schema, prov_schema, pqc_post)
        _require(
            pqc_errors == [],
            f"Perfil PQC {allowed_profile!r} pós-2028 deveria ser aceito; erros={pqc_errors}",
        )

    # Artefatos assinados antes de 2028-01-01 preservam verificação legada (legacy-use).
    pre_cutoff_ts = "2027-12-31T23:59:59.999999999Z"
    pre_cutoff_record = _make_valid_record()
    pre_cutoff_record["signature_envelope"]["signature_profile"] = "COSE_SIGN1_ED25519_PURE"
    pre_cutoff_record["signature_envelope"]["signed_at_utc"] = pre_cutoff_ts
    _require(
        _validate_record(schema, prov_schema, pre_cutoff_record) == [],
        "Assinatura Ed25519 pura pré-corte (2027-12-31T23:59:59.999999999Z) deve permanecer válida.",
    )
    legacy_verify = hw_verifier.evaluate_hardware_signature_pqc_policy(
        "COSE_SIGN1_ED25519_PURE",
        pre_cutoff_ts,
        operation="verify",
        usage_mode="legacy-use",
    )
    _require(
        legacy_verify.allowed and legacy_verify.verdict == "ALLOW_LEGACY_VERIFY_ONLY",
        f"Verificação legada pré-corte deve ser preservada; decisão={legacy_verify}",
    )
    post_legacy_verify = hw_verifier.evaluate_hardware_signature_pqc_policy(
        "COSE_SIGN1_ED25519_PURE",
        "2028-01-01T00:00:00.000000000Z",
        operation="verify",
        usage_mode="legacy-use",
    )
    _require(
        not post_legacy_verify.allowed
        and post_legacy_verify.rejection_code == "ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID",
        f"Verificação legacy-use pós-corte deve falhar fechado; decisão={post_legacy_verify}",
    )
