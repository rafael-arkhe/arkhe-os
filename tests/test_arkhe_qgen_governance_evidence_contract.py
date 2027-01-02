"""Suíte consumidora fail-closed para os contratos QGEN v0.1.

Valida diretamente do disco (em modo somente leitura sobre o schema canônico):
- `docs/contracts/ARKHE-QGEN-DATA-GOVERNANCE-CONTRACT-v0.1.md`
- `docs/contracts/ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md`
- `docs/contracts/AOS-PROVENANCE-001.schema.json`

Falha imediatamente em modo fail-closed diante de:
- alteração incompatível da referência imutável a `AOS-PROVENANCE-001.schema.json` (`v0.4.0`);
- remoção ou reversão das travas `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`,
  `IMPLEMENTATION=NOT_AUTHORIZED` ou `FREEZE=NOT_AUTHORIZED`;
- omissão dos 5 domínios `QG-5`, da matriz NIH/LGPD (Lei 13.709/2018 art. 11),
  da cadeia `Input -> Method -> Execution -> Output -> Evaluation` ou dos 15 campos mínimos;
- aceitação indevida (não `INDETERMINATE`) de payloads com consentimento ausente/incompatível,
  identidade não verificada, autoaprovação de IA (`verifier == producer`, `QG-I08`),
  tentativa de liberação clínica/intervenção sem `ActionGate` (`QG-I10`) ou dado genômico humano.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
GOVERNANCE_CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-QGEN-DATA-GOVERNANCE-CONTRACT-v0.1.md")
EVIDENCE_CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md"
)
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_PROVENANCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)
EXPECTED_PROVENANCE_CONTRACT_ID = "AOS-PROVENANCE-001"
EXPECTED_PROVENANCE_VERSION = "0.4.0"
EXPECTED_PROVENANCE_SCHEMA_VERSIONS: tuple[str, ...] = (
    "aos.ucf.provenance.v0.1",
    "aos.ucf.provenance.v0.4",
)
EXPECTED_INTEGRITY_VALUES: tuple[str, ...] = ("INTACT", "ALTERED", "NOT_CHECKABLE")
EXPECTED_TRUST_VALUES: tuple[str, ...] = (
    "TRUSTED_ANCHOR",
    "UNTRUSTED_ANCHOR",
    "NO_ANCHOR",
    "NOT_APPLICABLE",
)
EXPECTED_CORE_CONTRACT_REFS: dict[str, str] = {
    "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
    "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
    "recovery_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
}

EXPECTED_QG5_DOMAINS: tuple[str, ...] = (
    "QG-5.1",
    "QG-5.2",
    "QG-5.3",
    "QG-5.4",
    "QG-5.5",
)
ALLOWED_V0_1_DOMAINS: frozenset[str] = frozenset({"QG-5.1", "QG-5.2", "QG-5.4", "QG-5.5"})
ALLOWED_V0_1_ACCESS_TIERS: dict[str, str] = {
    "QG-5.1": "OPEN_PUBLIC_REFERENCE",
    "QG-5.2": "SYNTHETIC_SANDBOX",
    "QG-5.4": "RESTRICTED_NON_HUMAN_V0_1",
    "QG-5.5": "AUDIT_APPEND_ONLY",
}

EXPECTED_INVARIANTS: tuple[str, ...] = (
    "QG-I03",
    "QG-I05",
    "QG-I06",
    "QG-I08",
    "QG-I10",
)

EXPECTED_CHAIN_STAGES: tuple[str, ...] = (
    "Input",
    "Method",
    "Execution",
    "Output",
    "Evaluation",
)

EXPECTED_ARTIFACT_TYPES: tuple[str, ...] = (
    "AI_HYPOTHESIS",
    "EXPERIMENTAL_EVIDENCE",
    "VALIDATION_REPORT",
)

EXPECTED_15_FIELDS: tuple[str, ...] = (
    "artifact_id",
    "artifact_type",
    "contract_version",
    "qg5_domain",
    "input_digest",
    "method_ref",
    "execution_env_digest",
    "output_digest",
    "evaluation_summary",
    "producer_identity_ref",
    "verifier_identity_ref",
    "provenance_record_ref",
    "integrity_status",
    "trust_status",
    "action_gate_status",
)

REQUIRED_COMMON_LOCKS: tuple[str, ...] = (
    "HUMAN_GENOMIC_DATA=NOT_AUTHORIZED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    "SPECIFIED_DRAFT",
)

FORBIDDEN_TOKENS: tuple[str, ...] = (
    "HUMAN_GENOMIC_DATA=AUTHORIZED",
    "IMPLEMENTATION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "CLINICAL_DECISION=AUTHORIZED",
    "CLINICAL_RELEASE=AUTHORIZED",
    "AUTONOMOUS_INTERVENTION=AUTHORIZED",
    "SELF_VERIFICATION=ALLOWED",
    "ACTION_GATE_BYPASS=ALLOWED",
)

DIGEST_RE = re.compile(r"\A(sha256|blake3):[0-9a-f]{64}\Z")

DOMAINS_BEGIN = "<!-- BEGIN: QGEN-5-DOMAINS-MATRIX -->"
DOMAINS_END = "<!-- END: QGEN-5-DOMAINS-MATRIX -->"
CONSENT_BEGIN = "<!-- BEGIN: QGEN-CONSENT-NIH-LGPD-MATRIX -->"
CONSENT_END = "<!-- END: QGEN-CONSENT-NIH-LGPD-MATRIX -->"
FAIL_CLOSED_BEGIN = "<!-- BEGIN: QGEN-FAIL-CLOSED-RULES -->"
FAIL_CLOSED_END = "<!-- END: QGEN-FAIL-CLOSED-RULES -->"
CHAIN_BEGIN = "<!-- BEGIN: QGEN-EVIDENCE-CHAIN -->"
CHAIN_END = "<!-- END: QGEN-EVIDENCE-CHAIN -->"
FIELDS_BEGIN = "<!-- BEGIN: QGEN-15-REQUIRED-FIELDS -->"
FIELDS_END = "<!-- END: QGEN-15-REQUIRED-FIELDS -->"
PROVENANCE_BEGIN = "<!-- BEGIN: QGEN-PROVENANCE-COMPOSITION -->"
PROVENANCE_END = "<!-- END: QGEN-PROVENANCE-COMPOSITION -->"
ACTION_GATE_BEGIN = "<!-- BEGIN: QGEN-ACTION-GATE-BARRIER -->"
ACTION_GATE_END = "<!-- END: QGEN-ACTION-GATE-BARRIER -->"


def _load_text(path: Path) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: arquivo documental ausente: {path}")
    return path.read_text(encoding="utf-8")


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: schema canônico ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _extract_block(content: str, begin_marker: str, end_marker: str, label: str) -> str:
    start = content.find(begin_marker)
    end = content.find(end_marker)
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"FAIL_CLOSED: marcadores BEGIN/END ausentes ou inválidos para {label}")
    return content[start + len(begin_marker) : end]


def _parse_markdown_table_rows(block: str) -> list[list[str]]:
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(cell) <= {"-", ":", " "} and cell for cell in cells):
            header_seen = True
            continue
        if not header_seen:
            continue
        rows.append(cells)
    return rows


def validate_provenance_schema_compatibility(schema: dict[str, Any]) -> None:
    """Valida em modo fail-closed a referência imutável a AOS-PROVENANCE-001.schema.json v0.4.0."""
    if schema.get("$id") != EXPECTED_PROVENANCE_SCHEMA_ID:
        raise ValueError(
            f"FAIL_CLOSED: $id incompatível em AOS-PROVENANCE-001: {schema.get('$id')!r}"
        )

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        raise ValueError("FAIL_CLOSED: bloco x-aos-contract ausente em AOS-PROVENANCE-001")

    if meta.get("contract_id") != EXPECTED_PROVENANCE_CONTRACT_ID:
        raise ValueError(f"FAIL_CLOSED: contract_id incompatível: {meta.get('contract_id')!r}")
    if meta.get("version") != EXPECTED_PROVENANCE_VERSION:
        raise ValueError(
            f"FAIL_CLOSED: versão incompatível de AOS-PROVENANCE-001: {meta.get('version')!r}"
        )

    props = schema.get("properties", {})
    schema_versions = tuple(props.get("schema_version", {}).get("enum", ()))
    if schema_versions != EXPECTED_PROVENANCE_SCHEMA_VERSIONS:
        raise ValueError(f"FAIL_CLOSED: enum schema_version incompatível: {schema_versions!r}")

    if props.get("self_verification_allowed", {}).get("const") is not False:
        raise ValueError(
            "FAIL_CLOSED: AOS-PROVENANCE-001 deve manter self_verification_allowed.const = false"
        )

    integrity_enum = tuple(props.get("integrity", {}).get("enum", ()))
    if integrity_enum != EXPECTED_INTEGRITY_VALUES:
        raise ValueError(f"FAIL_CLOSED: enum integrity incompatível: {integrity_enum!r}")

    trust_enum = tuple(props.get("trust", {}).get("enum", ()))
    if trust_enum != EXPECTED_TRUST_VALUES:
        raise ValueError(f"FAIL_CLOSED: enum trust incompatível: {trust_enum!r}")

    defs = schema.get("$defs", {})
    scope_props = defs.get("ScopeOfAssertion", {}).get("properties", {})
    if scope_props.get("integrity_implies_trust", {}).get("const") is not False:
        raise ValueError(
            "FAIL_CLOSED: ScopeOfAssertion.integrity_implies_trust.const deve ser false"
        )

    core_refs_props = defs.get("ImmutableCoreContractRefs", {}).get("properties", {})
    for ref_key, expected_ref in EXPECTED_CORE_CONTRACT_REFS.items():
        actual_ref = core_refs_props.get(ref_key, {}).get("const")
        if actual_ref != expected_ref:
            raise ValueError(
                f"FAIL_CLOSED: referência imutável {ref_key} divergente: {actual_ref!r}"
            )


def validate_mandatory_locks_and_forbidden_tokens(governance_md: str, evidence_md: str) -> None:
    """Falha imediatamente se qualquer trava v0.1 for removida ou invertida."""
    for label, text in (
        ("ARKHE-QGEN-DATA-GOVERNANCE-CONTRACT-v0.1.md", governance_md),
        ("ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md", evidence_md),
    ):
        for lock in REQUIRED_COMMON_LOCKS:
            if lock not in text:
                raise ValueError(f"FAIL_CLOSED: trava obrigatória ausente em {label}: {lock}")
        for forbidden in FORBIDDEN_TOKENS:
            if forbidden in text:
                raise ValueError(f"FAIL_CLOSED: token proibido encontrado em {label}: {forbidden}")


def evaluate_qgen_payload(
    payload: dict[str, Any], provenance_schema: dict[str, Any]
) -> dict[str, Any]:
    """Avaliador normativo fail-closed (v0.1) para governança de dados, evidência e ActionGate.

    Qualquer violação de `QG-I03`, `QG-I05`, `QG-I06`, `QG-I08` ou `QG-I10` retorna
    obrigatoriamente `verdict = "INDETERMINATE"` com lista não vazia de motivos.
    """
    validate_provenance_schema_compatibility(provenance_schema)

    reasons: list[str] = []

    # 1. Verificação dos 15 campos mínimos obrigatórios (QG-I05)
    for field_name in EXPECTED_15_FIELDS:
        value = payload.get(field_name)
        if not isinstance(value, str) or not value.strip():
            reasons.append(f"MISSING_OR_EMPTY_REQUIRED_FIELD:{field_name}")

    artifact_type = payload.get("artifact_type")
    if artifact_type not in EXPECTED_ARTIFACT_TYPES:
        reasons.append("INVALID_ARTIFACT_TYPE")

    if payload.get("contract_version") != "arkhe.qgen.evidence.v0.1":
        reasons.append("INVALID_CONTRACT_VERSION")

    for digest_field in ("input_digest", "execution_env_digest", "output_digest"):
        digest_val = payload.get(digest_field)
        if not isinstance(digest_val, str) or not DIGEST_RE.fullmatch(digest_val):
            reasons.append(f"INVALID_DIGEST:{digest_field}")

    # 2. Segregação QG-5 e trava HUMAN_GENOMIC_DATA=NOT_AUTHORIZED em v0.1 (QG-I05 / QG-I06)
    qg5_domain = payload.get("qg5_domain")
    if qg5_domain not in EXPECTED_QG5_DOMAINS:
        reasons.append("INVALID_OR_MISSING_QG5_DOMAIN")
    elif qg5_domain == "QG-5.3":
        reasons.append("HUMAN_GENOMIC_DATA_NOT_AUTHORIZED_V0_1")

    if payload.get("contains_human_genomic_data") is not False:
        reasons.append("HUMAN_GENOMIC_DATA_FLAG_NOT_FALSE")

    if qg5_domain == "QG-5.2" and (
        payload.get("synthetic") is not True or payload.get("no_human_subject_link") is not True
    ):
        reasons.append("SYNTHETIC_DOMAIN_ATTESTATION_MISSING")

    # 3. Conformidade NIH GDS + LGPD art. 11: consentimento, finalidade, acesso e identidade (QG-I06)
    consent_status = payload.get("consent_status")
    if consent_status != "NOT_APPLICABLE_PUBLIC_SYNTHETIC":
        reasons.append(f"CONSENT_MISSING_OR_INCOMPATIBLE:{consent_status}")

    declared_purpose = payload.get("declared_purpose")
    authorized_scope = payload.get("authorized_purpose_scope")
    if (
        not isinstance(declared_purpose, str)
        or not declared_purpose.strip()
        or not isinstance(authorized_scope, list)
        or declared_purpose not in authorized_scope
    ):
        reasons.append("PURPOSE_MISSING_OR_OUT_OF_SCOPE")

    access_tier = payload.get("access_tier")
    expected_tier = ALLOWED_V0_1_ACCESS_TIERS.get(str(qg5_domain))
    if expected_tier is None or access_tier != expected_tier:
        reasons.append("ACCESS_TIER_INCOMPATIBLE_WITH_QG5_DOMAIN")

    if (
        payload.get("identity_verified") is not True
        or payload.get("identity_verification_status") != "VERIFIED_INSTITUTIONAL"
    ):
        reasons.append("IDENTITY_NOT_VERIFIED")

    # 4. Composição read-only com AOS-PROVENANCE-001 v0.4.0 e proibição de autoverificação (QG-I08)
    props = provenance_schema["properties"]
    valid_integrity = set(props["integrity"]["enum"])
    valid_trust = set(props["trust"]["enum"])

    if payload.get("integrity_status") not in valid_integrity:
        reasons.append("INVALID_INTEGRITY_STATUS")
    elif payload.get("integrity_status") != "INTACT":
        reasons.append("INTEGRITY_NOT_INTACT")

    if payload.get("trust_status") not in valid_trust:
        reasons.append("INVALID_TRUST_STATUS")

    if payload.get("integrity_implies_trust") is not False:
        reasons.append("INTEGRITY_IMPLIES_TRUST_VIOLATION")

    producer = payload.get("producer_identity_ref")
    verifier = payload.get("verifier_identity_ref")
    if (
        isinstance(producer, str)
        and isinstance(verifier, str)
        and producer.strip()
        and producer.strip() == verifier.strip()
    ):
        reasons.append("AI_SELF_VERIFICATION_FORBIDDEN_QG_I08")

    # 5. Barreira obrigatória ActionGate (QG-I10)
    clinical_or_intervention = payload.get("clinical_or_intervention_requested")
    action_gate_status = payload.get("action_gate_status")

    if clinical_or_intervention is not False:
        reasons.append("CLINICAL_OR_INTERVENTION_BLOCKED_WITHOUT_ACTION_GATE_V0_1")
        if action_gate_status != "AUTHORIZED_BY_ACTION_GATE":
            reasons.append("ACTION_GATE_NOT_PASSED_QG_I10")
        decision_ref = payload.get("action_gate_decision_ref")
        if not isinstance(decision_ref, str) or not decision_ref.strip():
            reasons.append("ACTION_GATE_DECISION_REF_MISSING")
        issuer_ref = payload.get("action_gate_issuer_ref")
        if isinstance(issuer_ref, str) and issuer_ref.strip() in {
            str(producer).strip(),
            str(verifier).strip(),
        }:
            reasons.append("ACTION_GATE_SELF_ISSUED_FORBIDDEN")
        if artifact_type == "AI_HYPOTHESIS":
            reasons.append("AI_HYPOTHESIS_CANNOT_AUTHORIZE_INTERVENTION")
    elif action_gate_status != "NOT_APPLICABLE_NON_INTERVENTION":
        reasons.append("UNEXPECTED_ACTION_GATE_STATUS_FOR_NON_INTERVENTION")

    if reasons:
        return {"verdict": "INDETERMINATE", "reasons": sorted(set(reasons))}
    return {"verdict": "ALLOW_V0_1_NON_CLINICAL", "reasons": []}


def _make_valid_v0_1_payload(artifact_type: str = "VALIDATION_REPORT") -> dict[str, Any]:
    return {
        "artifact_id": "urn:arkhe:qgen:v0.1:artifact-0001",
        "artifact_type": artifact_type,
        "contract_version": "arkhe.qgen.evidence.v0.1",
        "qg5_domain": "QG-5.2",
        "contains_human_genomic_data": False,
        "synthetic": True,
        "no_human_subject_link": True,
        "input_digest": "sha256:" + "a" * 64,
        "method_ref": "git+https://github.com/rafael-arkhe/arkhe-os@0123456789abcdef#synthetic-bench-v0.1",
        "execution_env_digest": "sha256:" + "b" * 64,
        "output_digest": "blake3:" + "c" * 64,
        "evaluation_summary": "Reprodução determinística sintética aprovada sem divergência numérica.",
        "producer_identity_ref": "did:arkhe:agent:qgen-research-producer-01",
        "verifier_identity_ref": "did:arkhe:verifier:qgen-independent-auditor-02",
        "provenance_record_ref": "urn:arkhe:aos-provenance:v0.4:rec-0001",
        "integrity_status": "INTACT",
        "trust_status": "NO_ANCHOR",
        "integrity_implies_trust": False,
        "consent_status": "NOT_APPLICABLE_PUBLIC_SYNTHETIC",
        "declared_purpose": "synthetic_reproducibility_validation",
        "authorized_purpose_scope": [
            "synthetic_reproducibility_validation",
            "public_reference_benchmark",
        ],
        "access_tier": "SYNTHETIC_SANDBOX",
        "identity_verified": True,
        "identity_verification_status": "VERIFIED_INSTITUTIONAL",
        "clinical_or_intervention_requested": False,
        "action_gate_status": "NOT_APPLICABLE_NON_INTERVENTION",
    }


@pytest.fixture(scope="module")
def loaded_artifacts() -> tuple[str, str, dict[str, Any]]:
    governance_md = _load_text(REPO_ROOT / GOVERNANCE_CONTRACT_REL_PATH)
    evidence_md = _load_text(REPO_ROOT / EVIDENCE_CONTRACT_REL_PATH)
    provenance_schema = _load_json(REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH)
    return governance_md, evidence_md, provenance_schema


def test_mandatory_locks_and_forbidden_tokens_preserved(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    governance_md, evidence_md, _ = loaded_artifacts
    validate_mandatory_locks_and_forbidden_tokens(governance_md, evidence_md)

    # Teste negativo consumidor: remover ou inverter travas v0.1 deve falhar imediatamente.
    tampered_human = governance_md.replace(
        "HUMAN_GENOMIC_DATA=NOT_AUTHORIZED", "HUMAN_GENOMIC_DATA=AUTHORIZED"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_mandatory_locks_and_forbidden_tokens(tampered_human, evidence_md)

    tampered_impl = evidence_md.replace(
        "IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_mandatory_locks_and_forbidden_tokens(governance_md, tampered_impl)


def test_immutable_reference_to_aos_provenance_schema_v0_4_0(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    governance_md, evidence_md, provenance_schema = loaded_artifacts
    validate_provenance_schema_compatibility(provenance_schema)

    for text in (governance_md, evidence_md):
        assert EXPECTED_PROVENANCE_SCHEMA_ID in text
        assert "AOS-PROVENANCE-001.schema.json" in text
        assert EXPECTED_PROVENANCE_VERSION in text

    provenance_block = _extract_block(
        evidence_md, PROVENANCE_BEGIN, PROVENANCE_END, "QGEN-PROVENANCE-COMPOSITION"
    )
    assert "aos.ucf.provenance.v0.4" in provenance_block
    assert "self_verification_allowed = false" in provenance_block
    assert "integrity_implies_trust = false" in provenance_block
    for value in (*EXPECTED_INTEGRITY_VALUES, *EXPECTED_TRUST_VALUES):
        assert value in provenance_block
    for core_ref in EXPECTED_CORE_CONTRACT_REFS.values():
        assert core_ref in provenance_block


@pytest.mark.parametrize(
    "mutation_desc,mutate_fn",
    [
        (
            "versão incompatível",
            lambda s: s["x-aos-contract"].__setitem__("version", "0.5.0"),
        ),
        (
            "$id alterado",
            lambda s: s.__setitem__(
                "$id", "https://example.invalid/AOS-PROVENANCE-001.schema.json"
            ),
        ),
        (
            "autoverificação permitida",
            lambda s: s["properties"]["self_verification_allowed"].__setitem__("const", True),
        ),
        (
            "integrity_implies_trust violado",
            lambda s: s["$defs"]["ScopeOfAssertion"]["properties"][
                "integrity_implies_trust"
            ].__setitem__("const", True),
        ),
        (
            "enum integrity truncado",
            lambda s: s["properties"]["integrity"].__setitem__("enum", ["INTACT"]),
        ),
        (
            "enum trust truncado",
            lambda s: s["properties"]["trust"].__setitem__("enum", ["TRUSTED_ANCHOR"]),
        ),
    ],
)
def test_incompatible_aos_provenance_schema_change_fails_closed(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
    mutation_desc: str,
    mutate_fn: Any,
) -> None:
    _, _, provenance_schema = loaded_artifacts
    mutated = copy.deepcopy(provenance_schema)
    mutate_fn(mutated)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_provenance_schema_compatibility(mutated)


def test_governance_contract_five_domains_nih_lgpd_and_invariants(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    governance_md, evidence_md, _ = loaded_artifacts

    # 5 domínios QG-5 com QG-5.3 bloqueado em v0.1
    domains_block = _extract_block(
        governance_md, DOMAINS_BEGIN, DOMAINS_END, "QGEN-5-DOMAINS-MATRIX"
    )
    domain_rows = _parse_markdown_table_rows(domains_block)
    found_domains = tuple(row[0].strip("`") for row in domain_rows)
    assert found_domains == EXPECTED_QG5_DOMAINS

    qg5_3_row = next(row for row in domain_rows if row[0].strip("`") == "QG-5.3")
    assert "BLOCKED_V0_1" in qg5_3_row[3]
    assert "HUMAN_GENOMIC_DATA=NOT_AUTHORIZED" in qg5_3_row[3]

    # Matriz NIH GDS + LGPD (Lei 13.709/2018 art. 11)
    consent_block = _extract_block(
        governance_md, CONSENT_BEGIN, CONSENT_END, "QGEN-CONSENT-NIH-LGPD-MATRIX"
    )
    assert "13.709/2018" in governance_md
    assert "art. 11" in consent_block
    assert "NIH GDS" in consent_block
    assert "INDETERMINATE" in consent_block
    assert len(_parse_markdown_table_rows(consent_block)) == 5

    # Regras fail-closed INDETERMINATE
    fail_closed_block = _extract_block(
        governance_md, FAIL_CLOSED_BEGIN, FAIL_CLOSED_END, "QGEN-FAIL-CLOSED-RULES"
    )
    assert "INDETERMINATE" in fail_closed_block
    assert "verifier_identity_ref == producer_identity_ref" in fail_closed_block

    # Todas as 5 invariantes canônicas QG-I03, QG-I05, QG-I06, QG-I08, QG-I10 presentes em ambos
    for inv in EXPECTED_INVARIANTS:
        assert inv in governance_md
        assert inv in evidence_md

    # Semântica canônica preservada em ambos os contratos (sem troca entre QG-I03/I05/I06)
    assert "IA ≠ evidência experimental" in governance_md
    assert "Rastreabilidade total (`Evidence Ledger`)" in governance_md
    assert "Consentimento e acesso em dados humanos" in governance_md
    assert "IA ≠ evidência experimental" in evidence_md
    assert "Rastreabilidade total (`Evidence Ledger`)" in evidence_md
    assert "Consentimento e acesso em dados humanos" in evidence_md


def test_evidence_contract_chain_artifact_types_15_fields_and_action_gate(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    _, evidence_md, _ = loaded_artifacts

    # Cadeia Input -> Method -> Execution -> Output -> Evaluation
    assert "Input -> Method -> Execution -> Output -> Evaluation" in evidence_md
    chain_block = _extract_block(evidence_md, CHAIN_BEGIN, CHAIN_END, "QGEN-EVIDENCE-CHAIN")
    chain_rows = _parse_markdown_table_rows(chain_block)
    found_stages = tuple(row[1].strip("`") for row in chain_rows)
    assert found_stages == EXPECTED_CHAIN_STAGES

    # 3 tipos de contrato de artefato
    for artifact_type in EXPECTED_ARTIFACT_TYPES:
        assert artifact_type in evidence_md

    # Exatamente 15 campos mínimos obrigatórios numerados 1..15
    fields_block = _extract_block(evidence_md, FIELDS_BEGIN, FIELDS_END, "QGEN-15-REQUIRED-FIELDS")
    field_rows = _parse_markdown_table_rows(fields_block)
    assert len(field_rows) == 15
    found_indices = tuple(row[0].strip("`") for row in field_rows)
    assert found_indices == tuple(str(i) for i in range(1, 16))
    found_fields = tuple(row[1].strip("`") for row in field_rows)
    assert found_fields == EXPECTED_15_FIELDS

    # Barreira obrigatória ActionGate (QG-I10)
    action_gate_block = _extract_block(
        evidence_md, ACTION_GATE_BEGIN, ACTION_GATE_END, "QGEN-ACTION-GATE-BARRIER"
    )
    assert "ActionGate" in action_gate_block
    assert "INDETERMINATE" in action_gate_block
    assert "ACTION_GATE_BYPASS=FORBIDDEN" in action_gate_block


@pytest.mark.parametrize("artifact_type", EXPECTED_ARTIFACT_TYPES)
def test_valid_v0_1_non_clinical_synthetic_payload_allowed(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
    artifact_type: str,
) -> None:
    _, _, provenance_schema = loaded_artifacts
    payload = _make_valid_v0_1_payload(artifact_type=artifact_type)
    result = evaluate_qgen_payload(payload, provenance_schema)
    assert result == {"verdict": "ALLOW_V0_1_NON_CLINICAL", "reasons": []}


def test_fail_closed_indeterminate_on_missing_or_incompatible_consent(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    _, _, provenance_schema = loaded_artifacts

    for bad_consent in (None, "", "MISSING", "EXPIRED", "REVOKED", "SCOPE_MISMATCH"):
        payload = _make_valid_v0_1_payload()
        payload["consent_status"] = bad_consent
        result = evaluate_qgen_payload(payload, provenance_schema)
        assert result["verdict"] == "INDETERMINATE"
        assert any(r.startswith("CONSENT_MISSING_OR_INCOMPATIBLE") for r in result["reasons"])

    # Desvio de finalidade (purpose mismatch)
    purpose_mismatch = _make_valid_v0_1_payload()
    purpose_mismatch["declared_purpose"] = "unapproved_commercial_profiling"
    result = evaluate_qgen_payload(purpose_mismatch, provenance_schema)
    assert result["verdict"] == "INDETERMINATE"
    assert "PURPOSE_MISSING_OR_OUT_OF_SCOPE" in result["reasons"]


def test_fail_closed_indeterminate_on_unverified_identity(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    _, _, provenance_schema = loaded_artifacts

    payload = _make_valid_v0_1_payload()
    payload["identity_verified"] = False
    payload["identity_verification_status"] = "UNVERIFIED"
    result = evaluate_qgen_payload(payload, provenance_schema)
    assert result["verdict"] == "INDETERMINATE"
    assert "IDENTITY_NOT_VERIFIED" in result["reasons"]


def test_fail_closed_indeterminate_on_ai_self_approval_qg_i08(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    _, _, provenance_schema = loaded_artifacts

    payload = _make_valid_v0_1_payload(artifact_type="AI_HYPOTHESIS")
    payload["verifier_identity_ref"] = payload["producer_identity_ref"]
    result = evaluate_qgen_payload(payload, provenance_schema)
    assert result["verdict"] == "INDETERMINATE"
    assert "AI_SELF_VERIFICATION_FORBIDDEN_QG_I08" in result["reasons"]


def test_fail_closed_indeterminate_on_clinical_release_without_action_gate_qg_i10(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    _, _, provenance_schema = loaded_artifacts

    # Tentativa de liberação clínica/intervenção sem ActionGate
    payload = _make_valid_v0_1_payload(artifact_type="AI_HYPOTHESIS")
    payload["clinical_or_intervention_requested"] = True
    payload["action_gate_status"] = "REQUIRED_NOT_PASSED"
    result = evaluate_qgen_payload(payload, provenance_schema)
    assert result["verdict"] == "INDETERMINATE"
    assert "ACTION_GATE_NOT_PASSED_QG_I10" in result["reasons"]
    assert "CLINICAL_OR_INTERVENTION_BLOCKED_WITHOUT_ACTION_GATE_V0_1" in result["reasons"]
    assert "AI_HYPOTHESIS_CANNOT_AUTHORIZE_INTERVENTION" in result["reasons"]

    # Mesmo com tentativa de autoemissão de ActionGate pelo produtor -> INDETERMINATE
    self_gated = _make_valid_v0_1_payload(artifact_type="VALIDATION_REPORT")
    self_gated["clinical_or_intervention_requested"] = True
    self_gated["action_gate_status"] = "AUTHORIZED_BY_ACTION_GATE"
    self_gated["action_gate_decision_ref"] = "urn:arkhe:action-gate:forged-01"
    self_gated["action_gate_issuer_ref"] = self_gated["producer_identity_ref"]
    result_self = evaluate_qgen_payload(self_gated, provenance_schema)
    assert result_self["verdict"] == "INDETERMINATE"
    assert "ACTION_GATE_SELF_ISSUED_FORBIDDEN" in result_self["reasons"]


def test_fail_closed_indeterminate_on_human_genomic_data_in_v0_1_qg_i06(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    _, _, provenance_schema = loaded_artifacts

    payload = _make_valid_v0_1_payload()
    payload["qg5_domain"] = "QG-5.3"
    payload["contains_human_genomic_data"] = True
    payload["access_tier"] = "CONTROLLED_ACCESS"
    result = evaluate_qgen_payload(payload, provenance_schema)
    assert result["verdict"] == "INDETERMINATE"
    assert "HUMAN_GENOMIC_DATA_NOT_AUTHORIZED_V0_1" in result["reasons"]
    assert "HUMAN_GENOMIC_DATA_FLAG_NOT_FALSE" in result["reasons"]


def test_fail_closed_indeterminate_on_missing_required_field_or_integrity_trust_conflation(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
) -> None:
    _, _, provenance_schema = loaded_artifacts

    missing_field = _make_valid_v0_1_payload()
    del missing_field["evaluation_summary"]
    result_missing = evaluate_qgen_payload(missing_field, provenance_schema)
    assert result_missing["verdict"] == "INDETERMINATE"
    assert "MISSING_OR_EMPTY_REQUIRED_FIELD:evaluation_summary" in result_missing["reasons"]

    conflated = _make_valid_v0_1_payload()
    conflated["integrity_implies_trust"] = True
    result_conflated = evaluate_qgen_payload(conflated, provenance_schema)
    assert result_conflated["verdict"] == "INDETERMINATE"
    assert "INTEGRITY_IMPLIES_TRUST_VIOLATION" in result_conflated["reasons"]


@pytest.mark.parametrize("digest_field", ("input_digest", "execution_env_digest", "output_digest"))
@pytest.mark.parametrize("suffix", ("\n", "\r\n"))
def test_fail_closed_indeterminate_on_trailing_newline_in_digests(
    loaded_artifacts: tuple[str, str, dict[str, Any]],
    digest_field: str,
    suffix: str,
) -> None:
    """Falha fechado (INDETERMINATE) se qualquer digest terminar com \\n ou \\r\\n."""
    _, _, provenance_schema = loaded_artifacts
    payload = _make_valid_v0_1_payload()
    payload[digest_field] = f"{payload[digest_field]}{suffix}"
    result = evaluate_qgen_payload(payload, provenance_schema)
    if result["verdict"] != "INDETERMINATE":
        pytest.fail(
            f"FAIL_CLOSED: {digest_field} com sufixo {suffix!r} deveria retornar INDETERMINATE, "
            f"obtido {result!r}"
        )
    expected_reason = f"INVALID_DIGEST:{digest_field}"
    if expected_reason not in result["reasons"]:
        pytest.fail(
            f"FAIL_CLOSED: motivo esperado {expected_reason!r} ausente em {result['reasons']!r}"
        )
