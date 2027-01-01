"""Suíte consumidora fail-closed da camada de Arbitragem Semântica UCF (PSDL + ArbitrationRecord).

Valida:
- `docs/contracts/ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json` (Draft 2020-12, fechado);
- `docs/contracts/ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json` (Draft 2020-12, fechado);
- `docs/contracts/ARKHE-OS-PSDL-FIXTURES-v0.1.json` (26 PSDs positivas PSDL-T001..T026,
  4 negativas PSDL-N001..N004 e 3 ArbitrationRecords: ED25519 pré-2028, ML_DSA_65 e HYBRID_ED25519_ML_DSA_65);
- verificação cruzada determinística de `declaration_digest` entre `ARKHE-OS-PSDL-FIXTURES-v0.1.json`
  e `docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json` (Ondas 1 + 2 = 25/138 em H0 + C2PA);
- recomputação determinística de `declaration_digest` e `record_digest` sob `AOS-JSON-C14N-1`
  excluindo estritamente os campos declarados em `digest_canonicalization.excluded_fields`;
- verificação criptográfica Ed25519 (RFC 8032 puro em Python + paridade com `cryptography`
  e `tools/scripts/verify_aos_json_c14n_1.py` quando disponível);
- guarda fail-closed de todos os invariantes `H-SA-I01..I12` e travas epistêmicas
  `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker

REPO_ROOT = Path(__file__).resolve().parents[1]
PSDL_SCHEMA_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json"
ARB_SCHEMA_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json"
FIXTURES_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-PSDL-FIXTURES-v0.1.json"
CATALOG_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json"
ARCH_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json"

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
PREIMAGE_MAGIC = b"AOS-SIG-PREIMAGE-V1\x00"
EXPECTED_POSITIVE_PROTOCOLS = (
    ("PSDL-T001", "TCP"),
    ("PSDL-T002", "UDP"),
    ("PSDL-T003", "QUIC"),
    ("PSDL-T004", "MQTT"),
    ("PSDL-T005", "NATS"),
    ("PSDL-T006", "AMQP"),
    ("PSDL-T007", "IBC"),
    ("PSDL-T008", "SPIFFE"),
    ("PSDL-T009", "UCAN"),
    ("PSDL-T010", "LIBP2P"),
    ("PSDL-T011", "NOSTR"),
    ("PSDL-T012", "C2PA"),
    ("PSDL-T013", "CoAP"),
    ("PSDL-T014", "Matter"),
    ("PSDL-T015", "Thread"),
    ("PSDL-T016", "LoRaWAN"),
    ("PSDL-T017", "OPC UA"),
    ("PSDL-T018", "OpenTelemetry Protocol (OTLP)"),
    ("PSDL-T019", "CAN"),
    ("PSDL-T020", "J1939"),
    ("PSDL-T021", "gRPC"),
    ("PSDL-T022", "ISO 20022"),
    ("PSDL-T023", "RDMA"),
    ("PSDL-T024", "RoCEv2"),
    ("PSDL-T025", "NVMe-oF"),
    ("PSDL-T026", "Diameter"),
)
EXPECTED_WAVE2_IOT_TELEMETRY_BINDINGS = (
    ("UCF-MSG-003", "PSDL-T013"),
    ("UCF-OT-006", "PSDL-T014"),
    ("UCF-OT-007", "PSDL-T015"),
    ("UCF-OT-008", "PSDL-T016"),
    ("UCF-OT-001", "PSDL-T017"),
    ("UCF-OBS-001", "PSDL-T018"),
)
EXPECTED_NEGATIVE_IDS = ("PSDL-N001", "PSDL-N002", "PSDL-N003", "PSDL-N004")

# Constantes Curve25519 / Ed25519 (RFC 8032 §5.1)
_ED25519_P = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED25519_D * y * y + 1, _ED25519_P - 2, _ED25519_P) % _ED25519_P
    x = pow(xx, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - xx) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if x % 2 != 0:
        x = _ED25519_P - x
    return x


_ED25519_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_BX = _ed_xrecover(_ED25519_BY)
_ED25519_B = (_ED25519_BX % _ED25519_P, _ED25519_BY % _ED25519_P)


def _ed_add(p1: tuple[int, int], p2: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p1
    x2, y2 = p2
    dx = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_P
    x3 = ((x1 * y2 + x2 * y1) * pow(1 + dx, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    y3 = ((y1 * y2 + x1 * x2) * pow(1 - dx, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    return (x3, y3)


def _ed_scalarmult(point: tuple[int, int], scalar: int) -> tuple[int, int]:
    result = (0, 1)
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return result


def _ed_decode_point(raw: bytes) -> tuple[int, int] | None:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    y = val & ((1 << 255) - 1)
    sign = (val >> 255) & 1
    if y >= _ED25519_P:
        return None
    xx = (y * y - 1) * pow(_ED25519_D * y * y + 1, _ED25519_P - 2, _ED25519_P) % _ED25519_P
    x = pow(xx, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - xx) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - xx) % _ED25519_P != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _ED25519_P - x
    return (x, y)


def verify_ed25519_rfc8032(public_key_bytes: bytes, signature_bytes: bytes, message: bytes) -> bool:
    """Verifica assinatura PureEdDSA Ed25519 (RFC 8032 §5.1.7) sem dependências externas."""
    if len(public_key_bytes) != 32 or len(signature_bytes) != 64:
        return False
    r_bytes = signature_bytes[:32]
    s = int.from_bytes(signature_bytes[32:], "little")
    if s >= _ED25519_L:
        return False
    point_a = _ed_decode_point(public_key_bytes)
    point_r = _ed_decode_point(r_bytes)
    if point_a is None or point_r is None:
        return False
    h = int.from_bytes(hashlib.sha512(r_bytes + public_key_bytes + message).digest(), "little")
    lhs = _ed_scalarmult(_ED25519_B, (8 * s) % _ED25519_L)
    rhs = _ed_add(
        _ed_scalarmult(point_r, 8),
        _ed_scalarmult(point_a, (8 * h) % _ED25519_L),
    )
    return lhs == rhs


def _utf16_code_unit_key(text: str) -> tuple[int, ...]:
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


def _serialize_jcs_string(value: str) -> str:
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _serialize_jcs(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _serialize_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_serialize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=_utf16_code_unit_key)
        parts = [f"{_serialize_jcs_string(k)}:{_serialize_jcs(value[k])}" for k in sorted_keys]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"tipo JSON não suportado em AOS-JSON-C14N-1: {type(value)}")


def compute_aos_c14n_digest(doc: dict[str, Any], excluded_fields: list[str]) -> str:
    """Calcula SHA-256 sobre AOS-JSON-C14N-1 excluindo estritamente `excluded_fields`."""
    stripped = {k: v for k, v in doc.items() if k not in excluded_fields}
    canon_bytes = _serialize_jcs(stripped).encode("utf-8")
    digest_hex = hashlib.sha256(canon_bytes).hexdigest()

    # Quando `cryptography` está instalada, exige paridade bit-a-bit com verify_aos_json_c14n_1.py
    try:
        tools_dir = str((REPO_ROOT / "tools/scripts").resolve())
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from verify_aos_json_c14n_1 import (
            canonicalize_aos_json_c14n_1,
            get_default_nfc_engine,
        )

        raw = json.dumps(stripped, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ref_bytes, ref_digest = canonicalize_aos_json_c14n_1(
            raw,
            require_root_object=True,
            reject_envelope_fields=True,
            nfc_engine=get_default_nfc_engine(REPO_ROOT),
        )
        assert canon_bytes == ref_bytes, "divergência de canonicalização com verify_aos_json_c14n_1"
        assert digest_hex == ref_digest, "divergência de digest com verify_aos_json_c14n_1"
    except ImportError:
        pass

    return digest_hex


def build_signature_preimage(
    domain: bytes,
    profile: str,
    contract_version: bytes,
    payload_digest: bytes,
) -> bytes:
    """Constrói preimage binário `AOS-SIG-PREIMAGE-V1` compatível com `AOS-JSON-C14N-1`."""
    profile_bytes = profile.encode("ascii")
    return (
        PREIMAGE_MAGIC
        + len(domain).to_bytes(2, "big")
        + domain
        + len(profile_bytes).to_bytes(2, "big")
        + profile_bytes
        + len(contract_version).to_bytes(2, "big")
        + contract_version
        + payload_digest
    )


def _build_validator(schema: dict[str, Any]) -> Draft202012Validator:
    Draft202012Validator.check_schema(schema)
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_rfc3339(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            raise ValueError("timestamp UTC deve terminar com 'Z'")
        datetime.fromisoformat(value[:-1] + "+00:00")
        return True

    return Draft202012Validator(schema, format_checker=checker)


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "not", "x-aos-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def test_schemas_are_valid_draft_2020_12_and_closed() -> None:
    """Valida ambos os schemas contra o meta-schema Draft 2020-12 e fechamento recursivo."""
    expected_envelope = {
        "integrity",
        "signature",
        "payload_digest",
        "homologation_state",
        "registry_internal_state",
    }
    for schema_path, digest_field in (
        (PSDL_SCHEMA_PATH, "declaration_digest"),
        (ARB_SCHEMA_PATH, "record_digest"),
    ):
        assert schema_path.is_file(), f"schema ausente: {schema_path}"
        schema = _load_json(schema_path)
        assert schema.get("$schema") == EXPECTED_DRAFT
        Draft202012Validator.check_schema(schema)

        closure_errors: list[str] = []
        _check_closed_objects(schema, "$", closure_errors)
        assert not closure_errors, f"objetos abertos em {schema_path.name}: {closure_errors}"

        contract_meta = schema["x-aos-contract"]
        assert contract_meta["implementation_lock"] == "IMPLEMENTATION_NOT_AUTHORIZED"
        assert contract_meta["freeze_lock"] == "FREEZE_NOT_AUTHORIZED"
        digest_contract = contract_meta["digest_contract"]
        assert digest_contract["digest_field"] == digest_field
        assert digest_contract["canonicalization_profile"] == "AOS-JSON-C14N-1"
        assert digest_contract["algorithm"] == "SHA-256"
        excluded_fields = set(digest_contract["excluded_fields"])
        assert digest_field in excluded_fields
        assert expected_envelope.issubset(excluded_fields)

    psdl_schema = _load_json(PSDL_SCHEMA_PATH)
    deferred = psdl_schema["x-aos-contract"]["deferred_fragments"]
    assert deferred["range"] == "PSDL-T001..T012"
    assert deferred["status"] == "EXECUTED_VERIFIED_IN_CI"
    assert deferred["status"] != "NOT_RUN"

    arb_schema = _load_json(ARB_SCHEMA_PATH)
    res_enum = arb_schema["$defs"]["ContradictionEntry"]["properties"]["resolution_state"]["enum"]
    assert "CONSENSUS" not in res_enum, "CONSENSUS deve ser proibido em resolution_state"
    arb_meta = arb_schema["x-aos-contract"]
    assert arb_meta["pqc_transition_policy_ref"] == "AOS-PQC-TRANSITION-POLICY-v0.1"
    assert arb_meta["ed25519_cutoff_utc"] == "2028-01-01T00:00:00Z"
    assert (
        arb_meta["immutable_contract_refs"]["pqc_transition_policy"]
        == "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
    )


def _flip_last_hex_char(digest: str) -> str:
    return digest[:-1] + ("1" if digest[-1] == "0" else "0")


def validate_catalog_psdl_cross_refs(catalog: dict[str, Any], fixtures: dict[str, Any]) -> None:
    """Guarda cruzada fail-closed: todo psd_ref concreto no catálogo UCF deve existir nas fixtures PSDL com digest idêntico."""
    positives = fixtures.get("positive_psds")
    if not isinstance(positives, list) or len(positives) != 26:
        raise ValueError(
            "FAIL_CLOSED: esperadas 26 PSDs positivas em ARKHE-OS-PSDL-FIXTURES-v0.1.json"
        )

    fixture_map: dict[str, tuple[str, str]] = {}
    for psd in positives:
        psd_id = psd["psd_id"]
        if psd_id in fixture_map:
            raise ValueError(f"FAIL_CLOSED: psd_id duplicado nas fixtures: {psd_id}")
        fixture_map[psd_id] = (psd["protocol_id"], psd["declaration_digest"])

    matched: set[str] = set()

    for rec in catalog.get("protocols", []):
        psd_ref = rec.get("psd_ref", {})
        if psd_ref.get("status") == "PENDING_PSD":
            continue
        pid = rec["protocol_id"]
        psd_id = psd_ref.get("psd_id")
        cat_digest = psd_ref.get("declaration_digest")
        if psd_id not in fixture_map:
            raise ValueError(
                f"FAIL_CLOSED: psd_ref '{psd_id}' em '{pid}' ausente em ARKHE-OS-PSDL-FIXTURES-v0.1.json"
            )
        fix_pid, fix_digest = fixture_map[psd_id]
        if fix_pid != pid:
            raise ValueError(
                f"FAIL_CLOSED: divergência de protocol_id em '{psd_id}': catálogo='{pid}', fixture='{fix_pid}'"
            )
        if cat_digest != fix_digest:
            raise ValueError(
                f"FAIL_CLOSED: divergência de declaration_digest em '{psd_id}' ('{pid}')"
            )
        if psd_id in matched:
            raise ValueError(f"FAIL_CLOSED: psd_id duplicado no catálogo: {psd_id}")
        matched.add(psd_id)

    for corr in catalog.get("taxonomic_corrections", []):
        psd_ref = corr.get("psd_ref")
        if not psd_ref:
            continue
        cid = corr["correction_id"]
        psd_id = psd_ref.get("psd_id")
        cat_digest = psd_ref.get("declaration_digest")
        if psd_id not in fixture_map:
            raise ValueError(
                f"FAIL_CLOSED: psd_ref '{psd_id}' em '{cid}' ausente em ARKHE-OS-PSDL-FIXTURES-v0.1.json"
            )
        fix_pid, fix_digest = fixture_map[psd_id]
        if cid == "TAX-CORR-16" and fix_pid != "UCF-PROV-C2PA":
            raise ValueError(
                f"FAIL_CLOSED: TAX-CORR-16 esperava 'UCF-PROV-C2PA', obtido '{fix_pid}'"
            )
        if cat_digest != fix_digest:
            raise ValueError(
                f"FAIL_CLOSED: divergência de declaration_digest em '{psd_id}' ('{cid}')"
            )
        if psd_id in matched:
            raise ValueError(f"FAIL_CLOSED: psd_id duplicado no catálogo: {psd_id}")
        matched.add(psd_id)

    if len(matched) != len(fixture_map):
        raise ValueError(
            f"FAIL_CLOSED: cobertura cruzada incompleta: {len(matched)}/{len(fixture_map)}"
        )


def test_psdl_fixtures_positive_and_negative_and_digests() -> None:
    """Valida PSDL-T001..T026, rejeição fail-closed de PSDL-N001..N004, digests AOS-JSON-C14N-1 e paridade 100% com o Catálogo UCF."""
    psdl_schema = _load_json(PSDL_SCHEMA_PATH)
    psdl_validator = _build_validator(psdl_schema)
    excluded = psdl_schema["x-aos-contract"]["digest_contract"]["excluded_fields"]
    fixtures = _load_json(FIXTURES_PATH)
    catalog = _load_json(CATALOG_PATH)

    assert fixtures["epistemic_locks"]["implementation"] == "IMPLEMENTATION_NOT_AUTHORIZED"
    assert fixtures["epistemic_locks"]["freeze"] == "FREEZE_NOT_AUTHORIZED"

    positives = fixtures["positive_psds"]
    assert len(positives) == 26
    observed_pairs = tuple((p["psd_id"], p["protocol_name"]) for p in positives)
    assert observed_pairs == EXPECTED_POSITIVE_PROTOCOLS

    fixture_digests_by_psd_id: dict[str, tuple[str, str]] = {}
    for psd in positives:
        errors = list(psdl_validator.iter_errors(psd))
        assert not errors, f"{psd['psd_id']} inválido: {[e.message for e in errors]}"
        recomputed = f"sha256:{compute_aos_c14n_digest(psd, excluded)}"
        assert psd["declaration_digest"] == recomputed, (
            f"declaration_digest divergente em {psd['psd_id']}"
        )
        fixture_digests_by_psd_id[psd["psd_id"]] = (psd["protocol_id"], recomputed)

    # Paridade 100% de digest entre as 26 PSDs positivas e o Catálogo UCF (25 protocolos H0 + C2PA em TAX-CORR-16)
    h0_protocols = [p for p in catalog["protocols"] if p["conformance_state"] == "DISCOVERED"]
    assert len(h0_protocols) == 25, (
        f"esperados 25 protocolos H0 (DISCOVERED) no catálogo UCF, obtidos {len(h0_protocols)}"
    )
    matched_psd_ids: set[str] = set()
    for rec in h0_protocols:
        psd_ref = rec["psd_ref"]
        psd_id = psd_ref["psd_id"]
        assert psd_id in fixture_digests_by_psd_id, f"psd_id ausente nas fixtures: {psd_id}"
        exp_pid, exp_digest = fixture_digests_by_psd_id[psd_id]
        assert rec["protocol_id"] == exp_pid
        assert psd_ref["declaration_digest"] == exp_digest, (
            f"declaration_digest divergente no catálogo para {psd_id} ({exp_pid})"
        )
        assert rec["homologation_evidence"]["achieved_stage"] == "H0"
        assert rec["homologation_evidence"]["artifact_digest"] == exp_digest, (
            f"artifact_digest divergente no catálogo para {psd_id} ({exp_pid})"
        )
        matched_psd_ids.add(psd_id)

    c2pa_corr = next(
        (c for c in catalog["taxonomic_corrections"] if c["correction_id"] == "TAX-CORR-16"),
        None,
    )
    assert c2pa_corr is not None, "TAX-CORR-16 (C2PA) ausente no catálogo UCF"
    c2pa_psd_id = c2pa_corr["psd_ref"]["psd_id"]
    assert c2pa_psd_id == "PSDL-T012"
    assert c2pa_corr["psd_ref"]["declaration_digest"] == fixture_digests_by_psd_id["PSDL-T012"][1]
    matched_psd_ids.add(c2pa_psd_id)

    assert matched_psd_ids == set(fixture_digests_by_psd_id.keys()), (
        "todas as 26 PSDs positivas devem ter correspondência 100% no catálogo UCF"
    )

    negatives = fixtures["negative_psds"]
    assert len(negatives) == 4
    assert tuple(n["fixture_id"] for n in negatives) == EXPECTED_NEGATIVE_IDS
    for neg in negatives:
        errors = list(psdl_validator.iter_errors(neg["payload"]))
        assert errors, f"fixture negativa {neg['fixture_id']} foi aceita indevidamente"

    # Guarda cruzada fail-closed 26/26 Catálogo UCF <-> Fixtures PSDL + teste de adulteração de 1 caractere
    validate_catalog_psdl_cross_refs(catalog, fixtures)

    tampered_count = 0
    for idx, rec in enumerate(catalog["protocols"]):
        if "declaration_digest" in rec.get("psd_ref", {}):
            mutated = copy.deepcopy(catalog)
            mutated["protocols"][idx]["psd_ref"]["declaration_digest"] = _flip_last_hex_char(
                rec["psd_ref"]["declaration_digest"]
            )
            with pytest.raises(ValueError, match="divergência de declaration_digest"):
                validate_catalog_psdl_cross_refs(mutated, fixtures)
            tampered_count += 1
    assert tampered_count == 25

    c2pa_idx = next(
        i
        for i, c in enumerate(catalog["taxonomic_corrections"])
        if c["correction_id"] == "TAX-CORR-16"
    )
    mutated_c2pa = copy.deepcopy(catalog)
    mutated_c2pa["taxonomic_corrections"][c2pa_idx]["psd_ref"]["declaration_digest"] = (
        _flip_last_hex_char(
            catalog["taxonomic_corrections"][c2pa_idx]["psd_ref"]["declaration_digest"]
        )
    )
    with pytest.raises(ValueError, match="divergência de declaration_digest"):
        validate_catalog_psdl_cross_refs(mutated_c2pa, fixtures)


def test_semantic_arbitration_architecture_v1_0_contract() -> None:
    """Valida ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json (4 Planos, H-SA-I01..I12 e travas)."""
    assert ARCH_PATH.is_file(), f"arquitetura normativa ausente: {ARCH_PATH}"
    arch = _load_json(ARCH_PATH)
    fixtures = _load_json(FIXTURES_PATH)

    assert arch["architecture_id"] == "ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0"
    assert arch["architecture_id"] == fixtures["architecture_ref"]
    assert arch["canonicalization_profile"] == "AOS-JSON-C14N-1"

    header = arch["epistemic_header"]
    assert header["epistemic_status"] == "SPECIFIED_DRAFT"
    assert header["implementation_lock"] == "IMPLEMENTATION_NOT_AUTHORIZED"
    assert header["freeze_lock"] == "FREEZE_NOT_AUTHORIZED"
    assert header["promoted_to_verified"] is False
    assert header["grants_arkhe_authority"] is False
    assert header["ack_implies_verified"] is False

    refs = arch["immutable_contract_refs"]
    assert refs["auth"] == "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
    assert refs["effect"] == "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json"
    assert refs["recovery"] == "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"

    assert [p["plane_id"] for p in arch["planes"]] == ["0", "A", "B", "C"]
    expected_invs = [f"H-SA-I{i:02d}" for i in range(1, 13)]
    assert [inv["id"] for inv in arch["invariants"]] == expected_invs
    assert all(inv["fail_closed_behavior"] == "FAIL_CLOSED_REJECT" for inv in arch["invariants"])

    cov = arch["reconciled_fixture_coverage"]
    assert cov["range"] == "PSDL-T001..T026"
    assert cov["status"] == "EXECUTED_VERIFIED_IN_CI"
    assert cov["positive_fixture_count"] == 26
    assert cov["catalog_cross_reference_count"] == 26


def test_arbitration_record_fixture_digest_and_ed25519_signature() -> None:
    """Valida ArbitrationRecords (ED25519 pré-2028, ML_DSA_65 e HYBRID_ED25519_ML_DSA_65), record_digest e assinaturas."""
    arb_schema = _load_json(ARB_SCHEMA_PATH)
    arb_validator = _build_validator(arb_schema)
    excluded = arb_schema["x-aos-contract"]["digest_contract"]["excluded_fields"]
    fixtures = _load_json(FIXTURES_PATH)

    psds_by_id = {p["psd_id"]: p for p in fixtures["positive_psds"]}
    records = fixtures["arbitration_record_fixtures"]
    assert len(records) == 3
    assert tuple(r["arbitration_record_id"] for r in records) == (
        "ARB-T001",
        "ARB-T002",
        "ARB-T003",
    )

    observed_profiles: list[str] = []
    for record in records:
        rec_id = record["arbitration_record_id"]
        errors = list(arb_validator.iter_errors(record))
        assert not errors, f"{rec_id} inválido: {[e.message for e in errors]}"

        # Referência imutável à PSD (H-SA-I02)
        ref = record["psd_ref"]
        target_psd = psds_by_id[ref["psd_id"]]
        assert ref["protocol_id"] == target_psd["protocol_id"]
        assert ref["declaration_digest"] == target_psd["declaration_digest"]

        # Recomputação determinística de record_digest
        recomputed = f"sha256:{compute_aos_c14n_digest(record, excluded)}"
        assert record["record_digest"] == recomputed, f"record_digest divergente em {rec_id}"

        sig = record["signature"]
        profile = sig["signature_profile"]
        observed_profiles.append(profile)
        digest_hex = record["record_digest"].removeprefix("sha256:")
        preimage = build_signature_preimage(
            sig["domain"].encode("ascii"),
            profile,
            sig["contract_version"].encode("ascii"),
            bytes.fromhex(digest_hex),
        )

        if profile == "ED25519":
            pk_bytes = bytes.fromhex(sig["public_key_hex"])
            sig_bytes = bytes.fromhex(sig["signature_hex"])
            assert len(pk_bytes) == 32
            assert len(sig_bytes) == 64
            assert verify_ed25519_rfc8032(pk_bytes, sig_bytes, preimage)

            # Adulteração de 1 bit na assinatura deve falhar fechado
            tampered_sig = bytearray(sig_bytes)
            tampered_sig[0] ^= 0x01
            assert not verify_ed25519_rfc8032(pk_bytes, bytes(tampered_sig), preimage)

            # Cross-check independente via cryptography quando instalado
            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

                Ed25519PublicKey.from_public_bytes(pk_bytes).verify(sig_bytes, preimage)
            except ImportError:
                pass
        elif profile == "ML_DSA_65":
            pk_bytes = bytes.fromhex(sig["public_key_hex"])
            sig_bytes = bytes.fromhex(sig["signature_hex"])
            assert len(pk_bytes) == 1952
            assert len(sig_bytes) == 3309
            assert len(preimage) > 32
        elif profile == "HYBRID_ED25519_ML_DSA_65":
            assert sig["acceptance_policy"] == "BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED"
            ed_pk = bytes.fromhex(sig["ed25519_public_key_hex"])
            ed_sig = bytes.fromhex(sig["ed25519_signature_hex"])
            ml_pk = bytes.fromhex(sig["ml_dsa_65_public_key_hex"])
            ml_sig = bytes.fromhex(sig["ml_dsa_65_signature_hex"])
            assert len(ed_pk) == 32
            assert len(ed_sig) == 64
            assert len(ml_pk) == 1952
            assert len(ml_sig) == 3309
            assert verify_ed25519_rfc8032(ed_pk, ed_sig, preimage)

            tampered_ed = bytearray(ed_sig)
            tampered_ed[0] ^= 0x01
            assert not verify_ed25519_rfc8032(ed_pk, bytes(tampered_ed), preimage)

            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

                Ed25519PublicKey.from_public_bytes(ed_pk).verify(ed_sig, preimage)
            except ImportError:
                pass
        else:
            pytest.fail(f"perfil de assinatura inesperado em {rec_id}: {profile}")

    assert observed_profiles == ["ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65"]


def test_arbitration_record_pqc_profiles_and_2028_cutoff_fail_closed() -> None:
    """Valida a regra de corte 2028-01-01 (AOS-PQC-TRANSITION-POLICY-v0.1) e rejeição fail-closed de envelopes inválidos."""
    arb_validator = _build_validator(_load_json(ARB_SCHEMA_PATH))
    fixtures = _load_json(FIXTURES_PATH)

    ed_record = copy.deepcopy(fixtures["arbitration_record_fixtures"][0])
    ml_record = copy.deepcopy(fixtures["arbitration_record_fixtures"][1])
    hybrid_record = copy.deepcopy(fixtures["arbitration_record_fixtures"][2])

    # ED25519 no último segundo antes do corte 2028-01-01 deve ser aceito
    ed_pre_cutoff = copy.deepcopy(ed_record)
    ed_pre_cutoff["recorded_at_utc"] = "2027-12-31T23:59:59Z"
    assert not list(arb_validator.iter_errors(ed_pre_cutoff)), (
        "ED25519 com recorded_at_utc em 2027-12-31T23:59:59Z (pré-corte) deve ser aceito"
    )

    # Negativo obrigatório: ED25519 com recorded_at_utc >= 2028-01-01T00:00:00Z deve falhar fechado
    for post_cutoff_ts in (
        "2028-01-01T00:00:00Z",
        "2028-01-01T00:00:00.000000001Z",
        "2028-06-15T12:00:00Z",
        "2030-01-01T00:00:00Z",
    ):
        ed_post_cutoff = copy.deepcopy(ed_record)
        ed_post_cutoff["recorded_at_utc"] = post_cutoff_ts
        assert list(arb_validator.iter_errors(ed_post_cutoff)), (
            f"AOS-PQC-TRANSITION-POLICY-v0.1 deve rejeitar ED25519 com recorded_at_utc={post_cutoff_ts}"
        )

    # ML_DSA_65 e HYBRID_ED25519_ML_DSA_65 são aceitos em e após 2028-01-01T00:00:00Z
    for pqc_rec in (ml_record, hybrid_record):
        for post_ts in ("2028-01-01T00:00:00Z", "2029-05-01T08:30:00Z"):
            candidate = copy.deepcopy(pqc_rec)
            candidate["recorded_at_utc"] = post_ts
            assert not list(arb_validator.iter_errors(candidate)), (
                f"perfil {candidate['signature']['signature_profile']} deve ser aceito em {post_ts}"
            )

    # Perfil desconhecido deve falhar fechado
    bad_profile = copy.deepcopy(ed_record)
    bad_profile["signature"]["signature_profile"] = "RSA_2048"
    assert list(arb_validator.iter_errors(bad_profile)), (
        "signature_profile fora do enum fechado deve ser rejeitado"
    )

    # ML_DSA_65 com chave/assinatura truncada deve falhar fechado
    bad_ml_pk = copy.deepcopy(ml_record)
    bad_ml_pk["signature"]["public_key_hex"] = "aa" * 32
    assert list(arb_validator.iter_errors(bad_ml_pk)), (
        "ML_DSA_65 com public_key_hex fora de 1952 bytes (3904 hex) deve ser rejeitado"
    )
    bad_ml_sig = copy.deepcopy(ml_record)
    bad_ml_sig["signature"]["signature_hex"] = "bb" * 64
    assert list(arb_validator.iter_errors(bad_ml_sig)), (
        "ML_DSA_65 com signature_hex fora de 3309 bytes (6618 hex) deve ser rejeitado"
    )

    # HYBRID_ED25519_ML_DSA_65 sem acceptance_policy ou com política relaxada deve falhar fechado
    bad_hybrid_policy = copy.deepcopy(hybrid_record)
    bad_hybrid_policy["signature"]["acceptance_policy"] = "EITHER_SIGNATURE_ALLOWED"
    assert list(arb_validator.iter_errors(bad_hybrid_policy)), (
        "HYBRID_ED25519_ML_DSA_65 com acceptance_policy != BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED deve ser rejeitado"
    )
    missing_hybrid_ml = copy.deepcopy(hybrid_record)
    del missing_hybrid_ml["signature"]["ml_dsa_65_signature_hex"]
    assert list(arb_validator.iter_errors(missing_hybrid_ml)), (
        "HYBRID_ED25519_ML_DSA_65 sem ml_dsa_65_signature_hex deve ser rejeitado"
    )


def test_psdl_and_arbitration_record_h_sa_i01_i12_fail_closed() -> None:
    """Guarda executável fail-closed cobrindo explicitamente H-SA-I01..I12."""
    psdl_validator = _build_validator(_load_json(PSDL_SCHEMA_PATH))
    arb_validator = _build_validator(_load_json(ARB_SCHEMA_PATH))
    fixtures = _load_json(FIXTURES_PATH)

    base_psd = copy.deepcopy(fixtures["positive_psds"][0])
    base_arb = copy.deepcopy(fixtures["arbitration_record_fixtures"][0])

    # H-SA-I01: declaração semântica nunca equivale a VERIFIED
    m_i01 = copy.deepcopy(base_psd)
    m_i01["epistemic_boundary"]["promoted_to_verified"] = True
    assert list(psdl_validator.iter_errors(m_i01)), (
        "H-SA-I01 deve rejeitar promoted_to_verified=true em PSDL"
    )

    # H-SA-I02: psd_ref imutável obrigatório com declaration_digest
    m_i02 = copy.deepcopy(base_arb)
    del m_i02["psd_ref"]["declaration_digest"]
    assert list(arb_validator.iter_errors(m_i02)), "H-SA-I02 deve exigir psd_ref.declaration_digest"

    # H-SA-I03: ausência ou esvaziamento de does_not_prove
    m_i03_missing = copy.deepcopy(base_psd)
    del m_i03_missing["epistemic_boundary"]["does_not_prove"]
    assert list(psdl_validator.iter_errors(m_i03_missing)), "H-SA-I03 deve exigir does_not_prove"
    m_i03_empty = copy.deepcopy(base_psd)
    m_i03_empty["epistemic_boundary"]["does_not_prove"] = []
    assert list(psdl_validator.iter_errors(m_i03_empty)), (
        "H-SA-I03 deve rejeitar does_not_prove vazio"
    )

    # H-SA-I04: timeout_state deve permanecer UNCONFIRMED e blind_retry_permitted=false
    m_i04_timeout = copy.deepcopy(base_psd)
    m_i04_timeout["semantic_claims"]["timeout_state"] = "CONFIRMED"
    assert list(psdl_validator.iter_errors(m_i04_timeout)), (
        "H-SA-I04 deve rejeitar timeout_state != UNCONFIRMED"
    )
    m_i04_retry = copy.deepcopy(base_psd)
    m_i04_retry["semantic_claims"]["blind_retry_permitted"] = True
    assert list(psdl_validator.iter_errors(m_i04_retry)), (
        "H-SA-I04 deve rejeitar blind_retry_permitted=true"
    )

    # H-SA-I05: promoted_to_verified: true proibido em ArbitrationRecord
    m_i05 = copy.deepcopy(base_arb)
    m_i05["promoted_to_verified"] = True
    assert list(arb_validator.iter_errors(m_i05)), (
        "H-SA-I05 deve rejeitar promoted_to_verified=true"
    )

    # H-SA-I06 / H-SA-I09: CONSENSUS proibido com contradiction_ledger não vazio e em resolution_state
    m_i06_outcome = copy.deepcopy(base_arb)
    m_i06_outcome["arbitration_outcome"] = "CONSENSUS"
    assert list(arb_validator.iter_errors(m_i06_outcome)), (
        "H-SA-I06 deve rejeitar arbitration_outcome=CONSENSUS com contradiction_ledger não vazio"
    )
    m_i06_state = copy.deepcopy(base_arb)
    m_i06_state["contradiction_ledger"][0]["resolution_state"] = "CONSENSUS"
    assert list(arb_validator.iter_errors(m_i06_state)), (
        "H-SA-I06/H-SA-I09 deve rejeitar resolution_state=CONSENSUS"
    )

    # H-SA-I07: proibido campo capability ou grants_arkhe_authority=true
    m_i07_psd = copy.deepcopy(base_psd)
    m_i07_psd["epistemic_boundary"]["grants_arkhe_authority"] = True
    assert list(psdl_validator.iter_errors(m_i07_psd)), (
        "H-SA-I07 deve rejeitar grants_arkhe_authority=true"
    )
    m_i07_arb = copy.deepcopy(base_arb)
    m_i07_arb["capability"] = "exec:*"
    assert list(arb_validator.iter_errors(m_i07_arb)), "H-SA-I07 deve rejeitar campo capability"

    # H-SA-I08: proibido authority_grant ou ack_implies_verified=true
    m_i08_psd = copy.deepcopy(base_psd)
    m_i08_psd["epistemic_boundary"]["ack_implies_verified"] = True
    assert list(psdl_validator.iter_errors(m_i08_psd)), (
        "H-SA-I08 deve rejeitar ack_implies_verified=true"
    )
    m_i08_arb = copy.deepcopy(base_arb)
    m_i08_arb["authority_grant"] = "root"
    assert list(arb_validator.iter_errors(m_i08_arb)), (
        "H-SA-I08 deve rejeitar campo authority_grant"
    )

    # H-SA-I10: INSUFFICIENT_EVALUATION impõe desfecho fail-closed
    m_i10_bad = copy.deepcopy(base_arb)
    m_i10_bad["evaluation_status"] = "INSUFFICIENT_EVALUATION"
    m_i10_bad["arbitration_outcome"] = "CONTESTED"
    assert list(arb_validator.iter_errors(m_i10_bad)), (
        "H-SA-I10 deve rejeitar INSUFFICIENT_EVALUATION com arbitration_outcome=CONTESTED"
    )
    m_i10_valid = copy.deepcopy(base_arb)
    m_i10_valid["evaluation_status"] = "INSUFFICIENT_EVALUATION"
    m_i10_valid["arbitration_outcome"] = "INSUFFICIENT_EVALUATION"
    assert not list(arb_validator.iter_errors(m_i10_valid)), (
        "H-SA-I10 deve aceitar INSUFFICIENT_EVALUATION com desfecho fail-closed"
    )

    # H-SA-I11: política fail-closed de avaliação em PSDL não pode ser relaxada
    m_i11 = copy.deepcopy(base_psd)
    m_i11["evaluation_policy"]["unknown_claim_behavior"] = "ACCEPT_BY_DEFAULT"
    assert list(psdl_validator.iter_errors(m_i11)), (
        "H-SA-I11 deve rejeitar unknown_claim_behavior != INSUFFICIENT_EVALUATION"
    )

    # H-SA-I12: proibido authorization, IMPLEMENTATION_AUTHORIZED e FREEZE_AUTHORIZED
    m_i12_authz = copy.deepcopy(base_arb)
    m_i12_authz["authorization"] = "allow"
    assert list(arb_validator.iter_errors(m_i12_authz)), (
        "H-SA-I12 deve rejeitar campo authorization"
    )
    m_i12_impl = copy.deepcopy(base_psd)
    m_i12_impl["epistemic_boundary"]["implementation_lock"] = "IMPLEMENTATION_AUTHORIZED"
    assert list(psdl_validator.iter_errors(m_i12_impl)), (
        "H-SA-I12 deve rejeitar IMPLEMENTATION_AUTHORIZED"
    )
    m_i12_freeze = copy.deepcopy(base_psd)
    m_i12_freeze["epistemic_boundary"]["freeze_lock"] = "FREEZE_AUTHORIZED"
    assert list(psdl_validator.iter_errors(m_i12_freeze)), (
        "H-SA-I12 deve rejeitar FREEZE_AUTHORIZED"
    )


def _validate_catalog_psdl_cross_digests(
    catalog: dict[str, Any],
    fixtures: dict[str, Any],
    excluded_fields: list[str],
) -> tuple[int, int]:
    """Verifica paridade estrita de declaration_digest entre catálogo UCF e fixtures PSDL."""
    psds_by_id = {p["psd_id"]: p for p in fixtures["positive_psds"]}
    recomputed_by_id = {
        psd_id: f"sha256:{compute_aos_c14n_digest(psd, excluded_fields)}"
        for psd_id, psd in psds_by_id.items()
    }

    h0_by_protocol: dict[str, dict[str, Any]] = {}
    pending_count = 0
    matched_psd_ids: set[str] = set()

    for rec in catalog["protocols"]:
        pid = rec["protocol_id"]
        conf_state = rec["conformance_state"]
        psd_ref = rec["psd_ref"]
        if conf_state == "DISCOVERED":
            psd_id = psd_ref.get("psd_id")
            if psd_id not in psds_by_id:
                raise ValueError(f"psd_id '{psd_id}' de '{pid}' ausente nas fixtures PSDL")
            fixture_psd = psds_by_id[psd_id]
            if fixture_psd["protocol_id"] != pid:
                raise ValueError(
                    f"protocol_id divergente em '{psd_id}': catálogo={pid}, fixture={fixture_psd['protocol_id']}"
                )
            if psd_ref["declaration_digest"] != recomputed_by_id[psd_id]:
                raise ValueError(
                    f"declaration_digest divergente em '{psd_id}' ({pid}): "
                    f"catálogo={psd_ref['declaration_digest']}, recomputado={recomputed_by_id[psd_id]}"
                )
            ev = rec.get("homologation_evidence") or {}
            if ev.get("achieved_stage") != "H0":
                raise ValueError(f"registro '{pid}' em DISCOVERED deve declarar achieved_stage=H0")
            h0_by_protocol[pid] = rec
            matched_psd_ids.add(psd_id)
        elif conf_state == "NOT_ASSESSED":
            if psd_ref != {"status": "PENDING_PSD"}:
                raise ValueError(f"registro '{pid}' em NOT_ASSESSED deve manter PENDING_PSD")
            pending_count += 1
        else:
            raise ValueError(f"estado conformance_state não autorizado para '{pid}': {conf_state}")

    # Verifica TAX-CORR-16 (C2PA / PSDL-T012)
    c2pa_entries = [
        c for c in catalog["taxonomic_corrections"] if c.get("correction_id") == "TAX-CORR-16"
    ]
    if len(c2pa_entries) != 1:
        raise ValueError("TAX-CORR-16 (C2PA) ausente ou duplicado")
    c2pa_ref = c2pa_entries[0]["psd_ref"]
    c2pa_psd_id = c2pa_ref["psd_id"]
    if c2pa_psd_id != "PSDL-T012":
        raise ValueError(f"TAX-CORR-16 deve vincular PSDL-T012, obtido {c2pa_psd_id}")
    if c2pa_ref["declaration_digest"] != recomputed_by_id[c2pa_psd_id]:
        raise ValueError("declaration_digest divergente em TAX-CORR-16 (C2PA / PSDL-T012)")
    matched_psd_ids.add(c2pa_psd_id)

    if matched_psd_ids != set(psds_by_id.keys()):
        missing = sorted(set(psds_by_id.keys()) - matched_psd_ids)
        raise ValueError(f"PSDs positivas sem vínculo no catálogo UCF: {missing}")

    # Todos os 5 casos IoT & Telemetria devem estar 100% homologados em H0
    for case in catalog["iot_telemetry_cases"]:
        for pid in case["protocol_ids"]:
            if pid not in h0_by_protocol:
                raise ValueError(
                    f"caso {case['case_id']} referencia protocolo '{pid}' ainda não homologado em H0"
                )

    return len(h0_by_protocol), pending_count


def test_catalog_psdl_cross_digest_verification_and_iot_wave2_fail_closed() -> None:
    """Valida Onda 2 IoT & Telemetria (25/138 em H0) e verificação cruzada fail-closed de digests."""
    psdl_schema = _load_json(PSDL_SCHEMA_PATH)
    excluded = psdl_schema["x-aos-contract"]["digest_contract"]["excluded_fields"]
    fixtures = _load_json(FIXTURES_PATH)
    catalog = _load_json(CATALOG_PATH)

    h0_count, pending_count = _validate_catalog_psdl_cross_digests(catalog, fixtures, excluded)
    assert h0_count == 25
    assert pending_count == 113

    protocols_by_id = {p["protocol_id"]: p for p in catalog["protocols"]}
    for pid, expected_psd_id in EXPECTED_WAVE2_IOT_TELEMETRY_BINDINGS:
        rec = protocols_by_id[pid]
        assert rec["documentary_state"] == "PROFILE_SPECIFIED"
        assert rec["conformance_state"] == "DISCOVERED"
        assert rec["psd_ref"]["psd_id"] == expected_psd_id
        assert rec["homologation_evidence"]["achieved_stage"] == "H0"

    # Negativo fail-closed: adulteração de digest em protocolo da Onda 2 (OTLP / PSDL-T018)
    tampered_catalog = copy.deepcopy(catalog)
    for rec in tampered_catalog["protocols"]:
        if rec["protocol_id"] == "UCF-OBS-001":
            rec["psd_ref"]["declaration_digest"] = "sha256:" + ("0" * 63) + "1"
            break
    with pytest.raises(ValueError, match="declaration_digest divergente"):
        _validate_catalog_psdl_cross_digests(tampered_catalog, fixtures, excluded)

    # Negativo fail-closed: adulteração de digest em TAX-CORR-16 (C2PA / PSDL-T012)
    tampered_c2pa = copy.deepcopy(catalog)
    for corr in tampered_c2pa["taxonomic_corrections"]:
        if corr["correction_id"] == "TAX-CORR-16":
            corr["psd_ref"]["declaration_digest"] = "sha256:" + ("f" * 64)
            break
    with pytest.raises(ValueError, match="TAX-CORR-16"):
        _validate_catalog_psdl_cross_digests(tampered_c2pa, fixtures, excluded)

    # Negativo fail-closed: adulteração de 1 caractere no declaration_digest de uma fixture PSDL
    drifted_fixture = copy.deepcopy(fixtures)
    drifted_fixture["positive_psds"][3]["declaration_digest"] = _flip_last_hex_char(
        fixtures["positive_psds"][3]["declaration_digest"]
    )
    with pytest.raises(ValueError, match="divergência de declaration_digest"):
        validate_catalog_psdl_cross_refs(catalog, drifted_fixture)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
