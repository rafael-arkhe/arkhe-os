"""Testes consumidores e de integração para o pacote `verification.ledger_v0616`.

Valida o contrato ponta a ponta consumido por clientes do ledger M1/M4, os 3
ajustes da auditoria estática e a execução isolada da suíte completa de 45
verificações de homologação.
"""

from __future__ import annotations

import ast
import inspect
import json
from pathlib import Path

import pytest

from verification.ledger_v0616 import (
    APPROVAL_OP_SCHEMA,
    HEX64_RE,
    HEX128_RE,
    AdjudicationError,
    AnchorAuthorityProtocol,
    AnchorAuthorityService,
    AuthorityTrustStoreProtocol,
    IntegrityError,
    LedgerV0616,
    LedgerV0616Protocol,
    PrincipalSigner,
    PrincipalSignerProtocol,
    approval_op_journal_path,
    approval_record_path,
    canonical_bytes,
    canonical_json,
    is_hex64,
    quarantine_and_recover_segment,
    register_new_ledger,
    strict_json_loads_v0616,
    write_append_fsync,
    write_atomic_replace,
)
from verification.ledger_v0616.test_ledger_v0616 import (
    make_standard_pki,
    run_comprehensive_suite,
)


def test_consumer_end_to_end_lifecycle_and_recovery(tmp_path: Path) -> None:
    """Fluxo consumidor completo: registro, eventos, corrupção, quarentena, aprovação e continuidade."""
    signers, trust_store = make_standard_pki()
    assert isinstance(signers["orchestrator"], PrincipalSignerProtocol)
    assert isinstance(trust_store, AuthorityTrustStoreProtocol)

    root = str(tmp_path)
    anchor_path = str(tmp_path / "anchor.json")
    anchor = AnchorAuthorityService(
        anchor_path,
        trust_store,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    assert isinstance(anchor, AnchorAuthorityProtocol)
    anchor.initialize_empty_registry()

    src_path = str(tmp_path / "primary.jsonl")
    register_new_ledger(src_path, anchor, ledger_id="led-consumer-src")
    ledger = LedgerV0616(src_path, anchor)
    assert isinstance(ledger, LedgerV0616Protocol)

    ledger.transition("ev-c1", "H-CONS", "CREATE", "INIT", signer=signers["orchestrator"])
    ledger.register_evidence(
        "e-c1", "H-CONS", "SUPPORT", "obs-consumidor", signer=signers["observer"]
    )
    write_append_fsync(src_path, b'{"corrupted_tail')

    quar_path = str(tmp_path / "primary.quarantine.jsonl")
    rec_path = str(tmp_path / "recovered.jsonl")
    manifest = quarantine_and_recover_segment(
        src_path,
        quar_path,
        rec_path,
        anchor,
        recovered_ledger_id="led-consumer-rec",
    )
    assert manifest["valid_events_recovered"] == 2
    assert manifest["tail_integrity_failed"] is True

    recovered = LedgerV0616(rec_path, anchor)
    recovered.resume_from_recovery(signers["approver"], True)
    recovered.adjudicate_evidence(
        "adj-c1", "e-c1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    receipt = recovered.issue_m4_receipt("rc-c1", "H-CONS", signer=signers["m4_gate"])
    assert receipt["all_pass"] is True
    recovered.transition(
        "res-c1", "H-CONS", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-c1"
    )

    audit = recovered.verify_ledger_integrity()
    assert audit["verified"] is True
    assert audit["anchor_status"] == "APPROVED"
    assert audit["event_count"] == 5


def test_static_audit_canonical_json_rejects_nan_and_infinity() -> None:
    """Ajuste 1 da auditoria estática: `canonical_json` deve rejeitar NaN e ±Infinity (`allow_nan=False`)."""
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    for bad_value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            canonical_json({"metric": bad_value})


def test_static_audit_resume_from_recovery_branch_b_accepts_journal_recorded_with_approval_file(
    tmp_path: Path,
) -> None:
    """Ajuste 2 da auditoria estática: Ramo B aceita crash entre publicação de ap_p e avanço de ap_op_p."""
    signers, trust_store = make_standard_pki()
    root = str(tmp_path)
    anchor = AnchorAuthorityService(
        str(tmp_path / "anchor.json"),
        trust_store,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anchor.initialize_empty_registry()

    src_path = str(tmp_path / "src_branch_b.jsonl")
    register_new_ledger(src_path, anchor, ledger_id="led-branch-b-src")
    LedgerV0616(src_path, anchor).transition(
        "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"partial_tail')

    quar_path = str(tmp_path / "src_branch_b.quar")
    rec_path = str(tmp_path / "src_branch_b.rec")
    quarantine_and_recover_segment(src_path, quar_path, rec_path, anchor)

    ledger_rec = LedgerV0616(rec_path, anchor)
    # Simula crash após publicar `.recovery_approved.json` e `.approval_op.json`
    with pytest.raises(RuntimeError):
        ledger_rec.resume_from_recovery(
            signers["approver"], True, fault_at="AFTER_APPROVAL_PUBLISHED"
        )

    # Simula janela de crash exata: `ap_p` já existe, mas `ap_op_p` ainda está em `JOURNAL_RECORDED`
    ap_op_p = approval_op_journal_path(rec_path)
    assert Path(approval_record_path(rec_path)).is_file()
    jdoc = json.loads(Path(ap_op_p).read_text(encoding="utf-8"))
    assert jdoc["schema"] == APPROVAL_OP_SCHEMA
    jdoc["phase"] = "JOURNAL_RECORDED"
    write_atomic_replace(ap_op_p, canonical_bytes(jdoc))

    # Fases inválidas continuam bloqueadas em modo fail-closed
    bad_jdoc = dict(jdoc, phase="ANCHOR_APPROVED")
    write_atomic_replace(ap_op_p, canonical_bytes(bad_jdoc))
    with pytest.raises(IntegrityError, match="APPROVAL_JOURNAL_DIGEST_CONFLICT"):
        ledger_rec.resume_from_recovery(signers["approver"], True)

    # Restaura `JOURNAL_RECORDED` e confirma retomada idempotente bem-sucedida
    write_atomic_replace(ap_op_p, canonical_bytes(jdoc))
    resumed = ledger_rec.resume_from_recovery(signers["approver"], True)
    assert resumed["approved"] is True
    assert ledger_rec.verify_ledger_integrity()["verified"] is True


def test_static_audit_quarantine_and_recover_has_no_dead_if_true() -> None:
    """Ajuste 3 da auditoria estática: `quarantine_and_recover_segment` não contém `if True:` morto."""
    src = inspect.getsource(quarantine_and_recover_segment)
    tree = ast.parse(src)
    dead_if_true = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Constant)
        and node.test.value is True
    ]
    assert dead_if_true == []


def test_full_homologation_suite_passes_in_isolated_dir(tmp_path: Path) -> None:
    """Executa integralmente os 45 checks de homologação sem sujar a árvore do repositório."""
    report = run_comprehensive_suite(str(tmp_path / "evidence"))
    assert report["all_passed"] is True
    assert report["passed"] == report["total"] == 45
    assert report["persisted_sample_audit"]["verified"] is True


def test_is_hex64_rejects_trailing_newline() -> None:
    """Validação hex estrita (F0.1): `is_hex64` e `HEX64_RE` devem rejeitar `\\n` final, espaços e maiúsculas."""
    valid_hex64 = "a" * 64
    assert is_hex64(valid_hex64) is True
    assert HEX64_RE.fullmatch(valid_hex64) is not None
    assert is_hex64(valid_hex64 + "\n") is False
    assert HEX64_RE.fullmatch(valid_hex64 + "\n") is None
    assert is_hex64(" " + valid_hex64) is False
    assert is_hex64(valid_hex64.upper()) is False


def test_verify_ledger_integrity_rejects_duplicate_keys_and_nan_in_anchor_and_jsonl(
    tmp_path: Path,
) -> None:
    """JSON estrito (F0.1): `verify_ledger_integrity` rejeita chave duplicada em `anchor.json` e `NaN` em `.jsonl`."""
    signers, trust_store = make_standard_pki()
    root = str(tmp_path)
    anchor_path = str(tmp_path / "anchor.json")
    anchor = AnchorAuthorityService(
        anchor_path,
        trust_store,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anchor.initialize_empty_registry()

    ledger_path = str(tmp_path / "ledger.jsonl")
    register_new_ledger(ledger_path, anchor, ledger_id="led-strict-json")
    ledger = LedgerV0616(ledger_path, anchor)
    ledger.transition("ev-s1", "H-STRICT", "CREATE", "INIT", signer=signers["orchestrator"])
    assert ledger.verify_ledger_integrity()["verified"] is True

    # Contrato direto de `strict_json_loads_v0616`
    with pytest.raises(IntegrityError):
        strict_json_loads_v0616('{"a": 1, "a": 2}')
    with pytest.raises(IntegrityError):
        strict_json_loads_v0616('{"v": NaN}')

    # 1) Injeta chave duplicada `authority_principal_id` em `anchor.json` (shadowing antes da chave legítima)
    orig_anchor_text = Path(anchor_path).read_text(encoding="utf-8").strip()
    assert orig_anchor_text.startswith("{")
    poisoned_anchor = '{"authority_principal_id":"shadowed-forged",' + orig_anchor_text[1:]
    write_atomic_replace(anchor_path, poisoned_anchor.encode("utf-8"))
    with pytest.raises(IntegrityError, match="ANCHOR_CORRUPT_JSON"):
        ledger.verify_ledger_integrity()

    # Restaura `anchor.json` válido
    write_atomic_replace(anchor_path, orig_anchor_text.encode("utf-8"))
    assert ledger.verify_ledger_integrity()["verified"] is True

    # 2) Injeta `NaN` na linha `.jsonl` do ledger e exige `IntegrityError` fail-closed
    orig_jsonl_text = Path(ledger_path).read_text(encoding="utf-8")
    first_line = orig_jsonl_text.splitlines()[0]
    assert first_line.startswith("{")
    poisoned_jsonl = '{"shadow_nan":NaN,' + first_line[1:] + "\n"
    write_atomic_replace(ledger_path, poisoned_jsonl.encode("utf-8"))
    with pytest.raises(IntegrityError, match="INVALID_JSON_ON_REPLAY"):
        ledger.verify_ledger_integrity()


def test_verify_signature_rejects_non_strict_hex_whitespace() -> None:
    """Validação hex estrita (F0.1): assinatura e chave privada rejeitam whitespace, maiúsculas e `\\n`."""
    signers, trust_store = make_standard_pki()
    orch = signers["orchestrator"]
    payload = {"action": "strict-hex-check", "ok": True}
    valid_sig = orch.sign_obj("AACA-LEDGER-EVENT-v0.6.16", payload)
    valid_priv = orch.private_key_hex()

    assert HEX128_RE.fullmatch(valid_sig) is not None
    assert HEX128_RE.fullmatch(valid_sig.upper()) is None
    assert HEX128_RE.fullmatch(valid_sig + "\n") is None

    # Controle positivo
    trust_store.verify_action_signature(
        operation="TRANSITION_HYPOTHESIS",
        principal_id=orch.principal_id,
        claimed_role=orch.role,
        domain_tag="AACA-LEDGER-EVENT-v0.6.16",
        signed_payload=payload,
        signature_hex=valid_sig,
    )

    # Hex maiúsculo deve ser rejeitado em modo fail-closed
    with pytest.raises(AdjudicationError, match="NON_HEX_ED25519_SIGNATURE"):
        trust_store.verify_action_signature(
            operation="TRANSITION_HYPOTHESIS",
            principal_id=orch.principal_id,
            claimed_role=orch.role,
            domain_tag="AACA-LEDGER-EVENT-v0.6.16",
            signed_payload=payload,
            signature_hex=valid_sig.upper(),
        )

    # Whitespace dentro de assinatura de 128 caracteres deve ser rejeitado
    ws_sig_128 = " " + valid_sig[1:-1] + " "
    assert len(ws_sig_128) == 128
    with pytest.raises(AdjudicationError, match="NON_HEX_ED25519_SIGNATURE"):
        trust_store.verify_action_signature(
            operation="TRANSITION_HYPOTHESIS",
            principal_id=orch.principal_id,
            claimed_role=orch.role,
            domain_tag="AACA-LEDGER-EVENT-v0.6.16",
            signed_payload=payload,
            signature_hex=ws_sig_128,
        )

    # Newline final deve ser rejeitado
    with pytest.raises(AdjudicationError, match="MALFORMED_ED25519_SIGNATURE_HEX"):
        trust_store.verify_action_signature(
            operation="TRANSITION_HYPOTHESIS",
            principal_id=orch.principal_id,
            claimed_role=orch.role,
            domain_tag="AACA-LEDGER-EVENT-v0.6.16",
            signed_payload=payload,
            signature_hex=valid_sig + "\n",
        )

    # `from_private_hex` também rejeita whitespace, `\n` e maiúsculas antes de `bytes.fromhex`
    for bad_priv in (
        f" {valid_priv}",
        f"{valid_priv}\n",
        f"{valid_priv[:32]} {valid_priv[32:]}",
        valid_priv.upper(),
    ):
        with pytest.raises(IntegrityError, match="INVALID_ED25519_PRIVKEY_HEX"):
            PrincipalSigner.from_private_hex(orch.principal_id, orch.role, bad_priv)
