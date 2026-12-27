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
    AnchorAuthorityProtocol,
    AnchorAuthorityService,
    AuthorityTrustStoreProtocol,
    IntegrityError,
    LedgerV0616,
    LedgerV0616Protocol,
    PrincipalSignerProtocol,
    approval_op_journal_path,
    approval_record_path,
    canonical_bytes,
    canonical_json,
    quarantine_and_recover_segment,
    register_new_ledger,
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
