"""Testes unitários e negativos fail-closed do Lab 08 — Host Hardening Auditor."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from contracts.errors import ReadOnlyViolationError
from contracts.schemas import HardeningStatus
from labs.lab08_host_hardening.auditor import HostHardeningAuditor


def test_lab08_audits_ssh_sysctl_firewall_and_permissions(tmp_path: Path) -> None:
    sshd_cfg = tmp_path / "sshd_config"
    sshd_cfg.write_text("PermitRootLogin no\nPasswordAuthentication yes\n", encoding="utf-8")

    proc_sys = tmp_path / "proc_sys"
    (proc_sys / "net" / "ipv4").mkdir(parents=True)
    (proc_sys / "net" / "ipv4" / "ip_forward").write_text("0\n", encoding="utf-8")
    (proc_sys / "kernel").mkdir(parents=True)
    (proc_sys / "kernel" / "kptr_restrict").write_text("0\n", encoding="utf-8")

    shadow_sim = tmp_path / "shadow"
    shadow_sim.write_text("root:*:19000:0:99999:7:::\n", encoding="utf-8")
    os.chmod(shadow_sim, 0o600)

    auditor = HostHardeningAuditor(
        sshd_config_path=sshd_cfg,
        proc_sys_root=proc_sys,
        critical_files=(("PERM_SHADOW", shadow_sim, 0o640),),
        command_runner=lambda cmd: (0, "Status: active") if cmd[0] == "ufw" else (1, ""),
    )
    report = auditor.run_audit(read_only=True)
    by_id = {c.check_id: c.status for c in report.checks}
    assert report.read_only is True
    assert by_id["SSH_PERMIT_ROOT_LOGIN"] == HardeningStatus.PASS
    assert by_id["SSH_PASSWORD_AUTH"] == HardeningStatus.FAIL
    assert by_id["SYSCTL_IP_FORWARD"] == HardeningStatus.PASS
    assert by_id["SYSCTL_KPTR_RESTRICT"] == HardeningStatus.FAIL
    assert by_id["FIREWALL_ACTIVE"] == HardeningStatus.PASS
    assert by_id["PERM_SHADOW"] == HardeningStatus.PASS


def test_lab08_negative_enforces_readonly_and_explicit_unknown(tmp_path: Path) -> None:
    """Teste negativo fail-closed: bloqueia modo escrita e reporta verificações indisponíveis como unknown."""
    auditor = HostHardeningAuditor(
        sshd_config_path=tmp_path / "inexistente_sshd_config",
        proc_sys_root=tmp_path / "inexistente_proc_sys",
        critical_files=(("PERM_SHADOW", tmp_path / "inexistente_shadow", 0o640),),
        command_runner=lambda cmd: (-1, "command not found"),
    )

    with pytest.raises(ReadOnlyViolationError, match="somente leitura"):
        auditor.run_audit(read_only=False)

    report = auditor.run_audit(read_only=True)
    assert len(report.checks) > 0
    assert all(check.status == HardeningStatus.UNKNOWN for check in report.checks)
