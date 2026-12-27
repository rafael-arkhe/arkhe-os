"""Lab 08 — Host Hardening Auditor (Bash + Python + Linux, somente leitura por padrão).

Invariantes fail-closed:
- Execução estritamente somente leitura por padrão (qualquer tentativa de escrita/remediação
  falha fechado com ReadOnlyViolationError).
- Saída estruturada explícita (`pass` / `fail` / `unknown`): verificações indisponíveis ou
  sem permissão de leitura NUNCA são mascaradas como `pass`.
"""

from __future__ import annotations

import os
import socket
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path

from contracts.errors import ReadOnlyViolationError
from contracts.schemas import HardeningAuditReport, HardeningCheckResult, HardeningStatus

CommandRunner = Callable[[list[str]], tuple[int, str]]


def _default_command_runner(cmd: list[str]) -> tuple[int, str]:
    try:
        completed = subprocess.run(  # noqa: S603
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return completed.returncode, (completed.stdout + "\n" + completed.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, str(exc)


class HostHardeningAuditor:
    """Audita configurações de segurança Linux (SSH, sysctl, firewall, permissões críticas)."""

    def __init__(
        self,
        *,
        sshd_config_path: Path = Path("/etc/ssh/sshd_config"),
        proc_sys_root: Path = Path("/proc/sys"),
        critical_files: tuple[tuple[str, Path, int], ...] = (
            ("PERM_SHADOW", Path("/etc/shadow"), 0o640),
            ("PERM_PASSWD", Path("/etc/passwd"), 0o644),
        ),
        command_runner: CommandRunner | None = None,
    ) -> None:
        self._sshd_config = sshd_config_path
        self._proc_sys_root = proc_sys_root
        self._critical_files = critical_files
        self._runner = command_runner or _default_command_runner

    def _audit_sshd(self) -> list[HardeningCheckResult]:
        if not self._sshd_config.exists() or not os.access(self._sshd_config, os.R_OK):
            return [
                HardeningCheckResult(
                    check_id="SSH_PERMIT_ROOT_LOGIN",
                    category="ssh",
                    status=HardeningStatus.UNKNOWN,
                    detail=f"Arquivo {self._sshd_config} indisponível ou sem permissão de leitura.",
                    remediation="Verifique manualmente 'PermitRootLogin no' em /etc/ssh/sshd_config.",
                ),
                HardeningCheckResult(
                    check_id="SSH_PASSWORD_AUTH",
                    category="ssh",
                    status=HardeningStatus.UNKNOWN,
                    detail=f"Arquivo {self._sshd_config} indisponível ou sem permissão de leitura.",
                    remediation="Verifique manualmente 'PasswordAuthentication no' em /etc/ssh/sshd_config.",
                ),
            ]

        directives: dict[str, str] = {}
        for raw_line in self._sshd_config.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                directives[parts[0].lower()] = parts[1].strip().lower()

        results: list[HardeningCheckResult] = []
        root_login = directives.get("permitrootlogin")
        if root_login is None:
            results.append(
                HardeningCheckResult(
                    check_id="SSH_PERMIT_ROOT_LOGIN",
                    category="ssh",
                    status=HardeningStatus.UNKNOWN,
                    detail="Diretiva PermitRootLogin não declarada explicitamente.",
                    remediation="Configurar explicitamente 'PermitRootLogin no'.",
                )
            )
        elif root_login == "no":
            results.append(
                HardeningCheckResult(
                    check_id="SSH_PERMIT_ROOT_LOGIN",
                    category="ssh",
                    status=HardeningStatus.PASS,
                    detail="PermitRootLogin está configurado como 'no'.",
                    remediation="Nenhuma ação necessária.",
                )
            )
        else:
            results.append(
                HardeningCheckResult(
                    check_id="SSH_PERMIT_ROOT_LOGIN",
                    category="ssh",
                    status=HardeningStatus.FAIL,
                    detail=f"PermitRootLogin inseguro: '{root_login}'.",
                    remediation="Alterar para 'PermitRootLogin no' e recarregar sshd.",
                )
            )

        pwd_auth = directives.get("passwordauthentication")
        if pwd_auth is None:
            results.append(
                HardeningCheckResult(
                    check_id="SSH_PASSWORD_AUTH",
                    category="ssh",
                    status=HardeningStatus.UNKNOWN,
                    detail="Diretiva PasswordAuthentication não declarada explicitamente.",
                    remediation="Configurar explicitamente 'PasswordAuthentication no'.",
                )
            )
        elif pwd_auth == "no":
            results.append(
                HardeningCheckResult(
                    check_id="SSH_PASSWORD_AUTH",
                    category="ssh",
                    status=HardeningStatus.PASS,
                    detail="PasswordAuthentication desabilitada (autenticação por chave).",
                    remediation="Nenhuma ação necessária.",
                )
            )
        else:
            results.append(
                HardeningCheckResult(
                    check_id="SSH_PASSWORD_AUTH",
                    category="ssh",
                    status=HardeningStatus.FAIL,
                    detail=f"PasswordAuthentication inseguro: '{pwd_auth}'.",
                    remediation="Definir 'PasswordAuthentication no' após validar acesso por chave SSH.",
                )
            )
        return results

    def _audit_sysctl(self) -> list[HardeningCheckResult]:
        checks = (
            ("SYSCTL_IP_FORWARD", "net/ipv4/ip_forward", "0", "Desabilitar encaminhamento IPv4."),
            (
                "SYSCTL_KPTR_RESTRICT",
                "kernel/kptr_restrict",
                "2",
                "Restringir exposição de ponteiros de kernel.",
            ),
        )
        results: list[HardeningCheckResult] = []
        for check_id, rel_path, expected, remediation in checks:
            target = self._proc_sys_root / rel_path
            if not target.exists() or not os.access(target, os.R_OK):
                results.append(
                    HardeningCheckResult(
                        check_id=check_id,
                        category="sysctl",
                        status=HardeningStatus.UNKNOWN,
                        detail=f"Parâmetro {target} indisponível ou sem permissão de leitura.",
                        remediation=remediation,
                    )
                )
                continue
            observed = target.read_text(encoding="utf-8", errors="replace").strip()
            status = HardeningStatus.PASS if observed == expected else HardeningStatus.FAIL
            results.append(
                HardeningCheckResult(
                    check_id=check_id,
                    category="sysctl",
                    status=status,
                    detail=f"{rel_path}={observed} (esperado: {expected}).",
                    remediation="Nenhuma ação necessária."
                    if status == HardeningStatus.PASS
                    else remediation,
                )
            )
        return results

    def _audit_firewall(self) -> HardeningCheckResult:
        code, output = self._runner(["ufw", "status"])
        lowered = output.lower()
        if code == 0 and "status: active" in lowered:
            return HardeningCheckResult(
                check_id="FIREWALL_ACTIVE",
                category="firewall",
                status=HardeningStatus.PASS,
                detail="Firewall UFW ativo.",
                remediation="Nenhuma ação necessária.",
            )
        if code == 0 and "status: inactive" in lowered:
            return HardeningCheckResult(
                check_id="FIREWALL_ACTIVE",
                category="firewall",
                status=HardeningStatus.FAIL,
                detail="Firewall UFW instalado porém inativo.",
                remediation="Habilitar política default deny no ufw ou nftables.",
            )

        nft_code, nft_out = self._runner(["nft", "list", "ruleset"])
        if nft_code == 0 and "table " in nft_out:
            return HardeningCheckResult(
                check_id="FIREWALL_ACTIVE",
                category="firewall",
                status=HardeningStatus.PASS,
                detail="Regras nftables ativas detectadas.",
                remediation="Nenhuma ação necessária.",
            )
        return HardeningCheckResult(
            check_id="FIREWALL_ACTIVE",
            category="firewall",
            status=HardeningStatus.UNKNOWN,
            detail="Não foi possível confirmar o estado do firewall (ufw/nftables indisponível ou sem permissão).",
            remediation="Verificar estado do firewall com privilégios administrativos somente leitura.",
        )

    def _audit_critical_permissions(self) -> list[HardeningCheckResult]:
        results: list[HardeningCheckResult] = []
        for check_id, path, max_mode in self._critical_files:
            if not path.exists():
                results.append(
                    HardeningCheckResult(
                        check_id=check_id,
                        category="permissions",
                        status=HardeningStatus.UNKNOWN,
                        detail=f"Arquivo crítico ausente ou inacessível: {path}.",
                        remediation=f"Confirmar permissões restritas (<= {oct(max_mode)}) para {path}.",
                    )
                )
                continue
            mode = stat.S_IMODE(path.stat().st_mode)
            if (mode & ~max_mode) == 0:
                results.append(
                    HardeningCheckResult(
                        check_id=check_id,
                        category="permissions",
                        status=HardeningStatus.PASS,
                        detail=f"{path} possui permissão {oct(mode)} (<= {oct(max_mode)}).",
                        remediation="Nenhuma ação necessária.",
                    )
                )
            else:
                results.append(
                    HardeningCheckResult(
                        check_id=check_id,
                        category="permissions",
                        status=HardeningStatus.FAIL,
                        detail=f"{path} possui permissão excessiva {oct(mode)} (máximo {oct(max_mode)}).",
                        remediation=f"Restringir permissões de {path} para {oct(max_mode)}.",
                    )
                )
        return results

    def run_audit(self, *, read_only: bool = True) -> HardeningAuditReport:
        if not read_only:
            raise ReadOnlyViolationError(
                "Auditoria de hardening opera exclusivamente em modo somente leitura (fail-closed)."
            )

        checks: list[HardeningCheckResult] = []
        checks.extend(self._audit_sshd())
        checks.extend(self._audit_sysctl())
        checks.append(self._audit_firewall())
        checks.extend(self._audit_critical_permissions())

        return HardeningAuditReport(
            hostname=socket.gethostname(),
            read_only=True,
            checks=tuple(checks),
        )
