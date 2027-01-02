"""Suíte consumidora fail-closed para ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.

Valida programaticamente a especificação normativa
`docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md` e fornece um validador
executável em memória para `manifest.json v0.1` e para o algoritmo `VALIDATION_PASS`,
incluindo testes negativos (adversariais) que comprovam rejeição fail-closed.
"""

from __future__ import annotations

import copy
import json
import re
import unittest
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
PLAN_REL_PATH = Path("docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md")
MANIFEST_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json"
)

ALLOWED_STATUSES: frozenset[str] = frozenset(
    {"PASS", "FAIL", "BLOCKED", "NOT_RUN", "INDETERMINATE"}
)

REQUIRED_HEADER_MARKERS: tuple[str, ...] = (
    "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
    "Disposable VM validation plan",
    "Ubuntu 26.04 LTS — Resolute Raccoon",
    "x86_64 / amd64",
    "Unbound + systemd-resolved + nftables",
    "Isolated disposable VM",
    "cloud-init",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "VM_CREATION=NOT_PERFORMED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_SECTION_HEADINGS: tuple[str, ...] = (
    "## 0. Propósito, Fronteiras e Vocabulário Estrito de Status",
    "## 1. Invariantes Normativos (`DNS-V-I01..DNS-V-I14`) com Enforcement",
    "## 2. Modelo de Ameaças (`DNS-V-TM-01..DNS-V-TM-14`)",
    "## 3. Especificação de Ambiente, Pinning de Imagem e Arquitetura",
    "## 4. Procedimento de Provisionamento (`cloud-init`)",
    "## 5. Portão de Execução Pré-Implementação e Package Snapshot",
    "## 6. Preflight Obrigatório `DNS-IM-AT-000` (Somente Leitura)",
    "## 7. Validação do Trust Anchor",
    "## 8. Estágio de Implantação de Configuração",
    "## 9. Sequência de Comandos de Validação (`9.1` a `9.10`)",
    "### 9.1 Identidade da VM, OS/Arquitetura e Estado de Serviços",
    "### 9.2 Verificação de `Unbound` e `systemd-resolved`",
    "### 9.3 DNSSEC Positivo com `drill`, `delv` e `dig`",
    "### 9.4 DNSSEC Negativo com Domínio `sigfail`",
    "### 9.5 Validação UDP/TCP (Incluindo Fallback TCP)",
    "### 9.6 Detecção de Forwarding Loop Local",
    "### 9.7 Bloqueio de Egress Direto UDP/TCP Porta 53 Fora do Unbound",
    "### 9.8 Bloqueio de DoT TCP Porta 853",
    "### 9.9 Teste de Falha do Stub (`DNS-IM-NT-012`)",
    "### 9.10 Testes de VPN e Zona Privada",
    "## 10. Matriz Binária de Aceitação (`DNS-IM-AT-000..DNS-IM-AT-024`)",
    "## 11. Inventário de Testes Negativos (`DNS-IM-NT-001..DNS-IM-NT-012`)",
    "## 12. Coleta de Evidências",
    "## 13. Schema `ARKHE-LINUX-DNS-VALIDATION-MANIFEST` (`manifest.json v0.1`) e Regras de Validação",
    "## 14. Algoritmo `VALIDATION_PASS`",
    "## 15. Limpeza e Destruição da VM",
    "## 16. Bloqueios (`DNS-V-B01..DNS-V-B14`)",
    "## 17. Estado Final (18 Travas Obrigatórias)",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"DNS-V-I{i:02d}" for i in range(1, 15))
REQUIRED_THREAT_IDS: tuple[str, ...] = tuple(f"DNS-V-TM-{i:02d}" for i in range(1, 15))
REQUIRED_THREAT_NAMES: tuple[str, ...] = (
    "VM image substitution",
    "Package substitution",
    "Missing trust anchor",
    "Trust-anchor permission error",
    "Resolver fallback",
    "DNSSEC downgrade",
    "Local resolver loop",
    "Firewall conflict",
    "Direct DNS egress",
    "DoT bypass",
    "DoH bypass",
    "VPN failure",
    "Evidence leakage",
    "Test tampering",
)
REQUIRED_ACCEPTANCE_IDS: tuple[str, ...] = tuple(f"DNS-IM-AT-{i:03d}" for i in range(0, 25))
REQUIRED_NEGATIVE_IDS: tuple[str, ...] = tuple(f"DNS-IM-NT-{i:03d}" for i in range(1, 13))
REQUIRED_ALL_TEST_IDS: tuple[str, ...] = REQUIRED_ACCEPTANCE_IDS + REQUIRED_NEGATIVE_IDS
REQUIRED_BLOCKER_IDS: tuple[str, ...] = tuple(f"DNS-V-B{i:02d}" for i in range(1, 15))
REQUIRED_TRUST_ANCHOR_EVIDENCE_IDS: tuple[str, ...] = tuple(f"TA-EV-{i:02d}" for i in range(1, 7))

REQUIRED_SNAPSHOT_PACKAGES: tuple[str, ...] = (
    "unbound",
    "unbound-anchor",
    "libunbound8",
    "systemd",
    "systemd-resolved",
    "nftables",
    "bind9-dnsutils",
    "ldnsutils",
)

REQUIRED_ISOLATION_CONSTRAINTS: tuple[str, ...] = (
    "NETWORK=isolated test network",
    "HOST_DIRECTORY_MOUNTS=NONE",
    "HOST_CREDENTIALS=NONE",
    "SHARED_HOST_DNS=NOT_ALLOWED_AS_TEST_EVIDENCE",
)

REQUIRED_PRE_EXECUTION_GATE: tuple[str, ...] = (
    "EXECUTION_TARGET=DISPOSABLE_VM_ONLY",
    "HOST_MODIFICATION=PROHIBITED",
    "PRODUCTION_TARGET=PROHIBITED",
    "DNS_PROFILE=ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
    "EXECUTION_APPROVAL=REQUIRED",
)

REQUIRED_EVIDENCE_INTEGRITY_FIELDS: tuple[str, ...] = (
    "artifact_id",
    "test_id",
    "relative_path",
    "sha256",
    "size_bytes",
    "captured_at_utc",
    "command",
    "exit_code",
    "redaction_applied",
)

REQUIRED_FINAL_STATE_LOCKS: tuple[str, ...] = (
    "VALIDATION_PLAN=SPECIFIED_DRAFT",
    "VM_CREATION=NOT_PERFORMED",
    "IMAGE=NOT_PINNED",
    "IMAGE_DIGEST=NOT_CAPTURED",
    "PACKAGE_SNAPSHOT=NOT_PINNED",
    "CLOUD_INIT=PROPOSED",
    "CONFIGURATION_DEPLOYMENT=NOT_PERFORMED",
    "FIREWALL_DEPLOYMENT=NOT_PERFORMED",
    "DNSSEC_TESTS=NOT_RUN",
    "STUB_FAILURE_TEST=NOT_RUN",
    "FALLBACK_TEST=NOT_RUN",
    "VPN_TESTS=BLOCKED",
    "DOH_COVERAGE=NOT_ESTABLISHED",
    "EVIDENCE=NOT_GENERATED",
    "MANIFEST=SCHEMA_DRAFT",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PREMATURE_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "VM_CREATION=PERFORMED",
    "TESTS=PASS",
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "FREEZE=AUTHORIZED",
    "CONFIGURATION_DEPLOYMENT=PERFORMED",
    "FIREWALL_DEPLOYMENT=PERFORMED",
    "EVIDENCE=GENERATED",
)

REQUIRED_TOKENS: tuple[str, ...] = (
    "arkhe-dns-validation-01",
    "Ubuntu 26.04 LTS",
    "resolute",
    "amd64",
    "amd64v3",
    "2 vCPU",
    "4096 MiB RAM",
    "20 GiB",
    "IMAGE_SHA256",
    "IMAGE_SIGNATURE_STATUS",
    "arkhe-validator",
    "nft list ruleset",
    "ufw status verbose",
    "iptables",
    "ip6tables",
    "update-alternatives",
    "systemctl",
    "ip link",
    "ip route",
    "nft flush ruleset",
    "unbound-anchor.timer",
    "/var/lib/unbound/root.key",
    "unbound-checkconf",
    "systemd-analyze verify",
    "tcpdump",
    "resolvectl status",
    "DHCP",
    "SERVFAIL",
    "/var/lib/arkhe-dns-validation/",
    "ARKHE-LINUX-DNS-VALIDATION-MANIFEST",
    "P = T",
    "F = empty",
    "B = empty",
    "I = empty",
    "N = empty",
    "IMAGE_IDENTITY_VERIFIED",
    "PACKAGE_PROVENANCE_VERIFIED",
    "EVIDENCE_INTEGRITY_VERIFIED",
)

FORBIDDEN_PT_PT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pt-PT:fich" + "eiro", re.compile(r"\bfich" + r"eiros?\b", re.IGNORECASE)),
    ("pt-PT:reg" + "isto", re.compile(r"\breg" + r"istos?\b", re.IGNORECASE)),
    ("pt-PT:artef" + "acto", re.compile(r"\bartef" + r"actos?\b", re.IGNORECASE)),
    ("pt-PT:contr" + "olo", re.compile(r"\bcontr" + r"olos?\b", re.IGNORECASE)),
    ("pt-PT:utiliz" + "ador", re.compile(r"\butiliz" + r"adores?\b", re.IGNORECASE)),
    ("pt-PT:sec" + "ção", re.compile(r"\bsec" + r"ç(ão|ões)\b", re.IGNORECASE)),
    ("pt-PT:por_omis" + "são", re.compile(r"\bpor omis" + r"são\b", re.IGNORECASE)),
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")

# Detecta FQDNs crus em campos de evidência/manifesto, ignorando nomes de arquivos/extensões técnicas.
RAW_FQDN_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|dev|gov|edu|mil|br|uk|de|fr|jp|internal|corp|local|lan|home|arpa|cloud|ai)\b",
    re.IGNORECASE,
)


def _extract_marked_block(content: str, block_name: str) -> str:
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {block_name}")
    return content[begin_idx + len(begin_marker) : end_idx]


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    block = _extract_marked_block(content, block_name)
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(cell) <= {"-", ":", " "} and "-" in cell for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)

    if not rows:
        raise ValueError(f"tabela marcada {block_name} está vazia")
    return rows


def _extract_code_lines(block: str) -> list[str]:
    in_fence = False
    lines: list[str] = []
    for raw_line in block.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            lines.append(stripped)
    if not lines:
        raise ValueError("bloco de código marcado está vazio")
    return lines


def _strip_ticks(value: str) -> str:
    return value.strip().strip("`").strip()


def validate_plan_document(content: str) -> None:
    """Valida integralmente ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1 em modo fail-closed."""
    if not content.strip():
        raise ValueError("documento de plano de validação vazio")

    for forbidden in FORBIDDEN_PREMATURE_TOKENS:
        if forbidden in content:
            raise ValueError(f"promoção prematura proibida detectada: {forbidden}")

    for marker in REQUIRED_HEADER_MARKERS:
        if marker not in content:
            raise ValueError(f"marcador obrigatório de cabeçalho ausente: {marker}")

    for heading in REQUIRED_SECTION_HEADINGS:
        if heading not in content:
            raise ValueError(f"seção obrigatória ausente: {heading}")

    for token in REQUIRED_TOKENS:
        if token not in content:
            raise ValueError(f"token normativo obrigatório ausente: {token}")

    # Regra explícita da Seção 9.9
    if "não** prova ausência de fallback" not in content and (
        "não prova ausência de fallback" not in content
    ):
        raise ValueError("regra normativa ausente: SERVFAIL isolado não prova ausência de fallback")
    if "INDETERMINATE" not in _extract_section_slice(
        content,
        "### 9.9 Teste de Falha do Stub (`DNS-IM-NT-012`)",
        "### 9.10 Testes de VPN e Zona Privada",
    ):
        raise ValueError("Seção 9.9 deve classificar captura incompleta/ausente como INDETERMINATE")

    fabricated_hashes = SHA256_HEX_RE.findall(content)
    if fabricated_hashes:
        raise ValueError(f"digest SHA-256 fabricado proibido detectado: {fabricated_hashes[0]}")

    for label, pattern in FORBIDDEN_PT_PT_PATTERNS:
        if pattern.search(content):
            raise ValueError(f"termo pt-PT proibido detectado ({label})")

    # Seção 0: vocabulário estrito de 5 status
    status_rows = _extract_marked_table_rows(content, "DNS-V-STATUS-VOCABULARY")
    statuses = {_strip_ticks(row[0]) for row in status_rows}
    if statuses != ALLOWED_STATUSES or len(status_rows) != len(ALLOWED_STATUSES):
        raise ValueError(
            f"vocabulário de status divergente: esperado {sorted(ALLOWED_STATUSES)}, "
            f"obtido {sorted(statuses)}"
        )

    # Seção 1: 14 invariantes DNS-V-I01..DNS-V-I14
    inv_rows = _extract_marked_table_rows(content, "DNS-V-INVARIANTS")
    inv_ids = [_strip_ticks(row[0]) for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        raise ValueError(
            f"tabela DNS-V-INVARIANTS divergente: esperado {list(REQUIRED_INVARIANTS)}, "
            f"obtido {inv_ids}"
        )

    # Seção 2: 14 ameaças
    tm_rows = _extract_marked_table_rows(content, "DNS-V-THREAT-MODEL")
    tm_ids = [_strip_ticks(row[0]) for row in tm_rows]
    tm_names = [_strip_ticks(row[1]) for row in tm_rows]
    if tm_ids != list(REQUIRED_THREAT_IDS) or tm_names != list(REQUIRED_THREAT_NAMES):
        raise ValueError(f"tabela DNS-V-THREAT-MODEL divergente: ids={tm_ids}, names={tm_names}")

    # Seção 3: restrições de isolamento
    iso_lines = _extract_code_lines(_extract_marked_block(content, "DNS-V-ISOLATION-CONSTRAINTS"))
    if iso_lines != list(REQUIRED_ISOLATION_CONSTRAINTS):
        raise ValueError(f"bloco DNS-V-ISOLATION-CONSTRAINTS divergente: {iso_lines}")

    # Seção 5: portão pré-implementação e 8 pacotes
    gate_lines = _extract_code_lines(_extract_marked_block(content, "DNS-V-PRE-EXECUTION-GATE"))
    if gate_lines != list(REQUIRED_PRE_EXECUTION_GATE):
        raise ValueError(f"bloco DNS-V-PRE-EXECUTION-GATE divergente: {gate_lines}")

    pkg_rows = _extract_marked_table_rows(content, "DNS-V-PACKAGE-SNAPSHOT")
    pkgs = [_strip_ticks(row[1]) for row in pkg_rows]
    if pkgs != list(REQUIRED_SNAPSHOT_PACKAGES):
        raise ValueError(
            f"tabela DNS-V-PACKAGE-SNAPSHOT divergente: esperado {list(REQUIRED_SNAPSHOT_PACKAGES)}, "
            f"obtido {pkgs}"
        )

    # Seção 7: 6 evidências do Trust Anchor
    ta_rows = _extract_marked_table_rows(content, "DNS-V-TRUST-ANCHOR-EVIDENCE")
    ta_ids = [_strip_ticks(row[0]) for row in ta_rows]
    if ta_ids != list(REQUIRED_TRUST_ANCHOR_EVIDENCE_IDS):
        raise ValueError(f"tabela DNS-V-TRUST-ANCHOR-EVIDENCE divergente: {ta_ids}")

    # Seção 10: 25 itens DNS-IM-AT-000..DNS-IM-AT-024
    at_rows = _extract_marked_table_rows(content, "DNS-V-ACCEPTANCE-MATRIX")
    at_ids = [_strip_ticks(row[0]) for row in at_rows]
    if at_ids != list(REQUIRED_ACCEPTANCE_IDS):
        raise ValueError(
            f"tabela DNS-V-ACCEPTANCE-MATRIX divergente: esperado {len(REQUIRED_ACCEPTANCE_IDS)} "
            f"itens, obtido {at_ids}"
        )
    for row in at_rows:
        status = _strip_ticks(row[-1])
        if status not in {"NOT_RUN", "BLOCKED"}:
            raise ValueError(
                f"item de aceitação {row[0]} não pode estar em estado {status} antes da execução"
            )

    # Seção 11: 12 testes negativos DNS-IM-NT-001..DNS-IM-NT-012
    nt_rows = _extract_marked_table_rows(content, "DNS-V-NEGATIVE-TESTS")
    nt_ids = [_strip_ticks(row[0]) for row in nt_rows]
    if nt_ids != list(REQUIRED_NEGATIVE_IDS):
        raise ValueError(
            f"tabela DNS-V-NEGATIVE-TESTS divergente: esperado {len(REQUIRED_NEGATIVE_IDS)} "
            f"itens, obtido {nt_ids}"
        )
    for row in nt_rows:
        status = _strip_ticks(row[-1])
        if status != "NOT_RUN":
            raise ValueError(
                f"teste negativo {row[0]} deve permanecer NOT_RUN antes da execução (obtido {status})"
            )

    # Seção 12: 9 campos obrigatórios de integridade de evidência
    ev_rows = _extract_marked_table_rows(content, "DNS-V-EVIDENCE-INTEGRITY-FIELDS")
    ev_fields = [_strip_ticks(row[1]) for row in ev_rows]
    if ev_fields != list(REQUIRED_EVIDENCE_INTEGRITY_FIELDS):
        raise ValueError(f"tabela DNS-V-EVIDENCE-INTEGRITY-FIELDS divergente: obtido {ev_fields}")

    # Seção 13: JSON válido no bloco de schema do manifesto
    manifest_json_text = "\n".join(
        _extract_code_lines(_extract_marked_block(content, "DNS-V-MANIFEST-SCHEMA"))
    )
    manifest_template = json.loads(manifest_json_text)
    if manifest_template.get("schema_id") != "ARKHE-LINUX-DNS-VALIDATION-MANIFEST":
        raise ValueError("schema_id de manifest.json v0.1 inválido")
    if manifest_template.get("schema_version") != "0.1":
        raise ValueError("schema_version de manifest.json v0.1 inválido")

    # Seção 16: 14 bloqueios DNS-V-B01..DNS-V-B14
    blocker_rows = _extract_marked_table_rows(content, "DNS-V-BLOCKERS")
    blocker_ids = [_strip_ticks(row[0]) for row in blocker_rows]
    if blocker_ids != list(REQUIRED_BLOCKER_IDS):
        raise ValueError(
            f"tabela DNS-V-BLOCKERS divergente: esperado {list(REQUIRED_BLOCKER_IDS)}, "
            f"obtido {blocker_ids}"
        )

    # Seção 17: 18 travas de estado final
    final_state_lines = _extract_code_lines(_extract_marked_block(content, "DNS-V-FINAL-STATE"))
    if final_state_lines != list(REQUIRED_FINAL_STATE_LOCKS):
        raise ValueError(
            f"bloco DNS-V-FINAL-STATE divergente: esperado {len(REQUIRED_FINAL_STATE_LOCKS)} "
            f"travas, obtido {final_state_lines}"
        )


def _extract_section_slice(content: str, start_heading: str, end_heading: str) -> str:
    start_idx = content.find(start_heading)
    end_idx = content.find(end_heading)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise ValueError(f"intervalo de seção inválido: {start_heading} .. {end_heading}")
    return content[start_idx:end_idx]


def _scan_for_raw_fqdns(obj: Any, path: str = "$") -> list[str]:
    findings: list[str] = []
    if isinstance(obj, str):
        for match in RAW_FQDN_RE.finditer(obj):
            findings.append(f"{path}: {match.group(0)}")
    elif isinstance(obj, dict):
        for key, value in obj.items():
            findings.extend(_scan_for_raw_fqdns(value, f"{path}.{key}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_scan_for_raw_fqdns(item, f"{path}[{idx}]"))
    return findings


def validate_manifest_and_verdict(manifest: dict[str, Any]) -> str:
    """Validador executável em memória para manifest.json v0.1 e VALIDATION_PASS.

    Retorna o veredito validado (`VALIDATION_PASS`, `VALIDATION_FAIL` ou
    `VALIDATION_INCOMPLETE`) ou lança `ValueError` em modo fail-closed diante de
    qualquer violação estrutural, epistêmica ou de privacidade.
    """
    if manifest.get("schema_id") != "ARKHE-LINUX-DNS-VALIDATION-MANIFEST":
        raise ValueError("schema_id inválido no manifesto")
    if manifest.get("schema_version") != "0.1":
        raise ValueError("schema_version deve ser '0.1'")

    execution_target = manifest.get("execution_target")
    if execution_target != "DISPOSABLE_VM_ONLY":
        raise ValueError(
            f"alvo de execução proibido (host persistente/produção): {execution_target!r}"
        )

    env = manifest.get("environment")
    if not isinstance(env, dict):
        raise ValueError("bloco environment ausente ou inválido")
    if env.get("host_directory_mounts") != "NONE" or env.get("host_credentials") != "NONE":
        raise ValueError("isolamento de VM violado no manifesto")
    if env.get("shared_host_dns") != "NOT_ALLOWED_AS_TEST_EVIDENCE":
        raise ValueError("política shared_host_dns inválida no manifesto")

    # Proibição de FQDNs crus em qualquer parte do manifesto/evidências
    fqdn_leaks = _scan_for_raw_fqdns(manifest)
    if fqdn_leaks:
        raise ValueError(f"FQDN cru detectado em evidência/manifesto: {fqdn_leaks[0]}")

    tests = manifest.get("tests")
    if not isinstance(tests, list) or not tests:
        raise ValueError("lista tests ausente ou vazia")

    seen_ids: set[str] = set()
    passed_ids: set[str] = set()
    failed_ids: set[str] = set()
    blocked_ids: set[str] = set()
    indeterminate_ids: set[str] = set()
    not_run_ids: set[str] = set()

    for entry in tests:
        if not isinstance(entry, dict):
            raise ValueError("entrada de teste inválida no manifesto")

        test_id = entry.get("test_id")
        if not isinstance(test_id, str) or not test_id:
            raise ValueError("test_id ausente ou inválido")
        if test_id in seen_ids:
            raise ValueError(f"ID de teste duplicado detectado: {test_id}")
        seen_ids.add(test_id)

        status = entry.get("status")
        if status not in ALLOWED_STATUSES:
            raise ValueError(f"status desconhecido detectado em {test_id}: {status!r}")

        if status == "PASS":
            started_at = entry.get("started_at")
            finished_at = entry.get("finished_at")
            evidence = entry.get("evidence")
            if not isinstance(started_at, str) or not started_at.strip():
                raise ValueError(f"teste PASS sem timestamp started_at: {test_id}")
            if not isinstance(finished_at, str) or not finished_at.strip():
                raise ValueError(f"teste PASS sem timestamp finished_at: {test_id}")
            if not isinstance(evidence, list) or not evidence:
                raise ValueError(f"teste PASS sem evidência associada: {test_id}")
            for art in evidence:
                if not isinstance(art, dict):
                    raise ValueError(f"artefato de evidência inválido em {test_id}")
                missing = [
                    field for field in REQUIRED_EVIDENCE_INTEGRITY_FIELDS if field not in art
                ]
                if missing:
                    raise ValueError(
                        f"artefato em {test_id} sem campos obrigatórios de integridade: {missing}"
                    )
                if art.get("redaction_applied") is not True:
                    raise ValueError(f"artefato em {test_id} sem redaction_applied=true")
            passed_ids.add(test_id)

        elif status == "FAIL":
            reason = entry.get("reason")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"teste FAIL sem motivo explícito: {test_id}")
            failed_ids.add(test_id)

        elif status == "NOT_RUN":
            if entry.get("exit_code") is not None:
                raise ValueError(
                    f"teste NOT_RUN com exit_code fabricado em {test_id}: {entry.get('exit_code')}"
                )
            not_run_ids.add(test_id)

        elif status == "BLOCKED":
            blocked_ids.add(test_id)

        elif status == "INDETERMINATE":
            indeterminate_ids.add(test_id)

    provenance = manifest.get("provenance")
    if not isinstance(provenance, dict):
        raise ValueError("bloco provenance ausente ou inválido")

    image_verified = provenance.get("IMAGE_IDENTITY_VERIFIED") is True
    pkg_verified = provenance.get("PACKAGE_PROVENANCE_VERIFIED") is True
    evidence_verified = provenance.get("EVIDENCE_INTEGRITY_VERIFIED") is True

    required_set = set(REQUIRED_ALL_TEST_IDS)
    computed_pass = (
        passed_ids == required_set
        and not failed_ids
        and not blocked_ids
        and not indeterminate_ids
        and not not_run_ids
        and image_verified
        and pkg_verified
        and evidence_verified
    )

    declared_verdict = manifest.get("verdict")
    if declared_verdict == "VALIDATION_PASS" and not computed_pass:
        raise ValueError(
            "veredito VALIDATION_PASS rejeitado fail-closed: critérios da Seção 14 não satisfeitos"
        )

    if computed_pass:
        return "VALIDATION_PASS"
    if failed_ids or indeterminate_ids:
        return "VALIDATION_FAIL"
    return "VALIDATION_INCOMPLETE"


def _build_valid_passing_manifest() -> dict[str, Any]:
    """Constrói um manifesto sintético em memória que satisfaz 100% da Seção 14."""
    synthetic_digest = "a1b2c3d4" * 8
    tests: list[dict[str, Any]] = []
    for test_id in REQUIRED_ALL_TEST_IDS:
        tests.append(
            {
                "test_id": test_id,
                "status": "PASS",
                "started_at": "2026-12-30T10:00:00Z",
                "finished_at": "2026-12-30T10:00:05Z",
                "exit_code": 0,
                "reason": None,
                "evidence": [
                    {
                        "artifact_id": f"ev-{test_id.lower()}",
                        "test_id": test_id,
                        "relative_path": f"artifacts/{test_id.lower()}.json",
                        "sha256": synthetic_digest,
                        "size_bytes": 512,
                        "captured_at_utc": "2026-12-30T10:00:05Z",
                        "command": "resolvectl status",
                        "exit_code": 0,
                        "redaction_applied": True,
                    }
                ],
            }
        )

    return {
        "schema_id": "ARKHE-LINUX-DNS-VALIDATION-MANIFEST",
        "schema_version": "0.1",
        "plan_id": "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1",
        "dns_profile": "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
        "execution_target": "DISPOSABLE_VM_ONLY",
        "environment": {
            "vm_name": "arkhe-dns-validation-01",
            "os": "Ubuntu 26.04 LTS",
            "codename": "resolute",
            "arch": "amd64",
            "vcpu": 2,
            "ram_mib": 4096,
            "disk_gib": 20,
            "host_directory_mounts": "NONE",
            "host_credentials": "NONE",
            "shared_host_dns": "NOT_ALLOWED_AS_TEST_EVIDENCE",
        },
        "provenance": {
            "image_sha256": synthetic_digest,
            "image_signature_status": "VERIFIED",
            "IMAGE_IDENTITY_VERIFIED": True,
            "PACKAGE_PROVENANCE_VERIFIED": True,
            "EVIDENCE_INTEGRITY_VERIFIED": True,
        },
        "evidence_root": "/var/lib/arkhe-dns-validation/",
        "tests": tests,
        "verdict": "VALIDATION_PASS",
    }


class TestArkheLinuxDnsValidationPlan(unittest.TestCase):
    """Testes fail-closed do contrato e do validador em memória de manifest.json v0.1."""

    plan_text: str

    @classmethod
    def setUpClass(cls) -> None:
        plan_path = REPO_ROOT / PLAN_REL_PATH
        if not plan_path.is_file():
            raise AssertionError(f"plano obrigatório ausente: {PLAN_REL_PATH}")
        cls.plan_text = plan_path.read_text(encoding="utf-8")

    def test_validation_plan_document_passes_fail_closed_checks(self) -> None:
        validate_plan_document(self.plan_text)

    def test_contract_mutations_fail_closed(self) -> None:
        mutations: list[tuple[str, Any, str]] = [
            (
                "remover_trava_homologation",
                lambda s: s.replace("HOMOLOGATION=NOT_ESTABLISHED", "HOMOLOGATION=PENDING"),
                "marcador obrigatório de cabeçalho ausente: HOMOLOGATION=NOT_ESTABLISHED",
            ),
            (
                "promover_implementation_authorized",
                lambda s: s.replace("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
                "promoção prematura proibida detectada: IMPLEMENTATION=AUTHORIZED",
            ),
            (
                "remover_invariante_dns_v_i14",
                lambda s: s.replace("`DNS-V-I14`", "`DNS-V-I99`"),
                "tabela DNS-V-INVARIANTS divergente",
            ),
            (
                "remover_bloqueio_dns_v_b14",
                lambda s: s.replace("`DNS-V-B14`", "`DNS-V-B99`"),
                "tabela DNS-V-BLOCKERS divergente",
            ),
            (
                "remover_ameaca_doh_bypass",
                lambda s: s.replace("`DoH bypass`", "`Other threat`"),
                "tabela DNS-V-THREAT-MODEL divergente",
            ),
            (
                "remover_pacote_ldnsutils",
                lambda s: s.replace("| 08 | `ldnsutils` |", "| 08 | `curl` |"),
                "tabela DNS-V-PACKAGE-SNAPSHOT divergente",
            ),
            (
                "remover_preflight_dns_im_at_000",
                lambda s: s.replace("| `DNS-IM-AT-000` |", "| `DNS-IM-AT-999` |"),
                "tabela DNS-V-ACCEPTANCE-MATRIX divergente",
            ),
            (
                "remover_teste_negativo_dns_im_nt_012",
                lambda s: s.replace("| `DNS-IM-NT-012` |", "| `DNS-IM-NT-999` |"),
                "tabela DNS-V-NEGATIVE-TESTS divergente",
            ),
            (
                "injetar_termo_pt_pt",
                lambda s: s + "\nEste " + "fich" + "eiro foi auditado.\n",
                "termo pt-PT proibido detectado (pt-PT:fich" + "eiro)",
            ),
            (
                "injetar_sha256_fabricado",
                lambda s: s + "\n" + ("f" * 64) + "\n",
                "digest SHA-256 fabricado proibido detectado",
            ),
        ]

        for name, mutator, expected_error in mutations:
            with self.subTest(mutation=name):
                mutated = mutator(self.plan_text)
                self.assertNotEqual(mutated, self.plan_text)
                with self.assertRaisesRegex(ValueError, re.escape(expected_error)):
                    validate_plan_document(mutated)

    def test_valid_manifest_yields_validation_pass(self) -> None:
        manifest = _build_valid_passing_manifest()
        self.assertEqual(validate_manifest_and_verdict(manifest), "VALIDATION_PASS")

    def test_manifest_rejects_unknown_status(self) -> None:
        manifest = _build_valid_passing_manifest()
        manifest["tests"][0]["status"] = "SKIPPED"
        with self.assertRaisesRegex(ValueError, "status desconhecido"):
            validate_manifest_and_verdict(manifest)

    def test_manifest_rejects_duplicate_test_ids(self) -> None:
        manifest = _build_valid_passing_manifest()
        manifest["tests"].append(copy.deepcopy(manifest["tests"][0]))
        with self.assertRaisesRegex(ValueError, "ID de teste duplicado"):
            validate_manifest_and_verdict(manifest)

    def test_manifest_rejects_pass_without_timestamps_or_evidence(self) -> None:
        for field in ("started_at", "finished_at", "evidence"):
            with self.subTest(missing_field=field):
                manifest = _build_valid_passing_manifest()
                if field == "evidence":
                    manifest["tests"][0]["evidence"] = []
                else:
                    manifest["tests"][0][field] = None
                with self.assertRaisesRegex(ValueError, "teste PASS sem"):
                    validate_manifest_and_verdict(manifest)

    def test_manifest_rejects_fail_without_reason(self) -> None:
        manifest = _build_valid_passing_manifest()
        manifest["verdict"] = "VALIDATION_FAIL"
        manifest["tests"][0]["status"] = "FAIL"
        manifest["tests"][0]["reason"] = ""
        with self.assertRaisesRegex(ValueError, "teste FAIL sem motivo explícito"):
            validate_manifest_and_verdict(manifest)

    def test_manifest_rejects_not_run_with_fabricated_exit_code(self) -> None:
        manifest = _build_valid_passing_manifest()
        manifest["verdict"] = "VALIDATION_INCOMPLETE"
        manifest["tests"][0]["status"] = "NOT_RUN"
        manifest["tests"][0]["exit_code"] = 0
        with self.assertRaisesRegex(ValueError, "exit_code fabricado"):
            validate_manifest_and_verdict(manifest)

    def test_manifest_rejects_validation_pass_with_non_pass_tests(self) -> None:
        for bad_status in ("FAIL", "BLOCKED", "INDETERMINATE", "NOT_RUN"):
            with self.subTest(status=bad_status):
                manifest = _build_valid_passing_manifest()
                manifest["tests"][0]["status"] = bad_status
                if bad_status == "FAIL":
                    manifest["tests"][0]["reason"] = "falha simulada"
                elif bad_status == "NOT_RUN":
                    manifest["tests"][0]["exit_code"] = None
                with self.assertRaisesRegex(ValueError, "veredito VALIDATION_PASS rejeitado"):
                    validate_manifest_and_verdict(manifest)

    def test_manifest_rejects_validation_pass_without_provenance_flags(self) -> None:
        for flag in (
            "IMAGE_IDENTITY_VERIFIED",
            "PACKAGE_PROVENANCE_VERIFIED",
            "EVIDENCE_INTEGRITY_VERIFIED",
        ):
            with self.subTest(missing_flag=flag):
                manifest = _build_valid_passing_manifest()
                manifest["provenance"][flag] = False
                with self.assertRaisesRegex(ValueError, "veredito VALIDATION_PASS rejeitado"):
                    validate_manifest_and_verdict(manifest)

    def test_manifest_rejects_persistent_host_or_production_target(self) -> None:
        for forbidden_target in ("PERSISTENT_HOST", "PRODUCTION", "HOST"):
            with self.subTest(target=forbidden_target):
                manifest = _build_valid_passing_manifest()
                manifest["execution_target"] = forbidden_target
                with self.assertRaisesRegex(ValueError, "alvo de execução proibido"):
                    validate_manifest_and_verdict(manifest)

    def test_manifest_rejects_raw_fqdns_in_evidence(self) -> None:
        manifest = _build_valid_passing_manifest()
        manifest["tests"][0]["evidence"][0]["command"] = "dig @127.0.0.53 secret.corp.example.com"
        with self.assertRaisesRegex(ValueError, "FQDN cru detectado"):
            validate_manifest_and_verdict(manifest)

    def _load_manifest_schema(self) -> tuple[str, dict[str, Any]]:
        schema_path = REPO_ROOT / MANIFEST_SCHEMA_REL_PATH
        self.assertTrue(
            schema_path.is_file(),
            f"schema Draft 2020-12 obrigatório ausente: {MANIFEST_SCHEMA_REL_PATH}",
        )
        raw_text = schema_path.read_text(encoding="utf-8")
        self.assertTrue(raw_text.strip(), "schema Draft 2020-12 vazio")

        def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError(f"chave JSON duplicada detectada no schema: {key!r}")
                result[key] = value
            return result

        schema = json.loads(raw_text, object_pairs_hook=_no_dup_keys)
        self.assertIsInstance(schema, dict)
        return raw_text, schema

    def _assert_recursive_closed_objects(self, node: Any, path: str = "$") -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" and "properties" in node:
                self.assertIs(
                    node.get("additionalProperties"),
                    False,
                    f"objeto sem additionalProperties=false em {path}",
                )
            for key, value in node.items():
                if key == "x-arkhe-contract":
                    continue
                self._assert_recursive_closed_objects(value, f"{path}.{key}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                self._assert_recursive_closed_objects(item, f"{path}[{idx}]")

    def test_manifest_json_schema_draft_2020_12_is_valid_closed_and_hygienic(self) -> None:
        raw_text, schema = self._load_manifest_schema()
        self.assertEqual(schema.get("$schema"), "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(
            schema.get("$id"),
            "urn:arkhe:os:linux:dns:validation-manifest:json-schema:0.1.0",
        )
        self.assertEqual(schema.get("title"), "ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1")
        Draft202012Validator.check_schema(schema)
        self._assert_recursive_closed_objects(schema)

        fabricated_hashes = SHA256_HEX_RE.findall(raw_text)
        self.assertEqual(
            fabricated_hashes,
            [],
            f"digest SHA-256 fabricado proibido no schema: {fabricated_hashes}",
        )
        for label, pattern in FORBIDDEN_PT_PT_PATTERNS:
            self.assertIsNone(
                pattern.search(raw_text),
                f"termo pt-PT proibido detectado no schema ({label})",
            )

        meta = schema.get("x-arkhe-contract")
        self.assertIsInstance(meta, dict)
        self.assertEqual(meta["contract_id"], "ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1")
        self.assertEqual(meta["schema_id"], "ARKHE-LINUX-DNS-VALIDATION-MANIFEST")
        self.assertEqual(meta["status_locks"]["IMPLEMENTATION"], "NOT_AUTHORIZED")
        self.assertEqual(meta["status_locks"]["FREEZE"], "NOT_AUTHORIZED")
        self.assertEqual(meta["status_locks"]["HOMOLOGATION"], "NOT_ESTABLISHED")

    def test_manifest_json_schema_validates_markdown_template_and_passing_manifest(self) -> None:
        _, schema = self._load_manifest_schema()
        validator = Draft202012Validator(schema)

        manifest_json_text = "\n".join(
            _extract_code_lines(_extract_marked_block(self.plan_text, "DNS-V-MANIFEST-SCHEMA"))
        )
        template = json.loads(manifest_json_text)
        template_errors = list(validator.iter_errors(template))
        self.assertEqual(
            template_errors,
            [],
            f"template Markdown DNS-V-MANIFEST-SCHEMA falhou no Draft202012Validator: {template_errors}",
        )

        passing_manifest = _build_valid_passing_manifest()
        passing_errors = list(validator.iter_errors(passing_manifest))
        self.assertEqual(
            passing_errors,
            [],
            f"manifesto válido de aprovação falhou no Draft202012Validator: {passing_errors}",
        )

    def test_manifest_json_schema_rejects_adversarial_mutations(self) -> None:
        _, schema = self._load_manifest_schema()
        validator = Draft202012Validator(schema)

        def _mut_extra_root(m: dict[str, Any]) -> None:
            m["unexpected_field"] = True

        def _mut_extra_env(m: dict[str, Any]) -> None:
            m["environment"]["extra_flag"] = "bad"

        def _mut_forbidden_target(m: dict[str, Any]) -> None:
            m["execution_target"] = "PRODUCTION"

        def _mut_unknown_status(m: dict[str, Any]) -> None:
            m["tests"][0]["status"] = "SKIPPED"

        def _mut_not_run_exit_code(m: dict[str, Any]) -> None:
            m["verdict"] = "VALIDATION_INCOMPLETE"
            m["tests"][0]["status"] = "NOT_RUN"
            m["tests"][0]["exit_code"] = 0

        def _mut_fail_without_reason(m: dict[str, Any]) -> None:
            m["verdict"] = "VALIDATION_FAIL"
            m["tests"][0]["status"] = "FAIL"
            m["tests"][0]["reason"] = ""

        def _mut_pass_without_evidence(m: dict[str, Any]) -> None:
            m["tests"][0]["evidence"] = []

        def _mut_redaction_false(m: dict[str, Any]) -> None:
            m["tests"][0]["evidence"][0]["redaction_applied"] = False

        def _mut_pass_verdict_without_provenance(m: dict[str, Any]) -> None:
            m["provenance"]["IMAGE_IDENTITY_VERIFIED"] = False

        cases = (
            ("extra_root_field", _mut_extra_root),
            ("extra_env_field", _mut_extra_env),
            ("forbidden_execution_target", _mut_forbidden_target),
            ("unknown_status", _mut_unknown_status),
            ("not_run_with_exit_code", _mut_not_run_exit_code),
            ("fail_without_reason", _mut_fail_without_reason),
            ("pass_without_evidence", _mut_pass_without_evidence),
            ("redaction_applied_false", _mut_redaction_false),
            ("validation_pass_without_provenance_flag", _mut_pass_verdict_without_provenance),
        )
        for case_name, mutator in cases:
            with self.subTest(case=case_name):
                candidate = _build_valid_passing_manifest()
                mutator(candidate)
                errors = list(validator.iter_errors(candidate))
                self.assertTrue(
                    errors,
                    f"Draft202012Validator deveria rejeitar mutação adversarial {case_name}",
                )

    def test_manifest_json_schema_rejects_sha256_with_trailing_newline(self) -> None:
        """Draft202012Validator direto deve rejeitar 'a'*64 + '\\n' nos 3 subschemas SHA-256."""
        _, schema = self._load_manifest_schema()
        validator = Draft202012Validator(schema)
        trailing_nl_digest = ("a" * 64) + "\n"

        # 1. $.allOf[0].then.properties.provenance.properties.image_sha256 (verdict=VALIDATION_PASS)
        with self.subTest(subschema="root_allOf_validation_pass_image_sha256"):
            candidate = _build_valid_passing_manifest()
            candidate["provenance"]["IMAGE_IDENTITY_VERIFIED"] = False
            candidate["provenance"]["image_sha256"] = trailing_nl_digest
            errors = list(validator.iter_errors(candidate))
            image_sha256_errors = [
                err for err in errors if list(err.absolute_path) == ["provenance", "image_sha256"]
            ]
            self.assertTrue(
                image_sha256_errors,
                "Draft202012Validator deveria rejeitar provenance.image_sha256 com '\\n' sob VALIDATION_PASS",
            )

        # 2. $.$defs.provenanceSpec.allOf[0].then.properties.image_sha256 (IMAGE_IDENTITY_VERIFIED=true)
        with self.subTest(subschema="provenanceSpec_allOf_image_sha256"):
            candidate = _build_valid_passing_manifest()
            candidate["verdict"] = "VALIDATION_INCOMPLETE"
            candidate["provenance"]["IMAGE_IDENTITY_VERIFIED"] = True
            candidate["provenance"]["image_sha256"] = trailing_nl_digest
            errors = list(validator.iter_errors(candidate))
            self.assertTrue(
                errors,
                "Draft202012Validator deveria rejeitar provenance.image_sha256 com '\\n' sob IMAGE_IDENTITY_VERIFIED=true",
            )

        # 3. $.$defs.evidenceArtifact.properties.sha256
        with self.subTest(subschema="evidenceArtifact_sha256"):
            candidate = _build_valid_passing_manifest()
            candidate["tests"][0]["evidence"][0]["sha256"] = trailing_nl_digest
            errors = list(validator.iter_errors(candidate))
            self.assertTrue(
                errors,
                "Draft202012Validator deveria rejeitar evidence[0].sha256 com '\\n' final",
            )


if __name__ == "__main__":
    unittest.main()
