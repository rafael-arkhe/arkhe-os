"""Suíte consumidora fail-closed para ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.

Valida estrutural e semanticamente o contrato normativo
`docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md`
(loop canônico `DF6bLBQPcZw` — ARKHE-LINUX) e falha fechado diante de qualquer ausência,
adulteração, remoção de invariante/ameaça/teste/RFC/erro, promoção prematura de trava de
governança, termo `pt-PT` proibido ou enfraquecimento das regras de segurança DNSSEC e transporte.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path(
    "docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md"
)

REQUIRED_CLASSIFICATION_LINES: tuple[str, ...] = (
    "Tipo: Catálogo de protocolos e contrato de serviço de resolução DNS",
    "Versão: 0.1",
    "Status: SPECIFIED_DRAFT",
    "Distribuição-base proposta: Ubuntu 26.04 LTS",
    "Arquitetura inicial: x86_64, extensível a ARM64",
    "Implementação candidata: Unbound + systemd-resolved",
    "Implementação autorizada: NÃO",
    "Testes: NÃO EXECUTADOS",
    "Homologação: NÃO ESTABELECIDA",
)

REQUIRED_FINAL_STATE_PAIRS: tuple[str, ...] = (
    "RFC_1035=CATALOGED",
    "RFC_1034=CATALOGED",
    "DNSSEC_BASELINE=SPECIFIED",
    "DNS_OVER_TLS=SPECIFIED_OPTIONAL_PROFILE",
    "DNS_OVER_HTTPS=CATALOGED_OPTIONAL",
    "DNS_OVER_QUIC=CATALOGED_OPTIONAL",
    "QNAME_MINIMISATION=SPECIFIED",
    "NEGATIVE_CACHING=SPECIFIED",
    "UNBOUND=IMPLEMENTATION_CANDIDATE",
    "SYSTEMD_RESOLVED=INTEGRATION_CANDIDATE",
    "DNS_POLICY_ENGINE=NOT_IMPLEMENTED",
    "SPLIT_DNS=SPECIFIED_DRAFT",
    "DNS_EVIDENCE_ADAPTER=NOT_IMPLEMENTED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_PREMATURE_PROMOTION_TOKENS: tuple[str, ...] = (
    "Status: FROZEN",
    "Status: APPROVED",
    "Implementação autorizada: SIM",
    "Testes: EXECUTADOS",
    "Homologação: ESTABELECIDA",
    "IMPLEMENTATION=AUTHORIZED",
    "TESTS=PASSED",
    "TESTS=PASS",
    "HOMOLOGATION=ESTABLISHED",
    "FREEZE=AUTHORIZED",
    "DNS_POLICY_ENGINE=IMPLEMENTED",
    "DNS_EVIDENCE_ADAPTER=IMPLEMENTED",
)

REQUIRED_PROTOCOL_CATALOG: tuple[tuple[str, str], ...] = (
    ("DNS-001", "RFC 1034"),
    ("DNS-002", "RFC 1035"),
    ("DNS-003", "RFC 2181"),
    ("DNS-004", "RFC 2308"),
    ("DNS-005", "RFC 6891"),
    ("DNS-006", "RFC 7766"),
    ("DNS-007", "RFC 9210"),
    ("DNS-008", "RFC 4033"),
    ("DNS-009", "RFC 4034"),
    ("DNS-010", "RFC 4035"),
    ("DNS-011", "RFC 9364"),
    ("DNS-012", "RFC 7858"),
    ("DNS-013", "RFC 8310"),
    ("DNS-014", "RFC 8484"),
    ("DNS-015", "RFC 9250"),
    ("DNS-016", "RFC 9520"),
    ("DNS-017", "RFC 8767"),
    ("DNS-018", "RFC 9156"),
    ("DNS-019", "RFC 7871"),
    ("DNS-020", "RFC 5011"),
)

REQUIRED_MODULES: tuple[str, ...] = tuple(f"DNS-M{i:02d}" for i in range(1, 13))
REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"DNS-I{i:02d}" for i in range(1, 15))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"DNS-T{i:02d}" for i in range(1, 19))
REQUIRED_ACCEPTANCE_TESTS: tuple[str, ...] = tuple(f"DNS-AT-{i:03d}" for i in range(1, 29))
REQUIRED_EVIDENCE_EVENTS: tuple[str, ...] = tuple(f"DNS-EV-{i:02d}" for i in range(1, 10))
REQUIRED_FREEZE_CRITERIA: tuple[str, ...] = tuple(f"DNS-FZ-{i:02d}" for i in range(1, 11))

REQUIRED_CACHE_STATES: tuple[str, ...] = (
    "CACHE_FRESH",
    "CACHE_NEGATIVE",
    "CACHE_FAILURE_CACHED",
    "CACHE_EXPIRED",
    "CACHE_SERVED_STALE",
    "CACHE_INVALIDATED",
)

REQUIRED_ERROR_STATES: tuple[str, ...] = (
    "DNS_NAME_NOT_FOUND",
    "DNS_NO_DATA",
    "DNS_FORMAT_ERROR",
    "DNS_SERVER_FAILURE",
    "DNS_REFUSED_BY_POLICY",
    "DNS_DNSSEC_BOGUS",
    "DNS_DNSSEC_INDETERMINATE",
    "DNS_TRUST_ANCHOR_INVALID",
    "UPSTREAM_TRANSPORT_UNAVAILABLE",
    "DNS_SPLIT_POLICY_UNAVAILABLE",
    "DNS_TIMEOUT",
    "DNS_CACHE_FAILURE",
)

REQUIRED_TOKENS: tuple[str, ...] = (
    "ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1",
    "ARKHE-NET-DNS-001",
    "https://www.rfc-editor.org/rfc/rfc1035",
    "https://www.rfc-editor.org/rfc/rfc1034",
    "https://unbound.docs.nlnetlabs.nl/",
    "### 4.1 Política de Uso dos Protocolos Catalogados",
    "Application -> systemd-resolved -> Split DNS Policy / Unbound",
    "SECURE",
    "INSECURE",
    "BOGUS",
    "INDETERMINATE",
    "LOCAL_RECURSIVE",
    "ENCRYPTED_FORWARDING",
    "UPSTREAM_TRANSPORT_UNAVAILABLE",
    "QNAME minimisation",
    "127.0.0.53",
    "::1",
    "127.0.0.1:5335",
    "serve-expired",
    "Policy",
    "Evidence",
    "Assurance",
    "AACA",
    "ActionGate",
    "Unbound",
    "systemd-resolved",
    "nftables",
    "dig/drill/kdig",
    "AGI.go",
    "ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1",
)

REQUIRED_SEMANTIC_PATTERNS: tuple[tuple[str, str], ...] = (
    (
        "separação DNS protocol ≠ DNS resolver ≠ DNS authority",
        r"`DNS protocol`\s*\(RFC 1035/1034\)\s*≠\s*`DNS resolver`\s*≠\s*`DNS authority`",
    ),
    (
        "separação DNSSEC ≠ criptografia",
        r"`DNSSEC`\s*≠\s*criptografia",
    ),
    (
        "proibição absoluta de converter BOGUS em INSECURE",
        r"(?is)proibido\s+converter\s+`?BOGUS`?\s+em\s+`?INSECURE`?",
    ),
    (
        "proibição de fallback silencioso para transporte em texto claro",
        r"(?is)Proibição de fallback silencioso para transporte em texto claro",
    ),
    (
        "ausência de loops e ponto único de decisão DNSSEC",
        r"(?is)Ausência de loops de resolução.*Ponto único de decisão DNSSEC",
    ),
    (
        "PID não é prova suficiente de identidade ou autoridade",
        r"(?is)PID não é prova suficiente de identidade ou autoridade",
    ),
    (
        "Split DNS sem vazamento em falha de VPN",
        r"(?is)Ausência de vazamento em falha de VPN.*DNS_SPLIT_POLICY_UNAVAILABLE",
    ),
    (
        "privacidade de evidência sem registrar nomes consultados por padrão",
        r"(?is)não registra nomes consultados.*por padrão",
    ),
    (
        "Assurance (AACA) observa mas não altera política",
        r"(?is)Assurance.*AACA.*observa.*não altera política",
    ),
    (
        "limites de autoridade de AGI.go",
        r"(?is)AGI\.go`?\s+não pode alterar política,\s*trust anchors,\s*split DNS ou perfil de transporte",
    ),
    (
        "recomendação de LOCAL_RECURSIVE como padrão",
        r"(?is)LOCAL_RECURSIVE.*recomendado como padrão",
    ),
)

FORBIDDEN_PT_PT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ficheiro", re.compile(r"\bficheiros?\b", re.IGNORECASE)),
    ("registo", re.compile(r"\bregistos?\b", re.IGNORECASE)),
    ("artefacto", re.compile(r"\bartefactos?\b", re.IGNORECASE)),
    ("controlo", re.compile(r"\bcontrolos?\b", re.IGNORECASE)),
    ("utilizador", re.compile(r"\butilizadores?\b", re.IGNORECASE)),
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de dados de uma tabela Markdown delimitada por BEGIN/END."""
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {block_name}")

    block = content[begin_idx + len(begin_marker) : end_idx]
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


def _strip_code_ticks(value: str) -> str:
    return value.strip().strip("`").strip()


def validate_contract_content(content: str) -> None:
    """Valida o contrato DNS em modo fail-closed.

    Lança ValueError descritivo se qualquer metadado, trava, RFC, módulo,
    estado de cache, estado de erro, evento de evidência, invariante, ameaça,
    teste obrigatório, critério de congelamento ou regra semântica estiver
    ausente, adulterado ou promovido prematuramente.
    """
    if not content.strip():
        raise ValueError("contrato vazio")

    for line in REQUIRED_CLASSIFICATION_LINES:
        if line not in content:
            raise ValueError(f"metadado normativo obrigatório ausente ou alterado: {line}")

    for pair in REQUIRED_FINAL_STATE_PAIRS:
        if pair not in content:
            raise ValueError(f"par de estado final obrigatório ausente ou alterado: {pair}")

    for forbidden in FORBIDDEN_PREMATURE_PROMOTION_TOKENS:
        if forbidden in content:
            raise ValueError(f"promoção prematura proibida detectada: {forbidden}")

    for token in REQUIRED_TOKENS:
        if token not in content:
            raise ValueError(f"token normativo obrigatório ausente: {token}")

    fabricated_hashes = SHA256_HEX_RE.findall(content)
    if fabricated_hashes:
        raise ValueError(
            f"digest SHA-256 fabricado proibido detectado no contrato: {fabricated_hashes[0]}"
        )

    for label, pattern in FORBIDDEN_PT_PT_PATTERNS:
        if pattern.search(content):
            raise ValueError(f"termo pt-PT proibido detectado ({label})")

    for description, pattern in REQUIRED_SEMANTIC_PATTERNS:
        if not re.search(pattern, content):
            raise ValueError(f"regra semântica obrigatória ausente: {description}")

    # 1. Tabela inicial de invariantes / ameaças / enforcement / verificação
    overview_rows = _extract_marked_table_rows(content, "DNS-OVERVIEW-MATRIX")
    if len(overview_rows) < 6:
        raise ValueError(
            f"tabela DNS-OVERVIEW-MATRIX incompleta: esperado >= 6 linhas, obtido {len(overview_rows)}"
        )

    # 2. Registro primário ARKHE-NET-DNS-001 em estado CATALOGED
    primary_rows = _extract_marked_table_rows(content, "DNS-PRIMARY-RECORD")
    primary_map = {_strip_code_ticks(row[0]): _strip_code_ticks(row[1]) for row in primary_rows}
    if primary_map.get("Identificador Primário") != "ARKHE-NET-DNS-001":
        raise ValueError("registro primário ARKHE-NET-DNS-001 ausente ou alterado")
    if primary_map.get("Estado no Catálogo") != "CATALOGED":
        raise ValueError("registro primário ARKHE-NET-DNS-001 deve manter estado CATALOGED")

    # 3. Catálogo ampliado DNS-001..DNS-020 com as 20 RFCs obrigatórias
    catalog_rows = _extract_marked_table_rows(content, "DNS-PROTOCOL-CATALOG")
    catalog_pairs = [(_strip_code_ticks(row[0]), _strip_code_ticks(row[1])) for row in catalog_rows]
    if catalog_pairs != list(REQUIRED_PROTOCOL_CATALOG):
        raise ValueError(
            f"tabela DNS-PROTOCOL-CATALOG divergente: esperado {list(REQUIRED_PROTOCOL_CATALOG)}, "
            f"obtido {catalog_pairs}"
        )

    # 4. Módulos DNS-M01..DNS-M12
    module_rows = _extract_marked_table_rows(content, "DNS-MODULES")
    module_ids = [_strip_code_ticks(row[0]) for row in module_rows]
    if module_ids != list(REQUIRED_MODULES):
        raise ValueError(
            f"tabela DNS-MODULES divergente: esperado {list(REQUIRED_MODULES)}, obtido {module_ids}"
        )

    # 5. Estados de cache (CACHE_FRESH..CACHE_INVALIDATED)
    cache_rows = _extract_marked_table_rows(content, "DNS-CACHE-STATES")
    cache_states = [_strip_code_ticks(row[0]) for row in cache_rows]
    if cache_states != list(REQUIRED_CACHE_STATES):
        raise ValueError(
            f"tabela DNS-CACHE-STATES divergente: esperado {list(REQUIRED_CACHE_STATES)}, "
            f"obtido {cache_states}"
        )

    # 6. Exatamente 12 estados de erro padronizados (DNS_NAME_NOT_FOUND..DNS_CACHE_FAILURE)
    error_rows = _extract_marked_table_rows(content, "DNS-ERROR-STATES")
    error_states = [_strip_code_ticks(row[1]) for row in error_rows]
    if len(error_states) != 12 or error_states != list(REQUIRED_ERROR_STATES):
        raise ValueError(
            f"tabela DNS-ERROR-STATES divergente: esperado {list(REQUIRED_ERROR_STATES)}, "
            f"obtido {error_states}"
        )

    # 7. 9 eventos mínimos obrigatórios de evidência (DNS-EV-01..DNS-EV-09)
    evidence_rows = _extract_marked_table_rows(content, "DNS-EVIDENCE-EVENTS")
    evidence_ids = [_strip_code_ticks(row[0]) for row in evidence_rows]
    if evidence_ids != list(REQUIRED_EVIDENCE_EVENTS):
        raise ValueError(
            f"tabela DNS-EVIDENCE-EVENTS divergente: esperado {list(REQUIRED_EVIDENCE_EVENTS)}, "
            f"obtido {evidence_ids}"
        )

    # 8. 14 invariantes (DNS-I01..DNS-I14)
    invariant_rows = _extract_marked_table_rows(content, "DNS-INVARIANTS")
    invariant_ids = [_strip_code_ticks(row[0]) for row in invariant_rows]
    if invariant_ids != list(REQUIRED_INVARIANTS):
        raise ValueError(
            f"tabela DNS-INVARIANTS divergente: esperado {list(REQUIRED_INVARIANTS)}, "
            f"obtido {invariant_ids}"
        )

    # 9. 18 ameaças (DNS-T01..DNS-T18)
    threat_rows = _extract_marked_table_rows(content, "DNS-THREAT-MODEL")
    threat_ids = [_strip_code_ticks(row[0]) for row in threat_rows]
    if threat_ids != list(REQUIRED_THREATS):
        raise ValueError(
            f"tabela DNS-THREAT-MODEL divergente: esperado {list(REQUIRED_THREATS)}, "
            f"obtido {threat_ids}"
        )

    # 10. 28 testes obrigatórios (DNS-AT-001..DNS-AT-028), todos NOT_RUN
    test_rows = _extract_marked_table_rows(content, "DNS-ACCEPTANCE-TESTS")
    test_ids = [_strip_code_ticks(row[0]) for row in test_rows]
    if test_ids != list(REQUIRED_ACCEPTANCE_TESTS):
        raise ValueError(
            f"tabela DNS-ACCEPTANCE-TESTS divergente: esperado {list(REQUIRED_ACCEPTANCE_TESTS)}, "
            f"obtido {test_ids}"
        )
    for row in test_rows:
        status = _strip_code_ticks(row[-1])
        if status != "NOT_RUN":
            raise ValueError(f"teste {row[0]} deve manter estado NOT_RUN (obtido {status})")

    # 11. 10 critérios objetivos de congelamento (DNS-FZ-01..DNS-FZ-10)
    freeze_rows = _extract_marked_table_rows(content, "DNS-FREEZE-CRITERIA")
    freeze_ids = [_strip_code_ticks(row[0]) for row in freeze_rows]
    if freeze_ids != list(REQUIRED_FREEZE_CRITERIA):
        raise ValueError(
            f"tabela DNS-FREEZE-CRITERIA divergente: esperado {list(REQUIRED_FREEZE_CRITERIA)}, "
            f"obtido {freeze_ids}"
        )


@pytest.fixture(scope="module")
def contract_text() -> str:
    contract_path = REPO_ROOT / CONTRACT_REL_PATH
    assert contract_path.is_file(), f"contrato obrigatório ausente: {CONTRACT_REL_PATH}"
    return contract_path.read_text(encoding="utf-8")


def test_dns_contract_passes_fail_closed_validation(contract_text: str) -> None:
    """Valida integralmente a especificação normativa DNS publicada em docs/contracts/."""
    validate_contract_content(contract_text)


@pytest.mark.parametrize(
    ("mutation_name", "mutator", "expected_error"),
    [
        (
            "remover_invariante_dns_i14",
            lambda s: s.replace("| `DNS-I14` |", "| `DNS-I99` |"),
            "tabela DNS-INVARIANTS divergente",
        ),
        (
            "remover_ameaca_dns_t18",
            lambda s: s.replace("| `DNS-T18` |", "| `DNS-T99` |"),
            "tabela DNS-THREAT-MODEL divergente",
        ),
        (
            "remover_teste_dns_at_028",
            lambda s: s.replace("| `DNS-AT-028` |", "| `DNS-AT-999` |"),
            "tabela DNS-ACCEPTANCE-TESTS divergente",
        ),
        (
            "promover_teste_not_run_para_ok",
            lambda s: s.replace(
                "retornando estado `SECURE`. | `NOT_RUN` |",
                "retornando estado `SECURE`. | `OK` |",
            ),
            "deve manter estado NOT_RUN",
        ),
        (
            "remover_rfc_do_catalogo_dns_020",
            lambda s: s.replace("| `DNS-020` | `RFC 5011` |", "| `DNS-020` | `RFC 9999` |"),
            "tabela DNS-PROTOCOL-CATALOG divergente",
        ),
        (
            "remover_estado_de_erro_dns_cache_failure",
            lambda s: s.replace("| 12 | `DNS_CACHE_FAILURE` |", "| 12 | `DNS_UNKNOWN_ERROR` |"),
            "tabela DNS-ERROR-STATES divergente",
        ),
        (
            "promover_trava_implementation_authorized",
            lambda s: s.replace("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
            "par de estado final obrigatório ausente ou alterado: IMPLEMENTATION=NOT_AUTHORIZED",
        ),
        (
            "injetar_trava_implementation_authorized",
            lambda s: s + "\nIMPLEMENTATION=AUTHORIZED\n",
            "promoção prematura proibida detectada: IMPLEMENTATION=AUTHORIZED",
        ),
        (
            "injetar_tests_passed",
            lambda s: s + "\nTESTS=PASSED\n",
            "promoção prematura proibida detectada: TESTS=PASSED",
        ),
        (
            "injetar_homologation_established",
            lambda s: s + "\nHOMOLOGATION=ESTABLISHED\n",
            "promoção prematura proibida detectada: HOMOLOGATION=ESTABLISHED",
        ),
        (
            "injetar_freeze_authorized",
            lambda s: s + "\nFREEZE=AUTHORIZED\n",
            "promoção prematura proibida detectada: FREEZE=AUTHORIZED",
        ),
        (
            "injetar_status_frozen",
            lambda s: s + "\nStatus: FROZEN\n",
            "promoção prematura proibida detectada: Status: FROZEN",
        ),
        (
            "remover_proibicao_fallback_silencioso",
            lambda s: s.replace(
                "Proibição de fallback silencioso para transporte em texto claro",
                "Política flexível de transporte",
            ),
            "regra semântica obrigatória ausente: proibição de fallback silencioso para transporte em texto claro",
        ),
        (
            "remover_proibicao_bogus_para_insecure",
            lambda s: s.replace(
                "proibido converter `BOGUS` em `INSECURE`",
                "permitido flexibilizar validação",
            ),
            "regra semântica obrigatória ausente: proibição absoluta de converter BOGUS em INSECURE",
        ),
        (
            "injetar_termo_pt_pt",
            lambda s: s + "\nEste ficheiro foi alterado.\n",
            "termo pt-PT proibido detectado (ficheiro)",
        ),
        (
            "injetar_sha256_fabricado",
            lambda s: s + "\n" + ("a" * 64) + "\n",
            "digest SHA-256 fabricado proibido",
        ),
    ],
)
def test_dns_contract_validator_rejects_mutations_fail_closed(
    contract_text: str,
    mutation_name: str,
    mutator: Callable[[str], str],
    expected_error: str,
) -> None:
    """Comprova que qualquer remoção, adulteração ou promoção indevida falha fechado."""
    mutated = mutator(contract_text)
    assert mutated != contract_text, f"mutação {mutation_name} não alterou o conteúdo"
    with pytest.raises(ValueError, match=re.escape(expected_error)):
        validate_contract_content(mutated)
