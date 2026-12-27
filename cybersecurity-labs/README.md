# Laboratórios de Cibersegurança Defensiva (`cybersecurity-labs/`)

Trilha completa dos **10 Laboratórios de Cibersegurança Defensiva** (Iniciante → Intermediário → Avançado), implementada de forma estritamente isolada sob `cybersecurity-labs/` com invariantes **fail-closed**, schemas fechados e verificação automatizada.

## Trilha dos 10 Laboratórios

| # | Nível | Laboratório | Stack | Invariante Fail-Closed Principal |
|---|---|---|---|---|
| 01 | Iniciante | Password Strength Checker | Python | Zero persistência em disco, zero eco/log da senha, teto estrito de bytes |
| 02 | Iniciante | File Integrity Monitor (FIM) | Python, SQLite, Linux | Canonicalização anti-traversal/symlink, `hmac.compare_digest`, falha fechada com baseline ausente/corrompida |
| 03 | Iniciante | Log Analyzer | Python, Bash (`set -euo pipefail`), Linux | Parsing determinístico com limites anti-ReDoS/OOM, sem execução de payloads |
| 04 | Intermediário | Home Network Monitor | Python, Linux, `tshark`, SQLite | Escopo estrito à sub-rede autorizada, leitura `tshark` sem privilégio root |
| 05 | Intermediário | Security Headers Checker | Python, Docker | Validação de URL/esquema, proteção anti-SSRF padrão com allowlist explícita |
| 06 | Intermediário | Mini SIEM Dashboard | Docker, OpenSearch, Grafana, Python | Compose non-root, `cap_drop: ALL`, `no-new-privileges`, bind `127.0.0.1`, zero segredos hardcoded, schema fechado |
| 07 | Intermediário | Phishing Awareness Simulator | Python, Docker | Formulário inerte/em memória, zero coleta/persistência/transmissão de credenciais ou PII |
| 08 | Avançado | Host Hardening Auditor | Bash, Python, Linux | Execução somente leitura por padrão, saída explícita `pass` / `fail` / `unknown` |
| 09 | Avançado | Vulnerability Management Tracker | Python, SQLite, PostgreSQL | SQL 100% parametrizado, rejeição de campos desconhecidos, máquina de estados fechada |
| 10 | Avançado | Incident Response Lab | Python, Bash, Linux, Wireshark, OpenSearch, PostgreSQL | Preservação SHA-256 verificada antes da análise, separação estrita evidência read-only vs relatório |

## Estrutura de Diretórios

```text
cybersecurity-labs/
├── README.md
├── cli.py
├── contracts/
│   ├── __init__.py
│   ├── errors.py
│   ├── interfaces.py
│   ├── schemas.py
│   └── sql/
│       ├── fim_sqlite.sql
│       ├── incident_response_postgresql.sql
│       ├── network_sqlite.sql
│       ├── vuln_tracker_postgresql.sql
│       └── vuln_tracker_sqlite.sql
├── labs/
│   ├── lab01_password_checker/
│   ├── lab02_fim/
│   ├── lab03_log_analyzer/
│   ├── lab04_network_monitor/
│   ├── lab05_headers_checker/
│   ├── lab06_mini_siem/
│   ├── lab07_phishing_sim/
│   ├── lab08_host_hardening/
│   ├── lab09_vuln_tracker/
│   └── lab10_incident_response/
└── tests/
```

## Verificação Local

```bash
# Suíte completa de testes (unitários + negativos fail-closed)
pytest -v cybersecurity-labs/tests

# Lint e formatação Python (Ruff canônico do repositório)
ruff check cybersecurity-labs
ruff format --check cybersecurity-labs

# Verificação estática de tipos
MYPYPATH=cybersecurity-labs mypy --strict cybersecurity-labs/contracts cybersecurity-labs/labs cybersecurity-labs/cli.py

# Sintaxe Bash em todos os scripts
for f in $(find cybersecurity-labs -name '*.sh'); do bash -n "$f"; done
```
