#!/usr/bin/env python3
"""CLI unificada para execução dos 10 Laboratórios de Cibersegurança Defensiva."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from dataclasses import asdict
from enum import Enum
from pathlib import Path
from typing import Any

# Garante que `cybersecurity-labs/` esteja no sys.path quando executado diretamente.
_LABS_ROOT = Path(__file__).resolve().parent
if str(_LABS_ROOT) not in sys.path:
    sys.path.insert(0, str(_LABS_ROOT))

from contracts.errors import FailClosedError  # noqa: E402
from labs.lab01_password_checker.checker import PasswordStrengthChecker  # noqa: E402
from labs.lab02_fim.fim import FileIntegrityMonitor  # noqa: E402
from labs.lab03_log_analyzer.analyzer import LogAnalyzer  # noqa: E402
from labs.lab05_headers_checker.checker import SecurityHeadersChecker  # noqa: E402
from labs.lab06_mini_siem.compose_validator import (  # noqa: E402
    validate_compose_hardening,
    validate_dockerfile_hardening,
)
from labs.lab06_mini_siem.ingestor import MiniSiemIngestor  # noqa: E402
from labs.lab07_phishing_sim.simulator import create_local_server  # noqa: E402
from labs.lab08_host_hardening.auditor import HostHardeningAuditor  # noqa: E402
from labs.lab10_incident_response.dfir import IncidentResponseLab  # noqa: E402


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    raise TypeError(f"Tipo não serializável: {type(obj)!r}")


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=_json_default))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cybersecurity-labs",
        description="CLI defensiva dos 10 Laboratórios de Cibersegurança (fail-closed).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("lab01", help="Avalia força de senha em memória via prompt sem eco.")

    p02_init = sub.add_parser("lab02-init", help="Cria baseline SHA-256 em SQLite (FIM).")
    p02_init.add_argument("--root", type=Path, required=True)
    p02_init.add_argument("--db", type=Path, required=True)

    p02_ver = sub.add_parser("lab02-verify", help="Verifica diretório contra baseline SQLite.")
    p02_ver.add_argument("--root", type=Path, required=True)
    p02_ver.add_argument("--db", type=Path, required=True)

    p03 = sub.add_parser("lab03", help="Analisa arquivo de log Linux de forma determinística.")
    p03.add_argument("--log-file", type=Path, required=True)

    p05 = sub.add_parser("lab05", help="Inspeciona cabeçalhos HTTP de segurança (anti-SSRF).")
    p05.add_argument("--url", required=True)
    p05.add_argument("--allow-host", action="append", default=[])

    p06 = sub.add_parser("lab06-ingest", help="Valida eventos NDJSON e gera bulk OpenSearch.")
    p06.add_argument("--ndjson", type=Path, required=True)

    sub.add_parser("lab06-validate-docker", help="Valida hardening de Dockerfiles e Compose.")

    p07 = sub.add_parser("lab07", help="Inicia simulador educativo de phishing em 127.0.0.1.")
    p07.add_argument("--port", type=int, default=8087)

    sub.add_parser("lab08", help="Executa auditoria de hardening Linux em modo somente leitura.")

    p10_p = sub.add_parser("lab10-preserve", help="Preserva evidências DFIR com manifesto SHA-256.")
    p10_p.add_argument("--incident-id", required=True)
    p10_p.add_argument("--raw-dir", type=Path, required=True)
    p10_p.add_argument("--manifest", type=Path, required=True)
    p10_p.add_argument("--collector", required=True)

    p10_a = sub.add_parser("lab10-analyze", help="Verifica manifesto e gera relatório DFIR.")
    p10_a.add_argument("--raw-dir", type=Path, required=True)
    p10_a.add_argument("--manifest", type=Path, required=True)
    p10_a.add_argument("--report-dir", type=Path, required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "lab01":
            secret = getpass.getpass("Senha para avaliação local (não será exibida nem salva): ")
            assessment = PasswordStrengthChecker().evaluate(secret)
            _print_json(asdict(assessment))
            return 0

        if args.command == "lab02-init":
            count = FileIntegrityMonitor().create_baseline(args.root, args.db)
            _print_json({"indexed_files": count, "db": str(args.db)})
            return 0

        if args.command == "lab02-verify":
            diff = FileIntegrityMonitor().verify(args.root, args.db)
            _print_json(asdict(diff))
            return 0 if diff.is_clean else 1

        if args.command == "lab03":
            report = LogAnalyzer().analyze_file(args.log_file)
            _print_json(asdict(report))
            return 0

        if args.command == "lab05":
            checker = SecurityHeadersChecker(allowlist_hosts=frozenset(args.allow_host))
            sec_report = checker.inspect_url(args.url)
            _print_json(asdict(sec_report))
            return 0

        if args.command == "lab06-ingest":
            ingestor = MiniSiemIngestor()
            events = ingestor.parse_ndjson_file(args.ndjson)
            sys.stdout.write(ingestor.to_opensearch_bulk_ndjson(events))
            return 0

        if args.command == "lab06-validate-docker":
            violations: list[str] = []
            for compose in sorted(_LABS_ROOT.rglob("docker-compose.yml")):
                violations.extend(validate_compose_hardening(compose))
            for dockerfile in sorted(_LABS_ROOT.rglob("Dockerfile")):
                violations.extend(validate_dockerfile_hardening(dockerfile))
            if violations:
                for item in violations:
                    print(f"VIOLAÇÃO: {item}", file=sys.stderr)
                return 1
            _print_json({"status": "ok", "violations": []})
            return 0

        if args.command == "lab07":
            server = create_local_server(host="127.0.0.1", port=args.port)
            print(f"Simulador educativo Lab 07 ativo em http://127.0.0.1:{args.port}")
            server.serve_forever()
            return 0

        if args.command == "lab08":
            audit = HostHardeningAuditor().run_audit(read_only=True)
            _print_json(asdict(audit))
            return 0

        if args.command == "lab10-preserve":
            manifest = IncidentResponseLab().preserve_evidence(
                args.incident_id,
                args.raw_dir,
                args.manifest,
                collector=args.collector,
            )
            _print_json(asdict(manifest))
            return 0

        if args.command == "lab10-analyze":
            dfir_report = IncidentResponseLab().analyze_incident(
                args.raw_dir, args.manifest, args.report_dir
            )
            _print_json(asdict(dfir_report))
            return 0

    except FailClosedError as exc:
        print(f"ERRO FAIL-CLOSED: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
