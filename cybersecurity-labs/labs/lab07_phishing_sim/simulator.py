"""Lab 07 — Phishing Awareness Simulator (educativo, seguro e fail-closed).

Invariantes fail-closed:
- Campos de formulário são interceptados apenas em memória para feedback educativo imediato.
- Zero armazenamento em disco, zero logging e zero transmissão de credenciais ou PII.
- Servidor HTTP local vinculado estritamente a 127.0.0.1.
- Validação estrita de Content-Length em POST: 0 <= n <= 64 KiB (rejeita cabeçalhos
  negativos, não numéricos ou duplicados com 400 e payloads > 64 KiB com 413, sem
  leitura de corpo).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from contracts.errors import SchemaValidationError, ScopeViolationError
from contracts.schemas import PhishingSimulationResult

MAX_CONTENT_LENGTH_BYTES: int = 64 * 1024
_TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "index.html"

DEFAULT_SCENARIOS: dict[str, tuple[str, ...]] = {
    "urgent-password-reset": (
        "Senso de urgência artificial ('sua conta será bloqueada em 15 minutos').",
        "Domínio de remetente incompatível com o domínio oficial da organização.",
        "Link de destino aponta para subdomínio não verificado.",
        "Solicitação direta de senha em formulário externo.",
    ),
    "fake-invoice-attachment": (
        "Remetente genérico sem assinatura institucional verificável.",
        "Pressão para abrir anexo compactado ou macro não solicitada.",
        "Divergência entre nome de exibição e endereço real do remetente.",
    ),
}


class PhishingAwarenessSimulator:
    """Avaliador educativo de conscientização contra phishing sem persistência de segredos."""

    def __init__(self, scenarios: Mapping[str, tuple[str, ...]] | None = None) -> None:
        self._scenarios = dict(scenarios) if scenarios is not None else dict(DEFAULT_SCENARIOS)

    def render_page(self) -> str:
        return _TEMPLATE_PATH.read_text(encoding="utf-8")

    def evaluate_submission(
        self, scenario_id: str, form_fields: Mapping[str, str]
    ) -> PhishingSimulationResult:
        if scenario_id not in self._scenarios:
            raise SchemaValidationError(f"Cenário educativo desconhecido: '{scenario_id}'.")

        # Verifica apenas se houve algum preenchimento (booleano) e descarta imediatamente os valores.
        has_input = any(
            isinstance(value, str) and bool(value.strip())
            for key, value in form_fields.items()
            if key != "scenario_id"
        )

        guidance = (
            "Esta foi uma simulação educativa de conscientização. Nenhum dado digitado foi "
            "armazenado, registrado em log ou transmitido. Sempre verifique o domínio oficial "
            "e utilize MFA antes de inserir credenciais."
        )

        return PhishingSimulationResult(
            scenario_id=scenario_id,
            submitted_non_empty_input=has_input,
            stored_credentials=False,
            red_flags=self._scenarios[scenario_id],
            guidance=guidance,
        )


def create_local_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8087,
    simulator: PhishingAwarenessSimulator | None = None,
) -> HTTPServer:
    """Cria servidor HTTP educativo vinculado estritamente a 127.0.0.1."""
    if host != "127.0.0.1":
        raise ScopeViolationError(
            f"Servidor educativo Lab 07 deve vincular-se apenas a 127.0.0.1 (recebido: {host})."
        )

    sim = simulator or PhishingAwarenessSimulator()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            # Desabilita log de requisições HTTP para garantir zero vazamento de payloads/PII.
            return None

        def do_GET(self) -> None:
            html_bytes = sim.render_page().encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)

        def do_POST(self) -> None:
            raw_lengths = self.headers.get_all("Content-Length")
            if raw_lengths is None or len(raw_lengths) == 0:
                content_length = 0
            elif len(raw_lengths) > 1:
                self.send_error(
                    HTTPStatus.BAD_REQUEST,
                    "Multiplos cabecalhos Content-Length nao sao permitidos.",
                )
                return
            else:
                stripped = raw_lengths[0].strip()
                if not stripped or not stripped.isascii() or not stripped.isdigit():
                    self.send_error(
                        HTTPStatus.BAD_REQUEST,
                        "Cabecalho Content-Length invalido.",
                    )
                    return
                content_length = int(stripped)

            if content_length < 0:
                self.send_error(
                    HTTPStatus.BAD_REQUEST,
                    "Cabecalho Content-Length negativo nao e permitido.",
                )
                return
            if content_length > MAX_CONTENT_LENGTH_BYTES:
                self.send_error(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    "Payload excede o limite de 64 KiB.",
                )
                return
            raw_body = self.rfile.read(content_length).decode("utf-8", errors="replace")
            parsed = {k: v[0] if v else "" for k, v in parse_qs(raw_body).items()}
            scenario_id = parsed.get("scenario_id", "urgent-password-reset")
            try:
                result = sim.evaluate_submission(scenario_id, parsed)
            except SchemaValidationError as exc:
                self.send_error(HTTPStatus.BAD_REQUEST, str(exc))
                return

            payload = json.dumps(
                {
                    "scenario_id": result.scenario_id,
                    "submitted_non_empty_input": result.submitted_non_empty_input,
                    "stored_credentials": result.stored_credentials,
                    "red_flags": list(result.red_flags),
                    "guidance": result.guidance,
                },
                ensure_ascii=False,
            ).encode("utf-8")

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    return HTTPServer((host, port), _Handler)
