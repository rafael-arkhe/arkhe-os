"""Validador estático fail-closed de hardening para Docker Compose e Dockerfiles.

Verifica sem dependências externas:
- Execução non-root (user numérico diferente de 0 ou USER non-root no Dockerfile)
- cap_drop: ALL em todos os serviços
- security_opt contendo no-new-privileges:true
- Portas vinculadas estritamente a 127.0.0.1
- Zero credenciais hardcoded (senhas/tokens/secrets devem vir de variáveis ${VAR:?...})
"""

from __future__ import annotations

import re
from pathlib import Path

_SECRET_KEY_RE = re.compile(r"(?i)(PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)\s*[:=]\s*(.+)$")
_ENV_REQUIRED_RE = re.compile(r'^\s*["\']?\$\{[A-Z0-9_]+:\?[^}]+\}["\']?\s*$')
_PORT_MAPPING_RE = re.compile(r'^\s*-\s*["\']?([^"\']+)["\']?\s*$')


def _parse_compose_services(text: str) -> dict[str, list[str]]:
    """Extrai blocos de texto de cada serviço sob `services:` em um docker-compose.yml."""
    services: dict[str, list[str]] = {}
    in_services = False
    current_service: str | None = None
    service_indent: int | None = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            if stripped == "services:":
                in_services = True
                current_service = None
                service_indent = None
            else:
                in_services = False
                current_service = None
            continue

        if not in_services:
            continue

        if service_indent is None or indent == service_indent:
            if stripped.endswith(":") and not stripped.startswith("-"):
                service_indent = indent
                current_service = stripped[:-1].strip()
                services[current_service] = []
                continue

        if current_service is not None and service_indent is not None and indent > service_indent:
            services[current_service].append(raw_line)

    return services


def validate_compose_hardening(compose_path: Path) -> list[str]:
    """Valida invariantes de hardening em um docker-compose.yml e retorna lista de violações."""
    text = compose_path.read_text(encoding="utf-8")
    violations: list[str] = []
    services = _parse_compose_services(text)
    if not services:
        return [f"{compose_path}: nenhum serviço encontrado sob 'services:'."]

    for svc_name, lines in services.items():
        block = "\n".join(lines)

        # 1. Non-root user
        user_matches = re.findall(
            r'^\s*user:\s*["\']?([^"\'\s#]+)["\']?', block, flags=re.MULTILINE
        )
        if not user_matches:
            violations.append(f"{compose_path} [{svc_name}]: diretiva 'user:' non-root ausente.")
        else:
            for user_val in user_matches:
                uid = user_val.split(":")[0].lower()
                if uid in {"0", "root"}:
                    violations.append(
                        f"{compose_path} [{svc_name}]: usuário root proibido ('user: {user_val}')."
                    )

        # 2. cap_drop: ALL
        if not re.search(r"cap_drop:\s*\n\s*-\s*ALL\b", block):
            violations.append(f"{compose_path} [{svc_name}]: 'cap_drop: [ALL]' ausente.")

        # 3. no-new-privileges:true
        if "no-new-privileges:true" not in block:
            violations.append(
                f"{compose_path} [{svc_name}]: 'no-new-privileges:true' ausente em security_opt."
            )

        # 4. Portas estritamente em 127.0.0.1
        in_ports = False
        ports_indent = 0
        for line in lines:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip(" "))
            if stripped == "ports:":
                in_ports = True
                ports_indent = indent
                continue
            if in_ports:
                if indent <= ports_indent and not stripped.startswith("-"):
                    in_ports = False
                elif stripped.startswith("-"):
                    port_match = _PORT_MAPPING_RE.match(line)
                    if port_match:
                        mapping = port_match.group(1).strip()
                        if not mapping.startswith("127.0.0.1:"):
                            violations.append(
                                f"{compose_path} [{svc_name}]: porta '{mapping}' não vinculada a 127.0.0.1."
                            )

        # 5. Zero credenciais hardcoded
        for line in lines:
            stripped = line.strip().lstrip("- ").strip()
            secret_match = _SECRET_KEY_RE.search(stripped)
            if secret_match:
                val = secret_match.group(2).strip()
                if not _ENV_REQUIRED_RE.match(val):
                    violations.append(
                        f"{compose_path} [{svc_name}]: credencial hardcoded ou sem variável obrigatória "
                        f"em '{secret_match.group(1)}'."
                    )

    return violations


def validate_dockerfile_hardening(dockerfile_path: Path) -> list[str]:
    """Valida que um Dockerfile define usuário non-root e não embute segredos."""
    text = dockerfile_path.read_text(encoding="utf-8")
    violations: list[str] = []

    user_directives = re.findall(r"^\s*USER\s+([^\s#]+)", text, flags=re.MULTILINE)
    if not user_directives:
        violations.append(f"{dockerfile_path}: diretiva 'USER' non-root ausente.")
    else:
        final_user = user_directives[-1].split(":")[0].lower()
        if final_user in {"0", "root"}:
            violations.append(
                f"{dockerfile_path}: usuário final root proibido ('USER {user_directives[-1]}')."
            )

    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if stripped.upper().startswith(("ENV ", "ARG ")):
            secret_match = _SECRET_KEY_RE.search(stripped)
            if secret_match:
                violations.append(
                    f"{dockerfile_path}:{lineno}: possível segredo hardcoded em '{secret_match.group(1)}'."
                )

    return violations
