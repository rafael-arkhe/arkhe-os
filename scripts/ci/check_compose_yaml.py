#!/usr/bin/env python3
"""Validate docker-compose.yml and root Dockerfiles for Prod-Hardened invariants."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
COMPOSE_FILE = ROOT / "docker-compose.yml"
DISTROLESS_SERVICES = {"arkhe-os", "arkhe-mcp", "arkhe-health-agent"}
EXPECTED_RUST_BUILDER_IMAGE = "rust:1.100.1-slim-bookworm"
REQUIRED_DOCKERFILES = ("Dockerfile", "Dockerfile.all", "Dockerfile.mcp", "Dockerfile.tui")
LATEST_TAG_RE = re.compile(r":latest(?:$|@)")
CARGO_BUILD_RE = re.compile(r"\bcargo\s+build\b")
LOCKED_FLAG_RE = re.compile(r"(?:^|\s)--locked(?:\s|$)")
FROM_RE = re.compile(r"^FROM\s+(?:--\S+\s+)*([^\s]+)", re.IGNORECASE)
USER_RE = re.compile(r"^USER\s+([^\s#]+)", re.IGNORECASE)
HEALTHCHECK_RE = re.compile(r"^HEALTHCHECK\s+(.+)$", re.IGNORECASE)
CHOWN_65532_RE = re.compile(r"\bchown(?:\s+-[^\s]+)*\s+65532:65532\b")


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1].strip()
    return value


def _strip_inline_comment(value: str) -> str:
    in_quote: str | None = None
    for idx, ch in enumerate(value):
        if ch in {"'", '"'}:
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "#" and in_quote is None:
            return value[:idx].rstrip()
    return value.strip()


def _validate_compose_services(services: dict[str, dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    if not services:
        return ["docker-compose.yml: must define at least one service under 'services'"]

    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            errors.append(f"docker-compose.yml: service {svc_name!r} must be a YAML mapping")
            continue

        if svc_name in DISTROLESS_SERVICES and "healthcheck" in svc:
            hc = svc["healthcheck"]
            if "curl" in str(hc):
                errors.append(
                    f"docker-compose.yml: distroless service {svc_name!r} must not define a curl healthcheck"
                )

        image = svc.get("image")
        if isinstance(image, str) and LATEST_TAG_RE.search(image.strip()):
            errors.append(
                f"docker-compose.yml: service {svc_name!r} uses mutable ':latest' image tag ({image!r}); pin a version or digest"
            )

        if svc.get("read_only") is not True:
            errors.append(f"docker-compose.yml: service {svc_name!r} must set 'read_only: true'")

        cap_drop = svc.get("cap_drop")
        cap_drop_values = (
            {_strip_quotes(str(item)).upper() for item in cap_drop}
            if isinstance(cap_drop, list)
            else set()
        )
        if "ALL" not in cap_drop_values:
            errors.append(
                f"docker-compose.yml: service {svc_name!r} must include 'cap_drop: [ALL]'"
            )

        security_opt = svc.get("security_opt")
        security_opt_values = (
            {_strip_quotes(str(item)).lower() for item in security_opt}
            if isinstance(security_opt, list)
            else set()
        )
        if "no-new-privileges:true" not in security_opt_values:
            errors.append(
                f"docker-compose.yml: service {svc_name!r} must include 'security_opt: [no-new-privileges:true]'"
            )

    return errors


def check_duplicate_keys_with_pyyaml(text: str) -> list[str]:
    import yaml  # type: ignore[import-not-found]

    errors: list[str] = []

    class UniqueKeyLoader(yaml.SafeLoader):
        pass

    def construct_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False):
        seen: dict[object, int] = {}
        for key_node, _ in node.value:
            key = loader.construct_object(key_node, deep=deep)
            line = key_node.start_mark.line + 1
            if key in seen:
                errors.append(
                    f"docker-compose.yml:{line}: duplicate YAML key {key!r} (first defined at line {seen[key]})"
                )
            else:
                seen[key] = line
        return super(UniqueKeyLoader, loader).construct_mapping(node, deep=deep)

    UniqueKeyLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        construct_mapping,
    )
    data = yaml.load(text, Loader=UniqueKeyLoader)
    if not isinstance(data, dict):
        errors.append("docker-compose.yml: top-level YAML document must be a mapping")
        return errors

    services = data.get("services")
    if not isinstance(services, dict):
        errors.append("docker-compose.yml: missing 'services' mapping")
        return errors

    errors.extend(_validate_compose_services(services))
    return errors


def _parse_inline_list(value: str) -> list[str]:
    inner = value.strip()[1:-1].strip()
    if not inner:
        return []
    return [_strip_quotes(part) for part in inner.split(",") if part.strip()]


def check_duplicate_keys_pure_python(text: str) -> list[str]:
    """Fallback block-mapping duplicate key and hardening validator when PyYAML is not installed."""
    errors: list[str] = []
    # Stack of (indent, seen_keys_dict)
    stack: list[tuple[int, dict[str, int]]] = []
    key_re = re.compile(r"^(?P<indent>[ ]*)(?P<key>[A-Za-z0-9_.-]+)\s*:(?P<rest>.*)$")

    services: dict[str, dict[str, Any]] = {}
    current_top_key: str | None = None
    current_service: str | None = None
    svc_indent: int | None = None
    current_prop: str | None = None
    prop_indent: int | None = None

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if stripped.startswith("- "):
            # Pop scopes deeper than or equal to list item indent
            while stack and stack[-1][0] >= indent:
                stack.pop()
            if (
                current_service is not None
                and current_prop in {"cap_drop", "security_opt"}
                and prop_indent is not None
                and indent > prop_indent
            ):
                item = _strip_quotes(_strip_inline_comment(stripped[2:]))
                services[current_service].setdefault(current_prop, []).append(item)
            if (
                current_service in DISTROLESS_SERVICES
                and current_prop == "healthcheck"
                and "curl" in raw_line
            ):
                services[current_service]["healthcheck"] = "curl"
            continue

        match = key_re.match(raw_line)
        if not match:
            continue

        key = match.group("key")
        rest = _strip_inline_comment(match.group("rest"))
        while stack and stack[-1][0] > indent:
            stack.pop()

        if not stack or stack[-1][0] < indent:
            stack.append((indent, {key: lineno}))
        else:
            seen = stack[-1][1]
            if key in seen:
                errors.append(
                    f"docker-compose.yml:{lineno}: duplicate YAML key {key!r} (first defined at line {seen[key]})"
                )
            else:
                seen[key] = lineno

        if len(stack) == 1:
            current_top_key = key
            current_service = None
            svc_indent = None
            current_prop = None
            prop_indent = None
            continue

        # Track whether we are inside a service block under top-level `services:`
        if len(stack) == 2 and current_top_key == "services":
            current_service = key
            svc_indent = indent
            current_prop = None
            prop_indent = None
            services.setdefault(current_service, {})
            continue
        if svc_indent is not None and indent <= svc_indent:
            current_service = None
            svc_indent = None
            current_prop = None
            prop_indent = None
            continue

        if current_service is not None and svc_indent is not None:
            if prop_indent is None or indent <= prop_indent:
                current_prop = key
                prop_indent = indent
                if key == "image":
                    services[current_service]["image"] = _strip_quotes(rest)
                elif key == "read_only":
                    services[current_service]["read_only"] = _strip_quotes(rest).lower() == "true"
                elif key in {"cap_drop", "security_opt"}:
                    if rest.startswith("[") and rest.endswith("]"):
                        services[current_service][key] = _parse_inline_list(rest)
                    else:
                        services[current_service].setdefault(key, [])
                elif key == "healthcheck":
                    services[current_service]["healthcheck"] = rest
            elif (
                current_service in DISTROLESS_SERVICES
                and current_prop == "healthcheck"
                and "curl" in raw_line
            ):
                services[current_service]["healthcheck"] = "curl"

    errors.extend(_validate_compose_services(services))
    return errors


def _parse_dockerfile_stages(text: str) -> list[tuple[list[tuple[int, str]], list[str]]]:
    """Split a Dockerfile into stages of (instructions[(lineno, text)], comments[str])."""
    stages: list[tuple[list[tuple[int, str]], list[str]]] = []
    current_instructions: list[tuple[int, str]] = []
    current_comments: list[str] = []

    buf = ""
    start_lineno = 0

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buf:
            if not stripped:
                continue
            if stripped.startswith("#"):
                current_comments.append(stripped)
                continue
            start_lineno = lineno

        if stripped.endswith("\\"):
            buf += stripped[:-1].rstrip() + " "
            continue

        full_line = (buf + stripped).strip()
        buf = ""

        if FROM_RE.match(full_line):
            if current_instructions:
                stages.append((current_instructions, current_comments))
            current_instructions = [(start_lineno, full_line)]
            current_comments = []
        else:
            current_instructions.append((start_lineno, full_line))

    if buf.strip():
        current_instructions.append((start_lineno, buf.strip()))
    if current_instructions:
        stages.append((current_instructions, current_comments))

    return stages


def _is_non_root_user(user_spec: str) -> bool:
    user_part = user_spec.split(":", 1)[0].strip().lower()
    return bool(user_part) and user_part not in {"root", "0"}


def check_dockerfiles(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    dockerfiles = sorted(p for p in root.glob("Dockerfile*") if p.is_file())
    found_names = {p.name for p in dockerfiles}

    for required in REQUIRED_DOCKERFILES:
        if required not in found_names:
            errors.append(f"{required}: required root Dockerfile is missing")

    for path in dockerfiles:
        name = path.name
        text = path.read_text(encoding="utf-8")
        stages = _parse_dockerfile_stages(text)
        if not stages:
            errors.append(f"{name}: must contain at least one FROM stage")
            continue

        for instructions, _ in stages:
            for lineno, instr in instructions:
                from_match = FROM_RE.match(instr)
                if from_match:
                    base_image = from_match.group(1)
                    if base_image.startswith("rust:") and not (
                        base_image == EXPECTED_RUST_BUILDER_IMAGE
                        or base_image.startswith(f"{EXPECTED_RUST_BUILDER_IMAGE}@sha256:")
                    ):
                        errors.append(
                            f"{name}:{lineno}: Rust builder image {base_image!r} must match {EXPECTED_RUST_BUILDER_IMAGE!r}"
                        )

                if instr.upper().startswith("RUN ") and CARGO_BUILD_RE.search(instr):
                    if not LOCKED_FLAG_RE.search(instr):
                        errors.append(
                            f"{name}:{lineno}: 'cargo build' must pass '--locked' for reproducible builds"
                        )

        final_instructions, final_comments = stages[-1]
        final_users = [
            (lineno, m.group(1))
            for lineno, instr in final_instructions
            if (m := USER_RE.match(instr)) is not None
        ]
        if not final_users:
            errors.append(f"{name}: final stage must declare an explicit non-root USER")
        else:
            last_user_line, last_user = final_users[-1]
            if not _is_non_root_user(last_user):
                errors.append(
                    f"{name}:{last_user_line}: final stage USER {last_user!r} must be non-root"
                )

        if name == "Dockerfile.all":
            if not final_users or final_users[-1][1] != "65532:65532":
                errors.append(f"{name}: final stage must declare 'USER 65532:65532'")

            has_chown = any(
                instr.upper().startswith("RUN ")
                and CHOWN_65532_RE.search(instr)
                and "/etc/arkhe" in instr
                and "/var/lib/arkhe" in instr
                for _, instr in final_instructions
            )
            if not has_chown:
                errors.append(
                    f"{name}: final stage must chown 65532:65532 on /etc/arkhe and /var/lib/arkhe"
                )

            has_healthcheck = any(
                (m := HEALTHCHECK_RE.match(instr)) is not None
                and not m.group(1).strip().upper().startswith("NONE")
                for _, instr in final_instructions
            )
            has_sidecar_doc = any(
                "sidecar" in comment.lower() and "arkhe-health-agent" in comment.lower()
                for comment in final_comments
            )
            if not (has_healthcheck or has_sidecar_doc):
                errors.append(
                    f"{name}: final stage must declare a HEALTHCHECK or explicit arkhe-health-agent sidecar documentation"
                )

    return errors


def main() -> int:
    if not COMPOSE_FILE.is_file():
        print("ERROR: missing docker-compose.yml", file=sys.stderr)
        return 1

    text = COMPOSE_FILE.read_text(encoding="utf-8")
    try:
        errors = check_duplicate_keys_with_pyyaml(text)
    except ModuleNotFoundError:
        errors = check_duplicate_keys_pure_python(text)

    errors.extend(check_dockerfiles(ROOT))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        "OK: docker-compose.yml and root Dockerfiles satisfy all Prod-Hardened and duplicate-key invariants."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
