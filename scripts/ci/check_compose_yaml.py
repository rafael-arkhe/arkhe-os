#!/usr/bin/env python3
"""Validate docker-compose.yml for duplicate YAML mapping keys and distroless healthcheck safety."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
COMPOSE_FILE = ROOT / "docker-compose.yml"
DISTROLESS_SERVICES = {"arkhe-os", "arkhe-mcp", "arkhe-health-agent"}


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
    if isinstance(data, dict):
        services = data.get("services") or {}
        if isinstance(services, dict):
            for svc_name in DISTROLESS_SERVICES:
                svc = services.get(svc_name)
                if isinstance(svc, dict) and "healthcheck" in svc:
                    hc = svc["healthcheck"]
                    if "curl" in str(hc):
                        errors.append(
                            f"docker-compose.yml: distroless service {svc_name!r} must not define a curl healthcheck"
                        )
    return errors


def check_duplicate_keys_pure_python(text: str) -> list[str]:
    """Fallback block-mapping duplicate key detector when PyYAML is not installed."""
    errors: list[str] = []
    # Stack of (indent, seen_keys_dict)
    stack: list[tuple[int, dict[str, int]]] = []
    key_re = re.compile(r"^(?P<indent>[ ]*)(?P<key>[A-Za-z0-9_.-]+)\s*:(?:\s|$)")

    in_distroless_service: str | None = None
    svc_indent: int | None = None

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if stripped.startswith("- "):
            # Pop scopes deeper than or equal to list item indent
            while stack and stack[-1][0] >= indent:
                stack.pop()
            continue

        match = key_re.match(raw_line)
        if not match:
            continue

        key = match.group("key")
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

        # Track whether we are inside a distroless service block
        if len(stack) == 2 and stack[0][1].get("services") is not None:
            in_distroless_service = key if key in DISTROLESS_SERVICES else None
            svc_indent = indent
        elif svc_indent is not None and indent <= svc_indent:
            in_distroless_service = None
            svc_indent = None

        if in_distroless_service and "curl" in raw_line:
            errors.append(
                f"docker-compose.yml:{lineno}: distroless service {in_distroless_service!r} must not invoke curl"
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

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        "OK: docker-compose.yml has no duplicate YAML keys and no curl healthchecks on distroless services."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
