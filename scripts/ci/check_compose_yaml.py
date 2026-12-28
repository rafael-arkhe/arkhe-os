#!/usr/bin/env python3
"""Validate docker-compose.yml and root Dockerfiles for YAML safety and container hardening."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
COMPOSE_FILE = ROOT / "docker-compose.yml"
DISTROLESS_SERVICES = {"arkhe-os", "arkhe-mcp", "arkhe-health-agent"}

_LATEST_TAG_RE = re.compile(r":latest(?=[@}'\"\s]|$)", re.IGNORECASE)
_IMAGE_TAG_OR_DIGEST_RE = re.compile(r"(@sha256:[0-9a-fA-F]{64}|:[^/\s]+)$")
_CARGO_BUILD_RE = re.compile(r"\bcargo\s+(?:build|install)\b")
_RUST_IMAGE_RE = re.compile(r"^(?:docker\.io/(?:library/)?)?rust:([^\s@]+)(?:@[^\s]+)?$")


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1].strip()
    return value


def _check_image_reference(source: str, image: str) -> list[str]:
    errors: list[str] = []
    cleaned = _strip_quotes(image)
    if not cleaned:
        errors.append(f"{source}: image reference must not be empty")
        return errors
    if _LATEST_TAG_RE.search(cleaned):
        errors.append(f"{source}: mutable ':latest' image tag is forbidden ({cleaned!r})")
    elif not _IMAGE_TAG_OR_DIGEST_RE.search(cleaned):
        errors.append(f"{source}: image must pin an explicit tag or @sha256 digest ({cleaned!r})")
    return errors


def _validate_service_hardening(
    svc_name: str,
    *,
    image: str | None,
    read_only: bool,
    cap_drop: list[str],
    security_opt: list[str],
    dockerfile: str | None,
    repo_root: pathlib.Path,
) -> list[str]:
    errors: list[str] = []
    prefix = f"docker-compose.yml [{svc_name}]"

    if image is not None:
        errors.extend(_check_image_reference(prefix, image))

    if not read_only:
        errors.append(f"{prefix}: must set 'read_only: true'")

    normalized_caps = {_strip_quotes(c).upper() for c in cap_drop}
    if "ALL" not in normalized_caps:
        errors.append(f"{prefix}: must set 'cap_drop: [ALL]'")

    normalized_sec = {_strip_quotes(s).lower() for s in security_opt}
    if "no-new-privileges:true" not in normalized_sec:
        errors.append(f"{prefix}: must set 'security_opt' with 'no-new-privileges:true'")

    if dockerfile is not None:
        df_name = _strip_quotes(dockerfile)
        df_path = repo_root / df_name
        if not df_path.is_file():
            errors.append(f"{prefix}: referenced dockerfile {df_name!r} does not exist")

    return errors


def check_duplicate_keys_with_pyyaml(text: str, repo_root: pathlib.Path = ROOT) -> list[str]:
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
            for svc_name, svc in services.items():
                if not isinstance(svc, dict):
                    continue
                if svc_name in DISTROLESS_SERVICES and "healthcheck" in svc:
                    hc = svc["healthcheck"]
                    if "curl" in str(hc):
                        errors.append(
                            f"docker-compose.yml: distroless service {svc_name!r} must not define a curl healthcheck"
                        )
                raw_cap_drop = svc.get("cap_drop") or []
                cap_drop = [str(c) for c in raw_cap_drop] if isinstance(raw_cap_drop, list) else []
                raw_sec_opt = svc.get("security_opt") or []
                sec_opt = [str(s) for s in raw_sec_opt] if isinstance(raw_sec_opt, list) else []
                build = svc.get("build")
                dockerfile = (
                    str(build["dockerfile"])
                    if isinstance(build, dict) and build.get("dockerfile")
                    else None
                )
                image = str(svc["image"]) if svc.get("image") is not None else None
                errors.extend(
                    _validate_service_hardening(
                        str(svc_name),
                        image=image,
                        read_only=svc.get("read_only") is True,
                        cap_drop=cap_drop,
                        security_opt=sec_opt,
                        dockerfile=dockerfile,
                        repo_root=repo_root,
                    )
                )
    return errors


def _parse_inline_list(value: str) -> list[str]:
    stripped = value.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        inner = stripped[1:-1].strip()
        if not inner:
            return []
        return [_strip_quotes(item) for item in inner.split(",") if item.strip()]
    return []


def _parse_compose_services_pure_python(text: str) -> dict[str, list[str]]:
    """Extract raw line blocks for each service under top-level `services:`."""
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


def _extract_list_field(lines: list[str], field_name: str) -> list[str]:
    values: list[str] = []
    in_field = False
    field_indent = 0
    prefix = f"{field_name}:"

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))

        if in_field:
            if indent <= field_indent and not stripped.startswith("-"):
                in_field = False
            elif stripped.startswith("- "):
                values.append(_strip_quotes(stripped[2:].split("#", 1)[0].strip()))
                continue

        if stripped.startswith(prefix):
            rest = stripped[len(prefix) :].split("#", 1)[0].strip()
            if rest.startswith("["):
                values.extend(_parse_inline_list(rest))
            else:
                in_field = True
                field_indent = indent

    return values


def check_duplicate_keys_pure_python(text: str, repo_root: pathlib.Path = ROOT) -> list[str]:
    """Fallback block-mapping duplicate key and hardening detector when PyYAML is not installed."""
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

    services = _parse_compose_services_pure_python(text)
    for svc_name, lines in services.items():
        image: str | None = None
        read_only = False
        dockerfile: str | None = None

        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("image:"):
                image = _strip_quotes(stripped.split(":", 1)[1].split("#", 1)[0].strip())
            elif stripped.startswith("read_only:"):
                val = _strip_quotes(stripped.split(":", 1)[1].split("#", 1)[0].strip()).lower()
                read_only = val == "true"
            elif stripped.startswith("dockerfile:"):
                dockerfile = _strip_quotes(stripped.split(":", 1)[1].split("#", 1)[0].strip())

        cap_drop = _extract_list_field(lines, "cap_drop")
        security_opt = _extract_list_field(lines, "security_opt")
        errors.extend(
            _validate_service_hardening(
                svc_name,
                image=image,
                read_only=read_only,
                cap_drop=cap_drop,
                security_opt=security_opt,
                dockerfile=dockerfile,
                repo_root=repo_root,
            )
        )

    return errors


def _logical_dockerfile_lines(text: str) -> list[tuple[int, str]]:
    """Join Dockerfile backslash continuations while tracking starting line numbers."""
    logical: list[tuple[int, str]] = []
    buffer: list[str] = []
    start_line = 0

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = lineno
        elif stripped.startswith("#"):
            continue

        if raw_line.rstrip().endswith("\\"):
            buffer.append(raw_line.rstrip()[:-1].strip())
        else:
            buffer.append(stripped)
            logical.append((start_line, " ".join(part for part in buffer if part)))
            buffer = []

    if buffer:
        logical.append((start_line, " ".join(part for part in buffer if part)))

    return logical


def _extract_from_image(instruction: str) -> str | None:
    tokens = instruction.split()
    if len(tokens) < 2 or tokens[0].upper() != "FROM":
        return None
    for token in tokens[1:]:
        if token.startswith("--"):
            continue
        return token
    return None


def check_dockerfile_text(filename: str, text: str) -> tuple[list[str], list[str]]:
    """Validate a single Dockerfile's hardening invariants and return (errors, rust_tags)."""
    errors: list[str] = []
    rust_tags: list[str] = []

    final_stage_image: str | None = None
    final_stage_users: list[tuple[int, str]] = []

    for lineno, line in _logical_dockerfile_lines(text):
        upper = line.upper()
        if upper.startswith("FROM "):
            image = _extract_from_image(line)
            if image is None:
                errors.append(f"{filename}:{lineno}: malformed FROM instruction")
                continue
            final_stage_image = image
            final_stage_users = []
            if image.lower() != "scratch":
                errors.extend(_check_image_reference(f"{filename}:{lineno}", image))
            rust_match = _RUST_IMAGE_RE.match(image)
            if rust_match:
                rust_tags.append(rust_match.group(1))
        elif upper.startswith("USER "):
            parts = line.split(maxsplit=1)
            if len(parts) == 2:
                final_stage_users.append((lineno, parts[1].strip()))
        elif upper.startswith("RUN "):
            if _CARGO_BUILD_RE.search(line) and "--locked" not in line.split():
                errors.append(
                    f"{filename}:{lineno}: cargo build/install must pass '--locked' for reproducible builds"
                )

    if final_stage_image is None:
        errors.append(f"{filename}: missing FROM instruction")
        return errors, rust_tags

    is_distroless_nonroot = (
        "distroless" in final_stage_image.lower() and ":nonroot" in final_stage_image.lower()
    )

    if final_stage_users:
        user_line, user_val = final_stage_users[-1]
        uid = user_val.split(":", 1)[0].strip().lower()
        if uid in {"0", "root"}:
            errors.append(f"{filename}:{user_line}: final USER must be non-root (got {user_val!r})")
    elif not is_distroless_nonroot:
        errors.append(
            f"{filename}: final stage must use a distroless :nonroot image or explicit non-root USER"
        )

    return errors, rust_tags


def discover_root_dockerfiles(repo_root: pathlib.Path = ROOT) -> list[pathlib.Path]:
    """Return sorted root Dockerfile* and Containerfile paths."""
    paths: list[pathlib.Path] = []
    for candidate in sorted(repo_root.iterdir()):
        if not candidate.is_file():
            continue
        if candidate.name == "Containerfile" or candidate.name.startswith("Dockerfile"):
            paths.append(candidate)
    return paths


def check_dockerfiles(repo_root: pathlib.Path = ROOT) -> list[str]:
    """Validate all root Dockerfiles/Containerfiles and enforce unified Rust builder tag."""
    errors: list[str] = []
    rust_tag_sources: dict[str, list[str]] = {}

    dockerfiles = discover_root_dockerfiles(repo_root)
    if not dockerfiles:
        return ["missing root Dockerfile(s)"]

    for path in dockerfiles:
        df_errors, rust_tags = check_dockerfile_text(path.name, path.read_text(encoding="utf-8"))
        errors.extend(df_errors)
        for tag in rust_tags:
            rust_tag_sources.setdefault(tag, []).append(path.name)

    if len(rust_tag_sources) > 1:
        details = ", ".join(
            f"rust:{tag} ({', '.join(sorted(set(files)))})"
            for tag, files in sorted(rust_tag_sources.items())
        )
        errors.append(f"divergent Rust builder image tags across Dockerfiles: {details}")

    return errors


def main() -> int:
    if not COMPOSE_FILE.is_file():
        print("ERROR: missing docker-compose.yml", file=sys.stderr)
        return 1

    text = COMPOSE_FILE.read_text(encoding="utf-8")
    try:
        errors = check_duplicate_keys_with_pyyaml(text, ROOT)
    except ModuleNotFoundError:
        errors = check_duplicate_keys_pure_python(text, ROOT)

    errors.extend(check_dockerfiles(ROOT))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        "OK: docker-compose.yml and root Dockerfiles satisfy YAML uniqueness, non-root, --locked, read_only, cap_drop, no-new-privileges, and pinned-tag invariants."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
