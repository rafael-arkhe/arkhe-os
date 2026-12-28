"""Unit and negative/consumer tests for scripts/ci/check_compose_yaml.py."""

from __future__ import annotations

import importlib.util
import pathlib

MODULE_PATH = (
    pathlib.Path(__file__).resolve().parents[1] / "scripts" / "ci" / "check_compose_yaml.py"
)
_SPEC = importlib.util.spec_from_file_location("check_compose_yaml", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
check_compose_yaml = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check_compose_yaml)


VALID_COMPOSE = """\
services:
  arkhe-os:
    image: arkhe-os:local
    build:
      context: .
      dockerfile: Dockerfile
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
  arkhe-health-agent:
    image: ghcr.io/rafael-arkhe/arkhe-health-agent:v0.1.0
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
"""

VALID_DISTROLESS_DOCKERFILE = """\
FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --locked --bin arkhe-os

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/arkhe-os /usr/bin/arkhe-os
USER 65532:65532
ENTRYPOINT ["/usr/bin/arkhe-os"]
"""

VALID_NONROOT_USER_DOCKERFILE = """\
FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --locked --bin arkhe-tui

FROM debian:bookworm-slim
COPY --from=builder /app/target/release/arkhe-tui /usr/bin/arkhe-tui
USER 1000:1000
ENTRYPOINT ["/usr/bin/arkhe-tui"]
"""


def test_valid_compose_passes_pure_python(tmp_path: pathlib.Path) -> None:
    (tmp_path / "Dockerfile").write_text(VALID_DISTROLESS_DOCKERFILE, encoding="utf-8")
    errors = check_compose_yaml.check_duplicate_keys_pure_python(VALID_COMPOSE, tmp_path)
    assert errors == []


def test_compose_rejects_missing_hardening_and_latest_tag(tmp_path: pathlib.Path) -> None:
    bad_compose = """\
services:
  arkhe-os:
    image: ghcr.io/rafael-arkhe/arkhe-os:latest
    restart: unless-stopped
"""
    errors = check_compose_yaml.check_duplicate_keys_pure_python(bad_compose, tmp_path)
    joined = "\n".join(errors)
    assert ":latest" in joined
    assert "read_only: true" in joined
    assert "cap_drop: [ALL]" in joined
    assert "no-new-privileges:true" in joined


def test_dockerfile_accepts_distroless_nonroot_and_explicit_user() -> None:
    errors_distroless, tags_a = check_compose_yaml.check_dockerfile_text(
        "Dockerfile", VALID_DISTROLESS_DOCKERFILE
    )
    errors_user, tags_b = check_compose_yaml.check_dockerfile_text(
        "Dockerfile.tui", VALID_NONROOT_USER_DOCKERFILE
    )
    assert errors_distroless == []
    assert errors_user == []
    assert tags_a == ["1.100.1-slim-bookworm"]
    assert tags_b == ["1.100.1-slim-bookworm"]


def test_dockerfile_rejects_root_missing_locked_and_latest() -> None:
    bad_dockerfile = """\
FROM rust:latest AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --bin arkhe-os

FROM debian:bookworm-slim
COPY --from=builder /app/target/release/arkhe-os /usr/local/bin/arkhe-os
ENTRYPOINT ["/usr/local/bin/arkhe-os"]
"""
    errors, _ = check_compose_yaml.check_dockerfile_text("Dockerfile.bad", bad_dockerfile)
    joined = "\n".join(errors)
    assert ":latest" in joined
    assert "--locked" in joined
    assert "non-root" in joined


def test_dockerfile_rejects_root_user_overriding_distroless_nonroot() -> None:
    bad_dockerfile = """\
FROM rust:1.100.1-slim-bookworm AS builder
RUN cargo build --release --locked --bin arkhe-os

FROM gcr.io/distroless/cc-debian12:nonroot
USER 0:0
ENTRYPOINT ["/usr/bin/arkhe-os"]
"""
    errors, _ = check_compose_yaml.check_dockerfile_text("Dockerfile", bad_dockerfile)
    assert any("final USER must be non-root" in err for err in errors)


def test_check_dockerfiles_rejects_divergent_rust_tags(tmp_path: pathlib.Path) -> None:
    (tmp_path / "Dockerfile").write_text(VALID_DISTROLESS_DOCKERFILE, encoding="utf-8")
    (tmp_path / "Dockerfile.mcp").write_text(
        VALID_DISTROLESS_DOCKERFILE.replace("1.100.1-slim-bookworm", "1.100-slim-bookworm"),
        encoding="utf-8",
    )
    errors = check_compose_yaml.check_dockerfiles(tmp_path)
    assert any("divergent Rust builder image tags" in err for err in errors)
