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


_PREFLIGHT_PATH = (
    pathlib.Path(__file__).resolve().parents[1] / "tools" / "scripts" / "guardrail_preflight.py"
)
_PREFLIGHT_SPEC = importlib.util.spec_from_file_location("guardrail_preflight", _PREFLIGHT_PATH)
assert _PREFLIGHT_SPEC is not None and _PREFLIGHT_SPEC.loader is not None
guardrail_preflight = importlib.util.module_from_spec(_PREFLIGHT_SPEC)
_PREFLIGHT_SPEC.loader.exec_module(guardrail_preflight)

_STALE_CHAIN_REV = "5f4d19b4f13053d00b03cbe322d423547f95c24b"
_PROMOTED_CHAIN_REV = "6182cec2129092184e1d110f814b6178bb3439a3"


def _write_registry_parity_fixture(
    repo_root: pathlib.Path,
    *,
    workspace_rev: str,
    crate_rev: str,
    workflow_uses_rev: str,
    workflow_registry_ref: str,
) -> None:
    (repo_root / "Cargo.toml").write_text(
        "[workspace]\n"
        'members = ["crates/arkhe-os-wormgraph"]\n\n'
        "[workspace.dependencies]\n"
        f'arkhe-core = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{workspace_rev}" }}\n'
        f'arkhe-observability = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{workspace_rev}" }}\n',
        encoding="utf-8",
    )
    crate_dir = repo_root / "crates" / "arkhe-os-wormgraph"
    crate_dir.mkdir(parents=True, exist_ok=True)
    (crate_dir / "Cargo.toml").write_text(
        '[package]\nname = "arkhe-os-wormgraph"\nversion = "0.1.0"\n\n'
        "[dependencies]\n"
        f'arkhe-wormgraph = {{ git = "https://github.com/rafael-arkhe/arkhe-chain", rev = "{crate_rev}" }}\n',
        encoding="utf-8",
    )
    wf_dir = repo_root / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / "architecture-registry-guard.yml").write_text(
        "name: Guarda do Registro Arquitetural Canônico\n"
        "on: [push, pull_request]\n"
        "jobs:\n"
        "  canonical-registry-guard:\n"
        f"    uses: rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml@{workflow_uses_rev}\n"
        "    with:\n"
        "      repo: rafael-arkhe/arkhe-os\n"
        f"      registry_ref: {workflow_registry_ref}\n",
        encoding="utf-8",
    )


def test_check_registry_ref_parity_rejects_workflow_drift_from_cargo_rev(
    tmp_path: pathlib.Path,
) -> None:
    """RP-I06 (negativo): falha fechado quando Cargo.toml promove rev sem promover architecture-registry-guard.yml."""
    _write_registry_parity_fixture(
        tmp_path,
        workspace_rev=_PROMOTED_CHAIN_REV,
        crate_rev=_PROMOTED_CHAIN_REV,
        workflow_uses_rev=_STALE_CHAIN_REV,
        workflow_registry_ref=_STALE_CHAIN_REV,
    )
    errors = guardrail_preflight.check_registry_ref_parity(tmp_path)
    assert errors, "Esperava erro fail-closed RP-I06 para drift 5f4d19b4 != 6182cec21"
    joined = "\n".join(errors)
    assert "RP-I06" in joined
    assert _STALE_CHAIN_REV in joined
    assert _PROMOTED_CHAIN_REV in joined


def test_check_registry_ref_parity_rejects_crate_manifest_drift(tmp_path: pathlib.Path) -> None:
    """RP-I06 (negativo): falha fechado quando crates/*/Cargo.toml diverge de Cargo.toml / registry_ref."""
    _write_registry_parity_fixture(
        tmp_path,
        workspace_rev=_PROMOTED_CHAIN_REV,
        crate_rev=_STALE_CHAIN_REV,
        workflow_uses_rev=_PROMOTED_CHAIN_REV,
        workflow_registry_ref=_PROMOTED_CHAIN_REV,
    )
    errors = guardrail_preflight.check_registry_ref_parity(tmp_path)
    assert errors
    joined = "\n".join(errors)
    assert "RP-I06" in joined
    assert "crates/arkhe-os-wormgraph/Cargo.toml" in joined


def test_check_registry_ref_parity_rejects_internal_uses_vs_registry_ref_drift(
    tmp_path: pathlib.Path,
) -> None:
    """RP-I06 (negativo): falha fechado quando uses@... e with.registry_ref divergem entre si."""
    _write_registry_parity_fixture(
        tmp_path,
        workspace_rev=_PROMOTED_CHAIN_REV,
        crate_rev=_PROMOTED_CHAIN_REV,
        workflow_uses_rev=_PROMOTED_CHAIN_REV,
        workflow_registry_ref=_STALE_CHAIN_REV,
    )
    errors = guardrail_preflight.check_registry_ref_parity(tmp_path)
    assert errors
    joined = "\n".join(errors)
    assert "RP-I06" in joined
    assert _STALE_CHAIN_REV in joined


def test_check_registry_ref_parity_passes_when_aligned(tmp_path: pathlib.Path) -> None:
    """RP-I06 (positivo): passa quando Cargo.toml, crates/*/Cargo.toml e workflow estão alinhados."""
    _write_registry_parity_fixture(
        tmp_path,
        workspace_rev=_PROMOTED_CHAIN_REV,
        crate_rev=_PROMOTED_CHAIN_REV,
        workflow_uses_rev=_PROMOTED_CHAIN_REV,
        workflow_registry_ref=_PROMOTED_CHAIN_REV,
    )
    assert guardrail_preflight.check_registry_ref_parity(tmp_path) == []


def test_check_registry_ref_parity_passes_on_live_repo() -> None:
    """RP-I06 (consumidor): o repositório arkhe-os real deve estar alinhado sem drift."""
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    assert guardrail_preflight.check_registry_ref_parity(repo_root) == []
