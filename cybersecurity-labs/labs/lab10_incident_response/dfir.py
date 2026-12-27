"""Lab 10 — Incident Response Lab (DFIR com cadeia de custódia SHA-256 fail-closed).

Invariantes fail-closed:
- Preservação de evidências com manifesto SHA-256 imutável verificado em tempo constante
  (hmac.compare_digest) ANTES de qualquer análise DFIR.
- Falha fechada (IntegrityViolationError) se qualquer artefato for adulterado, removido
  ou inserido fora do manifesto.
- Separação estrita entre diretório de evidências brutas (somente leitura) e diretório de relatório.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from contracts.errors import IntegrityViolationError, PathTraversalError
from contracts.schemas import ChainOfCustodyManifest, IncidentEvidenceItem, IncidentReport

_CHUNK_SIZE = 65_536


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _paths_overlap(path_a: Path, path_b: Path) -> bool:
    real_a = Path(os.path.realpath(path_a))
    real_b = Path(os.path.realpath(path_b))
    try:
        real_a.relative_to(real_b)
        return True
    except ValueError:
        pass
    try:
        real_b.relative_to(real_a)
        return True
    except ValueError:
        return False


class IncidentResponseLab:
    """Motor DFIR para preservação de evidências, verificação de custódia e geração de relatório."""

    def preserve_evidence(
        self,
        incident_id: str,
        raw_evidence_dir: Path,
        manifest_path: Path,
        *,
        collector: str,
    ) -> ChainOfCustodyManifest:
        if not incident_id.strip() or not collector.strip():
            raise IntegrityViolationError("incident_id e collector são obrigatórios.")
        if not raw_evidence_dir.exists() or not raw_evidence_dir.is_dir():
            raise IntegrityViolationError(f"Diretório de evidências inválido: {raw_evidence_dir}")
        if _paths_overlap(manifest_path.parent, raw_evidence_dir):
            raise IntegrityViolationError(
                "Manifesto deve ficar fora do diretório de evidências brutas (fail-closed)."
            )

        root_real = Path(os.path.realpath(raw_evidence_dir))
        items: list[IncidentEvidenceItem] = []

        for dirpath, _, filenames in os.walk(root_real, followlinks=False):
            current_dir = Path(dirpath)
            for name in sorted(filenames):
                candidate = current_dir / name
                if candidate.is_symlink():
                    raise PathTraversalError(
                        f"Symlink não permitido em diretório de evidências: {candidate}"
                    )
                resolved = Path(os.path.realpath(candidate))
                try:
                    rel = resolved.relative_to(root_real).as_posix()
                except ValueError as exc:
                    raise PathTraversalError(
                        f"Evidência fora da raiz autorizada: {candidate}"
                    ) from exc
                items.append(
                    IncidentEvidenceItem(
                        relative_path=rel,
                        sha256_hex=_sha256_file(resolved),
                        size_bytes=resolved.stat().st_size,
                    )
                )

        if not items:
            raise IntegrityViolationError("Nenhum artefato encontrado para preservação.")

        manifest = ChainOfCustodyManifest(
            incident_id=incident_id.strip(),
            collected_at=datetime.now(timezone.utc).isoformat(),
            collector=collector.strip(),
            items=tuple(sorted(items, key=lambda i: i.relative_path)),
        )

        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_payload = {
            "incident_id": manifest.incident_id,
            "collected_at": manifest.collected_at,
            "collector": manifest.collector,
            "items": [
                {
                    "relative_path": item.relative_path,
                    "sha256_hex": item.sha256_hex,
                    "size_bytes": item.size_bytes,
                }
                for item in manifest.items
            ],
        }
        manifest_path.write_text(
            json.dumps(manifest_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return manifest

    def verify_manifest(
        self, raw_evidence_dir: Path, manifest_path: Path
    ) -> ChainOfCustodyManifest:
        if not manifest_path.exists() or not manifest_path.is_file():
            raise IntegrityViolationError(
                f"Manifesto de cadeia de custódia ausente (fail-closed): {manifest_path}"
            )
        if not raw_evidence_dir.exists() or not raw_evidence_dir.is_dir():
            raise IntegrityViolationError(
                f"Diretório de evidências brutas ausente: {raw_evidence_dir}"
            )

        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
            items = tuple(
                IncidentEvidenceItem(
                    relative_path=str(entry["relative_path"]),
                    sha256_hex=str(entry["sha256_hex"]),
                    size_bytes=int(entry["size_bytes"]),
                )
                for entry in raw["items"]
            )
            manifest = ChainOfCustodyManifest(
                incident_id=str(raw["incident_id"]),
                collected_at=str(raw["collected_at"]),
                collector=str(raw["collector"]),
                items=items,
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise IntegrityViolationError(
                f"Manifesto de custódia inválido ou corrompido: {exc}"
            ) from exc

        root_real = Path(os.path.realpath(raw_evidence_dir))
        expected_map = {item.relative_path: item for item in manifest.items}
        actual_paths: set[str] = set()

        for dirpath, _, filenames in os.walk(root_real, followlinks=False):
            for name in filenames:
                file_path = Path(dirpath) / name
                if file_path.is_symlink():
                    raise IntegrityViolationError(
                        f"Symlink inesperado em evidências brutas: {file_path}"
                    )
                rel = Path(os.path.realpath(file_path)).relative_to(root_real).as_posix()
                actual_paths.add(rel)

        if actual_paths != set(expected_map.keys()):
            raise IntegrityViolationError(
                "Conjunto de arquivos de evidência diverge do manifesto (adição ou remoção detectada)."
            )

        for rel_path, expected in expected_map.items():
            target = root_real / rel_path
            observed_hash = _sha256_file(target)
            if not hmac.compare_digest(expected.sha256_hex, observed_hash):
                raise IntegrityViolationError(
                    f"Adulteração detectada na evidência '{rel_path}': hash SHA-256 divergente."
                )

        return manifest

    def analyze_incident(
        self,
        raw_evidence_dir: Path,
        manifest_path: Path,
        report_dir: Path,
    ) -> IncidentReport:
        if _paths_overlap(report_dir, raw_evidence_dir):
            raise IntegrityViolationError(
                "Diretório de relatório não pode coincidir nem estar dentro das evidências brutas."
            )

        manifest = self.verify_manifest(raw_evidence_dir, manifest_path)
        root_real = Path(os.path.realpath(raw_evidence_dir))

        timeline: list[str] = []
        indicators_ssh = False
        indicators_exfil = False

        for item in manifest.items:
            evidence_path = root_real / item.relative_path
            for raw_line in evidence_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                lowered = line.lower()
                if any(
                    tok in lowered
                    for tok in (
                        "failed password",
                        "accepted password",
                        "sudo",
                        "exfil",
                        "dns",
                        "alert",
                    )
                ):
                    timeline.append(f"[{item.relative_path}] {line[:200]}")
                if "failed password" in lowered or "accepted password" in lowered:
                    indicators_ssh = True
                if "exfil" in lowered or "outbound" in lowered:
                    indicators_exfil = True

        if indicators_ssh and indicators_exfil:
            root_cause = "Comprometimento de credencial SSH seguido de tentativa de exfiltração."
        elif indicators_ssh:
            root_cause = "Tentativa de acesso não autorizado via SSH identificada nos registros."
        else:
            root_cause = (
                "Incidente triado a partir dos artefatos preservados; causa raiz sob revisão."
            )

        report = IncidentReport(
            incident_id=manifest.incident_id,
            manifest_verified=True,
            timeline=tuple(timeline),
            root_cause=root_cause,
            containment_actions=(
                "Isolar host afetado da rede de produção mantendo evidências intactas.",
                "Revogar sessões e rotacionar credenciais/chaves potencialmente comprometidas.",
                "Bloquear IPs de origem maliciosos no firewall de borda.",
            ),
            recovery_steps=(
                "Reconstruir sistema a partir de imagem confiável e aplicar patches pendentes.",
                "Validar integridade de arquivos (FIM) e monitorar eventos no SIEM por 72h.",
            ),
        )

        report_dir.mkdir(parents=True, exist_ok=True)
        report_file = report_dir / f"{manifest.incident_id}_dfir_report.json"
        report_file.write_text(
            json.dumps(
                {
                    "incident_id": report.incident_id,
                    "manifest_verified": report.manifest_verified,
                    "timeline": list(report.timeline),
                    "root_cause": report.root_cause,
                    "containment_actions": list(report.containment_actions),
                    "recovery_steps": list(report.recovery_steps),
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        return report
