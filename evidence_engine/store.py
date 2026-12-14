"""Content-addressed local evidence store with SHA-256 integrity digests."""

import hashlib
from pathlib import Path
from uuid import UUID

from core.config import get_settings


class EvidenceStore:
    """Stores raw scanner outputs and HTTP/binary evidence safely on disk."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self.base_dir = (base_dir or get_settings().artifact_storage_dir).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def write_bytes(
        self,
        *,
        project_id: UUID,
        assessment_id: UUID,
        filename: str,
        content: bytes,
    ) -> tuple[Path, str, int]:
        """Persist evidence bytes under project/assessment directory and return (path, sha256, size)."""
        safe_name = Path(filename).name
        target_dir = self.base_dir / str(project_id) / str(assessment_id)
        target_dir.mkdir(parents=True, exist_ok=True)

        digest = hashlib.sha256(content).hexdigest()
        target_path = target_dir / f"{digest[:12]}_{safe_name}"
        target_path.write_bytes(content)
        return target_path, digest, len(content)
