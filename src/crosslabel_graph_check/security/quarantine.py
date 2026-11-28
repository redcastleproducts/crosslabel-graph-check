"""Inert quarantine files for suspicious content. Mode 0600 on POSIX."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Any

from ..records import utc_now
from .report import SecurityReport


def quarantine_suspicious(
    report: SecurityReport,
    directory: Path,
    *,
    source_id: str,
) -> Path | None:
    """Write one forensic artifact when the report has a suspicious finding."""
    if not report.suspicious:
        return None
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    incident_id = f"inc-{uuid.uuid4().hex[:12]}"
    body = {
        "incident_id": incident_id,
        "timestamp": utc_now(),
        "source_id": source_id,
        "severity": report.severity,
        "findings": report.findings,
        "visible_text": report.visible_text,
        "hidden_channels": report.hidden_channels,
        "defanged_links": report.defanged_links,
        "auth_headers": report.auth_headers,
        "attachment_flags": report.attachment_flags,
    }
    encoded = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["artifact_sha256"] = hashlib.sha256(encoded).hexdigest()
    path = directory / f"{incident_id}.json"
    _write_private(path, json.dumps(body, indent=2, ensure_ascii=False) + "\n")
    return path


def _write_private(path: Path, text: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_quarantine(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    check = dict(payload)
    digest = check.pop("artifact_sha256", "")
    encoded = json.dumps(check, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if hashlib.sha256(encoded).hexdigest() != digest:
        raise ValueError(f"quarantine artifact hash mismatch: {path}")
    return payload
