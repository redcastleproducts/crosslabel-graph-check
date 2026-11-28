"""Local hold envelopes. Release is single-use and hash-bound.

The payload is fixed when the hold is created. Crosslabel's side record is
attached later, on the side-check thread, and does not change the payload hash.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from ..errors import HoldError
from ..records import SideRecord, utc_now

_LOCK = threading.Lock()

Performer = Callable[[str, str, str], None]


class HoldBinder:
    """Hand a finished side record to a hold that may not exist yet."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.path: Path | None = None
        self.pending: SideRecord | None = None

    def on_record(self, record: SideRecord) -> None:
        with self._lock:
            if self.path is None:
                self.pending = record
                return
            path = self.path
        attach_side_record(path, record)

    def bind(self, path: Path) -> None:
        with self._lock:
            self.path = path
            pending = self.pending
            self.pending = None
        if pending is not None:
            attach_side_record(path, pending)


def create_hold(
    directory: Path,
    *,
    action: str,
    destination: str,
    payload: str,
    security_report: dict[str, Any],
    quarantine_path: str | None,
    reviewer_options: list[str],
    hmac_key: str | None = None,
) -> tuple[str, Path]:
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    hold_id = f"hold-{uuid.uuid4().hex[:16]}"
    payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    envelope: dict[str, Any] = {
        "hold_id": hold_id,
        "created_at": utc_now(),
        "status": "pending",
        "action": action,
        "destination": destination,
        "payload": payload,
        "payload_sha256": payload_hash,
        "hmac": _sign(payload, hmac_key),
        "security_report": security_report,
        "quarantine_path": quarantine_path,
        "reviewer_options": reviewer_options,
        "crosslabel_side_record": None,
    }
    path = directory / f"{hold_id}.json"
    _write_private(path, json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", exclusive=True)
    return hold_id, path


def attach_side_record(path: Path, record: SideRecord) -> None:
    with _LOCK:
        envelope = _read(path)
        envelope["crosslabel_side_record"] = record.to_dict()
        _write_private(path, json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", exclusive=False)


def release_hold(
    directory: Path,
    hold_id: str,
    confirm: str,
    *,
    hmac_key: str | None = None,
    perform: Performer | None = None,
) -> dict[str, Any]:
    path = _path_for(directory, hold_id)
    with _LOCK:
        envelope = _read(path)
        _require_pending(envelope)
        payload = str(envelope.get("payload") or "")
        actual = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        stored = str(envelope.get("payload_sha256") or "")
        if actual != stored or actual != confirm.strip().lower():
            raise HoldError("hold payload hash does not match --confirm; release refused")
        signature = envelope.get("hmac")
        if signature:
            if not hmac_key:
                raise HoldError("hold is signed; set HOLD_HMAC_KEY or release is refused")
            if not hmac.compare_digest(signature, _sign(payload, hmac_key) or ""):
                raise HoldError("hold HMAC does not match; release refused")
        if perform is not None:
            perform(str(envelope.get("action") or ""), str(envelope.get("destination") or ""), payload)
        envelope["status"] = "released"
        _write_private(path, json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", exclusive=False)
        return envelope


def discard_hold(directory: Path, hold_id: str) -> dict[str, Any]:
    path = _path_for(directory, hold_id)
    with _LOCK:
        envelope = _read(path)
        _require_pending(envelope)
        envelope["status"] = "discarded"
        _write_private(path, json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", exclusive=False)
        return envelope


def list_holds(directory: Path) -> list[dict[str, Any]]:
    if not directory.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    for path in sorted(directory.glob("hold-*.json")):
        try:
            envelope = _read(path)
        except (OSError, json.JSONDecodeError):
            continue
        rows.append({
            "hold_id": envelope.get("hold_id"),
            "status": envelope.get("status"),
            "action": envelope.get("action"),
            "created_at": envelope.get("created_at"),
            "destination": envelope.get("destination"),
        })
    return rows


def _require_pending(envelope: dict[str, Any]) -> None:
    status = envelope.get("status")
    if status != "pending":
        raise HoldError(f"hold is already {status}")


def _sign(payload: str, key: str | None) -> str | None:
    if not key:
        return None
    return hmac.new(key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _path_for(directory: Path, hold_id: str) -> Path:
    if not hold_id.startswith("hold-") or "/" in hold_id or "\\" in hold_id:
        raise HoldError("hold id is not valid")
    path = directory / f"{hold_id}.json"
    if not path.is_file():
        raise HoldError(f"no hold named {hold_id}")
    return path


def _read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_private(path: Path, text: str, *, exclusive: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if exclusive:
        flags |= os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
