"""Security report shared by the inspectors, quarantine, and holds."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}

REVIEWER_OPTIONS = (
    "hold_quarantine",
    "verify_out_of_band",
    "inspect_link_sandbox",
    "mark_safe_release",
    "discard",
    "report_phishing",
)

UNSCANNED_NOTE = (
    "optional PDF/OCR/QR inspection is not enabled; this file was not scanned"
)


@dataclass
class SecurityReport:
    source_id: str
    source_type: str
    severity: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    visible_text: str = ""
    hidden_channels: list[dict[str, Any]] = field(default_factory=list)
    defanged_links: list[dict[str, Any]] = field(default_factory=list)
    auth_headers: dict[str, Any] = field(default_factory=dict)
    attachment_flags: list[dict[str, Any]] = field(default_factory=list)
    reviewer_options: list[str] = field(default_factory=list)

    @property
    def suspicious(self) -> bool:
        return any(item.get("severity") in {"low", "medium", "high"} for item in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "source_type": self.source_type,
            "severity": self.severity,
            "suspicious": self.suspicious,
            "findings": self.findings,
            "visible_text": self.visible_text,
            "hidden_channels": self.hidden_channels,
            "defanged_links": self.defanged_links,
            "auth_headers": self.auth_headers,
            "attachment_flags": self.attachment_flags,
            "reviewer_options": self.reviewer_options,
        }


def rollup_severity(findings: list[dict[str, Any]]) -> str:
    rank = 0
    label = "none"
    for item in findings:
        severity = str(item.get("severity") or "info")
        if severity == "info":
            continue
        score = SEVERITY_RANK.get(severity, 0)
        if score > rank:
            rank = score
            label = severity
    return label if rank else "none"


def finding(kind: str, severity: str, detail: str, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"kind": kind, "severity": severity, "detail": detail}
    payload.update(extra)
    return payload
