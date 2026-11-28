"""Run the local inspectors and build one security report.

The model is given only ``visible_text``. Hidden channels stay in the report.
"""

from __future__ import annotations

from ..records import Source
from .docx_inspect import inspect_docx
from .html_hidden import extract_html, looks_like_html
from .injection import injection_findings
from .links import extract_urls, score_link
from .phishing import (
    attachment_findings,
    auth_findings,
    identity_findings,
    lure_findings,
    parse_authentication_results,
)
from .report import REVIEWER_OPTIONS, UNSCANNED_NOTE, SecurityReport, finding, rollup_severity
from .unicode_scrub import scrub_unicode

_BINARY_SUFFIXES = (".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg")


def inspect_source(source: Source) -> SecurityReport:
    filename = source.title or str(source.metadata.get("filename") or "")
    content_type = (source.content_type or "").lower()
    findings: list[dict] = []
    channels: list[dict] = []
    anchors: list[dict] = []

    if _uninspected_file(filename, content_type) or source.metadata.get("uninspected_binary"):
        findings.append(finding("uninspected_binary", "medium", UNSCANNED_NOTE, filename=filename))
        visible = ""
    elif source.blob and (filename.lower().endswith(".docx") or _zip_docx(source.blob)):
        visible, channels, findings, _notes = inspect_docx(source.blob)
    else:
        raw = source.raw_body or source.text
        if looks_like_html(raw):
            visible, channels, html_findings, anchors = extract_html(raw)
            findings.extend(html_findings)
        else:
            visible = source.text

    visible, uni_channels, uni_findings = scrub_unicode(visible)
    channels.extend(uni_channels)
    findings.extend(uni_findings)
    scrubbed_channels: list[dict] = []
    for channel in channels:
        if channel.get("kind") == "unicode_tags":
            scrubbed_channels.append(channel)
            continue
        text, extra_channels, extra_findings = scrub_unicode(str(channel.get("text") or ""))
        decoded = channel.get("decoded") or ""
        for extra in extra_channels:
            if extra.get("decoded"):
                decoded = (decoded + " " + extra["decoded"]).strip()
        channel = dict(channel)
        channel["text"] = text
        if decoded and not channel.get("decoded"):
            channel["decoded"] = decoded
        elif extra_channels and any(item.get("decoded") for item in extra_channels):
            channel["decoded"] = decoded
        scrubbed_channels.append(channel)
        findings.extend(item for item in extra_findings if item["kind"] != "mixed_script")
    channels = scrubbed_channels
    findings.extend(injection_findings(visible, channels))

    if source.source_type == "email":
        header = _email_header(source)
        visible = f"{header}\n{visible}".strip() if header else visible

    links = extract_urls(visible, anchors)
    defanged = []
    for link in links:
        record, link_findings = score_link(link["href"], link.get("text") or "", link.get("kind") or "text")
        defanged.append(record)
        findings.extend(link_findings)

    metadata = source.metadata or {}
    auth_raw = ""
    headers = metadata.get("headers") or {}
    if isinstance(headers, dict):
        auth_raw = str(headers.get("authentication-results") or "")
    auth = parse_authentication_results(auth_raw) if auth_raw else {}
    if auth:
        findings.extend(auth_findings(auth))
    findings.extend(identity_findings(metadata))
    findings.extend(lure_findings(visible))
    attachments = list(metadata.get("attachments") or [])
    attachment_flags, attachment_found = attachment_findings(attachments)
    findings.extend(attachment_found)

    severity = rollup_severity(findings)
    suspicious = any(item.get("severity") in {"low", "medium", "high"} for item in findings)
    options = list(REVIEWER_OPTIONS) if suspicious else ["mark_safe_release"]
    return SecurityReport(
        source_id=source.source_id,
        source_type=source.source_type,
        severity=severity,
        findings=findings,
        visible_text=visible,
        hidden_channels=channels,
        defanged_links=defanged,
        auth_headers=auth,
        attachment_flags=attachment_flags,
        reviewer_options=options,
    )


def _email_header(source: Source) -> str:
    metadata = source.metadata or {}
    sender = metadata.get("from") or {}
    address = sender.get("address") or ""
    name = sender.get("name") or ""
    subject = source.title or ""
    lines = []
    if name or address:
        lines.append(f"From: {name} <{address}>".strip())
    if subject:
        lines.append(f"Subject: {subject}")
    return "\n".join(lines)


def _uninspected_file(filename: str, content_type: str) -> bool:
    lower = filename.lower()
    if lower.endswith(_BINARY_SUFFIXES):
        return True
    if content_type in {"application/pdf"} or content_type.startswith("image/"):
        return True
    return False


def _zip_docx(blob: bytes) -> bool:
    return blob[:2] == b"PK"
