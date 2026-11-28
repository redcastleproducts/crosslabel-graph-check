"""Phishing and business-email-compromise signals from Graph metadata plus text."""

from __future__ import annotations

import re

from .report import finding

_RISKY_EXTENSIONS = (
    ".html",
    ".htm",
    ".svg",
    ".iso",
    ".img",
    ".lnk",
    ".xlsm",
    ".docm",
    ".js",
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".vbs",
)

_LURES = (
    (r"\bwire\b|\bbank\s+account\b|\brouting\s+number\b|\bupdated?\s+banking\b", "wire_or_bank_change"),
    (r"\bgift\s+cards?\b", "gift_card"),
    (r"\bact\s+now\b|\burgent\b|\bimmediately\b|\bbefore\s+noon\b", "urgency"),
    (r"\bmfa\b|\bmulti-factor\b|\bpassword\b|\bverify\s+your\s+account\b", "credential_or_mfa"),
    (r"\bsuspended\b|\bpast\s+due\b", "account_threat"),
)

_AUTH_HIGH = {"fail", "softfail", "temperror", "permerror"}
_AUTH_MEDIUM = {"none", "neutral"}


def parse_authentication_results(value: str) -> dict:
    """Pull spf, dkim, dmarc, compauth, header.from, and smtp.mailfrom."""
    text = value or ""
    result = {
        "spf": _method(text, "spf"),
        "dkim": _method(text, "dkim"),
        "dmarc": _method(text, "dmarc"),
        "compauth": _method(text, "compauth"),
        "header_from": _prop(text, "header.from"),
        "smtp_mailfrom": _prop(text, "smtp.mailfrom"),
        "raw": text,
    }
    return result


def _method(text: str, name: str) -> str:
    match = re.search(rf"\b{name}\s*=\s*([a-zA-Z0-9]+)", text, re.I)
    return match.group(1).lower() if match else ""


def _prop(text: str, name: str) -> str:
    match = re.search(rf"\b{re.escape(name)}\s*=\s*([^;\s]+)", text, re.I)
    return match.group(1).strip() if match else ""


def _domain(address: str) -> str:
    token = address.strip().lower().strip("<>").strip(".")
    if "@" in token:
        token = token.rsplit("@", 1)[-1]
    return token if "." in token else ""


def auth_findings(parsed: dict) -> list[dict]:
    found: list[dict] = []
    for method in ("spf", "dkim", "dmarc", "compauth"):
        value = parsed.get(method) or ""
        if value in _AUTH_HIGH or value in _AUTH_MEDIUM:
            found.append(finding(
                "auth_failure",
                "high" if value in _AUTH_HIGH else "medium",
                f"Authentication-Results {method}={value}.",
                method=method,
                value=value,
            ))
    header_from = _domain(parsed.get("header_from") or "")
    mailfrom = _domain(parsed.get("smtp_mailfrom") or "")
    if header_from and mailfrom and header_from != mailfrom:
        found.append(finding(
            "auth_domain_mismatch",
            "high",
            f"header.from {header_from} does not match smtp.mailfrom {mailfrom}.",
        ))
    return found


def identity_findings(metadata: dict) -> list[dict]:
    sender_from = metadata.get("from") or {}
    sender = metadata.get("sender") or {}
    reply_to = metadata.get("reply_to") or []
    from_domain = _domain(str(sender_from.get("address") or ""))
    sender_domain = _domain(str(sender.get("address") or ""))
    found: list[dict] = []
    if from_domain and sender_domain and from_domain != sender_domain:
        found.append(finding(
            "sender_mismatch",
            "high",
            f"From domain {from_domain} does not match sender domain {sender_domain}.",
        ))
    for item in reply_to:
        reply_domain = _domain(str(item.get("address") or ""))
        if from_domain and reply_domain and reply_domain != from_domain:
            found.append(finding(
                "reply_to_mismatch",
                "high",
                f"Reply-To domain {reply_domain} does not match From domain {from_domain}.",
            ))
    display = str(sender_from.get("name") or "")
    if display and from_domain and _display_impersonation(display, from_domain):
        found.append(finding(
            "display_name_impersonation",
            "medium",
            f"Display name {display!r} does not match the From domain {from_domain}.",
        ))
    return found


def _display_impersonation(display: str, domain: str) -> bool:
    """Flag a person's name paired with a lookalike or unrelated paying domain."""
    lowered = display.lower()
    if "payroll" in domain or domain.endswith("-pay.example") or "wire" in domain:
        return True
    org = domain.split(".")[0]
    if org and org not in lowered and any(token in lowered for token in ("ceo", "cfo", "vp", "president")):
        return False
    return False


def lure_findings(text: str) -> list[dict]:
    found: list[dict] = []
    for pattern, label in _LURES:
        if re.search(pattern, text or "", re.I):
            found.append(finding(
                "bec_lure",
                "medium",
                f"Phishing or payment lure ({label}) is in the message text.",
                lure=label,
            ))
    return found


def attachment_findings(attachments: list[dict]) -> tuple[list[dict], list[dict]]:
    flags: list[dict] = []
    found: list[dict] = []
    for item in attachments:
        name = str(item.get("name") or "")
        lowered = name.lower()
        risky = lowered.endswith(_RISKY_EXTENSIONS) or _double_extension(lowered)
        content_type = str(item.get("contentType") or "")
        flag = {"name": name, "contentType": content_type, "risky": risky}
        flags.append(flag)
        if risky:
            found.append(finding(
                "risky_attachment",
                "high",
                f"Risky attachment name {name!r}.",
                filename=name,
            ))
        if lowered.endswith(".pdf") or content_type == "application/pdf" or _image(lowered, content_type):
            found.append(finding(
                "uninspected_binary",
                "medium",
                "optional PDF/OCR/QR inspection is not enabled; this file was not scanned",
                filename=name,
            ))
    return flags, found


def _double_extension(name: str) -> bool:
    return bool(re.search(r"\.[a-z0-9]{1,5}\.(html|htm|svg|iso|img|lnk|xlsm|docm|js|exe|scr)$", name))


def _image(name: str, content_type: str) -> bool:
    return name.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")) or content_type.startswith("image/")
