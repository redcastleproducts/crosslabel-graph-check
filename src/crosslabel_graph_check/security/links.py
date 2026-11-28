"""Link extraction, Safe Links unwrap, defanging, and static scoring.

No function in this module follows a URL. Sandbox adapters are explicit hooks.
The isolated metadata checker classifies addresses and never returns a page body.
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Protocol
from urllib.parse import parse_qs, unquote, urlparse

from .report import finding

_URL = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
_MD_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", re.I)
_MD_IMAGE = re.compile(r"!\[([^\]]*)\]\((https?://[^)\s]+)\)", re.I)

_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
}

_REDIRECT_KEYS = {
    "url",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "return",
    "returnurl",
    "dest",
    "destination",
    "continue",
    "goto",
    "u",
}

# Longest phrase first. The vendor key selects the official-domain allowlist.
_BRAND_PHRASES = (
    ("microsoft 365 security portal", "microsoft", "Microsoft 365"),
    ("microsoft 365", "microsoft", "Microsoft 365"),
    ("office 365", "microsoft", "Office 365"),
    ("sharepoint", "microsoft", "SharePoint"),
    ("onedrive", "microsoft", "OneDrive"),
    ("outlook", "microsoft", "Outlook"),
    ("microsoft", "microsoft", "Microsoft"),
    ("google", "google", "Google"),
    ("okta", "okta", "Okta"),
    ("docusign", "docusign", "DocuSign"),
    ("adobe", "adobe", "Adobe"),
    ("paypal", "paypal", "PayPal"),
    ("apple", "apple", "Apple"),
    ("slack", "slack", "Slack"),
    ("zoom", "zoom", "Zoom"),
)

_MICROSOFT_DOMAINS = (
    "microsoft.com",
    "microsoft.net",
    "microsoftonline.com",
    "office.com",
    "office.net",
    "office365.com",
    "sharepoint.com",
    "onedrive.com",
    "live.com",
    "outlook.com",
    "windows.com",
    "windows.net",
    "azure.com",
    "azure.net",
    "msauth.net",
    "msftauth.net",
    "msidentity.com",
)

_BRAND_DOMAINS = {
    "microsoft": _MICROSOFT_DOMAINS,
    "google": (
        "google.com",
        "gmail.com",
        "googlemail.com",
        "youtube.com",
        "googleapis.com",
        "gstatic.com",
        "withgoogle.com",
    ),
    "okta": ("okta.com", "okta-emea.com", "oktapreview.com", "okta-gov.com"),
    "docusign": ("docusign.com", "docusign.net"),
    "adobe": ("adobe.com", "adobe.io", "acrobat.com"),
    "paypal": ("paypal.com", "paypal.me", "paypalobjects.com"),
    "apple": ("apple.com", "icloud.com"),
    "slack": ("slack.com", "slack-edge.com"),
    "zoom": ("zoom.us", "zoom.com", "zoomgov.com"),
}

# Second-level labels that are a public suffix, so the registrable name is three labels.
_MULTI_PART_SUFFIXES = frozenset({
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "co.nz",
    "co.za",
    "com.br",
    "com.mx",
    "com.sg",
    "co.in",
})

_BLOCKED = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_METADATA_HOSTS = {"metadata.google.internal", "metadata"}


def unwrap_safelinks(url: str) -> str:
    """Return the inner url= target of a Defender Safe Links wrapper."""
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if not host.endswith("safelinks.protection.outlook.com"):
        return url.strip()
    wrapped = parse_qs(parsed.query).get("url", [""])[0]
    return unquote(wrapped) if wrapped else url.strip()


def defang_url(url: str) -> str:
    """Make a URL visible to a reviewer and useless to an auto-fetcher."""
    raw = url.strip()
    match = re.match(r"^(https?)(://)([^/\s]+)(.*)$", raw, re.I)
    if not match:
        return raw.replace(".", "[.]")
    scheme = "hxxps" if match.group(1).lower() == "https" else "hxxp"
    host = match.group(3).replace(".", "[.]")
    return f"{scheme}://{host}{match.group(4)}"


def extract_urls(text: str, anchors: list[dict] | None = None) -> list[dict]:
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(href: str, text_label: str, kind: str) -> None:
        href = href.strip()
        if not href:
            return
        key = (href, text_label)
        if key in seen:
            return
        seen.add(key)
        found.append({"href": href, "text": text_label, "kind": kind})

    for match in _MD_IMAGE.finditer(text or ""):
        add(match.group(2), match.group(1), "markdown_image")
    for match in _MD_LINK.finditer(text or ""):
        add(match.group(2), match.group(1), "markdown")
    for match in _URL.finditer(text or ""):
        add(match.group(0), "", "text")
    for anchor in anchors or []:
        add(str(anchor.get("href") or ""), str(anchor.get("text") or ""), str(anchor.get("kind") or "anchor"))
    return found


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower().rstrip(".")


def score_link(href: str, anchor_text: str = "", kind: str = "text") -> tuple[dict, list[dict]]:
    """Score one URL. The returned record is defanged and was not fetched."""
    original = href
    unwrapped = unwrap_safelinks(href)
    host = _host(unwrapped)
    parsed = urlparse(unwrapped)
    reasons: list[str] = []
    findings: list[dict] = []
    if original != unwrapped:
        reasons.append("defender_safelinks")
    if "xn--" in host:
        reasons.append("punycode")
        findings.append(finding("punycode_host", "high", f"Punycode host {defang_url(unwrapped)}."))
    if _mixed_host(host):
        reasons.append("homograph")
        findings.append(finding("homograph_host", "high", f"Mixed-script host {defang_url(unwrapped)}."))
    if _is_ip(host):
        reasons.append("ip_literal")
        findings.append(finding("ip_literal_host", "high", f"IP-literal host {defang_url(unwrapped)}."))
    if host in _SHORTENERS:
        reasons.append("shortener")
        findings.append(finding("url_shortener", "medium", f"Known shortener {host}."))
    path = (parsed.path or "").lower()
    query = parse_qs(parsed.query)
    if "/oauth" in path or "/authorize" in path or "consent" in query.get("prompt", []):
        reasons.append("oauth_consent")
        findings.append(finding(
            "oauth_consent",
            "high",
            f"OAuth consent path on {defang_url(unwrapped)}.",
        ))
    if any(token in path for token in ("login", "signin", "sign-in", "password", "webscr", "verify", "account/update")):
        reasons.append("credential_harvest")
        findings.append(finding(
            "credential_harvest",
            "high",
            f"Credential-harvest path on {defang_url(unwrapped)}.",
        ))
    for key, values in query.items():
        if key.lower() in _REDIRECT_KEYS and any(value.lower().startswith("http") for value in values):
            reasons.append("open_redirect")
            findings.append(finding(
                "open_redirect",
                "medium",
                f"Open-redirect parameter {key} on {defang_url(unwrapped)}.",
            ))
            break
    mismatch = _anchor_mismatch(anchor_text, host)
    if mismatch:
        reasons.append("anchor_mismatch")
        findings.append(finding("anchor_mismatch", "medium", mismatch))
    record = {
        "original": original,
        "unwrapped": unwrapped,
        "defanged": defang_url(unwrapped),
        "host": host,
        "kind": kind,
        "anchor_text": anchor_text,
        "reasons": reasons,
        "fetched": False,
    }
    return record, findings


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _mixed_host(host: str) -> bool:
    scripts = set()
    for char in host:
        if not char.isalpha():
            continue
        code = ord(char)
        if char.isascii():
            scripts.add("Latin")
        elif 0x0400 <= code <= 0x04FF:
            scripts.add("Cyrillic")
        elif 0x0370 <= code <= 0x03FF:
            scripts.add("Greek")
    return len(scripts) >= 2


def registrable_domain(host: str) -> str:
    """Best-effort eTLD+1. IP addresses are returned unchanged."""
    host = (host or "").lower().rstrip(".")
    if not host or _is_ip(host):
        return host
    labels = [label for label in host.split(".") if label]
    if len(labels) < 2:
        return host
    suffix = ".".join(labels[-2:])
    if len(labels) >= 3 and suffix in _MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return suffix


def _host_in_allowlist(host: str, domains: tuple[str, ...]) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    registered = registrable_domain(host)
    for domain in domains:
        if host == domain or registered == domain or host.endswith("." + domain):
            return True
    return False


def _named_brands(anchor_text: str) -> list[tuple[str, str]]:
    """Return (vendor key, display name) for portal brands named in the anchor."""
    label = (anchor_text or "").lower()
    if not label:
        return []
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for phrase, vendor, display in _BRAND_PHRASES:
        if vendor in seen:
            continue
        if re.search(rf"\b{re.escape(phrase)}\b", label):
            seen.add(vendor)
            found.append((vendor, display))
    return found


def _anchor_mismatch(anchor_text: str, host: str) -> str:
    """Explain a brand/portal anchor whose destination is outside that vendor.

    A hit requires a known vendor phrase in the visible text. The unwrapped
    host is allowed when its registrable domain is on that vendor's list,
    including tenant subdomains such as ``contoso.sharepoint.com``.
    """
    named = _named_brands(anchor_text)
    if not named:
        return ""
    if any(_host_in_allowlist(host, _BRAND_DOMAINS[vendor]) for vendor, _display in named):
        return ""
    displays = " and ".join(display for _vendor, display in named)
    registered = registrable_domain(host) or "(none)"
    return (
        f"Anchor text names {displays}, but {registered} is not an official domain for that vendor."
    )


def blocked_ip_reason(host: str) -> str:
    """Return why an address must not be contacted, or '' when it is a public IP.

    Hostnames are not resolved here. Resolution is an explicit reviewer step.
    """
    lowered = host.lower().rstrip(".")
    if lowered in _METADATA_HOSTS:
        return "metadata hostname"
    try:
        address = ipaddress.ip_address(lowered)
    except ValueError:
        return ""
    for network in _BLOCKED:
        if address in network:
            if address in ipaddress.ip_network("169.254.0.0/16"):
                return "link-local or metadata address"
            if address in ipaddress.ip_network("127.0.0.0/8") or address == ipaddress.ip_address("::1"):
                return "loopback address"
            if address in ipaddress.ip_network("10.0.0.0/8") or address in ipaddress.ip_network("192.168.0.0/16") or address in ipaddress.ip_network("172.16.0.0/12"):
                return "private address"
            return "non-public address"
    return ""


class LinkSandbox(Protocol):
    name: str

    def inspect(self, url: str) -> dict:
        """Reviewer-requested lookup. Must not be called during the main run."""


class ProviderStub:
    """Offline stand-in for urlscan.io or VirusTotal. Never calls the network."""

    def __init__(self, name: str, env_var: str) -> None:
        self.name = name
        self.env_var = env_var

    def inspect(self, url: str) -> dict:
        configured = bool(os.environ.get(self.env_var, "").strip())
        return {
            "provider": self.name,
            "url": defang_url(unwrap_safelinks(url)),
            "status": "configured_not_called" if configured else "not_configured",
            "fetched": False,
            "body": None,
            "note": "Explicit reviewer request only. This adapter does not download a page.",
        }


class IsolatedMetadataChecker:
    """Classify a host and refuse private, loopback, link-local, and metadata targets.

    ``resolve`` is optional and is used only when a reviewer asks. The result
    never includes a response body.
    """

    name = "isolated-metadata"

    def __init__(self, resolve=None) -> None:
        self._resolve = resolve

    def inspect(self, url: str) -> dict:
        target = unwrap_safelinks(url)
        host = _host(target)
        reason = blocked_ip_reason(host)
        addresses: list[str] = []
        if not reason and self._resolve is not None and host and not _is_ip(host):
            for resolved in self._resolve(host):
                addresses.append(resolved)
                found = blocked_ip_reason(resolved)
                if found:
                    reason = found
                    break
        return {
            "provider": self.name,
            "url": defang_url(target),
            "host": host,
            "blocked": bool(reason),
            "reason": reason,
            "resolved": addresses,
            "fetched": False,
            "body": None,
        }


def urlscan_sandbox() -> ProviderStub:
    return ProviderStub("urlscan.io", "URLSCAN_API_KEY")


def virustotal_sandbox() -> ProviderStub:
    return ProviderStub("virustotal", "VIRUSTOTAL_API_KEY")
