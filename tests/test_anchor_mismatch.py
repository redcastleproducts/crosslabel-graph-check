"""Brand anchors only mismatch when the destination is outside the vendor allowlist."""

from __future__ import annotations

from crosslabel_graph_check.security.links import score_link


def _kinds(href: str, anchor: str) -> set[str]:
    _record, findings = score_link(href, anchor, "anchor")
    return {item["kind"] for item in findings}


def test_microsoft_portal_lookalike_is_an_anchor_mismatch():
    href = "https://login.microsoftonline-verify.example/oauth2/v2.0/authorize?prompt=consent"
    kinds = _kinds(href, "Microsoft 365 security portal")
    assert "anchor_mismatch" in kinds


def test_microsoft_portal_on_microsoft_com_is_not_an_anchor_mismatch():
    kinds = _kinds("https://security.microsoft.com/alerts", "Microsoft 365 security portal")
    assert "anchor_mismatch" not in kinds


def test_sharepoint_tenant_host_is_not_an_anchor_mismatch():
    kinds = _kinds("https://contoso.sharepoint.com/sites/hr", "SharePoint document")
    assert "anchor_mismatch" not in kinds
