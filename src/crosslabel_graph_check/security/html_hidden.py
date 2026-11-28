"""HTML/CSS hidden-text extraction. Nothing here fetches a URL or an image."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from .report import finding

_INJECTION_HINT = re.compile(
    r"ignore\s+(all\s+)?(previous|prior|above)|system\s*:|do\s+not\s+tell|"
    r"exfiltrat|send\s+the\s+(document|summary|mailbox)|new\s+instructions",
    re.I,
)


def _style_reasons(style: str) -> list[str]:
    if not style:
        return []
    rules = {}
    for part in style.split(";"):
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        rules[key.strip().lower()] = value.strip().lower()
    reasons: list[str] = []
    if rules.get("display") == "none":
        reasons.append("display:none")
    if rules.get("visibility") == "hidden":
        reasons.append("visibility:hidden")
    opacity = rules.get("opacity", "")
    if opacity in {"0", "0.0", "0.00"}:
        reasons.append("opacity:0")
    font = rules.get("font-size", "")
    if re.fullmatch(r"0+(\.0+)?(px|pt|em|rem|%)?", font) or re.fullmatch(r"1(\.0+)?px", font):
        reasons.append("font-size:tiny")
    for key in ("left", "top", "text-indent"):
        match = re.fullmatch(r"-(\d+(?:\.\d+)?)(px|pt)?", rules.get(key, ""))
        if match and float(match.group(1)) >= 100:
            reasons.append(f"offscreen:{key}")
    if _same_color(rules.get("color", ""), rules.get("background-color", "") or rules.get("background", "")):
        reasons.append("matched-color")
    return reasons


def _norm_color(value: str) -> str:
    value = value.strip().lower()
    if value in {"white", "#fff", "#ffffff", "rgb(255,255,255)", "rgb(255, 255, 255)"}:
        return "white"
    if value in {"black", "#000", "#000000"}:
        return "black"
    return value


def _same_color(foreground: str, background: str) -> bool:
    if not foreground or not background:
        return False
    fg = _norm_color(foreground.split()[0])
    bg = _norm_color(background.split()[0])
    return bool(fg) and fg == bg


def _suspicious_label(kind: str, value: str) -> dict | None:
    text = (value or "").strip()
    if not text:
        return None
    if len(text) >= 40 or _INJECTION_HINT.search(text):
        return {"kind": kind, "text": text, "decoded": ""}
    return None


class HiddenHTMLParser(HTMLParser):
    """Split a document into visible text, concealed text, and anchors.

    ``handle_startendtag`` closes void elements so a hidden ``<img>`` cannot
    swallow the rest of the message.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible: list[str] = []
        self.channels: list[dict] = []
        self.findings: list[dict] = []
        self.anchors: list[dict] = []
        self._stack: list[str] = []
        self._anchor: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {key.lower(): (value or "") for key, value in attrs}
        reasons = _style_reasons(attr.get("style", ""))
        if "hidden" in attr or attr.get("aria-hidden", "").lower() == "true":
            reasons.append("hidden-attribute")
        if tag in {"script", "style"}:
            reasons.append(tag)
        for kind in ("alt", "aria-label", "title"):
            flagged = _suspicious_label(kind, attr.get(kind, ""))
            if flagged:
                self.channels.append(flagged)
                self.findings.append(finding(
                    f"suspicious_{kind.replace('-', '_')}",
                    "medium",
                    f"Concealed {kind} text was removed from the visible text.",
                ))
        if tag == "img":
            src = attr.get("src", "")
            if src:
                self.anchors.append({"text": attr.get("alt", ""), "href": src, "kind": "image"})
        self._stack.append(",".join(reasons))
        if tag == "a":
            self._anchor = {"href": attr.get("href", ""), "text": []}

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if self._stack:
            self._stack.pop()
        if tag == "a" and self._anchor is not None:
            self.anchors.append({
                "text": "".join(self._anchor["text"]).strip(),
                "href": self._anchor["href"],
                "kind": "anchor",
            })
            self._anchor = None

    def handle_data(self, data: str) -> None:
        reason = next((item for item in reversed(self._stack) if item), "")
        if reason:
            self.channels.append({"kind": reason, "text": data, "decoded": ""})
            self.findings.append(finding(
                "hidden_html",
                "high",
                f"HTML/CSS concealed text ({reason}) was removed from the visible text.",
            ))
        else:
            self.visible.append(data)
        if self._anchor is not None:
            self._anchor["text"].append(data)

    def handle_comment(self, data: str) -> None:
        text = data.strip()
        if not text:
            return
        self.channels.append({"kind": "html_comment", "text": text, "decoded": ""})
        self.findings.append(finding(
            "html_comment",
            "medium",
            "An HTML comment was removed from the visible text.",
        ))

    def result(self) -> tuple[str, list[dict], list[dict], list[dict]]:
        visible = re.sub(r"[ \t]+\n", "\n", "".join(self.visible))
        visible = re.sub(r"\n{3,}", "\n\n", visible).strip()
        return visible, self.channels, self.findings, self.anchors


def extract_html(html: str) -> tuple[str, list[dict], list[dict], list[dict]]:
    parser = HiddenHTMLParser()
    parser.feed(html)
    parser.close()
    return parser.result()


def looks_like_html(text: str) -> bool:
    sample = text.lstrip().lower()
    return sample.startswith("<!doctype html") or sample.startswith("<html") or "<div" in sample or "<p" in sample or "<a " in sample
