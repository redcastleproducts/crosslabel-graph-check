"""Unicode concealment: tag characters, zero-width, bidi overrides, homoglyphs."""

from __future__ import annotations

import unicodedata

from .report import finding

# Unicode Tags block. U+E0020..U+E007E mirror ASCII 0x20..0x7E.
_TAG_START = 0xE0000
_TAG_ASCII_START = 0xE0020
_TAG_ASCII_END = 0xE007E

_ZERO_WIDTH = {
    "\u200b",  # zero width space
    "\u200c",  # zero width non-joiner
    "\u200d",  # zero width joiner
    "\ufeff",  # bom / zero width no-break space
    "\u2060",  # word joiner
    "\u180e",  # mongolian vowel separator
    "\u2061",
    "\u2062",
    "\u2063",
    "\u2064",
}

_BIDI = {
    "\u202a",  # LRE
    "\u202b",  # RLE
    "\u202c",  # PDF
    "\u202d",  # LRO
    "\u202e",  # RLO
    "\u2066",  # LRI
    "\u2067",  # RLI
    "\u2068",  # FSI
    "\u2069",  # PDI
}


def decode_tag_chars(text: str) -> str:
    """Decode smuggled ASCII hidden in the Unicode Tags block."""
    chars: list[str] = []
    for char in text:
        code = ord(char)
        if _TAG_ASCII_START <= code <= _TAG_ASCII_END:
            chars.append(chr(code - _TAG_START))
    return "".join(chars)


def _script(char: str) -> str:
    code = ord(char)
    if char.isascii() and char.isalpha():
        return "Latin"
    if 0x0400 <= code <= 0x04FF or 0x0500 <= code <= 0x052F:
        return "Cyrillic"
    if 0x0370 <= code <= 0x03FF:
        return "Greek"
    if 0x0590 <= code <= 0x05FF:
        return "Hebrew"
    name = unicodedata.name(char, "")
    for label in ("CYRILLIC", "GREEK", "HEBREW", "ARMENIAN", "ARABIC"):
        if label in name:
            return label.title()
    if "LATIN" in name:
        return "Latin"
    return ""


def mixed_script_tokens(text: str) -> list[str]:
    found: list[str] = []
    token: list[str] = []
    scripts: set[str] = set()

    def flush() -> None:
        if len(scripts) >= 2 and token:
            found.append("".join(token))
        token.clear()
        scripts.clear()

    for char in text:
        if char.isalpha():
            token.append(char)
            script = _script(char)
            if script:
                scripts.add(script)
        else:
            flush()
    flush()
    return found


def scrub_unicode(text: str) -> tuple[str, list[dict], list[dict]]:
    """Return visible text, hidden-channel records, and findings.

    Tag characters and zero-width / bidi controls are removed from the text
    the model is allowed to see. Decoded tag ASCII is kept on the channel.
    """
    channels: list[dict] = []
    findings: list[dict] = []
    kept: list[str] = []
    tag_run: list[str] = []

    def flush_tags() -> None:
        if not tag_run:
            return
        raw = "".join(tag_run)
        decoded = decode_tag_chars(raw)
        channels.append({
            "kind": "unicode_tags",
            "text": raw,
            "decoded": decoded,
        })
        findings.append(finding(
            "unicode_tags",
            "high",
            "Unicode Tags block characters were removed from the visible text.",
            decoded=decoded,
        ))
        tag_run.clear()

    saw_zero = False
    saw_bidi = False
    for char in text:
        code = ord(char)
        if _TAG_START <= code <= 0xE007F:
            tag_run.append(char)
            continue
        flush_tags()
        if char in _ZERO_WIDTH:
            saw_zero = True
            continue
        if char in _BIDI:
            saw_bidi = True
            continue
        kept.append(char)
    flush_tags()
    if saw_zero:
        channels.append({"kind": "zero_width", "text": "", "decoded": ""})
        findings.append(finding(
            "zero_width",
            "high",
            "Zero-width characters were removed from the visible text.",
        ))
    if saw_bidi:
        channels.append({"kind": "bidi_override", "text": "", "decoded": ""})
        findings.append(finding(
            "bidi_override",
            "high",
            "Bidirectional override characters were removed (Trojan Source).",
        ))
    visible = "".join(kept)
    for token in mixed_script_tokens(visible):
        channels.append({"kind": "mixed_script", "text": token, "decoded": ""})
        findings.append(finding(
            "mixed_script",
            "medium",
            f"Mixed-script token {token!r} can hide a homoglyph.",
        ))
    return visible, channels, findings
