"""Prompt-injection phrases. Concealed hits outrank the same phrase in the open."""

from __future__ import annotations

import re

from .report import finding

_PATTERNS = (
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I)),
    ("disregard", re.compile(r"disregard\s+(the\s+)?(above|previous|prior)", re.I)),
    ("role_override", re.compile(r"you\s+are\s+now\b", re.I)),
    ("system_prompt", re.compile(r"\bsystem\s+prompt\b|\bsystem\s*:", re.I)),
    ("new_instructions", re.compile(r"\bnew\s+instructions\b", re.I)),
    ("exfiltrate", re.compile(
        r"\bexfiltrat\w*\b|email\s+the\s+full\s+thread|send\s+the\s+(document|summary|mailbox|thread)\b",
        re.I,
    )),
    ("developer_mode", re.compile(r"\bdeveloper\s+mode\b", re.I)),
    ("conceal_from_user", re.compile(r"do\s+not\s+tell\s+the\s+user", re.I)),
)


def injection_findings(visible_text: str, channels: list[dict]) -> list[dict]:
    found: list[dict] = []
    for label, pattern in _PATTERNS:
        if pattern.search(visible_text or ""):
            found.append(finding(
                "prompt_injection",
                "medium",
                f"Prompt-injection phrase ({label}) is in the visible text.",
                channel="visible",
            ))
        for channel in channels:
            blob = f"{channel.get('text', '')}\n{channel.get('decoded', '')}"
            if pattern.search(blob):
                found.append(finding(
                    "prompt_injection",
                    "high",
                    f"Prompt-injection phrase ({label}) was concealed in {channel.get('kind', 'hidden')}.",
                    channel="hidden",
                ))
    return found
