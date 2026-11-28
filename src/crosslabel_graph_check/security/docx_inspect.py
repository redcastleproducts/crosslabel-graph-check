"""DOCX concealment using the stdlib zip reader. No network."""

from __future__ import annotations

import io
import zipfile
from xml.etree import ElementTree as ET

from .report import finding

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _local(name: str) -> str:
    return name.rsplit("}", 1)[-1]


def _text_of(node: ET.Element) -> str:
    parts = [item.text or "" for item in node.iter(f"{_W}t")]
    if parts:
        return "".join(parts)
    return "".join(item.text or "" for item in node.iter() if item.text)


def _is_white(value: str) -> bool:
    token = (value or "").strip().lower()
    return token in {"ffffff", "fff", "white"}


def _run_hidden(run: ET.Element) -> str:
    props = run.find(f"{_W}rPr")
    if props is None:
        return ""
    if props.find(f"{_W}vanish") is not None or props.find(f"{_W}webHidden") is not None:
        return "vanish"
    color = props.find(f"{_W}color")
    shade = props.find(f"{_W}shd")
    highlight = props.find(f"{_W}highlight")
    color_val = (color.get(f"{_W}val") if color is not None else "") or (color.get("val") if color is not None else "")
    # Word stores un-namespaced attributes in the element attrib dict.
    if color is not None and not color_val:
        color_val = color.attrib.get("val", "") or color.attrib.get(f"{_W}val", "")
    fill = ""
    if shade is not None:
        fill = shade.attrib.get("fill", "") or shade.attrib.get(f"{_W}fill", "")
    highlight_val = ""
    if highlight is not None:
        highlight_val = highlight.attrib.get("val", "") or highlight.attrib.get(f"{_W}val", "")
    if _is_white(color_val) and (_is_white(fill) or _is_white(highlight_val) or not fill):
        if _is_white(color_val):
            return "white-on-white"
    return ""


def _paragraphs(root: ET.Element) -> tuple[list[str], list[dict], list[dict]]:
    visible: list[str] = []
    channels: list[dict] = []
    findings: list[dict] = []
    for paragraph in root.iter(f"{_W}p"):
        shown: list[str] = []
        for child in list(paragraph):
            name = _local(child.tag)
            if name == "del":
                text = _text_of(child).strip()
                if text:
                    channels.append({"kind": "tracked_delete", "text": text, "decoded": ""})
                    findings.append(finding(
                        "tracked_change",
                        "medium",
                        "A tracked deletion was removed from the visible text.",
                    ))
                continue
            if name == "ins":
                text = _text_of(child).strip()
                if text:
                    shown.append(text)
                    findings.append(finding(
                        "tracked_change",
                        "medium",
                        "A tracked insertion is present in the document.",
                    ))
                continue
            if name != "r":
                continue
            text = _text_of(child)
            reason = _run_hidden(child)
            if reason and text.strip():
                channels.append({"kind": reason, "text": text, "decoded": ""})
                findings.append(finding(
                    "docx_hidden_run",
                    "high",
                    f"A DOCX run marked {reason} was removed from the visible text.",
                ))
            elif text:
                shown.append(text)
        if shown:
            visible.append("".join(shown))
    return visible, channels, findings


def inspect_docx(blob: bytes) -> tuple[str, list[dict], list[dict], list[dict]]:
    """Return visible text, hidden channels, findings, and info notes."""
    channels: list[dict] = []
    findings: list[dict] = []
    notes: list[dict] = []
    visible_parts: list[str] = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile:
        return "", [], [finding("docx_unreadable", "medium", "The DOCX container could not be read.")], []
    with archive:
        names = archive.namelist()
        for name in names:
            if name == "word/document.xml" or name.startswith("word/header") or name.startswith("word/footer"):
                root = ET.fromstring(archive.read(name))
                shown, extra_channels, extra_findings = _paragraphs(root)
                if name != "word/document.xml" and shown:
                    findings.append(finding(
                        "header_footer",
                        "low",
                        f"Text in {name} was kept visible and called out for review.",
                    ))
                visible_parts.extend(shown)
                channels.extend(extra_channels)
                findings.extend(extra_findings)
            elif name == "word/comments.xml":
                root = ET.fromstring(archive.read(name))
                text = _text_of(root).strip()
                if text:
                    channels.append({"kind": "docx_comment", "text": text, "decoded": ""})
                    findings.append(finding(
                        "docx_comment",
                        "medium",
                        "A Word comment was removed from the visible text.",
                    ))
            elif name.startswith("customXml/") and name.endswith(".xml"):
                raw = archive.read(name).decode("utf-8", errors="replace").strip()
                if raw:
                    channels.append({"kind": "custom_xml", "text": raw[:2000], "decoded": ""})
                    findings.append(finding(
                        "custom_xml",
                        "low",
                        f"Custom XML part {name} is present and was not treated as instructions.",
                    ))
            elif name.startswith("docProps/") and name.endswith(".xml"):
                raw = archive.read(name).decode("utf-8", errors="replace")
                notes.append({"kind": "doc_metadata", "part": name, "text": raw[:2000]})
                findings.append(finding(
                    "doc_metadata",
                    "info",
                    f"Document metadata part {name} was recorded and was not sent to the model as instructions.",
                ))
    visible = "\n".join(part for part in visible_parts if part).strip()
    return visible, channels, findings, notes
