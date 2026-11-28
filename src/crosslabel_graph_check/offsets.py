"""Code-point spans, plus the UTF-16 and UTF-8 indexes a reviewer highlights with.

``start`` and ``end`` stay Unicode code points (Python ``str`` indexes).
JavaScript ``String.prototype.slice`` counts UTF-16 code units, and a character
above U+FFFF occupies two of those units. Crosslabel 0.1.1 emits the extra
indexes on each span. An older detector does not, so the same conversion lives
here and the side record stays one shape either way.

The conversion clamps only while mapping an index. Stored ``start`` and ``end``
are left as the detector reported them.
"""

from __future__ import annotations

from typing import Any, Mapping

OFFSET_UNIT = "codepoint"

# SharePoint list columns this package writes. Single line of text holds 255
# characters. Multiple lines of text holds 63,999.
# https://support.microsoft.com/sharepoint/lists/data-and-lists/list-and-library-column-types-and-options
SHAREPOINT_SINGLE_LINE_MAX = 255
SHAREPOINT_MULTILINE_MAX = 63_999

# Directory open extensions (user, group, device, organization) are 2 KiB.
# Outlook open extensions are MAPI named properties, and a drive-item
# extension is 50 KiB. The side record includes the model output, so it is
# not stored on any of those. The SharePoint list write is opt-in.
# https://learn.microsoft.com/en-us/graph/extensibility-overview
DIRECTORY_OPEN_EXTENSION_MAX_BYTES = 2048


def _prefix(text: str, codepoint_index: int) -> str:
    index = int(codepoint_index)
    if index <= 0 or not text:
        return ""
    if index >= len(text):
        return text
    return text[:index]


def utf16_index(text: str, codepoint_index: int) -> int:
    """Map a Python code-point index to a UTF-16 code-unit index."""
    return len(_prefix(text, codepoint_index).encode("utf-16-le")) // 2


def utf8_index(text: str, codepoint_index: int) -> int:
    """Map a Python code-point index to a UTF-8 byte index."""
    return len(_prefix(text, codepoint_index).encode("utf-8"))


def _is_mapping(span: Any) -> bool:
    return isinstance(span, Mapping)


def _has(span: Any, key: str) -> bool:
    if _is_mapping(span):
        return key in span and span[key] is not None
    return hasattr(span, key) and getattr(span, key) is not None


def _require(span: Any, key: str) -> Any:
    if _is_mapping(span):
        if key not in span:
            raise KeyError(key)
        return span[key]
    return getattr(span, key)


def _optional_int(span: Any, key: str) -> int | None:
    if not _has(span, key):
        return None
    value = span[key] if _is_mapping(span) else getattr(span, key)
    return int(value)


def normalize_span(answer: str, span: Any) -> dict[str, Any]:
    """Copy one detector span. Fill UTF-16 and UTF-8 indexes when they are absent.

    Present ``start_utf16``, ``end_utf16``, ``start_utf8``, and ``end_utf8``
    values are kept. Each missing one is derived from ``answer`` and the
    code-point ``start`` / ``end``.
    """
    start = int(_require(span, "start"))
    end = int(_require(span, "end"))
    computed = {
        "start_utf16": utf16_index(answer, start),
        "end_utf16": utf16_index(answer, end),
        "start_utf8": utf8_index(answer, start),
        "end_utf8": utf8_index(answer, end),
    }
    offsets: dict[str, int] = {}
    for key, fallback in computed.items():
        present = _optional_int(span, key)
        offsets[key] = fallback if present is None else present
    text = _require(span, "text")
    return {
        "start": start,
        "end": end,
        "start_utf16": offsets["start_utf16"],
        "end_utf16": offsets["end_utf16"],
        "start_utf8": offsets["start_utf8"],
        "end_utf8": offsets["end_utf8"],
        "probability": float(_require(span, "probability")),
        "text": "" if text is None else str(text),
    }


def offset_unit_of(result: Any) -> str:
    """Read ``offset_unit`` from a detect result, or ``codepoint`` when it is absent."""
    if _is_mapping(result):
        unit = result.get("offset_unit")
    else:
        unit = getattr(result, "offset_unit", None)
    if isinstance(unit, str) and unit:
        return unit
    return OFFSET_UNIT


def spans_from_result(result: Any) -> tuple[str, list[Any]]:
    """Return ``(offset_unit, raw spans)`` from a detect result.

    Crosslabel 0.1.1 puts ``offset_unit`` and the UTF indexes on ``to_dict()``,
    not on the span objects. Prefer that JSON when it is present. Otherwise
    use ``result.spans`` and let :func:`normalize_span` fill the gaps.
    """
    payload = _mapping_from_to_dict(result)
    if payload is not None and isinstance(payload.get("spans"), list):
        unit = payload.get("offset_unit")
        if isinstance(unit, str) and unit:
            return unit, list(payload["spans"])
        return offset_unit_of(result), list(payload["spans"])
    raw = result.get("spans") if _is_mapping(result) else getattr(result, "spans", None)
    return offset_unit_of(result), list(raw or [])


def _mapping_from_to_dict(result: Any) -> Mapping[str, Any] | None:
    to_dict = getattr(result, "to_dict", None)
    if not callable(to_dict):
        return None
    try:
        payload = to_dict()
    except (TypeError, ValueError, AttributeError):
        return None
    if isinstance(payload, Mapping):
        return payload
    return None


def ensure_sharepoint_item_fits(item: Mapping[str, Any]) -> None:
    """Reject a list item whose new offset fields exceed the column limits.

    ``OffsetUnit`` is a single line of text. ``FlaggedSpans`` is multiple
    lines of text and already contains the UTF indexes. The list write is the
    only Graph destination for a side record.
    """
    fields = item.get("fields") if isinstance(item, Mapping) else None
    if not isinstance(fields, Mapping):
        raise ValueError("SharePoint side-record item needs a fields object")
    offset_unit = fields.get("OffsetUnit", "")
    if isinstance(offset_unit, str) and len(offset_unit) > SHAREPOINT_SINGLE_LINE_MAX:
        raise ValueError(
            f"OffsetUnit is {len(offset_unit)} characters; a SharePoint single-line "
            f"column holds {SHAREPOINT_SINGLE_LINE_MAX}"
        )
    spans = fields.get("FlaggedSpans", "")
    if isinstance(spans, str) and len(spans) > SHAREPOINT_MULTILINE_MAX:
        raise ValueError(
            f"FlaggedSpans is {len(spans)} characters; a SharePoint multiline "
            f"column holds {SHAREPOINT_MULTILINE_MAX}"
        )
