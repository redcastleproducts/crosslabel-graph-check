"""Source text and the side-record shape, plus the three writers.

The primary LLM text is copied into the record. Writers never feed anything
back into the summary that was shown to the user.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, Union

from .offsets import OFFSET_UNIT, ensure_sharepoint_item_fits

SIDE_NOTE = "Check these spans if the output looks wrong"

FlaggedSpans = Union[list, str]


@dataclass(frozen=True)
class Source:
    """Text the primary workflow retrieved. The side check only reads it.

    ``raw_body`` keeps the original HTML when there is some. ``blob`` keeps
    DOCX, PDF, or image bytes so the local inspector can look at them.
    ``metadata`` carries Graph addresses, headers, and attachment names.
    """

    source_id: str
    source_type: str
    text: str
    title: str = ""
    raw_body: str = ""
    content_type: str = "text/plain"
    blob: bytes = b""
    metadata: dict = field(default_factory=dict)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class SideRecord:
    original_llm_output: str
    flagged_spans: FlaggedSpans
    timestamp: str
    model_name: str
    source_id: str
    source_type: str
    check_status: str
    latency_ms: int
    note: str = SIDE_NOTE
    detail: str = ""
    offset_unit: str = OFFSET_UNIT

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "original_llm_output": self.original_llm_output,
            "flagged_spans": self.flagged_spans,
            "offset_unit": self.offset_unit or OFFSET_UNIT,
            "timestamp": self.timestamp,
            "model_name": self.model_name,
            "source_id": self.source_id,
            "source_type": self.source_type,
            "check_status": self.check_status,
            "latency_ms": self.latency_ms,
            "note": self.note,
        }
        if self.detail:
            payload["detail"] = self.detail
        return payload

    def to_sharepoint_item(self) -> dict[str, Any]:
        """Graph ``POST /sites/{site}/lists/{list}/items`` body.

        Create these columns on the list (internal names):

        Title, OriginalLlmOutput, FlaggedSpans, OffsetUnit, CheckedAt,
        ModelName, SourceId, SourceType, CheckStatus, LatencyMs, Note, Detail.

        ``OffsetUnit`` is a single line of text (255 characters). ``FlaggedSpans``
        is multiple lines of text (63,999 characters) and holds the UTF-16 and
        UTF-8 indexes inside the span JSON. The record is not written to a Graph
        open extension or extended property. Directory open extensions are 2 KiB,
        and this object includes the model output. The list write stays opt-in.
        """
        spans = self.flagged_spans
        span_text = spans if isinstance(spans, str) else json.dumps(spans, ensure_ascii=False)
        title = f"crosslabel {self.source_type} {self.source_id}"[:255]
        return {
            "fields": {
                "Title": title,
                "OriginalLlmOutput": self.original_llm_output,
                "FlaggedSpans": span_text,
                "OffsetUnit": self.offset_unit or OFFSET_UNIT,
                "CheckedAt": self.timestamp,
                "ModelName": self.model_name,
                "SourceId": self.source_id,
                "SourceType": self.source_type,
                "CheckStatus": self.check_status,
                "LatencyMs": int(self.latency_ms),
                "Note": self.note,
                "Detail": self.detail,
            }
        }


class SideRecordWriter(Protocol):
    def write(self, record: SideRecord) -> None:
        """Persist one record. May raise; the side-check runner isolates that."""


@dataclass
class JsonFileWriter:
    path: Path

    def write(self, record: SideRecord) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(record.to_dict(), indent=2, ensure_ascii=False) + "\n"
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(payload, encoding="utf-8")
        temporary.replace(self.path)


@dataclass
class JsonlWriter:
    path: Path

    def write(self, record: SideRecord) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record.to_dict(), ensure_ascii=False) + "\n"
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(line)


@dataclass
class SharePointListWriter:
    """Posts the side record as a list item. Uses whatever Graph client it was given."""

    graph: Any
    site_id: str
    list_id: str

    def write(self, record: SideRecord) -> None:
        item = record.to_sharepoint_item()
        # Read-only Graph use is the default. This POST runs only when a caller
        # opts into a list. Open extensions and item properties are not written.
        ensure_sharepoint_item_fits(item)
        url = f"/sites/{self.site_id}/lists/{self.list_id}/items"
        self.graph.request("POST", url, json=item)


@dataclass
class MemoryWriter:
    records: list[SideRecord] = field(default_factory=list)

    def write(self, record: SideRecord) -> None:
        self.records.append(record)


class MultiWriter:
    def __init__(self, writers: list[SideRecordWriter]) -> None:
        self.writers = writers

    def write(self, record: SideRecord) -> None:
        errors: list[str] = []
        for writer in self.writers:
            try:
                writer.write(record)
            except Exception as exc:  # isolated per destination
                errors.append(f"{type(exc).__name__}: {exc}")
        if errors:
            raise OSError("; ".join(errors))
