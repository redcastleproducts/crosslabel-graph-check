"""UTF-16 and UTF-8 indexes on side-record spans.

Crosslabel 0.1.1 reports the extra indexes. An older detector does not, and
the adapter computes them. The UTF-16 check slices UTF-16LE bytes (two bytes
per code unit), which is how JavaScript ``String.prototype.slice`` counts.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from crosslabel_graph_check import graph as graph_module
from crosslabel_graph_check.cli import _writer
from crosslabel_graph_check.offsets import (
    DIRECTORY_OPEN_EXTENSION_MAX_BYTES,
    OFFSET_UNIT,
    SHAREPOINT_MULTILINE_MAX,
    SHAREPOINT_SINGLE_LINE_MAX,
)
from crosslabel_graph_check.records import MemoryWriter, SharePointListWriter, SideRecord, Source
from crosslabel_graph_check.sidecheck import CrosslabelChecker, launch_side_check

# (answer, start, end, text, start_utf16, end_utf16, start_utf8, end_utf8)
# Indexes are literals so this is not only a round-trip of the helper.
CASES = [
    ("😀 Berlim", 2, 8, "Berlim", 3, 9, 5, 11),
    ("see 😀 now", 4, 5, "😀", 4, 6, 4, 8),
    ("cafe\u0301 Berlim", 6, 12, "Berlim", 6, 12, 7, 13),
    ("cafe\u0301", 0, 5, "cafe\u0301", 0, 5, 0, 6),
    ("東京 Berlim", 3, 9, "Berlim", 3, 9, 7, 13),
    ("東京", 0, 2, "東京", 0, 2, 0, 6),
    ("\U0002000B Berlim", 2, 8, "Berlim", 3, 9, 5, 11),
    ("\U0002000B", 0, 1, "\U0002000B", 0, 2, 0, 4),
    ("👨‍👩‍👧‍👦", 0, 7, "👨‍👩‍👧‍👦", 0, 11, 0, 25),
    ("The tower is in Berlin.", 16, 22, "Berlin", 16, 22, 16, 22),
]


def utf16_slice(text: str, start: int, end: int) -> str:
    raw = text.encode("utf-16-le")
    return raw[start * 2 : end * 2].decode("utf-16-le")


def utf8_slice(text: str, start: int, end: int) -> str:
    raw = text.encode("utf-8")
    return raw[start:end].decode("utf-8")


class _OldSpan:
    """A pre-0.1.1 span: code points, probability, and text only."""

    def __init__(self, start: int, end: int, probability: float, text: str) -> None:
        self.start = start
        self.end = end
        self.probability = probability
        self.text = text


class _OldResult:
    def __init__(self, spans: list[_OldSpan], model: str = "general") -> None:
        self.spans = spans
        self.model = model


class _Detector:
    def __init__(self, result) -> None:
        self._result = result

    def detect(self, prompt, answer, task_type=None, *, threshold=None):
        del prompt, answer, task_type, threshold
        return self._result


def _assert_span(answer: str, span: dict, expected: tuple) -> None:
    start, end, text, start_utf16, end_utf16, start_utf8, end_utf8 = expected
    assert answer[span["start"] : span["end"]] == text
    assert (span["start"], span["end"], span["text"]) == (start, end, text)
    assert (span["start_utf16"], span["end_utf16"]) == (start_utf16, end_utf16)
    assert (span["start_utf8"], span["end_utf8"]) == (start_utf8, end_utf8)
    assert utf16_slice(answer, span["start_utf16"], span["end_utf16"]) == text
    assert utf8_slice(answer, span["start_utf8"], span["end_utf8"]) == text


@pytest.mark.parametrize(
    ("answer", "start", "end", "text", "start_utf16", "end_utf16", "start_utf8", "end_utf8"),
    CASES,
)
def test_detector_offsets_are_passed_through(
    answer, start, end, text, start_utf16, end_utf16, start_utf8, end_utf8
):
    class Result:
        model = "general"
        offset_unit = "codepoint"

        def to_dict(self):
            return {
                "offset_unit": "codepoint",
                "spans": [
                    {
                        "start": start,
                        "end": end,
                        "start_utf16": start_utf16,
                        "end_utf16": end_utf16,
                        "start_utf8": start_utf8,
                        "end_utf8": end_utf8,
                        "probability": 0.91,
                        "text": text,
                    }
                ],
            }

    checker = CrosslabelChecker(detector=_Detector(Result()))
    spans = checker.check("source notes", answer, "QA")
    assert checker.offset_unit == "codepoint"
    _assert_span(answer, spans[0], (start, end, text, start_utf16, end_utf16, start_utf8, end_utf8))


@pytest.mark.parametrize(
    ("answer", "start", "end", "text", "start_utf16", "end_utf16", "start_utf8", "end_utf8"),
    CASES,
)
def test_fallback_computes_offsets_the_old_detector_omits(
    answer, start, end, text, start_utf16, end_utf16, start_utf8, end_utf8
):
    result = _OldResult([_OldSpan(start, end, 0.91, text)])
    checker = CrosslabelChecker(detector=_Detector(result))
    spans = checker.check("source notes", answer, "QA")
    assert checker.offset_unit == OFFSET_UNIT
    _assert_span(answer, spans[0], (start, end, text, start_utf16, end_utf16, start_utf8, end_utf8))


def test_present_offset_fields_are_not_recomputed():
    class Span:
        start = 0
        end = 1
        probability = 0.4
        text = "a"
        start_utf16 = 7
        end_utf16 = 8
        start_utf8 = 9
        end_utf8 = 10

    checker = CrosslabelChecker(detector=_Detector(_OldResult([Span()])))
    span = checker.check("source", "a", "QA")[0]
    assert (span["start"], span["end"]) == (0, 1)
    assert (span["start_utf16"], span["end_utf16"], span["start_utf8"], span["end_utf8"]) == (7, 8, 9, 10)


def test_a_single_missing_offset_is_filled_from_the_answer():
    class Span:
        start = 2
        end = 8
        probability = 0.91
        text = "Berlim"
        start_utf16 = 3

    span = CrosslabelChecker(detector=_Detector(_OldResult([Span()]))).check("source", "😀 Berlim", "QA")[0]
    assert span["start_utf16"] == 3
    assert (span["end_utf16"], span["start_utf8"], span["end_utf8"]) == (9, 5, 11)
    assert utf16_slice("😀 Berlim", span["start_utf16"], span["end_utf16"]) == "Berlim"


def test_out_of_range_conversion_clamps_and_keeps_start_end():
    result = _OldResult([_OldSpan(-1, 99, 0.2, "")])
    span = CrosslabelChecker(detector=_Detector(result)).check("source", "ab", "QA")[0]
    assert (span["start"], span["end"]) == (-1, 99)
    assert span["start_utf16"] == span["start_utf8"] == 0
    assert span["end_utf16"] == span["end_utf8"] == 2


def test_detector_offset_unit_is_copied_onto_the_checker():
    class Result:
        model = "general"
        offset_unit = "codepoints"
        spans = [_OldSpan(0, 6, 0.5, "Berlin")]

    checker = CrosslabelChecker(detector=_Detector(Result()))
    checker.check("source", "Berlin.", "QA")
    assert checker.offset_unit == "codepoints"


def test_side_record_uses_fallback_emoji_offsets():
    answer = "😀 Berlim"
    writer = MemoryWriter()
    job = launch_side_check(
        source=Source(source_id="emoji-note", source_type="document", text="source notes"),
        answer=answer,
        task_type="QA",
        checker=CrosslabelChecker(detector=_Detector(_OldResult([_OldSpan(2, 8, 0.91, "Berlim")]))),
        writer=writer,
        timeout_s=2,
    )
    record = job.wait()
    assert record is not None
    assert record.check_status == "ok"
    assert record.offset_unit == "codepoint"
    body = record.to_dict()
    assert body["offset_unit"] == "codepoint"
    span = body["flagged_spans"][0]
    assert utf16_slice(body["original_llm_output"], span["start_utf16"], span["end_utf16"]) == "Berlim"
    assert utf8_slice(body["original_llm_output"], span["start_utf8"], span["end_utf8"]) == "Berlim"
    assert writer.records[0] is record


def _emoji_record() -> SideRecord:
    answer = "😀 Berlim"
    checker = CrosslabelChecker(detector=_Detector(_OldResult([_OldSpan(2, 8, 0.91, "Berlim")])))
    spans = checker.check("source notes", answer, "QA")
    return SideRecord(
        original_llm_output=answer,
        flagged_spans=spans,
        timestamp="2026-11-28T03:00:00Z",
        model_name="crosslabel:general",
        source_id="emoji-note",
        source_type="document",
        check_status="ok",
        latency_ms=4,
        offset_unit=checker.offset_unit,
    )


def test_emoji_side_record_fits_sharepoint_and_not_an_open_extension():
    assert DIRECTORY_OPEN_EXTENSION_MAX_BYTES == 2048
    assert SHAREPOINT_SINGLE_LINE_MAX == 255
    assert SHAREPOINT_MULTILINE_MAX == 63_999

    record = _emoji_record()
    fields = record.to_sharepoint_item()["fields"]
    assert fields["OffsetUnit"] == "codepoint"
    assert len(fields["OffsetUnit"]) <= SHAREPOINT_SINGLE_LINE_MAX
    assert len(fields["FlaggedSpans"]) <= SHAREPOINT_MULTILINE_MAX
    span = json.loads(fields["FlaggedSpans"])[0]
    assert utf16_slice(record.original_llm_output, span["start_utf16"], span["end_utf16"]) == "Berlim"

    # A directory open extension is 2 KiB. The model output is what blows past
    # that; the new indexes on a span do not. The list item is the Graph write.
    long = SideRecord(
        original_llm_output=("notes " * 800) + "😀 Berlim",
        flagged_spans=record.flagged_spans,
        timestamp=record.timestamp,
        model_name=record.model_name,
        source_id=record.source_id,
        source_type=record.source_type,
        check_status="ok",
        latency_ms=4,
        offset_unit="codepoint",
    )
    encoded = json.dumps(long.to_dict(), ensure_ascii=False).encode("utf-8")
    assert len(encoded) > DIRECTORY_OPEN_EXTENSION_MAX_BYTES
    long_fields = long.to_sharepoint_item()["fields"]
    assert len(long_fields["FlaggedSpans"]) <= SHAREPOINT_MULTILINE_MAX
    assert len(json.dumps(record.flagged_spans, ensure_ascii=False).encode("utf-8")) < DIRECTORY_OPEN_EXTENSION_MAX_BYTES

    class FakeGraph:
        def __init__(self) -> None:
            self.calls = []

        def request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))

    graph = FakeGraph()
    SharePointListWriter(graph, "SITE", "LIST").write(record)
    method, url, kwargs = graph.calls[0]
    assert method == "POST"
    assert url == "/sites/SITE/lists/LIST/items"
    assert "extensions" not in url
    assert kwargs["json"]["fields"]["OffsetUnit"] == "codepoint"

    source = Path(graph_module.__file__).read_text(encoding="utf-8")
    assert "/extensions" not in source
    assert "singleValueExtendedProperties" not in source


def test_sharepoint_writer_refuses_a_span_column_over_the_multiline_limit():
    huge = "x" * (SHAREPOINT_MULTILINE_MAX + 1)
    record = SideRecord(
        original_llm_output="short",
        flagged_spans=[{"start": 0, "end": 1, "probability": 0.5, "text": huge}],
        timestamp="2026-11-28T03:00:00Z",
        model_name="crosslabel:general",
        source_id="over",
        source_type="document",
        check_status="ok",
        latency_ms=1,
    )

    class FakeGraph:
        def request(self, method, url, **kwargs):
            del method, url, kwargs
            raise AssertionError("Graph was called")

    with pytest.raises(ValueError, match="FlaggedSpans"):
        SharePointListWriter(FakeGraph(), "SITE", "LIST").write(record)


def test_sharepoint_side_record_stays_opt_in():
    idle = _writer(
        argparse.Namespace(side_log=None, side_list_site=None, side_list_id=None),
        graph=object(),
        default_json=None,
    )
    assert isinstance(idle, MemoryWriter)
    listed = _writer(
        argparse.Namespace(side_log=None, side_list_site="SITE", side_list_id="LIST"),
        graph=object(),
        default_json=None,
    )
    assert isinstance(listed, SharePointListWriter)
