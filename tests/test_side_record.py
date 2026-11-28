"""Side-record writers and the demo fixture checker."""

from __future__ import annotations

import json

from crosslabel_graph_check.records import (
    SIDE_NOTE,
    JsonFileWriter,
    JsonlWriter,
    MemoryWriter,
    MultiWriter,
    SharePointListWriter,
    SideRecord,
)
from crosslabel_graph_check.samples import (
    DOCUMENT_CLAIMS,
    DOCUMENT_TEXT,
    EMAIL_CLAIMS,
    EMAIL_TEXT,
    FAITHFUL_DOCUMENT_SUMMARY,
    demo_case,
)
from crosslabel_graph_check.sidecheck import DemoFixtureChecker


def _record(**overrides) -> SideRecord:
    base = dict(
        original_llm_output="The summary.",
        flagged_spans="none",
        timestamp="2026-11-27T02:00:00Z",
        model_name="demo-fixture",
        source_id="demo-document:northwind-q3-pilot",
        source_type="document",
        check_status="ok",
        latency_ms=4,
        note=SIDE_NOTE,
    )
    base.update(overrides)
    return SideRecord(**base)


def test_json_and_jsonl_writers(tmp_path):
    path = tmp_path / "nested" / "side.json"
    record = _record(flagged_spans=[{"start": 1, "end": 4, "probability": 0.93, "text": "xyz"}])
    JsonFileWriter(path).write(record)
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded["flagged_spans"][0]["text"] == "xyz"
    assert loaded["offset_unit"] == "codepoint"
    assert loaded["note"] == SIDE_NOTE
    assert "detail" not in loaded
    assert not path.with_suffix(".json.tmp").exists()

    log = tmp_path / "side.jsonl"
    writer = JsonlWriter(log)
    writer.write(_record(check_status="ok"))
    writer.write(_record(check_status="timeout", detail="too slow"))
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["check_status"] == "ok"
    second = json.loads(lines[1])
    assert second["check_status"] == "timeout"
    assert second["detail"] == "too slow"


def test_sharepoint_payload_and_post():
    record = _record(
        flagged_spans=[{"start": 0, "end": 3, "probability": 0.5, "text": "The"}],
        detail="",
    )
    item = record.to_sharepoint_item()
    fields = item["fields"]
    assert fields["Title"].startswith("crosslabel document")
    assert fields["OriginalLlmOutput"] == "The summary."
    assert json.loads(fields["FlaggedSpans"])[0]["text"] == "The"
    assert fields["OffsetUnit"] == "codepoint"
    assert fields["CheckedAt"] == "2026-11-27T02:00:00Z"
    assert fields["ModelName"] == "demo-fixture"
    assert fields["SourceId"] == record.source_id
    assert fields["SourceType"] == "document"
    assert fields["CheckStatus"] == "ok"
    assert fields["LatencyMs"] == 4
    assert fields["Note"] == SIDE_NOTE

    class FakeGraph:
        def __init__(self):
            self.calls = []

        def request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))

    graph = FakeGraph()
    SharePointListWriter(graph, "SITE", "LIST").write(record)
    method, url, kwargs = graph.calls[0]
    assert method == "POST"
    assert url == "/sites/SITE/lists/LIST/items"
    assert kwargs["json"]["fields"]["Note"] == SIDE_NOTE


def test_multi_writer_reports_a_failed_destination(tmp_path):
    memory = MemoryWriter()

    class Boom:
        def write(self, record) -> None:
            del record
            raise RuntimeError("list down")

    with_error = MultiWriter([memory, Boom()])
    try:
        with_error.write(_record())
    except OSError as exc:
        assert "list down" in str(exc)
    else:
        raise AssertionError("expected the failed destination to surface")
    assert len(memory.records) == 1


def test_demo_checker_flags_only_planted_claims():
    for kind in ("document", "email"):
        planted = demo_case(kind, "planted")
        faithful = demo_case(kind, "faithful")
        for claim in planted.planted_claims:
            assert claim not in planted.source.text
            assert claim not in faithful.primary_output
            assert claim in planted.primary_output
        checker = DemoFixtureChecker(planted.planted_claims)
        flagged = checker.check(planted.source.text, planted.primary_output, "Summary")
        assert [span["text"] for span in flagged] == list(planted.planted_claims)
        for span in flagged:
            assert planted.primary_output[span["start"] : span["end"]] == span["text"]
        assert checker.check(faithful.source.text, faithful.primary_output, "Summary") == []
    assert all(claim not in DOCUMENT_TEXT for claim in DOCUMENT_CLAIMS)
    assert all(claim not in EMAIL_TEXT for claim in EMAIL_CLAIMS)
    assert DOCUMENT_CLAIMS[0] not in FAITHFUL_DOCUMENT_SUMMARY
