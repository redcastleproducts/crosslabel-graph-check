"""The checked-in examples stay aligned with the demo fixtures."""

from __future__ import annotations

import json
from pathlib import Path

from crosslabel_graph_check.records import SIDE_NOTE
from crosslabel_graph_check.samples import DOCUMENT_TEXT, PLANTED_DOCUMENT_SUMMARY

ROOT = Path(__file__).resolve().parents[1]


def test_sample_side_record_matches_the_planted_demo():
    record = json.loads((ROOT / "examples" / "sample_side_record.json").read_text(encoding="utf-8"))
    assert record["original_llm_output"] == PLANTED_DOCUMENT_SUMMARY
    assert record["note"] == SIDE_NOTE
    assert record["check_status"] == "ok"
    assert record["model_name"] == "demo-fixture"
    assert record["offset_unit"] == "codepoint"
    assert record["source_type"] == "document"
    assert record["source_id"] == "demo-document:northwind-q3-pilot"
    for span in record["flagged_spans"]:
        assert record["original_llm_output"][span["start"] : span["end"]] == span["text"]
        assert span["text"] not in DOCUMENT_TEXT


def test_power_automate_sketch_does_not_gate_the_main_branch():
    sketch = json.loads((ROOT / "examples" / "power_automate_flow_sketch.json").read_text(encoding="utf-8"))
    branches = {branch["name"]: branch for branch in sketch["branches"]}
    assert branches["main"]["depends_on"] == []
    assert branches["auxiliary-crosslabel"]["depends_on"] == []
    assert "even when" in sketch["guarantee"]
    assert branches["auxiliary-crosslabel"]["on_failure"]
