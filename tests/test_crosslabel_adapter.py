"""Adapter against Crosslabel's public detect() call.

The unit test below matches HallucinationDetector.detect as published in
redcastleproducts/crosslabel 0.1.1 (commit 5f926442):

    detect(self, prompt, answer, task_type=None, *, threshold=None) -> HallucinationResult

Spans expose start, end, probability, and text. 0.1.1 also reports
offset_unit and UTF-16 / UTF-8 indexes from HallucinationResult.to_dict().
An older result omits them; the adapter fills those indexes from the answer.
When the real package is installed, a second test builds a real
HallucinationResult and checks the constructor refuses to load weights that
are not on disk. This suite does not download the checkpoints and does not
run inference.
"""

from __future__ import annotations

import inspect

import pytest

from crosslabel_graph_check.sidecheck import CrosslabelChecker, build_checker


class _Span:
    def __init__(self, start: int, end: int, probability: float, text: str) -> None:
        self.start = start
        self.end = end
        self.probability = probability
        self.text = text


class _Result:
    def __init__(self, spans: list[_Span], model: str) -> None:
        self.spans = spans
        self.model = model


def test_adapter_calls_detect_with_the_public_signature():
    seen = {}

    class Detector:
        def detect(self, prompt, answer, task_type=None, *, threshold=None):
            seen["args"] = (prompt, answer, task_type, threshold)
            return _Result([_Span(10, 14, 0.81, "Berlin")], model="summary")

    checker = CrosslabelChecker(detector=Detector())
    spans = checker.check("the source", "answer with Berlin in it", "Summary")
    assert seen["args"] == ("the source", "answer with Berlin in it", "Summary", None)
    assert spans == [
        {
            "start": 10,
            "end": 14,
            "start_utf16": 10,
            "end_utf16": 14,
            "start_utf8": 10,
            "end_utf8": 14,
            "probability": 0.81,
            "text": "Berlin",
        }
    ]
    assert checker.model_name == "crosslabel:summary"
    assert checker.offset_unit == "codepoint"


def test_build_checker_skips_when_checkpoints_are_missing(monkeypatch):
    monkeypatch.delenv("CROSSLABEL_GENERAL", raising=False)
    monkeypatch.delenv("CROSSLABEL_SUMMARY", raising=False)
    checker = build_checker()
    with pytest.raises(Exception) as caught:
        checker.check("source", "answer", "Summary")
    message = str(caught.value).lower()
    assert "checkpoint" in message or "not installed" in message or "crosslabel" in message


def test_real_crosslabel_types_and_constructor(monkeypatch):
    monkeypatch.delenv("CROSSLABEL_GENERAL", raising=False)
    monkeypatch.delenv("CROSSLABEL_SUMMARY", raising=False)
    crosslabel = pytest.importorskip("crosslabel")
    signature = inspect.signature(crosslabel.HallucinationDetector.detect)
    assert list(signature.parameters)[:4] == ["self", "prompt", "answer", "task_type"]
    assert signature.parameters["threshold"].kind is inspect.Parameter.KEYWORD_ONLY

    span = crosslabel.HallucinationSpan(start=0, end=6, probability=0.77, text="Berlin")
    result = crosslabel.HallucinationResult(
        answer="Berlin is invented.",
        task_type="Summary",
        model="summary",
        threshold=0.30,
        spans=[span],
    )

    class Detector:
        def detect(self, prompt, answer, task_type=None, *, threshold=None):
            assert prompt == "Paris notes"
            assert answer == "Berlin is invented."
            assert task_type == "Summary"
            assert threshold is None
            return result

    checker = CrosslabelChecker(detector=Detector())
    spans = checker.check("Paris notes", "Berlin is invented.", "Summary")
    assert spans[0]["text"] == "Berlin"
    assert spans[0]["probability"] == pytest.approx(0.77)
    assert spans[0]["start_utf16"] == spans[0]["start_utf8"] == 0
    assert spans[0]["end_utf16"] == spans[0]["end_utf8"] == 6
    assert checker.model_name == "crosslabel:summary"
    assert checker.offset_unit == "codepoint"
    published = result.to_dict()
    assert published["offset_unit"] == "codepoint"
    assert spans[0]["start_utf16"] == published["spans"][0]["start_utf16"]
    assert spans[0]["end_utf8"] == published["spans"][0]["end_utf8"]

    emoji = "😀 Berlim"
    emoji_result = crosslabel.HallucinationResult(
        answer=emoji,
        task_type="QA",
        model="general",
        threshold=0.30,
        spans=[crosslabel.HallucinationSpan(start=2, end=8, probability=0.91, text="Berlim")],
    )

    class EmojiDetector:
        def detect(self, prompt, answer, task_type=None, *, threshold=None):
            del prompt, answer, task_type, threshold
            return emoji_result

    got = CrosslabelChecker(detector=EmojiDetector()).check("notes", emoji, "QA")[0]
    published_emoji = emoji_result.to_dict()["spans"][0]
    assert (got["start_utf16"], got["end_utf16"]) == (published_emoji["start_utf16"], published_emoji["end_utf16"])
    assert (got["start_utf16"], got["end_utf16"], got["start_utf8"], got["end_utf8"]) == (3, 9, 5, 11)
    raw = emoji.encode("utf-16-le")
    assert raw[got["start_utf16"] * 2 : got["end_utf16"] * 2].decode("utf-16-le") == "Berlim"

    version = tuple(int(part) for part in crosslabel.__version__.split(".")[:3])
    assert version >= (0, 1, 1)

    with pytest.raises(ValueError, match="checkpoint"):
        crosslabel.HallucinationDetector()
