"""Adapter against Crosslabel's public detect() call.

The unit test below matches HallucinationDetector.detect as published in
redcastleproducts/crosslabel 0.1.0:

    detect(self, prompt, answer, task_type=None, *, threshold=None) -> HallucinationResult

Spans expose start, end, probability, and text. When the real package is
installed, a second test builds a real HallucinationResult and checks the
constructor refuses to load weights that are not on disk. This suite does not
download the checkpoints and does not run inference.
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
    assert spans == [{"start": 10, "end": 14, "probability": 0.81, "text": "Berlin"}]
    assert checker.model_name == "crosslabel:summary"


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
    assert checker.model_name == "crosslabel:summary"

    with pytest.raises(ValueError, match="checkpoint"):
        crosslabel.HallucinationDetector()
