"""Crosslabel side-check. The worker is a daemon thread with its own timeout.

The public Crosslabel call, when the package and checkpoints are present, is::

    detector = HallucinationDetector(general_path=..., summary_path=...)
    result = detector.detect(prompt, answer, task_type)

That is ``HallucinationDetector.detect`` from
https://github.com/redcastleproducts/crosslabel (package 0.1.1, commit
5f926442). This module does not reimplement the detector. ``--demo`` uses
``DemoFixtureChecker``, which only flags claims planted in the bundled fixtures.

A hang, a timeout, a missing install, or an exception stays inside the worker.
The caller keeps the original LLM string either way.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, replace
from typing import Any, Protocol

from .errors import SideCheckSkipped
from .offsets import OFFSET_UNIT, normalize_span, spans_from_result
from .records import SIDE_NOTE, SideRecord, SideRecordWriter, Source, utc_now


class Checker(Protocol):
    model_name: str

    def check(self, source_text: str, answer: str, task_type: str) -> list[dict[str, Any]]:
        """Return flagged spans. Raise SideCheckSkipped when the checker is absent."""


class DemoFixtureChecker:
    """Flags the planted demo claims and nothing else. Not a model."""

    model_name = "demo-fixture"

    def __init__(self, planted_claims: tuple[str, ...]) -> None:
        self._claims = planted_claims

    def check(self, source_text: str, answer: str, task_type: str) -> list[dict[str, Any]]:
        del task_type
        spans: list[dict[str, Any]] = []
        for claim in self._claims:
            if claim and claim in answer and claim not in source_text:
                start = answer.find(claim)
                spans.append(
                    {
                        "start": start,
                        "end": start + len(claim),
                        "probability": 0.93,
                        "text": claim,
                    }
                )
        return spans


class UnavailableChecker:
    model_name = "crosslabel"

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def check(self, source_text: str, answer: str, task_type: str) -> list[dict[str, Any]]:
        del source_text, answer, task_type
        raise SideCheckSkipped(self.reason)


class CrosslabelChecker:
    """Adapter over ``crosslabel.HallucinationDetector``.

    Pass ``detector`` only in tests. Production constructs the real class.
    """

    def __init__(
        self,
        general_path: str | None = None,
        summary_path: str | None = None,
        threshold: float | None = None,
        detector: Any = None,
    ) -> None:
        self.model_name = "crosslabel"
        self.offset_unit = OFFSET_UNIT
        if detector is not None:
            self._detector = detector
            self._threshold = threshold
            return
        try:
            from crosslabel import HallucinationDetector
        except ImportError as exc:
            raise SideCheckSkipped(
                "crosslabel is not installed. Install it from "
                "https://github.com/redcastleproducts/crosslabel"
            ) from exc
        kwargs: dict[str, Any] = {}
        if general_path:
            kwargs["general_path"] = general_path
        if summary_path:
            kwargs["summary_path"] = summary_path
        if threshold is not None:
            kwargs["threshold"] = threshold
        self._threshold = threshold
        self._detector = HallucinationDetector(**kwargs)

    def check(self, source_text: str, answer: str, task_type: str) -> list[dict[str, Any]]:
        result = self._detector.detect(
            source_text,
            answer,
            task_type,
            threshold=self._threshold,
        )
        routed = getattr(result, "model", None) or "general"
        self.model_name = f"crosslabel:{routed}"
        offset_unit, raw_spans = spans_from_result(result)
        self.offset_unit = offset_unit
        return [normalize_span(answer, span) for span in raw_spans]


def build_checker(
    *,
    demo_claims: tuple[str, ...] | None = None,
    general_path: str | None = None,
    summary_path: str | None = None,
) -> Checker:
    if demo_claims is not None:
        return DemoFixtureChecker(demo_claims)
    try:
        return CrosslabelChecker(general_path=general_path, summary_path=summary_path)
    except (SideCheckSkipped, ValueError, FileNotFoundError, OSError, ImportError) as exc:
        return UnavailableChecker(str(exc))


@dataclass
class SideCheckJob:
    timeout_s: float
    done: threading.Event
    record: SideRecord | None = None

    def wait(self, timeout: float | None = None) -> SideRecord | None:
        """Block until the watcher stores a record, or until ``timeout`` seconds.

        The default bound is the check timeout plus one second, so a record
        that finished on time can be written before this returns. Waiting does
        not change the primary LLM output; that string was fixed before launch.
        """
        limit = self.timeout_s + 1.0 if timeout is None else timeout
        self.done.wait(limit)
        return self.record


def launch_side_check(
    *,
    source: Source,
    answer: str,
    task_type: str,
    checker: Checker,
    writer: SideRecordWriter,
    timeout_s: float,
    on_done: Any | None = None,
) -> SideCheckJob:
    """Start the check on a daemon thread and return immediately."""
    job = SideCheckJob(timeout_s=timeout_s, done=threading.Event())
    answer_snapshot = answer
    model_name = getattr(checker, "model_name", "crosslabel")

    def watcher() -> None:
        started = time.perf_counter()
        box: dict[str, Any] = {}

        def invoke() -> None:
            try:
                box["spans"] = checker.check(source.text, answer_snapshot, task_type)
                box["model"] = getattr(checker, "model_name", model_name)
            except SideCheckSkipped as exc:
                box["skipped"] = str(exc)
            except Exception as exc:  # the detector must not escape this thread
                box["error"] = exc

        worker = threading.Thread(target=invoke, name="crosslabel-detect", daemon=True)
        worker.start()
        # join() returns None either way. is_alive() is how you see a timeout.
        worker.join(timeout_s)
        latency_ms = int((time.perf_counter() - started) * 1000)
        offset_unit = _checker_offset_unit(checker)
        if worker.is_alive():
            record = _make_record(
                source, answer_snapshot, "timeout", "none", model_name, latency_ms,
                "Crosslabel side check exceeded the timeout and was abandoned.",
                offset_unit,
            )
        elif "skipped" in box:
            record = _make_record(
                source, answer_snapshot, "skipped", "none", model_name, latency_ms, box["skipped"],
                offset_unit,
            )
        elif "error" in box:
            exc = box["error"]
            record = _make_record(
                source, answer_snapshot, "error", "none", model_name, latency_ms,
                f"{type(exc).__name__}: {exc}",
                offset_unit,
            )
        else:
            spans = box.get("spans") or []
            record = _make_record(
                source,
                answer_snapshot,
                "ok",
                spans if spans else "none",
                str(box.get("model") or model_name),
                latency_ms,
                "",
                offset_unit,
            )
        try:
            writer.write(record)
        except Exception as exc:
            extra = f"side record write failed: {exc}"
            detail = f"{record.detail} {extra}".strip() if record.detail else extra
            record = replace(record, detail=detail)
        job.record = record
        if on_done is not None:
            try:
                on_done(record)
            except Exception:
                # Attaching the side record must not surface on the main path.
                pass
        job.done.set()

    threading.Thread(target=watcher, name="crosslabel-side", daemon=True).start()
    return job


def _checker_offset_unit(checker: Checker) -> str:
    unit = getattr(checker, "offset_unit", None)
    if isinstance(unit, str) and unit:
        return unit
    return OFFSET_UNIT


def _make_record(
    source: Source,
    answer: str,
    status: str,
    spans: Any,
    model_name: str,
    latency_ms: int,
    detail: str,
    offset_unit: str = OFFSET_UNIT,
) -> SideRecord:
    return SideRecord(
        original_llm_output=answer,
        flagged_spans=spans,
        timestamp=utc_now(),
        model_name=model_name,
        source_id=source.source_id,
        source_type=source.source_type,
        check_status=status,
        latency_ms=latency_ms,
        note=SIDE_NOTE,
        detail=detail,
        offset_unit=offset_unit or OFFSET_UNIT,
    )
