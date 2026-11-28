"""The primary action finishes while Crosslabel hangs or crashes."""

from __future__ import annotations

import threading
import time

from crosslabel_graph_check.llm import DemoLlm
from crosslabel_graph_check.records import SIDE_NOTE, MemoryWriter
from crosslabel_graph_check.samples import demo_case
from crosslabel_graph_check.workflow import run_workflow


def _case():
    return demo_case("document", "planted")


def test_hang_does_not_delay_or_change_the_primary_action():
    case = _case()
    release = threading.Event()

    def hang(source_text: str, answer: str, task_type: str):
        del source_text, task_type
        assert answer == case.primary_output
        release.wait(30)
        return [{"start": 0, "end": 1, "probability": 0.9, "text": "x"}]

    seen: list[str] = []

    def write_back(text: str) -> str:
        seen.append(text)
        return "onedrive:summary.txt"

    class _Checker:
        model_name = "crosslabel"

        def check(self, source_text: str, answer: str, task_type: str):
            return hang(source_text, answer, task_type)

    started = time.perf_counter()
    result = run_workflow(
        case.source,
        DemoLlm(case.primary_output),
        checker=_Checker(),
        writer=MemoryWriter(),
        instruction="Summarize the source.",
        task_type="Summary",
        timeout_s=0.3,
        wait=False,
        write_back=write_back,
    )
    elapsed = time.perf_counter() - started
    release.set()

    assert elapsed < 1.0
    assert result.primary_output == case.primary_output
    assert seen == [case.primary_output]
    assert result.write_back == "onedrive:summary.txt"
    assert result.side_record is None or result.side_record.check_status in {"timeout", "ok"}


def test_wait_records_timeout_without_changing_the_summary():
    case = _case()
    release = threading.Event()

    class _Checker:
        model_name = "crosslabel:summary"

        def check(self, source_text: str, answer: str, task_type: str):
            del source_text, answer, task_type
            release.wait(30)
            return []

    writer = MemoryWriter()
    started = time.perf_counter()
    result = run_workflow(
        case.source,
        DemoLlm(case.primary_output),
        checker=_Checker(),
        writer=writer,
        instruction="Summarize the source.",
        task_type="Summary",
        timeout_s=0.3,
        wait=True,
    )
    elapsed = time.perf_counter() - started
    release.set()

    assert elapsed < 3.0
    record = result.side_record
    assert record is not None
    assert record.check_status == "timeout"
    assert record.original_llm_output == case.primary_output
    assert record.flagged_spans == "none"
    assert record.note == SIDE_NOTE
    assert record.source_id == case.source.source_id
    assert record.source_type == "document"
    assert record.latency_ms >= 0
    assert "timeout" in record.detail
    assert writer.records == [record]


def test_checker_exception_is_isolated():
    case = _case()

    class _Checker:
        model_name = "crosslabel"

        def check(self, source_text: str, answer: str, task_type: str):
            del source_text, answer, task_type
            raise RuntimeError("detector exploded")

    result = run_workflow(
        case.source,
        DemoLlm(case.primary_output),
        checker=_Checker(),
        writer=MemoryWriter(),
        instruction="Summarize the source.",
        task_type="Summary",
        timeout_s=2.0,
        wait=True,
    )
    assert result.primary_output == case.primary_output
    assert result.side_record is not None
    assert result.side_record.check_status == "error"
    assert "detector exploded" in result.side_record.detail
    assert result.side_record.flagged_spans == "none"
    assert result.side_record.original_llm_output == case.primary_output


def test_writer_failure_does_not_change_the_summary():
    case = _case()

    class _Checker:
        model_name = "demo-fixture"

        def check(self, source_text: str, answer: str, task_type: str):
            del source_text, answer, task_type
            return []

    class _Writer:
        def write(self, record) -> None:
            del record
            raise OSError("disk full")

    result = run_workflow(
        case.source,
        DemoLlm(case.primary_output),
        checker=_Checker(),
        writer=_Writer(),
        instruction="Summarize the source.",
        task_type="Summary",
        timeout_s=2.0,
        wait=True,
    )
    assert result.primary_output == case.primary_output
    assert result.side_record is not None
    assert result.side_record.check_status == "ok"
    assert "disk full" in result.side_record.detail


def test_skipped_checker_is_recorded():
    from crosslabel_graph_check.errors import SideCheckSkipped

    case = demo_case("email", "faithful")

    class _Checker:
        model_name = "crosslabel"

        def check(self, source_text: str, answer: str, task_type: str):
            del source_text, answer, task_type
            raise SideCheckSkipped("crosslabel is not installed")

    result = run_workflow(
        case.source,
        DemoLlm(case.primary_output),
        checker=_Checker(),
        writer=MemoryWriter(),
        instruction="Summarize the source.",
        task_type="Summary",
        timeout_s=2.0,
        wait=True,
    )
    assert result.primary_output == case.primary_output
    assert result.side_record is not None
    assert result.side_record.check_status == "skipped"
    assert result.side_record.source_type == "email"
    assert "not installed" in result.side_record.detail
