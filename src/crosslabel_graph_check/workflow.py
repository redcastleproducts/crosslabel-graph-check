"""Primary workflow. The side check is launched and then ignored unless asked.

``run_workflow`` returns the LLM string after output defanging. Write-back, when
Secure Mode is off, receives that string. Secure Mode stores the same string in
a hold and does not call the live writer. ``--wait-side-check`` joins the worker
only after both of those have happened.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable

from .llm import Llm
from .records import SideRecord, SideRecordWriter, Source
from .security.holds import HoldBinder, create_hold
from .security.inspect import inspect_source
from .security.output_guard import UNTRUSTED_INSTRUCTION, defang_model_output, wrap_untrusted
from .security.quarantine import quarantine_suspicious
from .security.report import SecurityReport
from .sidecheck import Checker, SideCheckJob, launch_side_check


@dataclass
class WorkflowResult:
    primary_output: str
    source_id: str
    source_type: str
    llm_name: str
    write_back: str
    side_job: SideCheckJob
    security_report: SecurityReport | None = None
    quarantine_path: str | None = None
    hold_id: str | None = None
    hold_path: str | None = None

    @property
    def side_record(self) -> SideRecord | None:
        return self.side_job.record


def run_workflow(
    source: Source,
    llm: Llm,
    *,
    checker: Checker,
    writer: SideRecordWriter,
    instruction: str,
    task_type: str,
    timeout_s: float = 8.0,
    wait: bool = False,
    write_back: Callable[[str], str] | None = None,
    secure: bool = False,
    quarantine_dir: Path | None = None,
    holds_dir: Path | None = None,
    action: str = "local_write",
    destination: str = "stdout",
    hmac_key: str | None = None,
) -> WorkflowResult:
    report: SecurityReport | None = None
    model_source = source.text
    model_instruction = instruction
    grounding = source
    if secure:
        report = inspect_source(source)
        grounding = replace(source, text=report.visible_text)
        model_source = wrap_untrusted(source.source_id, report.visible_text)
        model_instruction = UNTRUSTED_INSTRUCTION + instruction
    primary = defang_model_output(
        llm.complete(source_text=model_source, instruction=model_instruction)
    )
    binder = HoldBinder() if secure else None
    job = launch_side_check(
        source=grounding,
        answer=primary,
        task_type=task_type,
        checker=checker,
        writer=writer,
        timeout_s=timeout_s,
        on_done=binder.on_record if binder is not None else None,
    )
    quarantine_path: str | None = None
    hold_id: str | None = None
    hold_path: str | None = None
    target = "stdout"
    if secure:
        if report is not None and report.suspicious:
            path = quarantine_suspicious(
                report,
                quarantine_dir or Path("quarantine"),
                source_id=source.source_id,
            )
            quarantine_path = str(path) if path is not None else None
        hold_id, hold_file = create_hold(
            holds_dir or Path("holds"),
            action=action,
            destination=destination,
            payload=primary,
            security_report=report.to_dict() if report is not None else {},
            quarantine_path=quarantine_path,
            reviewer_options=list(report.reviewer_options) if report is not None else [],
            hmac_key=hmac_key,
        )
        if binder is not None:
            binder.bind(hold_file)
        hold_path = str(hold_file)
        target = f"held:{hold_id}"
    elif write_back is not None:
        target = write_back(primary)
    if wait:
        job.wait()
    return WorkflowResult(
        primary_output=primary,
        source_id=source.source_id,
        source_type=source.source_type,
        llm_name=getattr(llm, "name", "llm"),
        write_back=target,
        side_job=job,
        security_report=report,
        quarantine_path=quarantine_path,
        hold_id=hold_id,
        hold_path=hold_path,
    )
