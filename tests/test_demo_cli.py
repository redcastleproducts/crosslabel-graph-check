"""End-to-end `--demo` CLI. Stdout is the primary text and nothing else."""

from __future__ import annotations

import json
import time

from crosslabel_graph_check.cli import main
from crosslabel_graph_check.records import SIDE_NOTE
from crosslabel_graph_check.samples import (
    FAITHFUL_DOCUMENT_SUMMARY,
    FAITHFUL_EMAIL_SUMMARY,
    PLANTED_DOCUMENT_SUMMARY,
    PLANTED_EMAIL_SUMMARY,
)
from crosslabel_graph_check.sidecheck import DemoFixtureChecker


def test_demo_writes_primary_output_and_a_side_record(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    side = tmp_path / "side.json"
    output = tmp_path / "summary.txt"
    rc = main(
        [
            "--demo",
            "--no-secure",
            "--variant",
            "planted",
            "--source",
            "document",
            "--side-record",
            str(side),
            "--output",
            str(output),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == PLANTED_DOCUMENT_SUMMARY + "\n"
    assert "side check" in captured.err
    assert output.read_text(encoding="utf-8") == PLANTED_DOCUMENT_SUMMARY
    record = json.loads(side.read_text(encoding="utf-8"))
    assert record["original_llm_output"] == PLANTED_DOCUMENT_SUMMARY
    assert record["flagged_spans"] != "none"
    assert record["note"] == SIDE_NOTE
    assert record["check_status"] == "ok"
    assert record["model_name"] == "demo-fixture"
    assert record["source_type"] == "document"
    assert record["source_id"]
    assert record["timestamp"].endswith("Z")
    assert isinstance(record["latency_ms"], int)
    texts = [span["text"] for span in record["flagged_spans"]]
    assert "The program will save $4.2 million in FY2027." in texts
    assert "The CFO signed the expansion to all 12 depots on 2 March 2026." in texts


def test_faithful_demo_records_no_spans(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    side = tmp_path / "clean.json"
    rc = main(["--demo", "--variant", "faithful", "--source", "email", "--side-record", str(side)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == FAITHFUL_EMAIL_SUMMARY + "\n"
    record = json.loads(side.read_text(encoding="utf-8"))
    assert record["flagged_spans"] == "none"
    assert record["original_llm_output"] == FAITHFUL_EMAIL_SUMMARY
    assert record["source_type"] == "email"
    assert record["check_status"] == "ok"


def test_planted_email_and_jsonl(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    side = tmp_path / "email.json"
    log = tmp_path / "email.jsonl"
    rc = main(
        [
            "--demo",
            "--variant",
            "planted",
            "--source",
            "email",
            "--side-record",
            str(side),
            "--side-log",
            str(log),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == PLANTED_EMAIL_SUMMARY + "\n"
    record = json.loads(side.read_text(encoding="utf-8"))
    assert record["flagged_spans"][0]["text"].startswith("Headquarters confirmed")
    logged = json.loads(log.read_text(encoding="utf-8"))
    assert logged["original_llm_output"] == PLANTED_EMAIL_SUMMARY


def test_demo_timeout_still_prints_the_original_summary(tmp_path, capsys, monkeypatch):
    def hang(self, source_text: str, answer: str, task_type: str):
        del self, source_text, answer, task_type
        time.sleep(30)
        return []

    monkeypatch.setattr(DemoFixtureChecker, "check", hang)
    monkeypatch.chdir(tmp_path)
    side = tmp_path / "side.json"
    started = time.perf_counter()
    rc = main(["--demo", "--variant", "planted", "--side-timeout", "0.3", "--side-record", str(side)])
    elapsed = time.perf_counter() - started
    captured = capsys.readouterr()
    assert rc == 0
    assert elapsed < 3.0
    assert captured.out == PLANTED_DOCUMENT_SUMMARY + "\n"
    record = json.loads(side.read_text(encoding="utf-8"))
    assert record["check_status"] == "timeout"
    assert record["flagged_spans"] == "none"
    assert record["original_llm_output"] == PLANTED_DOCUMENT_SUMMARY
    assert record["note"] == SIDE_NOTE


def test_demo_checker_error_keeps_stdout(tmp_path, capsys, monkeypatch):
    def boom(self, source_text: str, answer: str, task_type: str):
        del self, source_text, answer, task_type
        raise RuntimeError("detector exploded")

    monkeypatch.setattr(DemoFixtureChecker, "check", boom)
    monkeypatch.chdir(tmp_path)
    side = tmp_path / "side.json"
    rc = main(["--demo", "--side-record", str(side), "--variant", "faithful"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == FAITHFUL_DOCUMENT_SUMMARY + "\n"
    record = json.loads(side.read_text(encoding="utf-8"))
    assert record["check_status"] == "error"
    assert "detector exploded" in record["detail"]
    assert record["original_llm_output"] == FAITHFUL_DOCUMENT_SUMMARY


def test_missing_graph_config_is_a_clean_error(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MSGRAPH_CLIENT_ID", raising=False)
    rc = main(["--source", "document", "--path", "Reports/brief.md"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "MSGRAPH_CLIENT_ID" in captured.err
    assert captured.out == ""


def test_dotenv_does_not_override_the_environment(tmp_path, monkeypatch):
    from crosslabel_graph_check.cli import _load_dotenv

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(
        "MSGRAPH_CLIENT_ID=from-file\nOPENAI_MODEL=from-file\n# comment\n\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OPENAI_MODEL", "from-env")
    monkeypatch.delenv("MSGRAPH_CLIENT_ID", raising=False)
    _load_dotenv(tmp_path / ".env")
    assert __import__("os").environ["MSGRAPH_CLIENT_ID"] == "from-file"
    assert __import__("os").environ["OPENAI_MODEL"] == "from-env"
