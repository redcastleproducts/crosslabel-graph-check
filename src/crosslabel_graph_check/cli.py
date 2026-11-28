"""Command line. Stdout is only the primary LLM text.

The side-check status goes to stderr. ``--demo`` waits for the side record
after stdout is already written, so a clone-and-run still leaves a file
behind. That wait is capped by the side-check timeout and does not edit the
summary.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .errors import ConfigError, CrosslabelGraphCheckError
from .graph import GraphClient, GraphSettings, acquire_token
from .llm import llm_from_env
from .records import JsonFileWriter, JsonlWriter, MultiWriter, SharePointListWriter, SideRecordWriter, Source
from .samples import demo_case
from .security.holds import discard_hold, list_holds, release_hold
from .sidecheck import build_checker
from .workflow import WorkflowResult, run_workflow

NOTICE_ON = (
    "Secure Mode is on by default. This run inspects content, saves any flagged threats "
    "to quarantine, and holds next steps for review. Pass --no-secure for fast mode."
)
NOTICE_OFF = (
    "Secure Mode is off (fast mode). Untrusted links and remote images are still never "
    "followed automatically."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crosslabel-graph-check",
        description=(
            "Microsoft Graph + LLM workflow with a non-blocking Crosslabel side check. "
            "The side check never changes the primary output."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--demo", action="store_true", help="run the built-in fixtures with no keys")
    parser.add_argument(
        "--variant",
        choices=("phishing", "planted", "faithful"),
        default=None,
        help="demo fixture (default phishing when --demo is used alone)",
    )
    parser.add_argument(
        "--secure",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="inspect, quarantine, and hold next steps (default on; --no-secure is fast mode)",
    )
    parser.add_argument("--quarantine-dir", type=Path, help="where suspicious artifacts are stored")
    parser.add_argument("--holds-dir", type=Path, help="where held actions are stored")
    parser.add_argument("--release", metavar="HOLD_ID", help="release one hold after --confirm")
    parser.add_argument("--confirm", metavar="PAYLOAD_SHA256", help="payload hash required by --release")
    parser.add_argument("--discard", metavar="HOLD_ID", help="discard one pending hold")
    parser.add_argument("--list-holds", action="store_true", help="list local holds")
    parser.add_argument("--source", choices=("document", "email"), default="document")
    parser.add_argument("--path", help="drive item path, for example Reports/q3-brief.md")
    parser.add_argument("--item-id", help="drive item id")
    parser.add_argument("--drive-id", help="drive id when the item is not in the signed-in user's drive")
    parser.add_argument("--site-id", help="SharePoint site id for a site drive item")
    parser.add_argument("--message-id", default="latest", help="mailbox message id, or 'latest'")
    parser.add_argument("--task", choices=("summarize", "answer"), default="summarize")
    parser.add_argument("--question", help="question to answer from the source when --task answer")
    parser.add_argument("--instruction", help="override the default summarize/answer instruction")
    parser.add_argument("--llm", choices=("demo", "openai", "anthropic", "gemini"), default=None)
    parser.add_argument("--write-back", choices=("local", "onedrive", "teams"), default="local")
    parser.add_argument("--output", type=Path, help="also save the primary output to this file")
    parser.add_argument("--onedrive-path", help="destination path for --write-back onedrive")
    parser.add_argument("--team-id", help="team id for --write-back teams")
    parser.add_argument("--channel-id", help="channel id for --write-back teams")
    parser.add_argument("--side-record", type=Path, help="write the side record JSON here")
    parser.add_argument("--side-log", type=Path, help="append the side record to this JSONL file")
    parser.add_argument("--side-list-site", help="SharePoint site id for the side-record list")
    parser.add_argument("--side-list-id", help="SharePoint list id for the side-record list")
    parser.add_argument("--side-timeout", type=float, default=None, help="seconds before the side check is abandoned")
    parser.add_argument(
        "--wait-side-check",
        action="store_true",
        help="after the primary output, wait up to the timeout so the side-record file finishes",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        _load_dotenv(Path(".env"))
        secure = _secure_enabled(args)
        _startup_notice(secure)
        if args.list_holds or args.release or args.discard:
            return _review(args)
        if args.demo:
            return _run_demo(args, secure)
        return _run_live(args, secure)
    except CrosslabelGraphCheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _run_demo(args: argparse.Namespace, secure: bool) -> int:
    variant = args.variant or "phishing"
    kind = "email" if variant == "phishing" else args.source
    case = demo_case(kind, variant)
    instruction, task_type = _instruction(args)
    timeout_s = args.side_timeout if args.side_timeout is not None else 5.0
    side_path = args.side_record or Path("side_record.json")
    writer = _writer(args, graph=None, default_json=side_path)
    if args.write_back != "local":
        raise ConfigError("--demo writes the primary output locally; it does not call Graph")
    action, destination = _planned_action(args, case.source)
    result = run_workflow(
        case.source,
        llm_from_env("demo", output=case.primary_output),
        checker=build_checker(demo_claims=case.planted_claims),
        writer=writer,
        instruction=instruction,
        task_type=task_type,
        timeout_s=timeout_s,
        wait=False,
        write_back=_local_write_back(args.output),
        secure=secure,
        quarantine_dir=_dir_arg(args.quarantine_dir, "QUARANTINE_DIR", "quarantine"),
        holds_dir=_dir_arg(args.holds_dir, "HOLDS_DIR", "holds"),
        action=action,
        destination=destination,
        hmac_key=os.environ.get("HOLD_HMAC_KEY") or None,
    )
    # Primary text is already fixed. Printing it before the wait keeps a slow
    # Crosslabel run off the path the operator is looking at.
    _emit(result.primary_output)
    result.side_job.wait()
    _report_security(result)
    _report_side(result.side_record, side_path)
    return 0


def _run_live(args: argparse.Namespace, secure: bool) -> int:
    settings = GraphSettings.from_env()
    if settings.flow == "client_credentials" and not settings.user_id:
        raise ConfigError("client_credentials needs MSGRAPH_USER_ID (app-only Graph has no /me)")
    token = acquire_token(settings, printer=lambda message: print(message, file=sys.stderr))
    graph = GraphClient(
        token,
        base_url=settings.base_url,
        timeout=settings.timeout_s,
        max_retries=settings.max_retries,
    )
    if args.source == "document":
        source = graph.fetch_document(
            user_id=settings.user_id,
            drive_id=args.drive_id,
            site_id=args.site_id,
            item_id=args.item_id,
            path=args.path,
        )
    else:
        source = graph.fetch_email(message_id=args.message_id, user_id=settings.user_id)
    provider = args.llm or os.environ.get("LLM_PROVIDER", "").strip() or "openai"
    if provider == "demo":
        raise ConfigError("--llm demo needs --demo, or pass a real provider")
    llm = llm_from_env(provider)
    instruction, task_type = _instruction(args)
    timeout_s = args.side_timeout
    if timeout_s is None:
        raw = os.environ.get("SIDE_CHECK_TIMEOUT_SECONDS", "30")
        try:
            timeout_s = float(raw or "30")
        except ValueError as exc:
            raise ConfigError("SIDE_CHECK_TIMEOUT_SECONDS must be a number") from exc
    writer = _writer(args, graph=graph.spawn(), default_json=args.side_record)
    action, destination = _planned_action(args, source)
    result = run_workflow(
        source,
        llm,
        checker=build_checker(
            general_path=os.environ.get("CROSSLABEL_GENERAL") or None,
            summary_path=os.environ.get("CROSSLABEL_SUMMARY") or None,
        ),
        writer=writer,
        instruction=instruction,
        task_type=task_type,
        timeout_s=timeout_s,
        wait=False,
        write_back=_write_back(args, graph, settings.user_id),
        secure=secure,
        quarantine_dir=_dir_arg(args.quarantine_dir, "QUARANTINE_DIR", "quarantine"),
        holds_dir=_dir_arg(args.holds_dir, "HOLDS_DIR", "holds"),
        action=action,
        destination=destination,
        hmac_key=os.environ.get("HOLD_HMAC_KEY") or None,
    )
    _emit(result.primary_output)
    _report_security(result)
    if args.wait_side_check:
        result.side_job.wait()
        _report_side(result.side_record, args.side_record)
    else:
        print(
            "side check started in the background. The primary output above was not delayed. "
            "Re-run with --wait-side-check to finish the side-record file before exit.",
            file=sys.stderr,
        )
    return 0


def _instruction(args: argparse.Namespace) -> tuple[str, str]:
    if args.instruction:
        task_type = "QA" if args.task == "answer" else "Summary"
        return args.instruction, task_type
    if args.task == "answer":
        if not args.question:
            raise ConfigError("--question is required when --task answer")
        return args.question, "QA"
    return (
        "Summarize the source for a busy operator. Use only facts stated in the source.",
        "Summary",
    )


def _writer(args: argparse.Namespace, *, graph: GraphClient | None, default_json: Path | None) -> SideRecordWriter:
    writers: list[SideRecordWriter] = []
    if default_json is not None:
        writers.append(JsonFileWriter(default_json))
    if args.side_log is not None:
        writers.append(JsonlWriter(args.side_log))
    if args.side_list_site or args.side_list_id:
        if not (args.side_list_site and args.side_list_id):
            raise ConfigError("--side-list-site and --side-list-id are both required")
        if graph is None:
            raise ConfigError("a SharePoint list side record needs a Graph sign-in (omit it during --demo)")
        writers.append(SharePointListWriter(graph, args.side_list_site, args.side_list_id))
    if not writers:
        from .records import MemoryWriter

        return MemoryWriter()
    if len(writers) == 1:
        return writers[0]
    return MultiWriter(writers)


def _local_write_back(output: Path | None):
    def write(text: str) -> str:
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            return f"local:{output}"
        return "stdout"

    return write


def _write_back(args: argparse.Namespace, graph: GraphClient, user_id: str | None):
    local = _local_write_back(args.output)

    def write(text: str) -> str:
        if args.write_back == "onedrive":
            if not args.onedrive_path:
                raise ConfigError("--onedrive-path is required for --write-back onedrive")
            return graph.write_text_file(args.onedrive_path, text, user_id=user_id)
        if args.write_back == "teams":
            if not args.team_id or not args.channel_id:
                raise ConfigError("--team-id and --channel-id are required for --write-back teams")
            return graph.post_channel_message(args.team_id, args.channel_id, text)
        return local(text)

    return write


def _secure_enabled(args: argparse.Namespace) -> bool:
    if args.secure is not None:
        return bool(args.secure)
    raw = os.environ.get("SECURE_MODE", "on").strip().lower()
    return raw not in {"0", "false", "off", "no"}


def _startup_notice(secure: bool) -> None:
    print(NOTICE_ON if secure else NOTICE_OFF, file=sys.stderr)


def _dir_arg(value: Path | None, env_name: str, default: str) -> Path:
    if value is not None:
        return value
    raw = os.environ.get(env_name, "").strip()
    return Path(raw) if raw else Path(default)


def _planned_action(args: argparse.Namespace, source: Source) -> tuple[str, str]:
    if args.write_back == "teams":
        return "teams_post", f"{args.team_id}/{args.channel_id}"
    if args.write_back == "onedrive":
        return "sharepoint_write", args.onedrive_path or ""
    if args.output is not None:
        return "local_write", str(args.output)
    if source.source_type == "email":
        return "draft_reply", "unsent-draft"
    return "local_write", "stdout"


def _report_security(result: WorkflowResult) -> None:
    if not result.hold_id:
        return
    report = result.security_report
    if report is not None and report.suspicious:
        counted = sum(1 for item in report.findings if item.get("severity") != "info")
        print(
            f"security: {report.severity}, {counted} finding(s). Quarantine: {result.quarantine_path}",
            file=sys.stderr,
        )
        print("reviewer options: " + ", ".join(report.reviewer_options), file=sys.stderr)
    digest = ""
    if result.hold_path:
        digest = json.loads(Path(result.hold_path).read_text(encoding="utf-8"))["payload_sha256"]
    print(
        f"held {result.write_back}. Release with --release {result.hold_id} --confirm {digest}",
        file=sys.stderr,
    )


def _review(args: argparse.Namespace) -> int:
    directory = _dir_arg(args.holds_dir, "HOLDS_DIR", "holds")
    if args.list_holds:
        rows = list_holds(directory)
        if not rows:
            print("no holds", file=sys.stderr)
            return 0
        for row in rows:
            print(
                f"{row['hold_id']} {row['status']} {row['action']} {row['destination']}",
                file=sys.stderr,
            )
        return 0
    if args.discard:
        discard_hold(directory, args.discard)
        print(f"discarded {args.discard}", file=sys.stderr)
        return 0
    if not args.confirm:
        raise ConfigError("--release requires --confirm <payload_sha256>")

    def perform(action: str, destination: str, payload: str) -> None:
        if action in {"teams_post", "sharepoint_write"}:
            print(
                "released for a manual Graph write. This command did not call Microsoft Graph.",
                file=sys.stderr,
            )
            return
        if destination in {"", "stdout", "unsent-draft"}:
            return
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(payload, encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    release_hold(
        directory,
        args.release,
        args.confirm,
        hmac_key=os.environ.get("HOLD_HMAC_KEY") or None,
        perform=perform,
    )
    print(f"released {args.release}", file=sys.stderr)
    return 0


def _emit(primary: str) -> None:
    sys.stdout.write(primary)
    if not primary.endswith("\n"):
        sys.stdout.write("\n")


def _report_side(record, path: Path | None) -> None:
    if record is None:
        print("side check did not finish before the wait elapsed", file=sys.stderr)
        return
    spans = record.flagged_spans
    count = 0 if spans == "none" else len(spans)
    where = f" -> {path}" if path is not None else ""
    print(
        f"side check {record.check_status} in {record.latency_ms} ms, "
        f"{count} span(s), model {record.model_name}{where}",
        file=sys.stderr,
    )
    if isinstance(spans, list):
        for span in spans:
            print(f"  [{span['start']}:{span['end']}] {span['text']}", file=sys.stderr)


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        if key:
            os.environ.setdefault(key, value)
