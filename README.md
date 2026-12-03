# crosslabel-graph-check

**Red Castle Products & Solutions**

A small Python companion to [RedCastle Crosslabel](https://github.com/redcastleproducts/crosslabel). It runs a Microsoft Graph read, an LLM summary or answer grounded on that text, and an optional write-back. Crosslabel runs beside that work and writes a side record a reviewer can open later. It does not edit the summary, and it does not decide whether the summary is sent.

Model weights: [huggingface.co/redcastleproducts/crosslabel](https://huggingface.co/redcastleproducts/crosslabel).

Crosslabel compares an answer to the source you give it and marks spans that look unsupported. It is not a fact-checker. This repository does not reimplement it. When the `crosslabel` package and its checkpoints are installed, the side check calls `HallucinationDetector.detect(prompt, answer, task_type)`.

## Crosslabel is auxiliary

The primary workflow always finishes on its own. The summary you print, save, or post is the string the LLM returned. Crosslabel slowness, a timeout, a missing install, or an exception stays in a daemon thread and becomes a side record. The record's note is fixed:

> Check these spans if the output looks wrong.

Reviewers use it after the fact. They do not sit on the critical path of the Graph write. If the output later looks wrong, open the side record, read `flagged_spans`, and compare those slices of `original_llm_output` to the source. `flagged_spans` is `"none"` when the check finished clean. `check_status` is `ok`, `timeout`, `error`, or `skipped`.

`--demo` waits for that file only after the summary is already on stdout, and the wait is capped by `--side-timeout`. A normal run does not wait unless you pass `--wait-side-check`. Waiting still does not change the summary.

## One-minute demo

No Microsoft tenant, no API key, no model download.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
crosslabel-graph-check --demo
```

Stdout is the drafted reply and nothing else. Stderr says Secure Mode is on, names the quarantine file, and prints the hold id. The default demo is a payroll-change email with hidden HTML, a Unicode Tags smuggle, and a Defender Safe Links wrapper around a punycode host. The drafted reply is held. It is not sent.

```bash
crosslabel-graph-check --demo --no-secure
crosslabel-graph-check --demo --variant planted --side-record planted.json
crosslabel-graph-check --demo --variant faithful --source email --side-record clean.json
```

`--no-secure` is fast mode. `--variant planted` is the Northwind brief whose summary adds two claims the brief does not make. `--variant faithful` writes `"flagged_spans": "none"`.

`--variant planted` is the interesting file. `--variant faithful` writes `"flagged_spans": "none"`. The demo checker is not Crosslabel. It only flags claims that were planted in these fixtures, so the quickstart does not download the checkpoints (about 3 GB) or load a model. `model_name` is `demo-fixture` for that reason. A real run sets `model_name` to `crosslabel:summary` or `crosslabel:general`.

## Secure Mode

Secure Mode is on unless you pass `--no-secure` or set `SECURE_MODE=off`. Every run prints one line so the choice is visible. On, the line says content is inspected, flagged threats are saved to quarantine, and next steps are held. Off, the line says fast mode is on and that untrusted links and remote images are still never followed.

Fast mode still defangs markdown images (`![alt](url)`), HTML images, and reference-style links in the model output (the EchoLeak / CVE-2025-32711 case, where a client would otherwise fetch a remote image). Nothing in this package follows a URL or downloads an image on its own.

What the local inspector covers, with no extra API key:

- HTML/CSS concealment: `display:none`, `visibility:hidden`, `opacity:0`, a tiny font size, matching foreground and background (including white on white), off-screen offsets, HTML comments, and long or instruction-like `alt` / `aria-label` text.
- Unicode Tags (`U+E0000–U+E007F`), decoded back to the smuggled ASCII and stored on the hidden channel. Zero-width characters, bidi overrides, and mixed-script tokens are removed from the text the model sees.
- DOCX, via `zipfile` and `xml.etree`: `w:vanish`, white-on-white runs, comments, tracked changes, headers and footers, custom XML, and `docProps`. Metadata is recorded as info. It does not by itself quarantine the file. Hidden runs do.
- Prompt-injection phrases. The same phrase is high severity when it was concealed and medium when it was in the open.
- Links from HTML `href`, visible text, and markdown. Defender Safe Links are unwrapped before scoring. Display form is `hxxps://` and `[.]`. Static checks: punycode, mixed-script hosts, IP literals, anchor text that names a different host, known shorteners, open-redirect parameters, OAuth consent paths, and credential-harvest paths.
- Graph mail metadata: `from`, `sender`, `replyTo`, `importance`, `internetMessageHeaders`, and attachment `name` / `contentType`. `Authentication-Results` is parsed for `spf`, `dkim`, `dmarc`, `compauth`, `header.from`, and `smtp.mailfrom`. Domain mismatches, urgency and payment lures, and risky attachment names (`.html`, `.svg`, `.iso`, `.lnk`, `.xlsm`, `.docm`, `.js`, and double extensions) are scored.

The model receives only the visible text, inside `<untrusted_source id="...">`, with an instruction that the block is data. Hidden channels stay in the report.

PDF, image, and QR inspection is not enabled. Those attachments are flagged with the sentence "optional PDF/OCR/QR inspection is not enabled; this file was not scanned." The tool does not claim they were read. `urlscan.io`, VirusTotal, and an isolated metadata checker are optional hooks. They run only when a reviewer asks. The metadata checker refuses loopback, RFC1918, link-local, and metadata addresses, and it never returns a page body. The urlscan and VirusTotal adapters in this package are offline stubs.

### Quarantine

A suspicious or malicious finding writes `./quarantine/<incident_id>.json` (or `--quarantine-dir` / `QUARANTINE_DIR`). The file mode is `0600` on POSIX. The artifact holds `incident_id`, `timestamp`, `source_id`, `severity`, `findings`, `visible_text`, `hidden_channels` (including decoded tag text), `defanged_links`, `auth_headers`, `attachment_flags`, and `artifact_sha256` over the other fields. A clean scan does not write one.

### Secure hold

While Secure Mode is on, the run does not send mail and does not write to live SharePoint, OneDrive, or Teams. The proposed action (`draft_reply`, `sharepoint_write`, `teams_post`, or `local_write`) is stored at `./holds/<hold_id>.json` (`--holds-dir` / `HOLDS_DIR`, mode `0600`). The envelope has `hold_id`, `created_at`, `status` (`pending`, `released`, or `discarded`), `action`, `destination`, `payload`, `payload_sha256`, an optional HMAC when `HOLD_HMAC_KEY` is set, `security_report`, `quarantine_path`, `reviewer_options`, and `crosslabel_side_record`.

The side record is attached when Crosslabel finishes. Hold creation does not wait for it. Stdout is already the primary text.

Reviewer options on a suspicious hold are `hold_quarantine`, `verify_out_of_band`, `inspect_link_sandbox`, `mark_safe_release`, `discard`, and `report_phishing`.

```bash
crosslabel-graph-check --list-holds
crosslabel-graph-check --release hold-abc --confirm <payload_sha256>
crosslabel-graph-check --discard hold-abc
```

Release checks the payload hash, and the HMAC when the hold was signed. A mismatch or a hold that is already released or discarded fails closed and leaves a pending hold pending. A local file or draft path is written on release. A Teams or SharePoint hold is marked released and is not posted by this command.

## Example side record

This is `examples/sample_side_record.json`, from `crosslabel-graph-check --demo --variant planted --source document`:

```json
{
  "original_llm_output": "Priya Raman, VP of Operations, approved a Q3 pilot on 12 September 2026. Forty technicians at the Columbus depot will use the new parts-lookup page during October 2026. The pilot is limited to the parts catalog; scheduling and invoicing stay on the current system. Success means cutting average lookup time from 6 minutes to under 2 minutes. Luis Ortega is the depot lead, with two 45-minute training sessions on 6 October and 8 October. The only authorized spend is $18,000 for training backfill. The program will save $4.2 million in FY2027. The CFO signed the expansion to all 12 depots on 2 March 2026.",
  "flagged_spans": [
    {
      "start": 498,
      "end": 543,
      "probability": 0.93,
      "text": "The program will save $4.2 million in FY2027."
    },
    {
      "start": 544,
      "end": 606,
      "probability": 0.93,
      "text": "The CFO signed the expansion to all 12 depots on 2 March 2026."
    }
  ],
  "offset_unit": "codepoint",
  "timestamp": "2026-11-27T02:38:37Z",
  "model_name": "demo-fixture",
  "source_id": "demo-document:northwind-q3-pilot",
  "source_type": "document",
  "check_status": "ok",
  "latency_ms": 0,
  "note": "Check these spans if the output looks wrong"
}
```

Offsets are half-open, so `original_llm_output[start:end]` is the flagged text. The `0.93` probability in this file is a fixed demo label, not a Crosslabel score. On a timeout or error the same fields are present, `flagged_spans` is `"none"`, and `detail` says why. `detail` is omitted when it is empty. `offset_unit` is always `codepoint`.

## Span offsets

`start` and `end` are Unicode code points, the same indexes as Python `original_llm_output[start:end]`. Crosslabel 0.1.1 also sends `start_utf16` / `end_utf16` (JavaScript `String.prototype.slice` indexes) and `start_utf8` / `end_utf8` (UTF-8 byte indexes) on every span. This package copies those four fields when the detector provides them. If an older Crosslabel omits them, they are computed from the answer, so a Crosslabel side record always has the same shape. A character above U+FFFF, such as an emoji, is one code point and two UTF-16 code units. The demo fixture's planted claims are ASCII, so its spans leave the extra keys off; the three units would match.

```javascript
const answer = record.original_llm_output;
for (const span of record.flagged_spans) {
  const flagged = answer.slice(span.start_utf16, span.end_utf16);
  // flagged === span.text
}
// "😀 Berlim".slice(2, 8) === " Berli"  // code points are not UTF-16 units
// "😀 Berlim".slice(3, 9) === "Berlim"
```

UTF-8 bytes are `Buffer.from(answer, "utf8").subarray(span.start_utf8, span.end_utf8)`.

The SharePoint column for the span JSON is multiple lines of text (63,999 characters). `OffsetUnit` is a single line of text (255 characters); the value is `codepoint`. The four extra integers fit in that span column. The side record is not written to a Graph open extension or extended property. A directory open extension is capped at 2 KiB, and the record includes the full model output. Nothing is posted to Graph unless you pass `--side-list-site` and `--side-list-id`. The default `--write-back` is `local`. The read-only registration scopes (`User.Read`, `Mail.Read`, `Files.Read`, `Sites.Read.All`) stay enough until you opt into a write.

A SharePoint list gets the same facts as column values. Create columns with these internal names: `Title`, `OriginalLlmOutput`, `FlaggedSpans`, `OffsetUnit`, `CheckedAt`, `ModelName`, `SourceId`, `SourceType`, `CheckStatus`, `LatencyMs`, `Note`, `Detail`. Pass `--side-list-site` and `--side-list-id`. `--side-log path.jsonl` appends one JSON object per line.

## Install

Python 3.9 or newer.

```bash
pip install -e ".[dev]"
pytest
```

Copy `.env.example` to `.env`. The CLI loads `.env` without overriding variables that are already set. Real Graph and LLM calls read those variables. Nothing in the package is a secret.

Optional, for a real side check rather than the demo fixture:

```bash
pip install -e ".[crosslabel]"
```

That installs Crosslabel 0.1.1 from GitHub (commit `5f926442`). It does not download weights. See [Crosslabel checkpoints](#crosslabel-checkpoints).

## Microsoft Graph

Two auth flows, both through MSAL, both configured only by environment variables.

| | Delegated device code | App-only client credentials |
|---|---|---|
| `MSGRAPH_AUTH_FLOW` | `device_code` | `client_credentials` |
| Accounts | Personal Microsoft account (Outlook.com, OneDrive personal) or work/school | Work/school tenant only |
| Secret | None. Enable public client flows on the app registration. | `MSGRAPH_CLIENT_SECRET` |
| Tenant | `common`, `consumers`, or the tenant id | The tenant id. `common` is rejected. |
| Mail and files | `/me/...` | `/users/{MSGRAPH_USER_ID}/...`. There is no `/me`. |

### Register your own Entra app (read-only, no secret)

This is the setup that was verified live (see [Verification status](#verification-status)). You register the app in your own Microsoft 365 tenant. Nothing here uses anyone else's tenant or client id, and none are published in this repository.

1. In the [Entra admin center](https://entra.microsoft.com), go to **App registrations**, then **New registration**. Name it `crosslabel-graph-check`.
2. Under supported account types, choose **Single tenant only** (accounts in this organizational directory only). No redirect URI is needed.
3. Open **Authentication**, then **Settings**, and set **Allow public client flows** to **Yes**. Save. This is what lets the device-code flow run with no client secret.
4. Open **API permissions**, then **Add a permission**, then **Microsoft Graph**, then **Delegated permissions**. Add `User.Read`, `Mail.Read`, `Files.Read` and `Sites.Read.All`. Select **Grant admin consent** (`Sites.Read.All` needs an admin).
5. Do **not** create a client secret.
6. From the app's **Overview** page, copy the **Application (client) ID** and the **Directory (tenant) ID**. Neither is a secret, but keep yours out of commits anyway.
7. Give them to the tool through the environment (or a `.env` file, which is git-ignored):

```bash
export MSGRAPH_AUTH_FLOW=device_code
export MSGRAPH_CLIENT_ID=<your application (client) id>
export MSGRAPH_TENANT_ID=<your directory (tenant) id>
export MSGRAPH_SCOPES="User.Read Mail.Read Files.Read Sites.Read.All"
crosslabel-graph-check --source email --message-id latest --llm demo --write-back local
```

The first run prints a device code and a Microsoft sign-in URL. Open it, enter the code, and sign in as a user in your tenant. Configuration comes only from the `MSGRAPH_*` variables; there are no client-id or tenant-id command-line flags.

With those read-only scopes, `--write-back onedrive` and `--write-back teams` will be refused by Graph, so use `--write-back local`.

#### Optional: write-back scopes

To use OneDrive or Teams write-back, also add the delegated permissions `Files.ReadWrite` and `ChannelMessage.Send`, and set `MSGRAPH_SCOPES` to match. The SharePoint side-record list needs `Sites.ReadWrite.All`.

#### Optional: personal accounts, or app-only

- Personal Microsoft accounts (Outlook.com, OneDrive personal) work with device code if the app supports personal accounts and you set `MSGRAPH_TENANT_ID=consumers` (or `common`). Drop the SharePoint scope.
- App-only (`MSGRAPH_AUTH_FLOW=client_credentials`) needs a single work or school tenant, a client secret kept in the environment, `MSGRAPH_USER_ID`, and application permissions with admin consent: `Mail.Read`, `Files.ReadWrite.All` and `Sites.ReadWrite.All`. It is the only mode in this package that uses a secret. Teams posts use delegated `ChannelMessage.Send`; app-only channel posts are not implemented.

Graph retries HTTP 429 and 5xx. A numeric `Retry-After` sets the wait; otherwise the wait doubles from half a second. `MSGRAPH_TIMEOUT_SECONDS` (default 30) and `MSGRAPH_MAX_RETRIES` (default 4) bound that.

### What the client reads and writes

- A drive item by `--item-id` or `--path` (plain text, Markdown, or DOCX). `--site-id` or `--drive-id` selects a SharePoint or shared drive. DOCX text is read from `word/document.xml`. Simple upload of the summary is for a small file, well under the 4 MB Graph simple-upload limit.
- A mailbox message by `--message-id`, or the most recent message when the id is `latest`. HTML bodies are reduced to text.
- `--write-back local` prints the summary. `--output` also saves that exact string.
- `--write-back onedrive --onedrive-path Reports/summary.txt` uploads it.
- `--write-back teams --team-id ... --channel-id ...` posts it as a channel message.

```bash
crosslabel-graph-check \
  --source document --path Reports/q3-brief.md \
  --llm openai --write-back local --output summary.txt \
  --side-record side_record.json --wait-side-check
```

`--task answer --question "..."` asks a question instead of summarizing. The Crosslabel task type is `Summary` or `QA`, which is how Crosslabel chooses the summary or general checkpoint.

## LLM keys

Every remote adapter sends one grounding instruction: answer only from the retrieved source, and say so when the source does not support a claim. The source text is in the user message. Temperature is 0.

| `--llm` | Variables |
|---|---|
| `demo` | None. Only with `--demo`. Returns the fixture summary. |
| `openai` | `OPENAI_API_KEY`, `OPENAI_MODEL` (default `gpt-4o-mini`), `OPENAI_BASE_URL` |
| Azure OpenAI | Set `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_DEPLOYMENT`, `AZURE_OPENAI_API_KEY`. `AZURE_OPENAI_API_VERSION` defaults to `2024-10-21`. The public OpenAI URL is not called. |
| `anthropic` | `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL` (default `claude-sonnet-4-5`) |
| `gemini` | `GEMINI_API_KEY`, `GEMINI_MODEL` (default `gemini-3.5-flash-lite`). The key is sent as `x-goog-api-key`, not in the URL. |

Model names are defaults you can replace with a deployment your tenant has approved. This package does not pin a live catalog.

For a company tenant, point the OpenAI adapter at Azure OpenAI in an approved US region. The source document does leave the machine for whichever model endpoint you configure. Crosslabel is the part that does not.

## Crosslabel checkpoints

```bash
git clone https://github.com/redcastleproducts/crosslabel.git
# from that repo, with the detect extra (torch, transformers):
pip install -e ".[detect]"
hf download redcastleproducts/crosslabel --local-dir checkpoints
export CROSSLABEL_GENERAL=$PWD/checkpoints/general
export CROSSLABEL_SUMMARY=$PWD/checkpoints/summary
```

Crosslabel's README is the source for hardware: about 16 GB of RAM is comfortable, the two checkpoints are about 3 GB on disk, and a short answer on CPU is a fraction of a second after the checkpoint loads. The first load takes longer. `SIDE_CHECK_TIMEOUT_SECONDS` defaults to 30 for a live run so a cold load can finish when you pass `--wait-side-check`. If the weights are missing, the side record is `skipped` or `error` and the summary is unchanged.

The call this package makes is the public one:

```python
detector = HallucinationDetector(general_path=..., summary_path=...)
result = detector.detect(prompt, answer, task_type)  # "Summary" or "QA"
```

Each span has `start`, `end`, `probability`, and `text`. From Crosslabel 0.1.1 the detect result also carries `offset_unit` and, on each span, `start_utf16`, `end_utf16`, `start_utf8`, and `end_utf8`. See [Span offsets](#span-offsets).

## Embedding

`run_workflow` returns the LLM string immediately. `side_job.wait()` is optional and bounded.

```python
from crosslabel_graph_check.llm import DemoLlm
from crosslabel_graph_check.samples import demo_case
from crosslabel_graph_check.sidecheck import build_checker
from crosslabel_graph_check.records import JsonFileWriter
from crosslabel_graph_check.workflow import run_workflow

case = demo_case("document", "planted")
result = run_workflow(
    case.source,
    DemoLlm(case.primary_output),
    checker=build_checker(demo_claims=case.planted_claims),
    writer=JsonFileWriter("side_record.json"),
    instruction="Summarize the source for a busy operator.",
    task_type="Summary",
    timeout_s=5,
    wait=False,
)
print(result.primary_output)          # already final
result.side_job.wait()                # optional, capped
print(result.side_record.check_status)
```

## Power Automate

The same split is a parallel branch in a cloud flow. The main branch reads the file, calls an approved LLM over HTTP, and writes the summary. The auxiliary branch posts the source and the answer to a Crosslabel process on the network and creates the SharePoint list item. The main branch has no run-after dependency on the auxiliary branch. A timeout or an error on the auxiliary branch writes `check_status` and stops that branch. It does not fail the flow.

```mermaid
flowchart LR
  trigger["SharePoint: file created"] --> fork{Parallel}
  fork --> main["Main branch"]
  fork --> aux["Auxiliary branch"]
  main --> read["Get file content"]
  read --> llm["HTTP: approved LLM, grounded on the file"]
  llm --> save["Save the summary or post it to Teams"]
  save --> done["Main branch succeeds"]
  aux --> check["HTTP: local Crosslabel, 30s timeout"]
  check --> item["Create the side-record list item"]
  check -. "timeout or error" .-> item
```

`examples/power_automate_flow_sketch.json` is the same sketch in JSON. Both HTTP actions are Premium connectors. SharePoint, OneDrive, and Teams actions in the main branch are standard connectors.

## Reliability

- Graph and the LLM adapters retry HTTP 429 and 5xx, and they retry connection failures. A numeric `Retry-After` is the wait. Other 429 and 5xx responses use exponential backoff starting at 0.5 seconds. A 4xx other than 429 is not retried.
- Each Graph and LLM call has a timeout (`MSGRAPH_TIMEOUT_SECONDS`, 60 seconds for the LLM).
- The side-check thread is a daemon. `Thread.join(timeout)` is followed by `is_alive()`, because `join` returns `None` either way. When the worker is still alive, the record is `timeout` and the worker is abandoned. It is not cancelled in-process; the process can exit because the thread is a daemon.
- Exceptions inside the checker, including a missing `crosslabel` install, are caught in that thread. The summary is already fixed before the thread is started.
- A failure while writing the side record is stored on `detail`. It does not change `primary_output` and it does not change a successful `check_status`.
- The side-check SharePoint writer uses its own Graph client so it does not share a connection pool with the main write-back.

## Enterprise data boundaries

Crosslabel runs locally on CPU. The check does not send the document or the answer to a third-party checker. Install the checkpoints from the Hugging Face repo above and keep them on a machine you control.

The LLM call is different. The source is sent to the endpoint in your configuration. Pair an enterprise deployment with an approved US-region endpoint such as Azure OpenAI. The side record contains the model output, so treat `side_record.json` and the SharePoint list like the summary itself.

Do not use Crosslabel as the only check for medical, legal, financial, or other safety-critical work. That limit is Crosslabel's, and this wrapper does not remove it.

## Microsoft licensing, November 2026

Prices are US list prices and change. Confirm them at checkout. What follows is what public Microsoft pages said when this repository was checked on 27 November 2026, plus one monthly price that those pages did not display directly.

**Power Automate.** The [Power Automate pricing page](https://www.microsoft.com/en-us/power-platform/products/power-automate/pricing) listed Power Automate Premium at **$15 per user per month, paid yearly**. The comparison on that page limits the free trial to standard connectors and includes premium connectors on Premium. The HTTP connector is Premium (the premium catalog includes HTTP with Microsoft Entra ID). A flow that calls an LLM or a local Crosslabel endpoint over HTTP needs Premium, or a trial, for the user who runs it.

[Microsoft Learn](https://learn.microsoft.com/en-us/power-platform/admin/power-automate-licensing/types) documents a **90-day self-service Power Automate trial** with the same capabilities as Premium, except AI Builder credits and storage capacity. A person with a work or school account can start it from the Power Automate portal. It is for learning and testing. Admins can disable self-service trials.

**Microsoft 365 Business Basic.** The [Business Basic page](https://www.microsoft.com/en-us/microsoft-365/business/microsoft-365-business-basic) showed **$7.00 per user per month, paid yearly**, and a **one-month free trial** (the footnote says the subscription converts to paid when the month ends; a card is required). The page lists identity, Exchange email, Outlook, Teams, OneDrive, and SharePoint. That is a real Entra ID tenant plus the services this sample calls through Graph, and it includes standard Power Automate connectors. It does not include the HTTP connector.

The month-to-month list price is **$8.40 per user per month** (20% above the yearly price). The product page checked on 27 November 2026 displayed the yearly $7.00 figure, not $8.40. The $8.40 figure is the published monthly-commitment price in US licensing summaries dated November 2026, including a CSP price sheet dated 15 November 2026. Read the current monthly price before you buy.

**Developer environments.** [Microsoft Learn](https://learn.microsoft.com/en-us/power-platform/developer/plan) says unmanaged developer environments are deprecated, including the environment the Power Apps Developer Plan signup used to create. As of **15 November 2026**, signing up for that plan no longer creates a developer environment. Unmanaged developer environments are suspended starting 15 December 2026 and deleted starting 15 January 2027. A managed environment, or a trial inside a real Microsoft 365 tenant, is the path that still works for Premium connectors.

**Microsoft 365 Developer Program E5 sandbox.** [The sandbox setup page](https://learn.microsoft.com/en-us/office/developer-program/microsoft-365-developer-program-get-started) says a qualifying member joins the program directly or through Visual Studio Professional or Enterprise, then provisions an instant E5 sandbox (25 user licenses, up to 90 days). A billing account is required and is not charged for the sandbox itself. A Visual Studio Professional or Enterprise subscription is a documented way to qualify. It is not an unmanaged Power Apps Developer Plan environment, and it is not issued for an arbitrary personal Microsoft account.

## Verification status

### Live check against a real Microsoft 365 tenant, 27 November 2026

A secretless, single-tenant device-code public client was registered as described above, with delegated read-only scopes `User.Read`, `Mail.Read`, `Files.Read` and `Sites.Read.All`. After device-code sign-in, four Graph reads all returned success:

| Check | Call | Result |
|---|---|---|
| Profile | `GET /me` | passed |
| Mail | `GET /me/messages` | passed |
| OneDrive | `GET /me/drive` | passed |
| SharePoint | `GET /sites?search=*` | passed |

Scope of that check: a small MSAL device-code script made those four reads. It proved the app registration, the public-client flow and the read-only scopes. The full workflow in this package (summary, write-back, side record) was not run against that tenant. Those paths are covered by the mocked tests below. The tenant was temporary and has been retired, so you will register your own to reproduce this.

### Gemini to Crosslabel summary leg, 27 November 2026

Three saved test inputs (a short set of social posts, a news article, and a synthetic internal memo) were summarized live with a free-tier Gemini Flash model. Each summary was then scored by the offline CPU `crosslabel:summary` checkpoint at the 0.30 threshold, once as returned and once after one subtle mutation. Cost was $0.

- As returned: 2 of 3 summaries were clean. The memo summary was flagged at 56.9% on `11–14 December`, a date-range compression (both dates are in the source), not an invented date.
- After one mutation each: 2 of 3 were caught and localized. An invented add-on sentence scored 99.6%, and a `$142,500` to `$1,425,000` change scored 86.7%. A one-word `quarterly` to `weekly` swap in the news summary was missed.
- Median Crosslabel CPU time was about 0.87 s per example.

Three examples is a smoke test, not a benchmark. Crosslabel is not token-perfect, and subtle one-word edits are its weak spot.

### Ran in this package

- `pytest`: 83 tests, all passing with `pip install -e ".[dev,crosslabel]"`. They cover the non-blocking guarantee (a hanging checker and a raising checker leave the summary unchanged and the run finishes on the timeout, not on the hang, including when Secure Mode is holding the action), Graph auth for both flows, document and mail reads, OneDrive and Teams write-back, 429 `Retry-After` and 5xx backoff, LLM adapters for OpenAI, Azure OpenAI, Anthropic, Gemini, and demo, JSON / JSONL / SharePoint list payloads, a `--demo` CLI run, Secure Mode (hidden HTML, Unicode Tag decode, DOCX vanish, Safe Links, quarantine, and hash-bound release), and span offsets (emoji, astral characters, combining marks, and CJK, including the fallback when a detector omits the UTF indexes).
- `crosslabel` **0.1.1** installed from `https://github.com/redcastleproducts/crosslabel.git` at commit `5f926442`. `HallucinationDetector.detect(self, prompt, answer, task_type=None, *, threshold=None)` matches the adapter. A real `HallucinationSpan` / `HallucinationResult` was mapped into a side-record span, including `offset_unit` and the UTF-16 / UTF-8 indexes. Constructing `HallucinationDetector()` with no checkpoint path raises `ValueError`, and the workflow turns that into a skipped side check.
- `crosslabel-graph-check --demo` was run. Stdout was the planted summary. The side record is the file in `examples/`.

### Not run

- The package's own Graph client has not run against a live tenant. Its tests use `httpx.MockTransport`.
- No live call to OpenAI, Azure OpenAI, or Anthropic. Those tests mock HTTP and check the grounding prompt, the URL, and the credential header. Gemini was called live only in the summary leg above, by a separate runner.
- No write-back (OneDrive, Teams, SharePoint list) was run live.
- No Power Automate flow was imported or run. The diagram and `examples/power_automate_flow_sketch.json` are a sketch.
- Licensing pages were read. Nothing was purchased. The $8.40 month-to-month Business Basic price was not the figure on the product page at check time; see the licensing section.

A checkout that does not install the optional `crosslabel` extra still runs the suite. The test that needs the real package is skipped. `pip install -e ".[dev,crosslabel]"` runs it.

## Layout

| File | Role |
|---|---|
| `cli.py` | Arguments, `.env`, stdout = summary, stderr = side check |
| `workflow.py` | LLM, then hold or write-back; side check already in flight |
| `sidecheck.py` | Daemon thread, timeout, Crosslabel adapter, demo fixture checker |
| `offsets.py` | Code-point, UTF-16, and UTF-8 span indexes |
| `graph.py` | MSAL, reads, write-back, retries |
| `llm.py` | OpenAI, Anthropic, Gemini, demo, one grounding prompt |
| `records.py` | Side-record JSON, JSONL, SharePoint fields |
| `samples.py` | The zero-key document, email, and phishing fixtures |
| `security/` | Hidden text, links, phishing, quarantine, and holds |

## License

Apache License 2.0. Copyright 2026 Red Castle Products & Solutions. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
