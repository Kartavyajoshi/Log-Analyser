<p align="center">
  <img src="docs/assets/logo.svg" width="88" height="88" alt="Log Analyser Logo">
</p>

<h1 align="center">Log Analyser</h1>

<p align="center">
  <strong>Local-first security &amp; operational log analysis across a multi-page Flask workspace, streaming CLI, Tkinter desktop GUI, and static documentation portal.</strong>
</p>

---

Log Analyser ingests web, system, authentication, and distributed-system logs, normalizes every
record into a unified event model, and treats **every recognized field as a reportable dimension**.
This field model makes the engine format-agnostic: every supported log format receives per-field
statistics, two-field cross-reference matrices, time series, and record-level drill-down without
format-specific report code.

The reporting model is inspired by the paradigm popularized by Sawmill — per-field top-value
distributions, cross-reference tables, and click-to-filter pivoting — implemented independently as
a single-pass streaming engine that maintains strictly bounded aggregates.

## Contents

- [Web Dashboard & Routes](#web-dashboard) · [Multi-Page Static Website](#multi-page-static-website)
- [Screenshots](#screenshots)
- [Command-Line Interface & Python API](#command-line-interface) · [Desktop GUI](#desktop-gui)
- [Supported Formats](#supported-formats) · [Normalized Event Model](#the-normalized-event-model)
- [Field Statistics & Cross-Reference Reports](#field-statistics)
- [Security Findings & MITRE ATT&CK](#security-findings) · [Forensic Analysis](#forensic-analysis)
- [Exports](#exports) · [Limits, Privacy & Deployment](#limits-and-evidence-caps)
- [Development & Build](#development--build)

## Web Dashboard

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
log-analyser-web
```

Open <http://127.0.0.1:5000>. To launch directly without installing console entry points:

```powershell
python -m log_analyzer.web
```

If port 5000 is already occupied, override it via `LOG_ANALYSER_PORT`:

```powershell
$env:LOG_ANALYSER_PORT = "5050"; log-analyser-web
```

| Environment Variable | Default | Purpose |
| --- | --- | --- |
| `LOG_ANALYSER_PORT` | `5000` | Local TCP port for `log-analyser-web` (bound strictly to `127.0.0.1`). |
| `LOG_ANALYSER_MAX_UPLOAD_BYTES` | `1073741824` (1 GiB / 1,024 MiB) | Maximum HTTP request body size (`0` disables the web upload cap). |

The bind address is intentionally restricted to `127.0.0.1` so the workspace remains strictly local
to the host machine. Key capabilities include:

- **High-capacity streaming & `.gz` support**: Upload plain-text or gzip-compressed (`.log.gz`) files up to **1 GiB (`1,024 MiB`)** by default (or disable via `LOG_ANALYSER_MAX_UPLOAD_BYTES=0`).
- **Live parsing telemetry**: Browser submissions stream via `/api/analyze-async` with an animated multi-stage pipeline showing real-time lines scanned, throughput (`lines/sec`), and rule matches.
- **Drag and drop or select up to 20 files**: Analyzed together in a single pass with per-file line attribution.
- **Paste raw log snippets**: Analyze clipboard excerpts via the *Paste log snippet* tab with live format inference.
- **Cross-tab indicator pivoting**: Click any IP pill or extracted forensic indicator to pivot directly into Log Records Explorer pre-filtered to that indicator.
- **Light & Dark themes, Session History & Comparison**: Persisted theme toggle, up to 25 in-memory reports under `/history`, and side-by-side comparisons on `/compare`.

### Web routes

| Route | View / Purpose |
| --- | --- |
| `GET /`, `GET /upload` | Workspace upload page (Drag & Drop, Paste Snippet, Sample Datasets) |
| `POST /detect-format` | Samples up to 256 KiB locally to detect format or generate a custom regex |
| `POST /analyze` | Synchronous streaming upload analysis returning full report or redirect |
| `POST /api/analyze-async`, `GET /api/jobs/<id>` | Background streaming analysis & live line/throughput telemetry JSON |
| `GET /api/health`, `/api/reports`, `/api/report/<id>` | Programmatic JSON health, history listing, and full report endpoints |
| `GET /sample/<name>` | One-click analysis of bundled `web`, `ssh`, or `microservice` sample logs |
| `GET /report/<id>` | Overview: narrative, priority triage, ingestion quality, and exports |
| `GET /report/<id>/charts` | Analytics & Charts: distributions, entity rankings, timeline, severity swimlane |
| `GET /report/<id>/findings` | Threat Findings & Alerts with severity chips, MITRE ATT&CK, and copyable evidence |
| `GET /report/<id>/records` | Interactive Log Records Explorer with AND/OR/NOT filters and Row Inspector |
| `GET /report/<id>/forensics` | Indicators of interest, entity timelines, field stats, crosstabs, and IP activity |
| `GET /report/<id>/full` | Single-page combined dashboard view |
| `GET /report/<id>/export.md` | Download executive analysis brief as Markdown (`.md`) |
| `GET /history` | Session history of up to 25 recent in-memory analyses |
| `GET /compare` | Side-by-side comparison of any two in-memory reports |
| `GET /docs` | Built-in workspace documentation |

## Multi-page static website

A complete multi-page static documentation and showcase website is included in [`docs/`](docs/index.html) and configured with `.nojekyll` for direct hosting on **GitHub Pages** (`Settings → Pages → main / /docs`):

| Page | File | Contents |
| --- | --- | --- |
| **Overview** | [`docs/index.html`](docs/index.html) | Product overview, quick-start commands, architecture principles |
| **Features & Forensics** | [`docs/features.html`](docs/features.html) | Narrative triage, forensic artifacts, workspace enhancements, export matrix |
| **Formats & Rules** | [`docs/formats.html`](docs/formats.html) | Searchable log format catalog, detection categories, MITRE ATT&CK policy |
| **CLI & API** | [`docs/cli.html`](docs/cli.html) | CLI flags, environment variables, Python API, Desktop GUI, evidence caps |
| **Benchmarks** | [`docs/benchmarks.html`](docs/benchmarks.html) | Measured local throughput, memory scaling, and tool comparison matrix |
| **Screenshots** | [`docs/screenshots.html`](docs/screenshots.html) | Full interactive screenshot gallery with click-to-zoom lightbox |

## Screenshots

| Upload Workspace (Drag & Drop / Paste) | Report Overview & Prioritized Triage |
| :---: | :---: |
| ![Workspace Home](docs/screenshots/workspace-home.png) | ![Report Overview](docs/screenshots/report-overview.png) |

| Analytics & Charts (Dark Mode) | Threat Findings & MITRE ATT&CK |
| :---: | :---: |
| ![Analytics Charts Dark Mode](docs/screenshots/report-charts-dark.png) | ![Threat Findings](docs/screenshots/report-findings.png) |

| Log Records Explorer & Row Inspector | Forensics & Extracted Indicators |
| :---: | :---: |
| ![Records Explorer](docs/screenshots/report-records.png) | ![Forensics View](docs/screenshots/report-forensics.png) |

| Session History Workspace | Side-by-Side Report Comparison |
| :---: | :---: |
| ![Session History](docs/screenshots/report-history.png) | ![Side-by-Side Comparison](docs/screenshots/report-compare.png) |

| Multi-Page Documentation Website (`docs/index.html`) |
| :---: |
| ![Multi-Page Website Overview](docs/screenshots/site-home.png) |

## Command-Line Interface

```powershell
log-analyser .\server.log
log-analyser .\access.log .\access.log.1 .\error.log   # several files, one report
log-analyser .\server.log --json                       # full report to stdout
log-analyser .\server.log --markdown                   # executive Markdown brief to stdout
log-analyser .\server.log --markdown -o .\brief.md     # write Markdown brief to a file
log-analyser .\server.log --fields 5                   # top 5 values for every field
log-analyser .\server.log --limit 20                   # more findings in text output
python -m log_analyzer .\server.log
```

The CLI streams files from disk and has **no application-level size cap** (available memory,
disk, and runtime still apply). `--fields` prints the same field statistics the dashboard shows,
`--markdown` generates a shareable executive brief, `-o` / `--output` writes any output format
directly to a UTF-8 file, and the text report also lists cross-reference summaries.

### Python library API

```python
from pathlib import Path
from log_analyzer import analyze_log_file, render_markdown_report

report = analyze_log_file(Path("sample_logs/web_server_access.log"))
print(report.risk_level, len(report.findings))
brief = render_markdown_report(report, title="web_server_access.log")
```

## Desktop GUI

```powershell
log-analyser-gui
```

Opens a Tkinter desktop window with dark/light theme toggle, live chart rendering, and an alert
table. Open a log file or paste log content, then click **Analyze** to get a full report without
a web server.

## Supported formats

Recognized automatically from record shape: Apache/Nginx access logs, Apache error logs, Linux
syslog, OpenSSH authentication logs, macOS system logs, Windows CBS/event-style logs, Android
logcat, JSON lines, Hadoop, HDFS, Spark, ZooKeeper, OpenStack, BGL, HPC, HealthApp, Proxifier,
and Thunderbird.

When sampled records are not recognized, the dashboard offers a local format wizard: choose a
known parser, keep generic parsing, or review a generated named-field regex built from a
selected sample line. The generated pattern is validated against its own sample and then applied
only to lines no built-in parser recognizes.

Recognition is best-effort. Format recognition does not mean every vendor-specific field was
decoded: a field is only populated when its shape is unambiguous, and the parser coverage and
field statistics shown in the report tell you what was actually extracted. Unrecognized
non-empty lines are still retained as generic records and are still checked by the security
rules.

## The normalized event model

Each record is normalized to: line number, source file, timestamp, severity level, parser
source, message, host, process/service, username, source address, HTTP method, path and status,
plus format-specific extras (for example ZooKeeper thread, Hadoop thread, Android pid/tid, HDFS
block id, HPC event, HealthApp session, BGL subcomponent, Apache protocol/bytes/referrer/
user-agent).

Timestamps that omit a timezone are bucketed by their logged wall-clock value, not converted.
Values logged as epoch seconds (HPC) are interpreted as UTC, and that assumption is stated in
the report rather than hidden. Timestamps without a year (syslog, Android logcat) are preserved
as text but are deliberately **not** placed on the time axis.

## Field statistics

For every field that appears in the input, the report shows the most frequent values with counts
and shares, plus exact **present**, **missing**, and **distinct** counts over the whole input.
This is the universal part: adding a parser automatically adds its fields to these reports.

Bounded and honest about it:

- the top values listed per field are capped (10 by default, at most 100 via `--fields`);
- if a field has more distinct values than the 10,000-value tracking cap, its distinct count is
  flagged as a **minimum** rather than reported as exact;
- present and missing counts, and the "outside the shown top values" remainder, stay exact
  because they are counted, not sampled.

## Cross-reference reports

Two fields are tabulated against each other as a matrix (rows × columns with row, column, and
grand totals). Tracked pairs are address × severity, address × status, username × severity,
host × severity, parser × severity, HTTP method × status, and process × severity; pairs with no
usable data are omitted rather than rendered empty.

Totals are exact. To bound memory, each matrix keeps up to 40 row values and 20 column values,
and the remainder is grouped into `(other)` rather than dropped. Records missing either field
are excluded and counted explicitly, so a matrix never silently overstates coverage.

## Report Narrative & Priority Triage

The report opens with **What this log shows**: an executive summary synthesized directly from
exact counts so metrics arrive with operational context attached. It answers scope, temporal
coverage, error concentration, top actors, and rule-match distribution.

**Priority Triage** then ranks up to three distinct rules by severity, surfacing the rationale
and recommended remediation step. A rule that fires 1,381 times is consolidated into a single
actionable pattern centered on the busiest source rather than flooding the summary.

Two collapsible panels keep the rest honest: **Limits that apply to this result** lists only the
caveats that actually apply to this run (generic parsing, capped evidence, no usable timestamps,
out-of-order time), and **How to read these numbers** defines each metric including what it does
*not* mean. Parser coverage of 100% means the record shapes were recognised — not that every
vendor field was decoded. Confidence describes pattern specificity, not the likelihood of an
incident.

## Security findings

Detections live in `rules.py` as data, each with a severity, a category, a rationale, a
confidence, and a suggested investigation step. Categories are shown on every finding so a
reviewer can see what kind of activity is being described.

**Web application attacks** — SQL injection and XSS payloads, path traversal and sensitive-file
probes, server-side template injection, command injection, unusual HTTP methods, and requests
for paths that commonly hold credentials (`/.env`, `/.git/config`, `id_rsa`, `wp-config.php`).

**Credential access** — cloud instance metadata access is reported in two tiers, because the
same string means different things depending on who logged it: addressing the metadata
*address* (`169.254.169.254` or a provider hostname) is HIGH, while a bare metadata *path*
(`/latest/meta-data/`) is MEDIUM, since the metadata service's own access log contains those
paths as normal traffic. Also credential-dumping tooling and artifacts (LSASS dumps, SAM/NTDS
copies, reads of `/etc/shadow`), and a successful login that follows repeated failures.

**Anti-forensics and defense evasion** — event or audit log clearing (`wevtutil cl`,
`Clear-EventLog`, Windows 1102/104), audit-policy tampering (`auditpol`, 4719), security
controls being stopped or disabled (real-time protection, `auditd`, SELinux, the host firewall),
command-history and log-file deletion or wiping (`history -c`, truncation, `shred`, `sdelete`),
shadow copy and backup-catalog deletion, and timestamp-modification tooling.

**Impact, persistence, execution and C2** — backup destruction, scheduled-task and service
persistence, webshell indicators, suspicious script and LOLBin execution, and reverse-shell or
download-cradle patterns.

**Correlation** then looks across the input rather than at single lines: repeated authentication
failures, a successful login after those failures, HTTP 404 path scanning, HTTP 401 credential
guessing, error bursts, and clusters where several *different* defense-evasion or
credential-access mechanisms appear together. A single suspicious line and a correlated pattern
are always reported differently, and a rule match is never labeled malicious on its own.

### MITRE ATT&CK policy

Mappings are attached **only where the matched evidence supports the technique**, and every
mapping carries a one-line justification that is shown in the report. A rule that matches a
keyword without establishing a technique — `malware-or-exploit`, `access-control`,
`suspicious-http-method` — deliberately carries **no** mapping. Threshold-based correlations are
mapped where the pattern is the technique (repeated failures to `T1110` Brute Force; a
successful login after them also to `T1078` Valid Accounts), not merely because they look
suspicious.

### Confidence, not certainty

Confidence describes **how specific the matching pattern is**, not how likely an incident is:
`high` for a distinct tool name, artifact, or explicit log message; `medium` for a specific
command shape that also has legitimate administrative uses; `low` for wording that needs
corroboration. An alert marked high confidence means the string is rarely produced by accident,
not that malicious activity definitely occurred.

## Forensic analysis

Beyond detection, the report carries the artifacts an investigation needs.

**Evidence integrity.** The SHA-256 and byte count of every input are computed over the exact
bytes read, while streaming, and recorded in the report along with the analysis window.
Recomputing the digest over the same file reproduces the value, so a report can be tied to a
specific artifact. It is a digest, not a signature: it shows what was analyzed, not that the
original was untampered.

**Indicators of interest.** Addresses, domain names, URLs, e-mail addresses, MD5/SHA-1/SHA-256
hashes, Windows and Unix file paths, registry keys, and user agents are extracted from record
text, ranked by frequency, and shown with first and last line numbers. These are **strings that
look like indicators** — not confirmed malicious infrastructure, and not proof of contact. Domain
matching uses a finite list of common TLDs, so an unusual TLD is a miss rather than a
false positive.

**Entity timelines.** First and last observation of every address, account and host, with the
line numbers and timestamps. Triage usually starts with "when did this first appear", and a
first-seen near the end of the input is worth a look.

**Timeline quality.** How far the reconstructed timeline can be trusted: records whose timestamp
moves backwards relative to a preceding record (possible merged sources, a clock change, or
edited logs), the largest gap between consecutive records, and the number of gaps over an hour.
Unexplained gaps are reported as **evidence-quality** findings at LOW severity, because a quiet
period, a restarted collector and deliberately removed records are indistinguishable from inside
a single file. These findings never raise the risk rating — they describe the evidence, not an
intrusion.

## Exports

The report page exports structured files **in your browser** (or directly from the in-memory
session) so nothing is transmitted externally:

- **Report (JSON)** — the complete report: summary, exact aggregates, findings, alerts, field
  statistics, cross-references, and every truncation flag.
- **Findings & alerts (CSV)** — one row per finding and per line alert, including severity,
  rule, line, file, time, address, user, host, process, and recommended step.
- **Field statistics (CSV)** — every field's top values plus the cross-reference grid.
- **Log records (CSV)** — the bounded interactive record sample.
- **Brief (Markdown)** — a human-readable executive brief (`/report/<id>/export.md`, also
  available via CLI `--markdown`) containing summary metrics, narrative, triage, findings, IP
  activity, SHA-256 integrity digests, and caveats.
- **Print / PDF** — print-optimized layout (`@media print`) that hides navigation chrome for
  clean PDF export from the browser.

CSV exports begin with `#` metadata lines recording what was scanned and whether evidence was
capped, so an exported file keeps the same caveats as the report it came from. Values are quoted
per RFC 4180. JSON is the authoritative export because it carries exact totals alongside the caps.

## Limits and evidence caps

Counts and aggregates are exact. Detailed evidence is capped so a large file cannot exhaust
memory; the report always states when a cap applied.

| Item | Cap |
| --- | --- |
| Lines scanned | none |
| Evidence rows retained per field value | 10,000 distinct values |
| Line alerts stored as evidence | 5,000 |
| Prioritized findings | 1,000 |
| Interactive record sample | 1,000 records |
| IP activity rows / stored unique addresses | 500 / 5,000 |
| Time buckets (hourly, most recent) | 72 |
| User, host, process values tracked | 10,000 each |
| Cross-reference matrix rows × columns | 40 × 20 |
| Indicator values retained per kind | 2,000 |
| Entities tracked for first/last seen | 10,000 per kind |
| Message preview in record table | 500 characters |
| Message / evidence preview in alerts | 2,000 characters |
| Detection and indicator scan window per line | 8,192 characters |

**Robustness.** Uploaded logs are untrusted input, and a scan must not be derailed by one bad
record. Lines longer than the scan window are matched only on their first 8,192 characters, and
the count of affected lines is reported rather than hidden. Lines containing a NUL byte are
counted and flagged as likely binary. Non-string and `bytes` input is tolerated. Hostile-but-valid
JSON — an integer literal past the integer-conversion limit, or deeply nested arrays — falls back
to text parsing instead of raising, which previously aborted the entire analysis on a single line.

**Web upload cap:** **1 GiB (`1,024 MiB`)** by default (plain text or `.gz` compressed logs),
configurable with `LOG_ANALYSER_MAX_UPLOAD_BYTES` (`0` disables the cap). Past the cap the
application returns an explicit 413 guidance page rather than failing obscurely. Local CLI
analysis has no application-level size cap.

## Benchmarks & Tool Comparison

Reproducible local measurements on Windows 11 (Python 3.14.7) running the bundled harness
(`python -m log_analyzer.benchmark --sizes 5000 10000 25000`) over a deterministic mixed-format
workload (Apache access, OpenSSH auth, JSON microservice, and ISO warning records with 40%
rule-match density):

| Workload | Payload | Elapsed (no tracer) | Throughput | Peak Traced Python Memory |
| --- | ---: | ---: | ---: | ---: |
| 5,000 lines | 0.47 MiB | 6.665 s | 750 records/s | 4.17 MiB |
| 10,000 lines | 0.94 MiB | 10.329 s | 968 records/s | 5.67 MiB |
| 25,000 lines | 2.35 MiB | 31.619 s | 791 records/s | 8.87 MiB |

Peak memory remains tightly bounded as input scales because aggregates and evidence buffers use
fixed caps rather than retaining raw lines.

| Capability | Log Analyser v2.0 | ripgrep / grep | GoAccess | lnav | ELK / Splunk |
| --- | --- | --- | --- | --- | --- |
| Deployment | Single Python package | Native binary | C binary | C++ TUI binary | Clustered stack |
| Memory Model | Bounded streaming (~9 MiB) | Line streaming | In-memory tables | SQLite + mmap | Distributed index |
| Formats | 18+ families + `.gz` + regex | Plain regex | Web logs primarily | Multi-format TUI | Ingestion pipelines |
| Security & ATT&CK | 24 rules + correlation + ATT&CK | Manual regex | Traffic analytics | SQL highlights | Full SIEM engine |
| Forensics | SHA-256, IOCs, timelines, gaps | None | None | Time alignment | Add-on pipelines |
| Local Privacy | Strictly `127.0.0.1` | Local | Local | Local | Deployment-dependent |

## Privacy

Analysis runs entirely on this machine. Log contents are not sent to any external service, AI
model, or third party, and there is no telemetry. Uploaded files are streamed and are not saved
by the app; uploaded content is not written to disk by the application.

## Detection limitations

This is explainable local heuristic analysis. It is not an LLM, a trained detection model, a
threat-intelligence feed, or a substitute for a SIEM.

- Rules can produce false positives and will miss novel or obfuscated attacks.
- A LOW risk rating means no higher-severity configured rule matched; it is **not** proof that a
  system is healthy or uncompromised.
- A generic-fallback record was scanned for indicators, but its vendor-specific structure was
  not understood, so its fields may be incomplete.
- Encoding is handled with replacement characters rather than failing, so a
  `U+FFFD` count is an encoding warning, not proof that the source was corrupt.
- Validate any finding against surrounding events and your own environment before acting.
- **Extracted indicators are strings, not intelligence.** A URL or address in a log line shows
  what was written there, not that it was contacted, resolved, or is malicious.
- **Anti-forensic detections identify the mechanism, not the actor.** `history -c`, clearing an
  event log, and stopping a security service all appear in legitimate maintenance and installer
  activity. The defense-evasion cluster finding exists precisely because one such action is weak
  evidence; even a cluster is a lead.
- **Evidence-quality findings are not attack indicators.** Out-of-order timestamps and continuity
  gaps are reported so the timeline's limits are visible. They never raise the risk rating.
- **Confidence is about pattern specificity, not likelihood.** A high-confidence match means the
  string is rarely accidental, not that an intrusion occurred.
- **The integrity digest is not a signature.** It shows which bytes were analyzed; it does not
  prove the source file was untampered when it was collected.

## Deployment

The intended target is your own machine, and the app is configured for that: it binds to
`127.0.0.1` and ships no platform-specific deployment configuration. For a shared or long-running
local deployment, put a production WSGI server such as Waitress or Gunicorn in front of
`create_app()` rather than using the development server.

Hosted/serverless platforms are a poor fit for this tool as written, and the project does not
claim otherwise: they impose their own request-body and execution-time limits, which vary by
platform and plan and are outside this application's control. The app-level 256 MiB cap above
says nothing about what any given host will accept. If you deploy to one, verify that platform's
current request-size, execution-time, and filesystem constraints first, lower
`LOG_ANALYSER_MAX_UPLOAD_BYTES` to fit within them, and expect large streaming scans to be cut
short by execution-time limits. Keep secrets out of source control: the app needs none — the
session key is generated at startup.

## Development & Build

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests
# or:
pytest -v
```

Build a distributable wheel package:

```powershell
python -m pip wheel --no-build-isolation --no-deps -w dist .
```

The suite covers parsers and field extraction, the rule catalog and its invariants (unique ids,
valid categories and severities, and every MITRE mapping justified), anti-forensics and
defense-evasion detections, the statistics and cross-reference engine and its caps, indicator
extraction and its cheap gates, entity timelines, timeline-quality signals, evidence-integrity
digests, the plain-language narrative and triage, robustness against hostile input, template data
integrity, streaming and exact totals, bounded memory and evidence behaviour, multi-file
attribution, upload validation, HTML escaping, report rendering, session history and comparison,
Markdown brief export, and CLI/CSV/JSON exports.
