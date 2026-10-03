"""End-to-end: load real .eml files, run every module, check the verdict.

These are the tests that would catch a regression in how the pieces fit
together. The unit suites prove each module works; this one proves the pipeline
produces a defensible answer on a whole message, in particular that a legitimate
message stays quiet.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishforensics.analyzer import (
    AnalysisOptions,
    analyse_message,
    analyse_paths,
    highest_severity,
    sorted_findings,
)
from phishforensics.loader import load_file
from phishforensics.model import Category, Severity
from phishforensics.report import render_text, to_json
from phishforensics.util import enable_utf8_console

# The reports contain box-drawing and zero-width characters. Without this the
# Windows console raises UnicodeEncodeError while printing them.
enable_utf8_console()

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"
ROOT = HERE.parent

FAILURES: list[str] = []
PASSES = 0


def _run_cli(*cli_args: str) -> tuple[str, str, int]:
    """Run the CLI in a child process and return (stdout, stderr, exit code).

    A subprocess is the only honest way to test stdout: in-process capture would
    not catch the Rich table being printed before the JSON payload.
    """
    completed = subprocess.run(
        [sys.executable, "-m", "phishforensics", *cli_args],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
        errors="replace", env={**dict(os.environ), "PYTHONIOENCODING": "utf-8"},
    )
    return completed.stdout, completed.stderr, completed.returncode


def check(label: str, condition: bool, extra: str = "") -> None:
    global PASSES
    if condition:
        PASSES += 1
    else:
        FAILURES.append(label)
    print(f"{'PASS' if condition else 'FAIL'}  {label}" + (f"  [{extra}]" if extra else ""))


def titles(msg) -> set[str]:
    return {f.title for f in msg.findings}


def categories(msg) -> set[str]:
    return {f.category for f in msg.findings}


# ---------------------------------------------------------------------------
if not (SAMPLES / "malicious.eml").exists():
    print("samples missing; run: python tests\\make_samples.py")
    sys.exit(2)

print("== malicious sample ==")
results = analyse_paths([str(SAMPLES / "malicious.eml")])
check("one message analysed", len(results) == 1, str(len(results)))
result = results[0]
msg = result.message
check("no stage failed", not result.errors, str(result.errors))
check("verdict is CRITICAL", msg.severity == Severity.CRITICAL, msg.severity.name)
check("score is high", msg.score() >= 80, str(msg.score()))
check("subject parsed", "invoice" in msg.subject.lower(), msg.subject)
check("sender parsed", msg.from_addresses == ["billing@paypa1-secure-login.test"],
      str(msg.from_addresses))
check("received chain parsed", len(msg.received_chain) >= 2, str(len(msg.received_chain)))
check("has html part", bool(msg.html_bodies))
check("has text part", bool(msg.body_text))
check("4 attachments", len(msg.attachments) == 4, str(len(msg.attachments)))

print("-- evidence must be present across every module --")
check("attachment findings", Category.ATTACHMENTS in categories(msg))
check("html findings", Category.HTML in categories(msg))
check("url findings", Category.URLS in categories(msg))
check("address findings", Category.ADDRESSES in categories(msg))
check("auth results", len(msg.auth) >= 3, str(len(msg.auth)))

print("-- specific artefacts must be recovered --")
check("double extension caught", "Double extension hides the real type" in titles(msg))
check("powershell string caught",
      any("powershell" in f.title.lower() for f in msg.findings))
check("lnk target recovered",
      any(f.location == "OpenInvoice.lnk" and "powershell.exe" in f.evidence
          for f in msg.findings))
check("pdf javascript caught",
      any(f.location == "statement.pdf" and "javascript" in f.title.lower()
          for f in msg.findings))
check("credential form caught", "Form in the mail body asks for credentials" in titles(msg))
check("hidden css text caught", "Text hidden with CSS in the HTML body" in titles(msg))
check("comment caught", "Content hidden in an HTML comment" in titles(msg))
check("tracking pixel caught", "Hidden tracking pixel in the HTML body" in titles(msg))
check("script obfuscation caught", "HTML body contains obfuscated script" in titles(msg))
check("typosquat caught", any("imitates paypal" in t for t in titles(msg)))

print("-- flags planted in the sample must be recovered --")
joined = " ".join(f"{f.title} {f.detail} {f.evidence}" for f in msg.findings)
for flag in ("flag{HTML_HIDDEN_NOTE_3b81}", "flag{BASE64_BODY_5e2a}",
             "flag{PE_SAMPLE_9d41}", "flag{PDF_META_TITLE_b21c}",
             "flag{PDF_APPENDED_AFTER_EOF_551a}"):
    check(f"recovered {flag}", flag in joined)

print("-- auth trust is labelled, not assumed --")
forgeable = [a for a in msg.auth if not a.trusted]
check("some auth results untrusted", forgeable, str(len(forgeable)))
check("untrusted auth is forgeable AR",
      all("FORGEABLE" in (a.explanation or "") for a in forgeable),
      str([a.explanation for a in forgeable]))
check("received-spf marked trusted",
      any(a.mechanism == "spf" and a.trusted for a in msg.auth),
      str([(a.mechanism, a.result, a.trusted) for a in msg.auth]))
check("auth domains are real domains",
      all("." in a.domain or not a.domain for a in msg.auth),
      str([(a.mechanism, a.domain) for a in msg.auth]))
check("spf mailfrom domain parsed",
      any(a.mechanism == "spf" and not a.trusted
          and a.domain == "paypa1-secure-login.test" for a in msg.auth),
      str([(a.mechanism, a.domain) for a in msg.auth if not a.trusted]))
check("dmarc header.from domain parsed",
      any(a.mechanism == "dmarc" and not a.trusted
          and a.domain == "paypa1-secure-login.test" for a in msg.auth))

# ---------------------------------------------------------------------------
print("== benign sample ==")
results = analyse_paths([str(SAMPLES / "benign.eml")])
check("benign: one message", len(results) == 1)
bmsg = results[0].message
check("benign: no stage errors", not results[0].errors, str(results[0].errors))
check("benign: no findings", not bmsg.findings,
      "; ".join(sorted(titles(bmsg))))
check("benign: severity is INFO", bmsg.severity == Severity.INFO, bmsg.severity.name)
check("benign: score is 0", bmsg.score() == 0, str(bmsg.score()))
check("benign: received chain parsed", len(bmsg.received_chain) >= 1)
check("benign: attachments none", not bmsg.attachments)

# ---------------------------------------------------------------------------
print("== report rendering ==")
text = render_text(result, width=100)
check("report names the verdict", "MALICIOUS" in text)
check("report appears once", text.count("Findings (") == 1, str(text.count("Findings (")))
check("report shows authentication", "Authentication" in text)
check("report shows attachments table", "Attachments (4)" in text)
check("report shows a flag", "flag{HTML_HIDDEN_NOTE_3b81}" in text)

benign_text = render_text(results[0], width=100)
check("benign report says clean", "NO INDICATORS" in benign_text, benign_text[:200])
check("benign report has no findings block", "Findings (0)" not in benign_text)
check("a clean message is never labelled NOT ANALYSED",
      "NOT ANALYSED" not in benign_text)

print("== json output ==")
payload = to_json(result, indent=None)
data = json.loads(payload)
check("json parses", isinstance(data, dict))
check("json has severity", data["severity"] == "CRITICAL", data["severity"])
check("json has findings", len(data["findings"]) > 20, str(len(data["findings"])))
check("json findings sorted by severity",
      [f["severity"] for f in data["findings"]] ==
      sorted((f["severity"] for f in data["findings"]),
             key=lambda s: -Severity[s].value))
check("json keeps auth trust", all("trusted" in a for a in data["auth"]))
check("json has attachment hashes",
      all("sha256" in (a.get("hashes") or {}) for a in data["attachments"]))
check("json overview present", "overview" in data["sections"])

print("== json is untruncated while the terminal truncates ==")
longest = max((f["evidence"] for f in data["findings"]), key=len, default="")
check("some evidence is long enough to test with", len(longest) > 60, str(len(longest)))
capped = render_text(result, width=100, max_evidence=50)
check("terminal truncates evidence", "truncated in terminal" in capped)
check("terminal report is smaller than the json",
      len(capped) < len(payload), f"{len(capped)} vs {len(payload)}")
check("json keeps the full evidence", len(longest) > 50, str(len(longest)))
check("json flag text is complete",
      all(flag in payload for flag in ("flag{HTML_HIDDEN_NOTE_3b81}",
                                      "flag{PE_SAMPLE_9d41}")))

print("== a flag is never reported as a hexdump column ==")
# A hexdump evidence block used to satisfy the flag pattern, so the report
# showed "flag{45 4e 44 45 44  _FLAG_}" and never the real flag. A hexdump's
# ASCII gutter still wraps every 16 bytes, so only the dedicated flag finding
# is checked here; the gutters are compared against the recovered flag below.
FLAG_PATTERN = re.compile(r"[A-Za-z0-9_]{2,20}\{[A-Za-z0-9_\-]{1,80}\}")
for match in FLAG_PATTERN.findall(payload):
    check("reported flag is contiguous text",
          " " not in match and "\n" not in match, repr(match))
check("every planted flag is recovered verbatim",
      {"flag{BASE64_BODY_5e2a}", "flag{HTML_HIDDEN_NOTE_3b81}",
       "flag{PDF_APPENDED_AFTER_EOF_551a}", "flag{PDF_META_TITLE_b21c}",
       "flag{PE_SAMPLE_9d41}"} <= set(FLAG_PATTERN.findall(payload)))

print("== --json - does not get the rich table prepended ==")
stdout = _run_cli("--json", "-", str(SAMPLES / "malicious.eml"))[0]
try:
    parsed = json.loads(stdout)
    check("piped stdout is pure json", isinstance(parsed, dict))
except json.JSONDecodeError as exc:
    check("piped stdout is pure json", False, str(exc))

print("== --max-evidence reaches the terminal report ==")
uncapped = _run_cli(str(SAMPLES / "malicious.eml"))[0]
capped_cli = _run_cli("--max-evidence", "40", str(SAMPLES / "malicious.eml"))[0]
check("--max-evidence shortens the report",
      len(capped_cli) < len(uncapped), f"{len(capped_cli)} vs {len(uncapped)}")
check("--max-evidence output is marked as truncated",
      "truncated in terminal" in capped_cli)

print("== --flags-only prints just the flags ==")
flag_out, flag_err, flag_code = _run_cli("--flags-only",
                                         str(SAMPLES / "malicious.eml"))
listed = [line for line in flag_out.splitlines() if line.strip()]
check("--flags-only lists each flag once",
      sorted(listed) == ["flag{BASE64_BODY_5e2a}", "flag{HTML_HIDDEN_NOTE_3b81}",
                         "flag{PDF_APPENDED_AFTER_EOF_551a}",
                         "flag{PDF_META_TITLE_b21c}", "flag{PE_SAMPLE_9d41}"],
      str(sorted(listed)))
check("--flags-only is not fooled by json escapes",
      not any(flag.startswith("u0") or " " in flag for flag in listed),
      str(listed))
check("--flags-only output is nothing but flags",
      all(FLAG_PATTERN.fullmatch(line) for line in listed), str(listed))
check("--flags-only does not report a verdict", flag_code == 0, flag_code)
benign_flags, _b_err, _b_code = _run_cli("--flags-only",
                                        str(SAMPLES / "benign.eml"))
check("benign sample yields no flags", benign_flags.strip() == "",
      repr(benign_flags[:40]))
check("--flags-only keeps a load failure fatal",
      _run_cli("--flags-only", str(SAMPLES / "nope.eml"))[2] == 2)

# ---------------------------------------------------------------------------
print("== loading is idempotent ==")
first = load_file(str(SAMPLES / "malicious.eml"))[0]
second = load_file(str(SAMPLES / "malicious.eml"))[0]
analyse_message(first)
analyse_message(second)
check("same finding count on re-run", len(first.findings) == len(second.findings),
      f"{len(first.findings)} vs {len(second.findings)}")
check("finding order is deterministic",
      [(f.title, f.location) for f in sorted_findings(first)] ==
      [(f.title, f.location) for f in sorted_findings(second)])

print("== directory loading ==")
dir_results = analyse_paths([str(SAMPLES)])
check("directory yields both messages", len(dir_results) == 2, str(len(dir_results)))
check("directory highest severity is CRITICAL",
      highest_severity(dir_results) == Severity.CRITICAL)

print("== mbox loading ==")
# mbox has no dedicated coverage, and a hand-built mbox that is really just
# concatenated mail silently parses as zero messages rather than erroring.
mbox_path = SAMPLES / "_combined.mbox"


def _as_mbox(*paths: Path) -> None:
    parts: list[bytes] = []
    for index, path in enumerate(paths):
        envelope = f"From sender{index}@test Thu Jan 15 09:05:00 2026\n".encode()
        parts.append(envelope)
        parts.append(path.read_bytes().replace(b"\r\n", b"\n"))
        parts.append(b"\n")
    mbox_path.write_bytes(b"".join(parts))


try:
    _as_mbox(SAMPLES / "benign.eml", SAMPLES / "malicious.eml")
    mbox_results = analyse_paths([str(mbox_path)])
    check("mbox yields every message", len(mbox_results) == 2,
          str(len(mbox_results)))
    check("mbox keeps messages in order",
          [r.message.source_path for r in mbox_results] ==
          [f"{mbox_path}[0]", f"{mbox_path}[1]"],
          str([r.message.source_path for r in mbox_results]))
    check("mbox separates clean from hostile",
          [len(r.message.findings) for r in mbox_results] == [0, 44],
          str([len(r.message.findings) for r in mbox_results]))
    check("mbox reaches CRITICAL only for the hostile message",
          [highest_severity([r]) for r in mbox_results] ==
          [Severity.INFO, Severity.CRITICAL],
          str([highest_severity([r]) for r in mbox_results]))
    check("mbox finds the hostile flag",
          "flag{PE_SAMPLE_9d41}" in to_json(mbox_results[1]))
finally:
    mbox_path.unlink(missing_ok=True)

print("== missing path is reported, not raised ==")
missing = analyse_paths([str(SAMPLES / "does-not-exist.eml")])
check("missing path returns a result", len(missing) == 1)
check("missing path records an error",
      any(error.startswith("load ") for error in missing[0].errors),
      str(missing[0].errors))
# An unreadable file used to be banner-labelled "NO INDICATORS", which reads as
# a clean bill of health for a message that was never actually read.
check("an unreadable file is not called clean",
      "NOT ANALYSED" in render_text(missing[0], width=100),
      render_text(missing[0], width=100).splitlines()[0:1])
check("missing path is not silent", missing[0].message.source_path.endswith(
    "does-not-exist.eml"))

print("== network expansion is opt-in ==")
check("off by default", AnalysisOptions().expand_urls is False)

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURE(S): " + "; ".join(FAILURES))
    sys.exit(1)
print(f"ALL PASS ({PASSES})")