"""Tests for the self-contained HTML report.

The HTML report is read by people who never see the terminal, so the tests check
that it is well-formed, that it carries the executive explanation, that every
finding survives into it, and -- critically -- that hostile email content is
escaped rather than rendered.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishforensics.analyzer import analyse_paths
from phishforensics.html_report import ReportMeta, render_report
from phishforensics.util import enable_utf8_console

enable_utf8_console()

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"
ROOT = HERE.parent

FAILURES: list[str] = []
PASSES = 0


def check(label: str, condition: bool, extra: str = "") -> None:
    global PASSES
    if condition:
        PASSES += 1
    else:
        FAILURES.append(label)
    print(f"{'PASS' if condition else 'FAIL'}  {label}" + (f"  [{extra}]" if extra else ""))


class _Balance(HTMLParser):
    """Collect unclosed and stray tags so a broken report fails the suite."""

    VOID = {"meta", "br", "img", "hr", "input", "link", "source", "col"}

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[str] = []
        self.errors: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()
        elif tag in self.stack:
            while self.stack and self.stack[-1] != tag:
                self.errors.append(f"unclosed <{self.stack.pop()}>")
            self.stack.pop()
        else:
            self.errors.append(f"stray </{tag}>")


def _run_cli(*args: str) -> tuple[str, str, int]:
    completed = subprocess.run(
        [sys.executable, "-m", "phishforensics", *args],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
        errors="replace", env={**dict(os.environ), "PYTHONIOENCODING": "utf-8"},
    )
    return completed.stdout, completed.stderr, completed.returncode


if not (SAMPLES / "malicious.eml").exists():
    print("samples missing; run: python tests/make_samples.py")
    sys.exit(2)

print("== malicious report ==")
results = analyse_paths([str(SAMPLES / "malicious.eml")])
message = results[0].message
meta = ReportMeta(title="Phishing IR Report", analyst="A. Analyst",
                  case_id="INC-42", classification="CONFIDENTIAL",
                  organization="Example Corp")
doc = render_report(results, meta)

check("is an html document", doc.lstrip().startswith("<!DOCTYPE html>"))
parser = _Balance()
parser.feed(doc)
check("tags are balanced", not parser.errors and not parser.stack,
      str(parser.errors[:3] + parser.stack[-3:]))
check("no external resources are loaded",
      'src="http' not in doc and "<link " not in doc and "@import" not in doc)
check("title is present", "Phishing IR Report" in doc)
check("classification banner shown", "CONFIDENTIAL" in doc)
check("case reference shown", "INC-42" in doc)
check("analyst shown", "A. Analyst" in doc)

print("-- executive layer --")
for token in ("Executive summary", "What we found", "Why this matters",
              "Recommended actions", "How to read the severity rating",
              "Indicators of compromise", "Glossary", "MALICIOUS"):
    check(f"contains {token!r}", token in doc)

print("-- every finding survives --")
cards = len(re.findall(r'<article class="finding ', doc))
check("a card per finding", cards == len(message.findings),
      f"{cards} vs {len(message.findings)}")
check("a why callout per finding",
      doc.count('class="callout why"') == len(message.findings),
      str(doc.count('class="callout why"')))
check("an action callout per finding",
      doc.count('class="callout action"') == len(message.findings),
      str(doc.count('class="callout action"')))
check("evidence is included", "flag{PE_SAMPLE_9d41}" in doc
      or "flag{PDF_META_TITLE_b21c}" in doc)
check("attachment table present", "Attachments (4)" in doc)
check("hashes are shown", message.attachments[0].sha256 in doc)

print("-- hostile content is escaped, never rendered --")
check("no raw script tag from content", "<script>alert" not in doc)
check("no raw injected element with a handler", "<img src=x onerror" not in doc)
check("payload text survived as inert text", "pwned" in doc)
check("known evidence is present and escaped", "&lt;" in doc or "&#x27;" in doc)

print("-- integrity --")
expected = hashlib.sha256((SAMPLES / "malicious.eml").read_bytes()).hexdigest()
check("source sha256 recorded in iocs", expected in doc)

print("-- metadata is escaped --")
evil = ReportMeta(title='<img src=x onerror=alert(1)>', classification='"><script>x</script>')
evil_doc = render_report(results, evil)
check("title is escaped", "<img src=x onerror" not in evil_doc)
check("classification is escaped", "<script>x</script>" not in evil_doc)
check("escaped title is visible", "&lt;img src=x onerror" in evil_doc)

print("== benign report ==")
benign = analyse_paths([str(SAMPLES / "benign.eml")])
b_doc = render_report(benign, ReportMeta())
check("clean verdict shown", "NO INDICATORS" in b_doc)
check("no action required", "No action required" in b_doc)
check("no finding cards", '<article class="finding ' not in b_doc)
b_parser = _Balance()
b_parser.feed(b_doc)
check("benign tags are balanced", not b_parser.errors and not b_parser.stack)

print("== multiple messages in one report ==")
both = analyse_paths([str(SAMPLES)])
multi = render_report(both, ReportMeta(title="Mailbox sweep"))
check("both messages are listed", multi.count('<article class="message"') == 2,
      str(multi.count('<article class="message"')))
check("aggregate headline counts both", "2 message(s)" in multi)

print("== empty input does not crash ==")
empty = render_report([], ReportMeta())
check("empty report still renders", empty.lstrip().startswith("<!DOCTYPE html>"))

print("== cli integration ==")
html_path = SAMPLES / "_report.html"
try:
    out, err, code = _run_cli("--html", str(html_path), "--quiet",
                              str(SAMPLES / "malicious.eml"))
    check("--html writes a file", html_path.exists() and html_path.stat().st_size > 1000)
    written = html_path.read_text(encoding="utf-8")
    check("--html file is a document", written.lstrip().startswith("<!DOCTYPE html>"))
    check("--html still sets the exit code", code == 1, str(code))

    stdout, _err, _code = _run_cli("--html", "-", str(SAMPLES / "benign.eml"))
    check("--html - writes pure html to stdout", stdout.lstrip().startswith("<!DOCTYPE html>"))
    check("--html - does not prepend the rich table", "Findings (" not in stdout[:200])
    check("--html - still shows the terminal report blocked",
          "Executive summary" in stdout and "NO INDICATORS" in stdout)

    _o, err_text, code = _run_cli("--json", "-", "--html", "-",
                                  str(SAMPLES / "benign.eml"))
    check("--json - plus --html - is rejected", code == 2, str(code))
    check("conflict explains itself", "stdout" in err_text, err_text.strip())
finally:
    html_path.unlink(missing_ok=True)

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURE(S): " + "; ".join(FAILURES))
    sys.exit(1)
print(f"ALL PASS ({PASSES})")
