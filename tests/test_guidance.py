"""Tests for the plain-language guidance layer.

The point of these tests is that no finding can reach a report without an
executive-readable explanation, and that adding that explanation can never change
the analysis itself.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishforensics import guidance
from phishforensics.analyzer import analyse_paths
from phishforensics.model import Category, Finding, Message, Severity
from phishforensics.util import enable_utf8_console

enable_utf8_console()

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"

FAILURES: list[str] = []
PASSES = 0


def check(label: str, condition: bool, extra: str = "") -> None:
    global PASSES
    if condition:
        PASSES += 1
    else:
        FAILURES.append(label)
    print(f"{'PASS' if condition else 'FAIL'}  {label}" + (f"  [{extra}]" if extra else ""))


print("== lookup precedence ==")
tagged = Finding(Severity.CRITICAL, Category.URLS, "Something unrelated",
                 tags=["double-extension"])
check("tag wins over category", "two extensions" in guidance.lookup(tagged).what.lower())
titled = Finding(Severity.HIGH, Category.AUTH, "SPF fail")
check("title pattern matches auth finding",
      "allowed to use a domain" in guidance.lookup(titled).why.lower())
untagged = Finding(Severity.MEDIUM, Category.HTML, "No tag and no known title")
check("category is the fallback", guidance.lookup(untagged).why != "")
unknown = Finding(Severity.LOW, "not-a-category", "Totally unknown")
check("severity is the last resort", guidance.lookup(unknown).why != "")

for severity in Severity:
    g = guidance.lookup(Finding(severity, "nope", "nope"))
    check(f"every severity has guidance ({severity.label})",
          bool(g.what and g.why and g.action))

print("== enrichment never changes the analysis ==")
result = analyse_paths([str(SAMPLES / "malicious.eml")])[0]
message = result.message
before = [(f.title, f.location, f.severity) for f in message.findings]
count_before = len(message.findings)
guidance.enrich(message)
guidance.enrich(message)
after = [(f.title, f.location, f.severity) for f in message.findings]
check("finding count unchanged", len(message.findings) == count_before)
check("finding identity unchanged", before == after)
check("idempotent enrichment",
      all(f.why and f.action for f in message.findings))
missing = [f.title for f in message.findings if not f.why]
check("every malicious finding has a why", not missing, str(missing))
missing_action = [f.title for f in message.findings if not f.action]
check("every malicious finding has an action", not missing_action, str(missing_action))

print("== attachment findings are enriched too ==")
att_missing = [f.title for att in message.attachments for f in att.findings
               if not (f.why and f.action)]
check("every attachment finding has why + action", not att_missing, str(att_missing))

print("== verdicts ==")
label, reason = guidance.verdict(message)
check("critical message is malicious", label == "MALICIOUS", label)
benign = analyse_paths([str(SAMPLES / "benign.eml")])[0]
b_label, _ = guidance.verdict(benign.message)
check("clean message has no indicators", b_label == "NO INDICATORS", b_label)
load_fail = guidance.verdict(Message(), ["load x: LoadError: bad"])
check("load failure is not called clean", load_fail[0] == "NOT ANALYSED", load_fail[0])

print("== executive brief ==")
brief = guidance.build_executive(message)
for key in ("verdict", "reason", "risk_label", "risk_score", "risk_statement",
            "what_we_found", "impact", "actions"):
    check(f"executive has {key}", key in brief)
check("executive actions are non-empty", bool(brief["actions"]))
check("impact mentions a consequence",
      "recipient" in brief["impact"].lower(), brief["impact"][:80])
check("critical brief names the risk",
      "critical" in brief["risk_statement"].lower())
clean_brief = guidance.build_executive(benign.message, benign.errors)
check("clean brief requires no action",
      "no action" in clean_brief["actions"][0].lower(),
      clean_brief["actions"][0])

print("== source hash is recorded ==")
import hashlib
expected = hashlib.sha256((SAMPLES / "malicious.eml").read_bytes()).hexdigest()
check("source sha256 matches the file",
      message.extra.get("source_sha256") == expected)

print()
if FAILURES:
    print(f"{len(FAILURES)} FAILURE(S): " + "; ".join(FAILURES))
    sys.exit(1)
print(f"ALL PASS ({PASSES})")
