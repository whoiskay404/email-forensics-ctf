"""Self-contained HTML report.

The HTML report is the artefact that leaves the security team: it is read by
managers, auditors and executives who never see the terminal output. It is
therefore written for two audiences at once.

* For the executive: a verdict, a risk score, a plain-language "what we found /
  why it matters / what to do" summary, and a severity legend.
* For the analyst: every finding with its evidence, location, tags, MITRE
  ATT&CK technique and file hashes -- the same data as the JSON, laid out so it
  can be read and cited.

The document is a single file with inlined CSS and JavaScript and no external
requests, so it opens predictably in an air-gapped SOC and can be attached to a
ticket without leaking a request to a CDN. Email content is hostile by
definition, so every value that touches the markup is escaped.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import __version__ as TOOL_VERSION
from . import guidance
from .analyzer import AnalysisResult, sorted_findings
from .iocs import merge_iocs
from .model import Category, Message, Severity

TOOL_NAME = "phishforensics"

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass
class ReportMeta:
    """Case metadata that makes the report defensible as a record."""

    title: str = "Email Security Analysis Report"
    analyst: str = ""
    case_id: str = ""
    classification: str = ""
    organization: str = ""
    command: str = ""
    expand: bool = False
    generated: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"))


def _e(value: Any) -> str:
    """Escape a value for HTML, neutralising control characters first."""
    text = _CTRL.sub("\ufffd", str(value if value is not None else ""))
    return html.escape(text, quote=True)


_SEVERITY_CLASS = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
    Severity.INFO: "info",
}

_CATEGORY_LABEL = {
    Category.ATTACHMENTS: "Attachments",
    Category.AUTH: "Authentication",
    Category.HEADERS: "Headers and routing",
    Category.ADDRESSES: "Addresses and identity",
    Category.URLS: "Links",
    Category.HTML: "HTML body",
    Category.BODY: "Message body",
    Category.IOC: "Indicators",
}

_AUTH_GLOSSARY = {
    "spf": "SPF lists the servers allowed to send for a domain. A failure means "
           "the sending server was not authorised.",
    "dkim": "DKIM is a cryptographic signature that proves the message was not "
            "altered in transit.",
    "dmarc": "DMARC tells receivers what to do when SPF or DKIM fail, and ties "
             "the visible From address to the authenticated domain.",
}


def _sev_class(severity: Severity) -> str:
    return _SEVERITY_CLASS.get(severity, "info")


def _mitre_url(code: str) -> str:
    return "https://attack.mitre.org/techniques/" + code.replace(".", "/") + "/"


# ---------------------------------------------------------------------------
# CSS / JS
# ---------------------------------------------------------------------------

_CSS = """
:root{
  --bg:#f4f6f9; --panel:#ffffff; --ink:#1c2530; --muted:#5c6b7a; --line:#dde4ec;
  --accent:#0b5fff; --critical:#b3121b; --high:#d9480f; --medium:#b8860b;
  --low:#1a7f7a; --info:#5c6b7a; --ok:#1a7f37;
  --critical-bg:#fdecec; --high-bg:#fdf0e6; --medium-bg:#fdf6e3;
  --low-bg:#e8f6f5; --info-bg:#eef1f5;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  line-height:1.55;font-size:15px}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.wrap{max-width:1080px;margin:0 auto;padding:0 20px 80px}
.classification{background:var(--critical);color:#fff;text-align:center;
  font-weight:700;letter-spacing:.14em;text-transform:uppercase;
  padding:8px 12px;font-size:12px}
header.cover{background:linear-gradient(135deg,#101a2b,#1d2f4d);color:#fff;
  padding:34px 0 28px}
header.cover .wrap{padding-bottom:0}
header.cover .kicker{text-transform:uppercase;letter-spacing:.18em;
  font-size:11px;color:#8fb0e0;font-weight:700}
header.cover h1{margin:6px 0 4px;font-size:30px;line-height:1.2}
header.cover .sub{color:#b9c7dc;font-size:14px}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));
  gap:12px;margin-top:22px}
.meta-grid .m{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);
  border-radius:8px;padding:10px 12px}
.meta-grid .m .k{font-size:11px;text-transform:uppercase;letter-spacing:.08em;
  color:#8fb0e0}
.meta-grid .m .v{font-size:14px;color:#fff;word-break:break-word}
nav.toc{position:sticky;top:0;z-index:20;background:rgba(255,255,255,.96);
  backdrop-filter:blur(6px);border-bottom:1px solid var(--line)}
nav.toc .wrap{display:flex;gap:6px;flex-wrap:wrap;padding:10px 20px;align-items:center}
nav.toc a{color:var(--muted);font-size:13px;font-weight:600;padding:6px 10px;
  border-radius:6px}
nav.toc a:hover{background:var(--info-bg);color:var(--ink);text-decoration:none}
nav.toc .spacer{flex:1}
.print-btn{border:1px solid var(--line);background:#fff;border-radius:6px;
  padding:6px 12px;font-size:13px;font-weight:600;cursor:pointer;color:var(--ink)}
section.section{margin-top:34px}
section.section>h2{font-size:20px;margin:0 0 14px;padding-bottom:8px;
  border-bottom:2px solid var(--line)}
h3{font-size:16px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;
  padding:16px 18px;box-shadow:0 1px 2px rgba(16,26,43,.04)}
.grid-3{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));
  gap:16px;margin-top:16px}
.grid-3 h4{margin:0 0 8px;font-size:14px;text-transform:uppercase;
  letter-spacing:.05em;color:var(--muted)}
.verdict-card{display:flex;gap:22px;align-items:center;flex-wrap:wrap;
  border-radius:12px;padding:20px 22px;border:1px solid var(--line);
  border-left-width:8px;background:var(--panel)}
.verdict-card.critical{border-left-color:var(--critical);background:var(--critical-bg)}
.verdict-card.high{border-left-color:var(--high);background:var(--high-bg)}
.verdict-card.medium{border-left-color:var(--medium);background:var(--medium-bg)}
.verdict-card.low{border-left-color:var(--low);background:var(--low-bg)}
.verdict-card.info{border-left-color:var(--info);background:var(--info-bg)}
.verdict-card .big{font-size:34px;font-weight:800;letter-spacing:.02em}
.verdict-card.critical .big{color:var(--critical)}
.verdict-card.high .big{color:var(--high)}
.verdict-card.medium .big{color:var(--medium)}
.verdict-card.low .big{color:var(--low)}
.verdict-card.info .big{color:var(--info)}
.verdict-card .reason{color:var(--muted);margin:2px 0 0}
.scorewrap{min-width:120px;text-align:center}
.score{font-size:30px;font-weight:800;color:var(--ink)}
.score small{display:block;font-size:11px;text-transform:uppercase;
  letter-spacing:.08em;color:var(--muted);font-weight:700}
.bar{height:8px;border-radius:6px;background:var(--line);overflow:hidden;
  margin-top:6px}
.bar>span{display:block;height:100%}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));
  gap:12px;margin-top:16px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;
  padding:14px;text-align:center}
.kpi .n{font-size:26px;font-weight:800}
.kpi .l{font-size:11px;text-transform:uppercase;letter-spacing:.06em;
  color:var(--muted);font-weight:700}
.kpi.critical .n{color:var(--critical)}
.kpi.high .n{color:var(--high)}
.kpi.medium .n{color:var(--medium)}
.kpi.low .n{color:var(--low)}
ul.actions{margin:0;padding-left:18px}
ul.actions li{margin:6px 0}
.message{background:var(--panel);border:1px solid var(--line);border-radius:12px;
  padding:20px 22px;margin-top:18px}
.message h3{margin:0 0 4px}
.message .path{font-family:var(--mono);font-size:12px;color:var(--muted);
  word-break:break-all}
table{width:100%;border-collapse:collapse;margin-top:12px;font-size:13.5px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);
  vertical-align:top;overflow-wrap:anywhere}
th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);
  border-bottom:2px solid var(--line)}
tr:last-child td{border-bottom:none}
.mono{font-family:var(--mono);font-size:12.5px;word-break:break-all}
.trusted{color:var(--ok);font-weight:700}
.untrusted{color:var(--critical);font-weight:700}
.result-pass{color:var(--ok);font-weight:700}
.result-fail,.result-softfail,.result-none{color:var(--critical);font-weight:700}
.result-neutral,.result-temperror,.result-permerror{color:var(--medium);font-weight:700}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:10px 0 4px}
.filters .fbtn{border:1px solid var(--line);background:#fff;border-radius:20px;
  padding:5px 13px;font-size:12.5px;font-weight:600;cursor:pointer;color:var(--muted)}
.filters .fbtn.active{background:var(--ink);color:#fff;border-color:var(--ink)}
.cat{margin-top:22px}
.cat>h4{font-size:14px;text-transform:uppercase;letter-spacing:.05em;
  color:var(--muted);margin:0 0 10px}
.finding{border:1px solid var(--line);border-left-width:6px;border-radius:9px;
  background:#fff;padding:14px 16px;margin-bottom:12px}
.finding.critical{border-left-color:var(--critical)}
.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--medium)}
.finding.low{border-left-color:var(--low)}
.finding.info{border-left-color:var(--info)}
.finding header{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.finding h4{margin:0;font-size:15px}
.chip{display:inline-block;font-size:10.5px;font-weight:800;letter-spacing:.06em;
  text-transform:uppercase;padding:3px 9px;border-radius:20px;color:#fff;
  white-space:nowrap}
.chip.critical{background:var(--critical)}
.chip.high{background:var(--high)}
.chip.medium{background:var(--medium)}
.chip.low{background:var(--low)}
.chip.info{background:var(--info)}
.chip.tag{background:var(--info-bg);color:var(--muted);font-weight:700;
  text-transform:none;letter-spacing:0;border:1px solid var(--line)}
.detail{margin:8px 0 10px}
.callout{border-radius:8px;padding:10px 12px;margin:8px 0;font-size:14px}
.callout .lbl{display:block;font-size:11px;font-weight:800;letter-spacing:.07em;
  text-transform:uppercase;margin-bottom:2px}
.callout.why{background:#eef4ff;border:1px solid #d3e0ff}
.callout.why .lbl{color:#1c4fd8}
.callout.action{background:#eafaf0;border:1px solid #cdeed9}
.callout.action .lbl{color:#116b33}
.callout p{margin:0}
.metaline{margin-top:8px;font-size:12.5px;color:var(--muted);display:flex;
  gap:16px;flex-wrap:wrap;align-items:center}
.metaline .mono{color:var(--ink)}
details.evidence{margin-top:8px}
details.evidence summary{cursor:pointer;font-size:12.5px;font-weight:700;
  color:var(--accent);user-select:none}
details.evidence pre{background:#0f172a;color:#d7e2f5;padding:12px 14px;
  border-radius:8px;overflow-x:auto;font-family:var(--mono);font-size:12px;
  white-space:pre-wrap;word-break:break-word;margin:8px 0 0;max-height:420px;
  overflow-y:auto}
.copy{border:1px solid var(--line);background:#fff;border-radius:6px;
  font-size:11px;font-weight:700;padding:2px 8px;cursor:pointer;color:var(--muted)}
.copy:hover{color:var(--ink)}
.errorbox{background:#fff4f4;border:1px solid #f3c9c9;border-radius:8px;
  padding:12px 16px;color:#8a1c1c;font-size:13.5px}
.empty{color:var(--muted);font-style:italic}
footer.report{margin-top:40px;padding-top:18px;border-top:1px solid var(--line);
  color:var(--muted);font-size:12.5px}
.glossary dt{font-weight:700;margin-top:10px}
.glossary dd{margin:0 0 0 0;color:var(--muted)}
@media print{
  body{background:#fff}
  nav.toc{display:none}
  .wrap{max-width:none}
  header.cover{background:#101a2b !important;-webkit-print-color-adjust:exact;
    print-color-adjust:exact}
  .finding,.message,.panel{break-inside:avoid}
  details.evidence pre{max-height:none;background:#f2f4f8;color:#101a2b}
}
"""

_JS = """
function filterSeverity(sev){
  document.querySelectorAll('.filters .fbtn').forEach(function(b){
    b.classList.toggle('active', b.dataset.sev===sev);
  });
  document.querySelectorAll('.finding').forEach(function(f){
    f.style.display = (sev==='all' || f.classList.contains(sev)) ? '' : 'none';
  });
}
function expandAll(open){
  document.querySelectorAll('details.evidence').forEach(function(d){d.open=open;});
}
document.addEventListener('click', function(ev){
  var btn = ev.target.closest ? ev.target.closest('.copy') : null;
  if(!btn) return;
  var text = btn.getAttribute('data-copy') || '';
  navigator.clipboard.writeText(text).then(function(){
    var old = btn.textContent; btn.textContent='copied';
    setTimeout(function(){btn.textContent=old;},1200);
  });
});
window.addEventListener('beforeprint', function(){expandAll(true);});
"""


# ---------------------------------------------------------------------------
# builders
# ---------------------------------------------------------------------------

def _severity_counts(results: list[AnalysisResult]) -> dict[str, int]:
    counts = {s.name: 0 for s in Severity}
    for result in results:
        for finding in result.message.findings:
            counts[finding.severity.name] += 1
    return counts


def _overall_severity(results: list[AnalysisResult]) -> Severity:
    return max((r.message.severity for r in results), default=Severity.INFO)


def _aggregate_executive(results: list[AnalysisResult]) -> dict[str, Any]:
    """Combine per-message briefs into one case-level brief."""
    counts = _severity_counts(results)
    severity = _overall_severity(results)
    total = sum(counts.values())
    message_count = len(results)

    if results and all(not r.message.findings for r in results):
        verdict_label, reason = "NO INDICATORS", "no suspicious indicators were found"
    else:
        verdict_label = {
            Severity.CRITICAL: "MALICIOUS",
            Severity.HIGH: "SUSPICIOUS",
            Severity.MEDIUM: "SUSPICIOUS",
            Severity.LOW: "LOW RISK",
            Severity.INFO: "INCONCLUSIVE",
        }[severity]
        reason = (f"{counts['CRITICAL']} critical, {counts['HIGH']} high, "
                  f"{counts['MEDIUM']} medium indicators across "
                  f"{message_count} message(s)")

    hostile = sum(1 for r in results if r.message.severity >= Severity.HIGH)
    what = (f"Analysed {message_count} message(s) and recorded {total} "
            f"indicator(s). {hostile} message(s) reached a high or critical "
            f"risk rating; see the per-message detail below.")

    actions: list[str] = []
    if total == 0:
        actions.append("No action required. Retain this report for audit.")
    else:
        if hostile:
            actions.append(f"Quarantine the {hostile} high-risk message(s) and "
                           "remove them from recipient mailboxes.")
        if counts["CRITICAL"]:
            actions.append("Escalate to incident response: critical indicators "
                           "include code execution or credential theft.")
        actions.append("Block the sender domains and URLs listed under Indicators "
                       "of Compromise.")
        actions.append("Retain this report and the original messages as evidence.")

    return {
        "verdict": verdict_label,
        "reason": reason,
        "risk_label": severity.label,
        "risk_score": max((r.message.score() for r in results), default=0),
        "risk_statement": guidance.risk_statement(severity),
        "what_we_found": what,
        "impact": _aggregate_impact(results, counts),
        "actions": actions,
        "counts": counts,
        "total": total,
    }


def _aggregate_impact(results: list[AnalysisResult], counts: dict[str, int]) -> str:
    if counts["CRITICAL"] or counts["HIGH"]:
        return ("If a recipient acted on one of these messages, the attacker "
                "could obtain credentials, install malware, or use the mailbox "
                "to attack colleagues and partners. Treat this as an active "
                "attack until proven otherwise.")
    if counts["MEDIUM"]:
        return ("These messages show suspicious traits but no confirmed "
                "compromise. Review before delivery to prevent them becoming a "
                "successful attack.")
    return ("No business impact is expected from these messages.")


def _kpi_row(counts: dict[str, int], results: list[AnalysisResult],
             iocs: dict[str, Any]) -> str:
    cards = [
        ("critical", counts["CRITICAL"], "Critical"),
        ("high", counts["HIGH"], "High"),
        ("medium", counts["MEDIUM"], "Medium"),
        ("low", counts["LOW"], "Low"),
        ("info", counts["INFO"], "Info"),
    ]
    cells = "".join(
        f'<div class="kpi {cls}"><div class="n">{n}</div>'
        f'<div class="l">{label}</div></div>'
        for cls, n, label in cards)
    extra = [
        ("", len(results), "Messages"),
        ("", len(iocs.get("urls", [])), "Links"),
        ("", len(iocs.get("domains", [])), "Domains"),
        ("", len(iocs.get("file_hashes", [])), "Attachments"),
    ]
    cells += "".join(
        f'<div class="kpi {cls}"><div class="n">{n}</div>'
        f'<div class="l">{label}</div></div>'
        for cls, n, label in extra)
    return f'<div class="kpis">{cells}</div>'


def _exec_summary(results: list[AnalysisResult], iocs: dict[str, Any]) -> str:
    ex = _aggregate_executive(results)
    cls = _sev_class(_overall_severity(results))
    score = ex["risk_score"]
    actions = "".join(f"<li>{_e(a)}</li>" for a in ex["actions"])
    return f"""
<section id="summary" class="section">
  <h2>Executive summary</h2>
  <div class="verdict-card {cls}">
    <div class="scorewrap">
      <div class="score">{score}<small>/ 100 risk</small></div>
      <div class="bar"><span style="width:{min(100, max(0, score))}%;
        background:var(--{'critical' if cls in ('critical','high') else cls})"></span></div>
    </div>
    <div>
      <div class="big">{_e(ex['verdict'])}</div>
      <p class="reason">{_e(ex['reason'])}</p>
    </div>
  </div>
  <div class="grid-3">
    <div class="panel"><h4>What we found</h4><p>{_e(ex['what_we_found'])}</p></div>
    <div class="panel"><h4>Why this matters</h4><p>{_e(ex['impact'])}</p></div>
    <div class="panel"><h4>Recommended actions</h4>
      <ul class="actions">{actions}</ul></div>
  </div>
  {_kpi_row(ex['counts'], results, iocs)}
</section>"""


def _cover(meta: ReportMeta, results: list[AnalysisResult]) -> str:
    banner = ""
    if meta.classification:
        banner = f'<div class="classification">{_e(meta.classification)}</div>'
    scope = ", ".join(_e(r.message.source_path or "<memory>") for r in results)
    mode = "URL expansion enabled (network used)" if meta.expand \
        else "Offline analysis (no network requests)"
    fields = [
        ("Case / ticket", meta.case_id or "—"),
        ("Prepared by", meta.analyst or "—"),
        ("Prepared for", meta.organization or "—"),
        ("Generated", meta.generated),
        ("Tool", f"{TOOL_NAME} {TOOL_VERSION}"),
        ("Analysis mode", mode),
    ]
    meta_cells = "".join(
        f'<div class="m"><div class="k">{_e(k)}</div>'
        f'<div class="v">{_e(v)}</div></div>' for k, v in fields)
    return f"""
{banner}
<header class="cover">
  <div class="wrap">
    <div class="kicker">Email threat analysis</div>
    <h1>{_e(meta.title)}</h1>
    <div class="sub">Scope: {scope}</div>
    <div class="meta-grid">{meta_cells}</div>
  </div>
</header>"""


def _toc() -> str:
    return """
<nav class="toc">
  <div class="wrap">
    <a href="#summary">Executive summary</a>
    <a href="#messages">Messages</a>
    <a href="#iocs">Indicators</a>
    <a href="#appendix">Method &amp; glossary</a>
    <span class="spacer"></span>
    <button class="print-btn" onclick="window.print()">Print / PDF</button>
  </div>
</nav>"""


def _auth_table(message: Message) -> str:
    if not message.auth:
        return ""
    rows = ""
    for entry in message.auth:
        result_cls = "result-" + _e(entry.result.lower())
        trusted = ('<span class="trusted">Trusted</span>' if entry.trusted
                   else '<span class="untrusted">Not trusted</span>')
        source = entry.source or ""
        note = entry.explanation or _AUTH_GLOSSARY.get(entry.mechanism.lower(), "")
        rows += (
            f"<tr><td class='mono'>{_e(entry.mechanism.upper())}</td>"
            f"<td class='{result_cls}'>{_e(entry.result)}</td>"
            f"<td class='mono'>{_e(entry.domain or '—')}</td>"
            f"<td>{trusted}</td>"
            f"<td class='mono'>{_e(source or '—')}</td>"
            f"<td>{_e(note)}</td></tr>")
    return f"""
    <h4 style="margin:20px 0 0;font-size:14px;text-transform:uppercase;
      letter-spacing:.05em;color:var(--muted)">Authentication</h4>
    <table>
      <thead><tr><th>Check</th><th>Result</th><th>Domain</th>
        <th>Trust</th><th>Source header</th><th>What it means</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>"""


def _finding_card(finding) -> str:
    cls = _sev_class(finding.severity)
    tags = "".join(f'<span class="chip tag">{_e(t)}</span> '
                   for t in finding.tags)
    meta_bits = []
    if finding.location:
        meta_bits.append(f"Where: <span class='mono'>{_e(finding.location)}</span>")
    meta_bits.append(f"Category: {_e(_CATEGORY_LABEL.get(finding.category, finding.category))}")
    if finding.mitre:
        meta_bits.append(
            f'ATT&amp;CK: <a href="{_e(_mitre_url(finding.mitre))}" '
            f'target="_blank" rel="noopener">{_e(finding.mitre)}</a>')
    if tags:
        meta_bits.append(tags)
    meta_html = " &nbsp;·&nbsp; ".join(meta_bits)

    why = ""
    if finding.why:
        why = (f'<div class="callout why"><span class="lbl">Why this matters'
               f'</span><p>{_e(finding.why)}</p></div>')
    action = ""
    if finding.action:
        action = (f'<div class="callout action"><span class="lbl">Recommended '
                  f'action</span><p>{_e(finding.action)}</p></div>')
    evidence = ""
    if finding.evidence and finding.evidence.strip():
        evidence = (f'<details class="evidence"><summary>Show evidence</summary>'
                    f'<pre>{_e(finding.evidence)}</pre></details>')
    detail = f'<p class="detail">{_e(finding.detail)}</p>' if finding.detail else ""
    return (
        f'<article class="finding {cls}" data-sev="{cls}">'
        f'<header><span class="chip {cls}">{_e(finding.severity.label)}</span>'
        f'<h4>{_e(finding.title)}</h4></header>'
        f'{detail}{why}{action}'
        f'<div class="metaline">{meta_html}</div>{evidence}</article>')


def _findings_block(message: Message) -> str:
    findings = sorted_findings(message)
    if not findings:
        return ('<p class="empty">No suspicious indicators were found in this '
                'message.</p>')
    grouped: dict[str, list] = {}
    for finding in findings:
        grouped.setdefault(finding.category, []).append(finding)
    out = []
    for category, items in grouped.items():
        label = _CATEGORY_LABEL.get(category, category)
        cards = "".join(_finding_card(f) for f in items)
        out.append(f'<div class="cat"><h4>{_e(label)} ({len(items)})</h4>{cards}</div>')
    return "".join(out)


def _attachment_table(message: Message) -> str:
    records = message.extra.get("attachments", []) or []
    if not records:
        return ""
    rows = ""
    for record in records:
        hashes = (record or {}).get("hashes") or {}
        sha = hashes.get("sha256", "")
        rows += (
            f"<tr><td class='mono'>{_e(record.get('filename', '?'))}</td>"
            f"<td>{_e(record.get('content_type', '') or '—')}</td>"
            f"<td>{_e(record.get('type_description') or record.get('type') or '—')}</td>"
            f"<td>{_e(record.get('size', 0))}</td>"
            f"<td class='mono'>{_e(sha)}<br>"
            f"<button class='copy' data-copy='{_e(sha)}'>copy sha256</button></td>"
            f"</tr>")
    return f"""
    <h4 style="margin:22px 0 0;font-size:14px;text-transform:uppercase;
      letter-spacing:.05em;color:var(--muted)">Attachments ({len(records)})</h4>
    <table>
      <thead><tr><th>Name</th><th>Declared type</th><th>Real type</th>
        <th>Size</th><th>SHA-256</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>"""


def _message_section(result: AnalysisResult, index: int) -> str:
    message = result.message
    label, reason = guidance.verdict(message, result.errors)
    cls = _sev_class(message.severity)
    findings = sorted_findings(message)

    identity = [
        ("Subject", message.subject or "(no subject)"),
        ("From", message.sender or ", ".join(message.from_addresses) or "—"),
        ("Reply-To", ", ".join(message.reply_to) or "—"),
        ("Return-Path", message.return_path or "—"),
        ("To", ", ".join(message.to) or "—"),
        ("Date", message.date or "—"),
        ("Message-ID", message.message_id or "—"),
        ("Format", message.source_format),
    ]
    id_cells = "".join(
        f"<tr><th style='width:130px'>{_e(k)}</th><td>{_e(v)}</td></tr>"
        for k, v in identity)

    errors = ""
    if result.errors:
        items = "".join(f"<li>{_e(err)}</li>" for err in result.errors)
        errors = (f'<div class="errorbox" style="margin-top:14px">'
                  f'<strong>Analysis warnings</strong><ul>{items}</ul></div>')

    return f"""
<article class="message" id="message-{index}">
  <div class="message-head" style="display:flex;justify-content:space-between;
    gap:14px;flex-wrap:wrap;align-items:baseline">
    <div>
      <h3>Message {index}: {_e(message.subject or '(no subject)')}</h3>
      <div class="path">{_e(message.source_path or '<memory>')}</div>
    </div>
    <span class="chip {cls}">{_e(label)} · {_e(message.severity.label)}</span>
  </div>
  <table>{id_cells}</table>
  {_auth_table(message)}
  <h4 style="margin:24px 0 0;font-size:14px;text-transform:uppercase;
    letter-spacing:.05em;color:var(--muted)">Findings ({len(findings)})</h4>
  {_findings_block(message)}
  {_attachment_table(message)}
  {errors}
</article>"""


def _messages_section(results: list[AnalysisResult]) -> str:
    body = "".join(_message_section(r, i + 1) for i, r in enumerate(results))
    return f"""
<section id="messages" class="section">
  <h2>Message analysis</h2>
  <p class="empty">Findings are grouped by category. Each carries a plain-language
  explanation, a recommended action, its location inside the message and the raw
  evidence.</p>
  {body}
</section>"""


def _ioc_section(iocs: dict[str, Any]) -> str:
    def copy_btn(value: str) -> str:
        return (f"<button class='copy' data-copy=\"{_e(value)}\">copy</button>")

    def table(title: str, headers: list[str], rows: list[str], empty: str) -> str:
        if not rows:
            return f'<h4 style="margin-top:20px">{_e(title)}</h4><p class="empty">{_e(empty)}</p>'
        head = "".join(f"<th>{_e(h)}</th>" for h in headers)
        return (f'<h4 style="margin-top:20px">{_e(title)} ({len(rows)})</h4>'
                f"<table><thead><tr>{head}</tr></thead><tbody>"
                + "".join(rows) + "</tbody></table>")

    url_rows = []
    for item in iocs.get("urls", []):
        url_rows.append(
            f"<tr><td class='mono'>{_e(item.get('url',''))} {copy_btn(item.get('url',''))}</td>"
            f"<td>{_e(item.get('scheme',''))}</td>"
            f"<td class='mono'>{_e(item.get('registrable') or item.get('host') or '')}</td>"
            f"<td>{_e(item.get('source',''))}</td></tr>")
    domain_rows = [f"<tr><td class='mono'>{_e(d)} {copy_btn(d)}</td></tr>"
                   for d in iocs.get("domains", [])]
    ip_rows = [f"<tr><td class='mono'>{_e(ip)} {copy_btn(ip)}</td></tr>"
               for ip in iocs.get("ip_addresses", [])]
    email_rows = [f"<tr><td class='mono'>{_e(a)} {copy_btn(a)}</td></tr>"
                  for a in iocs.get("email_addresses", [])]
    hash_rows = []
    for item in iocs.get("file_hashes", []):
        sha = item.get("sha256", "")
        hash_rows.append(
            f"<tr><td class='mono'>{_e(item.get('filename','?'))}</td>"
            f"<td>{_e(item.get('type',''))}</td>"
            f"<td class='mono'>{_e(sha)} {copy_btn(sha)}</td></tr>")

    source_rows = []
    for item in iocs.get("sources", []):
        source_rows.append(
            f"<tr><td class='mono'>{_e(item.get('path',''))}</td>"
            f"<td class='mono'>{_e(item.get('sha256',''))} "
            f"{copy_btn(item.get('sha256',''))}</td></tr>")

    parts = [
        table("Links (URLs)", ["URL", "Scheme", "Domain", "Where found"],
              url_rows, "No links were found."),
        table("Domains", ["Domain"], domain_rows, "No domains were found."),
        table("IP addresses", ["Address"], ip_rows, "No IP addresses were found."),
        table("Email addresses", ["Address"], email_rows,
              "No email addresses were found."),
        table("File hashes", ["File", "Type", "SHA-256"], hash_rows,
              "No attachments were found."),
        table("Evidence integrity (input files)", ["Source", "SHA-256"],
              source_rows, "No source hash is available."),
    ]
    return f"""
<section id="iocs" class="section">
  <h2>Indicators of compromise</h2>
  <p class="empty">Copy these values directly into a blocklist, email rule or
  threat-hunting query. Each is an artefact used by the sender.</p>
  {''.join(parts)}
</section>"""


def _appendix(meta: ReportMeta, results: list[AnalysisResult]) -> str:
    legend_rows = "".join(
        f"<tr><td><span class='chip {_sev_class(s)}'>{_e(s.label)}</span></td>"
        f"<td>{_e(text)}</td></tr>"
        for s, text in [
            (Severity.CRITICAL, "Active attack: code execution, credential theft "
                                "or a hostile payload. Treat as compromised."),
            (Severity.HIGH, "Strong phishing or malware indicator. Block and "
                            "investigate."),
            (Severity.MEDIUM, "Suspicious pattern; review before delivery."),
            (Severity.LOW, "Minor anomaly; note but not urgent."),
            (Severity.INFO, "Context only; no immediate risk."),
        ])
    command = f"<p class='mono'>{_e(meta.command)}</p>" if meta.command else ""
    return f"""
<section id="appendix" class="section">
  <h2>Method, severity and glossary</h2>
  <div class="panel">
    <h4>How to read the severity rating</h4>
    <table><tbody>{legend_rows}</tbody></table>
  </div>
  <div class="panel" style="margin-top:16px">
    <h4>Methodology</h4>
    <p>The report is produced by static analysis of the supplied message(s).
    The tool parses headers and routing, authenticates SPF/DKIM/DMARC claims,
    compares sender identities, extracts and normalises every link, inspects the
    HTML body for hidden and active content, and performs format-specific
    forensics on attachments (executables, shortcuts, Office documents, PDFs,
    images and archives). Findings are ranked by severity and explained in plain
    language. No content is uploaded.</p>
    <p>Analysis mode: {_e('URL expansion enabled' if meta.expand else 'fully offline')}.
    {'URL expansion sends outbound requests and should only be used when authorised.'
     if meta.expand else 'No outbound network requests were made.'}</p>
    {command}
  </div>
  <div class="panel" style="margin-top:16px">
    <h4>Limitations</h4>
    <ul>
      <li>A clean result is not proof of safety: it means no known indicators
      were present at analysis time.</li>
      <li>Reputation, sandbox detonation and endpoint data are out of scope;
      pair this report with those sources for a final decision.</li>
      <li>Attachment hashes are provided so the files can be checked against
      current threat intelligence.</li>
    </ul>
  </div>
  <div class="panel" style="margin-top:16px">
    <h4>Glossary</h4>
    <dl class="glossary">
      <dt>SPF</dt><dd>Lists which servers may send mail for a domain.</dd>
      <dt>DKIM</dt><dd>A cryptographic signature proving a message was not
      altered in transit.</dd>
      <dt>DMARC</dt><dd>Sets policy when SPF or DKIM fail, and ties the visible
      sender to the authenticated domain.</dd>
      <dt>Lookalike / typosquat domain</dt><dd>A domain that imitates a trusted
      brand with small spelling changes.</dd>
      <dt>Homoglyph</dt><dd>A character that looks like another but belongs to a
      different alphabet, used to fake a domain.</dd>
      <dt>IOC</dt><dd>Indicator of compromise: a concrete artefact such as a
      URL, domain or file hash.</dd>
      <dt>ATT&amp;CK</dt><dd>MITRE's catalogue of attacker techniques; each
      finding links to the relevant one where known.</dd>
    </dl>
  </div>
  <footer class="report">
    Generated by {_e(TOOL_NAME)} {_e(TOOL_VERSION)} on {_e(meta.generated)}.
    {_e(len(results))} message(s) analysed. This document contains potentially
    hostile content rendered safely; do not open recovered attachments outside a
    sandbox.
  </footer>
</section>"""


def render_report(results: list[AnalysisResult],
                  meta: ReportMeta | None = None) -> str:
    """Render every analysed message as one self-contained HTML document."""
    meta = meta or ReportMeta()
    if not results:
        results = []
    iocs = merge_iocs(results)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="{_e(TOOL_NAME)} {_e(TOOL_VERSION)}">
<title>{_e(meta.title)}</title>
<style>{_CSS}</style>
</head>
<body>
{_cover(meta, results)}
{_toc()}
<div class="wrap">
{_exec_summary(results, iocs)}
{_messages_section(results) if results else '<p class="empty">No messages analysed.</p>'}
{_ioc_section(iocs)}
{_appendix(meta, results)}
</div>
<script>{_JS}</script>
</body>
</html>
"""
