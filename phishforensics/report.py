"""Report rendering.

Two output shapes, one source of truth:

* ``render_text`` -- a Rich console report for a human reading a terminal;
* ``to_json``     -- the full machine-readable structure for tooling or a
  scoring harness.

The JSON is deliberately a superset of what the terminal shows. A terminal view
has to truncate something; a scoring harness must not lose evidence, so
truncation happens only in the Rich layer and never in the dict that gets
serialised.
"""

from __future__ import annotations

import io
import json
from typing import Any

from .analyzer import AnalysisResult, sorted_findings
from .model import Category, Message, Severity


def _recording_console(width: int) -> tuple[Any, io.StringIO]:
    """A Rich console that captures output instead of writing to the terminal.

    A Console built without ``file=`` writes to live stdout *and* keeps a record,
    so returning ``export_text()`` would print the whole report twice. Writing
    into a StringIO makes the returned string the only output.
    """
    from rich.console import Console

    buffer = io.StringIO()
    return Console(width=width, record=True, file=buffer,
                   force_terminal=False, no_color=False, soft_wrap=False), buffer

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_CATEGORY_LABEL = {
    Category.ATTACHMENTS: "Attachments",
    Category.AUTH: "Authentication",
    Category.HEADERS: "Headers",
    Category.ADDRESSES: "Addresses",
    Category.URLS: "URLs",
    Category.HTML: "HTML body",
    Category.BODY: "Body",
    Category.IOC: "Indicators",
}


def _verdict(message: Message) -> tuple[str, str]:
    """A one-line judgement. Says what was found, not a generic score."""
    severity = message.severity
    critical = sum(1 for f in message.findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in message.findings if f.severity == Severity.HIGH)
    if severity == Severity.CRITICAL:
        return ("MALICIOUS", "active payload or credential theft; treat as hostile")
    if severity == Severity.HIGH:
        return ("SUSPICIOUS", f"{high} high and {critical} critical indicator(s) present")
    if severity == Severity.MEDIUM:
        return ("SUSPICIOUS", "several weak signals that combine into a phishing pattern")
    if severity == Severity.LOW:
        return ("LOW RISK", "minor anomalies only")
    if message.findings:
        return ("INCONCLUSIVE", "only informational observations")
    return ("NO INDICATORS", "nothing in this message stood out")


def _result_verdict(result: AnalysisResult) -> tuple[str, str]:
    """Verdict for a whole result, accounting for a failed load.

    Without this an unreadable file is reported as "NO INDICATORS", which reads
    as a clean bill of health for a message that was never actually read.
    """
    if any(error.startswith("load ") for error in result.errors):
        first = next(e for e in result.errors if e.startswith("load "))
        detail = first.split("LoadError:", 1)[-1].strip() or first
        return ("NOT ANALYSED", f"the message could not be read: {detail}")
    return _verdict(result.message)


def render_text(result: AnalysisResult, width: int = 110,
                show_body: bool = False, max_evidence: int = 400) -> str:
    """Render one analysed message as a report string."""
    try:
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
    except Exception:
        return _render_plain(result, show_body=show_body, max_evidence=max_evidence)

    message = result.message
    console, _buffer = _recording_console(width)
    verdict, reason = _result_verdict(result)

    # ---- header -----------------------------------------------------------
    header = Table.grid(padding=(0, 2))
    header.add_column(style="bold", no_wrap=True)
    header.add_column(overflow="fold")
    header.add_row("file", message.source_path or "<memory>")
    header.add_row("format", message.source_format)
    header.add_row("subject", message.subject or "(no subject)")
    header.add_row("from", message.sender or ", ".join(message.from_addresses) or "(none)")
    if message.reply_to:
        header.add_row("reply-to", ", ".join(message.reply_to))
    if message.return_path:
        header.add_row("return-path", message.return_path)
    header.add_row("date", message.date or "(none)")
    if message.message_id:
        header.add_row("message-id", message.message_id)

    console.print(Panel(header, title=f"[bold]{verdict}[/bold]", subtitle=reason,
                        border_style=_SEVERITY_STYLE[message.severity],
                        expand=False))

    # ---- authentication ---------------------------------------------------
    if message.auth:
        auth = Table(title="Authentication", title_justify="left", expand=False,
                     show_lines=False)
        auth.add_column("mechanism")
        auth.add_column("result")
        auth.add_column("domain")
        auth.add_column("trusted?", no_wrap=True)
        auth.add_column("evidence", overflow="fold")
        # Deliberately not named ``result``: that is the AnalysisResult argument.
        for entry in message.auth:
            mark = "yes" if entry.trusted else "NO"
            if entry.source and not entry.trusted:
                mark += f" ({entry.source})"
            colour = {"pass": "green", "fail": "red", "softfail": "yellow",
                      "neutral": "yellow", "none": "red", "temperror": "red",
                      "permerror": "red"}.get(entry.result.lower(), "white")
            auth.add_row(entry.mechanism.upper(),
                         Text(entry.result, style=colour),
                         entry.domain or "-", mark,
                         entry.explanation or entry.source or "")
        console.print(auth)

    # ---- findings by severity --------------------------------------------
    findings = sorted_findings(message)
    if findings:
        console.print()
        console.print(f"[bold]Findings ({len(findings)})[/bold]")
        grouped: dict[str, list] = {}
        for finding in findings:
            grouped.setdefault(finding.category, []).append(finding)
        for category, items in grouped.items():
            label = _CATEGORY_LABEL.get(category, category)
            console.print(f"\n[bold]{label}[/bold]")
            for finding in items:
                style = _SEVERITY_STYLE.get(finding.severity, "white")
                head = Text()
                head.append(f"{finding.severity.label:>8}  ", style=style)
                head.append(finding.title, style="bold" if finding.severity >= Severity.HIGH else "")
                console.print(head)
                if finding.detail:
                    console.print(Text("          " + finding.detail, style="white"))
                if finding.location:
                    console.print(Text(f"          where: {finding.location}", style="dim"))
                if finding.tags:
                    console.print(Text("          tags: " + ", ".join(finding.tags), style="dim"))
                if finding.mitre:
                    console.print(Text(f"          ATT&CK: {finding.mitre}", style="dim"))
                if finding.evidence and max_evidence:
                    body = finding.evidence.strip()
                    if len(body) > max_evidence:
                        body = body[:max_evidence] + " ...[truncated in terminal]"
                    for line in body.splitlines():
                        console.print(Text("          | " + line, style="dim"))
    else:
        console.print("\n[green]No indicators found.[/green]")

    # ---- attachments ------------------------------------------------------
    records = message.extra.get("attachments", [])
    if records:
        table = Table(title=f"Attachments ({len(records)})", title_justify="left",
                      expand=False)
        table.add_column("name", overflow="fold")
        table.add_column("declared", overflow="fold")
        table.add_column("actual", overflow="fold")
        table.add_column("size", justify="right", no_wrap=True)
        table.add_column("sha256", overflow="fold")
        for record in records:
            hashes = record.get("hashes") or {}
            table.add_row(record.get("filename", "?"),
                          record.get("content_type", "") or "-",
                          record.get("type", "") or "-",
                          str(record.get("size", 0)),
                          hashes.get("sha256", "-")[:32])
        console.print()
        console.print(table)

    # ---- body text --------------------------------------------------------
    if show_body and message.body_text:
        console.print()
        console.print("[bold]Plain-text body[/bold]")
        console.print(Text(message.body_text.strip()[:4000], style="none"))

    if result.errors:
        console.print()
        console.print("[bold yellow]Analysis stages that failed[/bold yellow]")
        for error in result.errors:
            console.print(Text("  " + error, style="yellow"))

    return console.export_text()


def _render_plain(result: AnalysisResult, show_body: bool = False,
                  max_evidence: int = 400) -> str:
    """Fallback for environments without Rich."""
    message = result.message
    verdict, reason = _result_verdict(result)
    lines = [
        "=" * 72,
        f"{verdict}: {reason}",
        "=" * 72,
        f"file    : {message.source_path or '<memory>'}",
        f"format  : {message.source_format}",
        f"subject : {message.subject or '(no subject)'}",
        f"from    : {message.sender or ', '.join(message.from_addresses) or '(none)'}",
        f"reply-to: {', '.join(message.reply_to) or '-'}",
        f"return  : {message.return_path or '-'}",
        f"date    : {message.date or '-'}",
        "",
    ]
    if message.auth:
        lines.append("Authentication:")
        for entry in message.auth:
            trusted = "trusted" if entry.trusted else f"UNTRUSTED ({entry.source})"
            lines.append(f"  {entry.mechanism.upper():<7} {entry.result:<10} "
                         f"{entry.domain or '-':<28} {trusted}")
        lines.append("")
    findings = sorted_findings(message)
    lines.append(f"Findings ({len(findings)}):")
    if not findings:
        lines.append("  none")
    for finding in findings:
        lines.append(f"  [{finding.severity.label}] {finding.title}")
        if finding.detail:
            lines.append(f"      {finding.detail}")
        if finding.location:
            lines.append(f"      where: {finding.location}")
        if finding.evidence and max_evidence:
            body = finding.evidence.strip()[:max_evidence]
            for line in body.splitlines():
                lines.append(f"      | {line}")
        lines.append("")
    if show_body and message.body_text:
        lines.append("Plain-text body:")
        lines.append(message.body_text.strip()[:4000])
    if result.errors:
        lines.append("Stages that failed:")
        lines.extend(f"  {error}" for error in result.errors)
    return "\n".join(lines)


def to_json(result: AnalysisResult, indent: int = 2) -> str:
    """Serialise the complete analysis without truncating any evidence."""
    return json.dumps(result.to_dict(), indent=indent, ensure_ascii=False,
                      default=_fallback)


def _fallback(value: Any) -> Any:
    """Last-resort encoder for anything json cannot handle."""
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, set):
        return sorted(value)
    if isinstance(value, Severity):
        return value.name
    return str(value)


def render_results(results: list[AnalysisResult], width: int = 110,
                   show_body: bool = False,
                   max_evidence: int = 300) -> str:
    """Render several messages with a leading summary table."""
    if not results:
        return "No messages analysed."
    if len(results) == 1:
        return render_text(results[0], width=width, show_body=show_body,
                           max_evidence=max_evidence)

    try:
        from rich.table import Table
        from rich.text import Text
    except Exception:
        parts = [f"{len(results)} messages analysed"]
        for result in results:
            parts.append("")
            parts.append(_render_plain(result))
        return "\n".join(parts)

    console, _buffer = _recording_console(width)
    summary = Table(title=f"Analysed {len(results)} message(s)", title_justify="left",
                    expand=False)
    summary.add_column("file", overflow="fold")
    summary.add_column("verdict", no_wrap=True)
    summary.add_column("findings", justify="right", no_wrap=True)
    summary.add_column("top issue", overflow="fold")
    for result in results:
        findings = sorted_findings(result.message)
        verdict, _reason = _result_verdict(result)
        top = findings[0].title if findings else "-"
        summary.add_row(result.message.source_path or "<memory>", verdict,
                        str(len(findings)), top)
    console.print(summary)

    for result in results:
        console.print()
        console.print(render_text(result, width=width, show_body=show_body,
                                  max_evidence=max_evidence))
    return console.export_text()