"""End-to-end orchestration.

Runs every analysis module over a loaded message in a deliberate order, because
later stages depend on earlier ones: URL analysis wants to know which brands the
subject mentions, HTML analysis wants to know whether the mail also has a
text/plain part, and the final scoring wants all of it.

Nothing here makes a decision of its own beyond ordering; every finding comes
from a module. That keeps the modules independently testable and keeps severity
policy in one place instead of being smeared across parsers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from . import guidance
from .iocs import collect_iocs
from .loader import load_file, load_stdin
from .model import Finding, Message, Severity
from .modules.addresses import analyse_addresses, summarise_domain_map
from .modules.attachments import analyse_attachments
from .modules.headers import inspect_headers
from .modules.html_analysis import analyse_html
from .modules.urls import analyse_urls, collect_urls, expand_urls, url_summary


@dataclass
class AnalysisOptions:
    """Knobs the CLI exposes, kept here so the pipeline stays side-effect free."""

    expand_urls: bool = False
    timeout: float = 8.0
    max_redirects: int = 5
    user_agent: str = "Mozilla/5.0 (compatible; PhishForensics/1.0)"
    hash_attachments: bool = True


@dataclass
class AnalysisResult:
    message: Message
    options: AnalysisOptions = field(default_factory=AnalysisOptions)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.message.source_path,
            "source_format": self.message.source_format,
            "subject": self.message.subject,
            "sender": self.message.sender,
            "from_addresses": self.message.from_addresses,
            "reply_to": self.message.reply_to,
            "return_path": self.message.return_path,
            "date": self.message.date,
            "message_id": self.message.message_id,
            "severity": self.message.severity.name,
            "severity_label": self.message.severity.label,
            "score": self.message.score(),
            "findings": [f.to_dict() for f in sorted_findings(self.message)],
            "auth": [a.to_dict() for a in self.message.auth],
            "sections": self.message.sections,
            "attachments": self.message.extra.get("attachments", []),
            "errors": self.errors,
        }


# Findings are ranked most severe first, then by category so the report groups
# itself, and finally by title so repeated runs produce identical output.
_CATEGORY_ORDER = {
    "attachments": 0,
    "authentication": 1,
    "headers": 2,
    "addresses": 3,
    "urls": 4,
    "html": 5,
    "body": 6,
    "ioc": 7,
}


def sorted_findings(message: Message) -> list[Finding]:
    return sorted(
        message.findings,
        key=lambda f: (-int(f.severity),
                       _CATEGORY_ORDER.get(f.category, 99),
                       f.title,
                       f.location),
    )


def _stage(name: str, function: Callable[[], Any], errors: list[str]) -> None:
    """Run one analysis stage, recording failure instead of aborting the run.

    A malformed message should still produce every other section of the report.
    Losing the URL analysis because one attachment threw would make the tool
    less useful on exactly the hostile input it exists for.
    """
    try:
        function()
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all per stage
        errors.append(f"{name}: {type(exc).__name__}: {exc}")


def analyse_message(message: Message,
                    options: AnalysisOptions | None = None) -> AnalysisResult:
    """Run every module over one already-loaded message."""
    options = options or AnalysisOptions()
    result = AnalysisResult(message=message, options=options)
    errors = result.errors

    _stage("headers", lambda: inspect_headers(message), errors)
    _stage("addresses", lambda: analyse_addresses(message), errors)
    _stage("attachments", lambda: analyse_attachments(message), errors)
    _stage("html", lambda: analyse_html(message), errors)

    # URLs are collected first because live expansion needs the full list, and
    # the analysis pass needs whatever expansion produced.
    records = []
    _stage("collect_urls", lambda: records.extend(collect_urls(message)), errors)

    expansion: dict[str, str] = {}
    if options.expand_urls and records:
        _stage("expand_urls",
               lambda: expansion.update(expand_urls(
                   records, timeout=options.timeout,
                   user_agent=options.user_agent,
                   max_redirects=options.max_redirects)),
               errors)

    _stage("analyse_urls", lambda: analyse_urls(message, records, expansion), errors)

    if records:
        message.sections["urls"] = url_summary(records)

    # The explanation layer runs last, over every finding every module produced,
    # so it is impossible for a finding to reach a report without a plain-language
    # "why". It never adds or removes findings, so it cannot change the verdict.
    _stage("guidance", lambda: guidance.enrich(message), errors)

    message.sections["overview"] = _overview(message, records)
    message.sections["iocs"] = collect_iocs(message)
    message.sections["executive"] = guidance.build_executive(message, errors)
    return result


def _overview(message: Message, records) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for finding in message.findings:
        counts[finding.severity.name] = counts.get(finding.severity.name, 0) + 1
    return {
        "finding_count": len(message.findings),
        "by_severity": counts,
        "attachment_count": len(message.attachments),
        "html_part_count": len(message.html_bodies),
        "text_part_count": 1 if message.body_text else 0,
        "url_count": len(records),
        "has_multipart_alternative": bool(message.body_text and message.html_bodies),
        "domain_map": summarise_domain_map(message),
    }


def analyse_paths(paths: list[str],
                  options: AnalysisOptions | None = None) -> list[AnalysisResult]:
    """Analyse every message found at ``paths`` (files or directories)."""
    options = options or AnalysisOptions()
    results: list[AnalysisResult] = []
    for path in paths:
        try:
            messages = load_file(path)
        except Exception as exc:  # noqa: BLE001 - report and keep going
            stub = AnalysisResult(message=Message(), options=options)
            stub.errors.append(f"load {path}: {type(exc).__name__}: {exc}")
            stub.message.source_path = path
            results.append(stub)
            continue
        for message in messages:
            results.append(analyse_message(message, options))
    return results


def analyse_stdin(options: AnalysisOptions | None = None) -> list[AnalysisResult]:
    return [analyse_message(message, options)
            for message in load_stdin()]


def highest_severity(results: list[AnalysisResult]) -> Severity:
    if not results:
        return Severity.INFO
    return max((r.message.severity for r in results), key=int)