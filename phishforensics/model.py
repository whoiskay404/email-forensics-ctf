"""Core data model: findings, severity, and the normalized message container.

Every analysis module emits :class:`Finding` objects. That single funnel is what
lets the report layer correlate evidence across modules (for example, "the From
domain is a lookalike" plus "the reply-to is a different domain entirely").
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Ordered so ``max()`` over a list of findings is meaningful."""

    INFO = 10
    LOW = 20
    MEDIUM = 40
    HIGH = 60
    CRITICAL = 80

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @property
    def color(self) -> str:
        return {
            Severity.INFO: "cyan",
            Severity.LOW: "blue",
            Severity.MEDIUM: "yellow",
            Severity.HIGH: "dark_orange",
            Severity.CRITICAL: "bold red",
        }[self]


# Category identifiers. Kept as plain strings so JSON output stays readable and
# a downstream consumer can grep for a category without importing this module.
class Category:
    HEADERS = "headers"
    AUTH = "authentication"
    ADDRESSES = "addresses"
    URLS = "urls"
    ATTACHMENTS = "attachments"
    HTML = "html"
    BODY = "body"
    IOC = "ioc"


@dataclass
class Finding:
    """One piece of evidence, with enough context to judge it yourself.

    ``detail`` should explain *why* it matters, not merely what was seen. A tired
    analyst at 2am should not have to re-derive intent from raw bytes.
    """

    severity: Severity
    category: str
    title: str
    detail: str = ""
    evidence: str = ""
    location: str = ""
    mitre: str = ""
    tags: list[str] = field(default_factory=list)
    # Plain-language fields filled in by the guidance layer. ``detail`` is written
    # for an analyst; ``why``/``action`` are written for a busy executive who has
    # to decide what to do about it without parsing technical jargon.
    why: str = ""
    action: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        d["severity_value"] = int(self.severity)
        return d

    def __str__(self) -> str:
        where = f" [{self.location}]" if self.location else ""
        return f"{self.severity.label}: {self.title}{where}"


@dataclass
class Attachment:
    """A normalized attachment record, independent of container format."""

    filename: str
    content_type: str = ""
    size: int = 0
    data: bytes = b""
    part_index: int | None = None
    content_id: str = ""
    is_inline: bool = False
    content_disposition: str = ""
    raw_header_source: str = "eml"
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    size_entropy: float = 0.0
    findings: list[Finding] = field(default_factory=list)

    def compute_hashes(self) -> None:
        if not self.data:
            return
        self.md5 = hashlib.md5(self.data).hexdigest()
        self.sha1 = hashlib.sha1(self.data).hexdigest()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.size = len(self.data)

    @property
    def extension(self) -> str:
        name = self.filename or ""
        if "." not in name:
            return ""
        return "." + name.rsplit(".", 1)[1].lower()


@dataclass
class AuthResult:
    """Authentication verdict for a single mechanism.

    ``source`` records *which header* the verdict came from, which matters a
    lot: ``Authentication-Results`` travels inside the message and is trivially
    forged by an attacker, whereas ``Received-SPF`` is stamped by the receiving
    MTA and is far harder to spoof.
    """

    mechanism: str  # spf | dkim | dmarc
    result: str  # pass | fail | neutral | none | softfail | temperror | ...
    domain: str = ""
    explanation: str = ""
    source: str = ""
    trusted: bool = True
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def passed(self) -> bool | None:
        if self.result in ("pass",):
            return True
        if self.result in ("fail", "softfail", "permerror", "temperror", "none"):
            return False
        return None  # neutral / unknown: no verdict either way

    def to_dict(self) -> dict[str, Any]:
        return {
            "mechanism": self.mechanism,
            "result": self.result,
            "domain": self.domain,
            "explanation": self.explanation,
            "source": self.source,
            "trusted": self.trusted,
            **({"extra": self.extra} if self.extra else {}),
        }


@dataclass
class Message:
    """Format-agnostic view of one email."""

    subject: str = ""
    raw_headers: list[tuple[str, str]] = field(default_factory=list)
    header_map: dict[str, list[str]] = field(default_factory=dict)
    sender: str = ""
    from_addresses: list[str] = field(default_factory=list)
    reply_to: list[str] = field(default_factory=list)
    return_path: str = ""
    to: list[str] = field(default_factory=list)
    cc: list[str] = field(default_factory=list)
    date: str = ""
    message_id: str = ""
    received_chain: list[dict[str, Any]] = field(default_factory=list)
    body_text: str = ""
    html_bodies: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    source_path: str = ""
    source_format: str = "eml"
    raw_bytes: bytes = b""
    findings: list[Finding] = field(default_factory=list)
    auth: list[AuthResult] = field(default_factory=list)
    sections: dict[str, Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    # -- header helpers ---------------------------------------------------
    def get_all(self, name: str) -> list[str]:
        return list(self.header_map.get(name.lower(), []))

    def get(self, name: str, default: str = "") -> str:
        vals = self.get_all(name)
        return vals[0] if vals else default

    def has(self, name: str) -> bool:
        return name.lower() in self.header_map

    def add_finding(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        return finding

    def header_value(self, name: str) -> str:
        """Case-insensitive single header lookup over the raw ordered list."""
        target = name.lower()
        for key, value in self.raw_headers:
            if key.lower() == target:
                return value
        return ""

    @property
    def severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    def score(self) -> int:
        """Rough phishing-likeness score, 0-100.

        Weighted by severity but sub-linear in the count, so a message with 50
        INFO findings does not outrank one with a single CRITICAL DDE payload.
        """
        if not self.findings:
            return 0
        weights = {
            Severity.INFO: 1,
            Severity.LOW: 3,
            Severity.MEDIUM: 7,
            Severity.HIGH: 15,
            Severity.CRITICAL: 30,
        }
        raw = sum(weights[f.severity] for f in self.findings)
        return int(min(100, round(100 * (1 - 2.718281828 ** (-raw / 45.0)))))