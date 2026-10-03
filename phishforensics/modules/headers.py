"""Header survey plus SPF / DKIM / DMARC verdict extraction.

The single most important idea in this module: *where a verdict came from
matters as much as the verdict itself.*

``Authentication-Results`` is a header inside the message. Any attacker can add
one that says ``spf=pass dkim=pass dmarc=pass``. It is only trustworthy if a
``Received:`` header from infrastructure you control corroborates it. By
contrast ``Received-SPF`` and the ``DKIM-Signature`` are stamped by the
verification agents (``Authentication-Results-Original`` is likewise attacker
controlled, while ``Received-SPF`` is added by the receiver's SPF agent).
"""

from __future__ import annotations

import re
from email.utils import getaddresses, parsedate_to_datetime

from ..model import AuthResult, Category, Finding, Message, Severity
from ..util import decode_mime_words, one_line

# --- Received chain -------------------------------------------------------

_RECEIVED_KEYS = ("from", "by", "with", "id", "for", "ip", "ipv4", "ipv6")


def parse_received(value: str) -> dict[str, object]:
    """Pull the labelled tokens out of one ``Received:`` header.

    Handles the two shapes real MTAs emit: RFC 5321 ``from A by B with C id D``
    and the trace style ``...; Fri, 3 Oct 2026 09:12:44 +0000``.
    """
    info: dict[str, object] = {"raw": value}
    head = value.split(";", 1)[0]
    parts = head.split()
    lowered = [p.lower() for p in parts]
    for key in _RECEIVED_KEYS:
        if key in lowered:
            idx = lowered.index(key)
            if idx + 1 < len(parts):
                info.setdefault(key, parts[idx + 1])
    # protocol token such as "ESMTP" appears right after "with"
    if "with" in lowered:
        idx = lowered.index("with")
        if idx + 1 < len(parts):
            info.setdefault("protocol", parts[idx + 1])
    if ";" in value:
        tail = value.split(";", 1)[1].strip()
        info["date"] = tail
    ipv4 = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", value)
    ipv6 = re.findall(r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b", value)
    if ipv4:
        info["ip"] = ipv4[0]
    elif ipv6:
        info["ip"] = ipv6[0]
    return info


def analyse_received_chain(message: Message) -> None:
    received = message.get_all("received")
    chain = [parse_received(decode_mime_words(v)) for v in received]
    # Message headers read top-down = newest first. Index from the oldest.
    chain.reverse()
    message.received_chain = chain
    if not chain:
        message.add_finding(Finding(
            Severity.MEDIUM, Category.HEADERS, "No Received headers",
            "A message with no Received chain was not collected by a normal "
            "mail server, or the headers were stripped. Combined with a spoofed "
            "Authentication-Results block this is a strong signal of forgery.",
            evidence="(none present)", location="headers"))


# --- Authentication-Results ----------------------------------------------

_AUTH_RESULTS_HEADERS = (
    "authentication-results",
    "arc-authentication-results",
    "x-authentication-results",
    "x-original-authentication-results",
)

_METHOD_RE = re.compile(
    r"\b(?P<method>spf|dkim|dmarc|iprev|auth|domainkey)\s*=\s*"
    r"(?P<result>[a-z]+)",
    re.IGNORECASE)

# RFC 8601 carries the domain in an explicit property rather than as a bare
# token, so these have to be read by name. Each mechanism has its own property.
_AUTH_PROPERTY_FOR = {
    "spf": ("smtp.mailfrom", "smtp.envelopefrom"),
    "dkim": ("header.d",),
    "domainkey": ("header.d",),
    "dmarc": ("header.from",),
    "auth": ("header.d", "smtp.mailfrom"),
    "iprev": ("iprev",),
}

_AUTH_PROPERTY_RE = re.compile(r"(?P<name>[\w.]+)\s*=\s*(?P<value>[^\s;]+)")

_HEADER_SPACING_RE = re.compile(r"^(\S+)\s*(?=[a-z]+=)", re.IGNORECASE)


def _domain_from_value(value: str) -> str:
    """Reduce a property value to a bare domain."""
    value = value.strip().strip("[]<>").lower()
    if "@" in value:
        value = value.rsplit("@", 1)[-1]
    return value.strip("[]<>()\"'")


def _domain_for(segment: str, method: str) -> str:
    """Find the domain an auth-result segment is actually about.

    ``spf=fail smtp.mailfrom=billing@evil.test`` is a statement about
    evil.test, not about a domain called "smtp.mailfrom". Reading the token
    that happens to follow the result produced exactly that wrong answer.
    """
    properties = {name.lower(): value for name, value in
                  _AUTH_PROPERTY_RE.findall(segment)}
    for wanted in _AUTH_PROPERTY_FOR.get(method, ()):
        if wanted in properties:
            return _domain_from_value(properties[wanted])
    # Some senders still append a bare domain. Accept it only when it is a
    # standalone token, i.e. not the left half of another name=value pair.
    for token in segment.split():
        if "=" in token or not token:
            continue
        if re.fullmatch(r"[a-z0-9][a-z0-9.\-]*\.[a-z]{2,}", token, re.IGNORECASE):
            return _domain_from_value(token)
    return ""


def _normalise_auth_results_blob(blob: str) -> list[tuple[str, str, str]]:
    """Return (method, result, domain) triples from one AR header value."""
    out = []
    matches = list(_METHOD_RE.finditer(blob))
    for index, match in enumerate(matches):
        method = match.group("method").lower()
        result = match.group("result").lower()
        # The segment belonging to this result runs until the next mechanism.
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(blob)
        segment = blob[start:end]
        out.append((method, result, _domain_for(segment, method)))
    return out


def extract_auth_results(message: Message) -> None:
    """Collect every authentication verdict, tracking whether it is forgeable."""
    for header_name in _AUTH_RESULTS_HEADERS:
        for value in message.get_all(header_name):
            text = decode_mime_words(value)
            folded = _HEADER_SPACING_RE.sub(r"\1 ", text)
            scope = header_name.split("-")[0]
            # `Authentication-Results` is attacker-controlled. ARC results are
            # protected by the ARC chain signature, so they are stronger evidence.
            if header_name == "arc-authentication-results":
                trust = "ARC chain signed; resettable by forwarding"
                is_trusted = True
            elif header_name == "authentication-results":
                trust = "FORGEABLE: travels inside the message body of headers"
                is_trusted = False
            else:
                trust = "non-standard header, unverified"
                is_trusted = False
            for method, result, domain in _normalise_auth_results_blob(folded):
                message.auth.append(AuthResult(
                    mechanism=method, result=result, domain=domain,
                    source=header_name, trusted=is_trusted,
                    explanation=trust, extra={"scope": scope}))


def parse_received_spf(message: Message) -> None:
    """``Received-SPF`` is added by the receiver, so it is strong evidence."""
    for value in message.get_all("received-spf"):
        text = " ".join(decode_mime_words(value).split())
        match = re.match(r"^(pass|fail|softfail|neutral|none|temperror|permerror|unknown)\b",
                         text, re.IGNORECASE)
        result = match.group(1).lower() if match else "unknown"
        client = ""
        cmatch = re.search(r"client-ip=([0-9a-fA-F.:]+)", text)
        if cmatch:
            client = cmatch.group(1)
        identity = ""
        imatch = re.search(r"identity=([^\s;]+)", text)
        if imatch:
            identity = imatch.group(1)
        message.auth.append(AuthResult(
            mechanism="spf", result=result, domain=identity, source="Received-SPF",
            trusted=True, explanation="stamped by the receiving MTA",
            extra={"client_ip": client, "raw": text[:500]}))


def parse_dkim_signature(message: Message) -> None:
    """Read ``DKIM-Signature`` for the signing domain, selector and flags.

    Absent flags are the interesting part: no ``s=`` means no subdomain policy
    delegation, no ``a=`` other than ``rsa-sha256`` means weak crypto, and
    ``v=1`` with no ``t=`` is normal while a huge ``t=`` is unusual.
    """
    for value in message.get_all("dkim-signature"):
        tags = _parse_dkim_tags(value)
        if not tags:
            continue
        message.auth.append(AuthResult(
            mechanism="dkim",
            result="signed",
            domain=tags.get("d", "").lower(),
            source="DKIM-Signature",
            trusted=True,
            explanation="signature block present; validity requires a verifier",
            extra={
                "s": tags.get("s", ""), "a": tags.get("a", ""), "v": tags.get("v", ""),
                "bh": tags.get("bh", "")[:32], "l": tags.get("l", ""),
                "t": tags.get("t", ""), "flags": sorted(tags.keys()),
            }))
        weak = tags.get("a", "rsa-sha256").lower() in ("rsa-sha1", "sha1", "rsa-md5", "md5")
        if weak:
            message.add_finding(Finding(
                Severity.MEDIUM, Category.AUTH, "DKIM uses a weak algorithm",
                f"a={tags.get('a')} is cryptographically deprecated; some receivers "
                "will reject or ignore the signature.",
                evidence=value[:200], location="DKIM-Signature"))
        if tags.get("l") and tags.get("l", "0").isdigit() and int(tags["l"]) > 0:
            message.add_finding(Finding(
                Severity.LOW, Category.AUTH, "DKIM body length is limited (l= tag)",
                "A non-zero l= means the signature covers only part of the body; "
                "content after that offset can be modified without breaking it.",
                evidence=f"l={tags['l']}", location="DKIM-Signature"))


def _parse_dkim_tags(value: str) -> dict[str, str]:
    text = " ".join(decode_mime_words(value).split())
    # Collapse folded whitespace so "d=example.com s=sel" survives.
    text = re.sub(r"\s+", " ", text)
    tags: dict[str, str] = {}
    for match in re.finditer(r"(\b[a-zA-Z])=([^;]+)", text):
        key = match.group(1).lower()
        if key in tags:
            tags[key] = tags[key] + " " + match.group(2).strip()
        else:
            tags[key] = match.group(2).strip()
    return tags


def dmarc_alignment(from_domain: str, auth_results: list[AuthResult]) -> dict:
    """Check SPF/DKIM alignment against the From domain, per RFC 7489.

    Relaxed alignment: organisational domains must match (subdomains allowed).
    Strict alignment: exact match required. DMARC passes if *either* mechanism
    passes *and* aligns.
    """
    from .net_util import registrable_domain

    from_org = registrable_domain(from_domain)
    spf = [a for a in auth_results if a.mechanism == "spf" and a.domain]
    dkim = [a for a in auth_results if a.mechanism == "dkim" and a.domain and a.result == "signed"]

    relaxed = any(registrable_domain(a.domain) == from_org for a in spf + dkim if from_org)
    strict = any(a.domain.lower() == (from_domain or "").lower() for a in spf + dkim)
    spf_domains = [a.domain for a in spf]
    dkim_domains = [a.domain for a in dkim]
    return {
        "from_domain": from_domain,
        "from_registrable": from_org,
        "spf_domains": spf_domains,
        "dkim_domains": dkim_domains,
        "relaxed_aligned": relaxed,
        "strict_aligned": strict,
        "spf_aligned": bool(from_org) and any(registrable_domain(d) == from_org for d in spf_domains),
        "dkim_aligned": bool(from_org) and any(registrable_domain(d) == from_org for d in dkim_domains),
    }


def summarise_auth(message: Message, from_domain: str) -> dict:
    """Fold every collected verdict into one per-mechanism summary + findings."""
    summary: dict[str, dict] = {}
    for mechanism in ("spf", "dkim", "dmarc"):
        entries = [a for a in message.auth if a.mechanism == mechanism]
        trusted = [a for a in entries if a.trusted]
        chosen = trusted or entries
        chosen_sorted = sorted(chosen, key=lambda a: (a.result != "pass", not a.trusted))
        primary = chosen_sorted[0] if chosen_sorted else None
        summary[mechanism] = {
            "result": primary.result if primary else "absent",
            "domain": primary.domain if primary else "",
            "source": primary.source if primary else "",
            "trusted": bool(primary.trusted) if primary else False,
            "all": [a.to_dict() for a in entries],
            "conflicting": len({a.result for a in entries}) > 1,
        }

    align = dmarc_alignment(from_domain, message.auth)
    summary["alignment"] = align

    for mechanism in ("spf", "dkim", "dmarc"):
        block = summary[mechanism]
        result = block["result"]
        if result in ("fail", "softfail", "permerror", "temperror"):
            message.add_finding(Finding(
                Severity.HIGH if mechanism == "dmarc" else Severity.MEDIUM,
                Category.AUTH, f"{mechanism.upper()} {result}",
                _auth_explanation(mechanism, result),
                evidence=f"domain={block['domain'] or 'n/a'} source={block['source']}",
                location=block["source"] or mechanism))
        elif result == "absent":
            message.add_finding(Finding(
                Severity.LOW, Category.AUTH, f"No {mechanism.upper()} verdict present",
                f"Nothing in the headers records a {mechanism.upper()} check. "
                "Absence is normal for internal or unsigned mail, but combined "
                "with a lookalike From domain it means nothing vouched for this sender.",
                location=mechanism))
        if block["conflicting"]:
            message.add_finding(Finding(
                Severity.MEDIUM, Category.AUTH, f"Conflicting {mechanism.upper()} verdicts",
                "Multiple hops disagree about the result. This is common after "
                "forwarding (ARC) but also happens when a message passes some "
                "checks upstream and fails others downstream.",
                evidence="; ".join(f"{a.result}@{a.domain or '?'} via {a.source}"
                                   for a in [x for x in message.auth if x.mechanism == mechanism]),
                location=mechanism))

    # Untrusted-but-passing is the classic phishing tell.
    for mechanism in ("spf", "dkim", "dmarc"):
        block = summary[mechanism]
        if block["result"] == "pass" and not block["trusted"]:
            message.add_finding(Finding(
                Severity.HIGH, Category.AUTH,
                f"{mechanism.upper()} 'pass' asserted only by an untrusted header",
                "The claim comes from a header the sender controls, so it is "
                "self-issued. Verify against Received-SPF / DKIM-Signature from "
                "your own logs before believing it.",
                evidence=f"{block['source']} reported {mechanism}={block['result']}",
                location=block["source"], tags=["forged-header"]))

    if (summary["dmarc"]["result"] == "pass" and not align["relaxed_aligned"]
            and (align["spf_domains"] or align["dkim_domains"])):
        message.add_finding(Finding(
            Severity.HIGH, Category.AUTH, "DMARC pass but no alignment",
            f"From domain is {align['from_domain']!r} while SPF/DKIM report "
            f"{align['spf_domains'] + align['dkim_domains']}. Per RFC 7489 that is "
            "not a DMARC pass, so the claimed pass is inconsistent.",
            evidence=f"from={align['from_domain']} spf={align['spf_domains']} dkim={align['dkim_domains']}",
            location="authentication"))

    return summary


def _auth_explanation(mechanism: str, result: str) -> str:
    texts = {
        ("spf", "fail"): "The connecting server is not authorised by the From domain's SPF record. This is expected for spoofed mail.",
        ("spf", "softfail"): "SPF soft-failed: the policy exists but does not authorise this server.",
        ("dkim", "fail"): "The DKIM signature did not verify: the body or headers were altered in transit, or the key is revoked.",
        ("dmarc", "fail"): "DMARC failed, so the receiver is expected to quarantine or reject. A message that reached you despite this usually means your filter is lenient or the verdict was forged.",
        ("dmarc", "permerror"): "DMARC permerror: the _dmarc record exists but is unusable.",
    }
    return texts.get((mechanism, result), f"{mechanism.upper()} returned {result}.")


# --- generic header observations -----------------------------------------

_SUSPICIOUS_HEADERS = {
    "x-mailer": ("Mailer fingerprint", Severity.INFO),
    "x-originating-ip": ("Real client IP leaked by a webmail provider", Severity.MEDIUM),
    "x-originating-email": ("Sender address leaked by a webmail provider", Severity.HIGH),
    "x-forefront-antispam-report": ("Exchange anti-spam report (reveals internal verdict)", Severity.LOW),
    "x-microsoft-antispam": ("Exchange anti-spam report", Severity.LOW),
    "x-spam-status": ("Spam filter verdict", Severity.LOW),
    "x-spam-score": ("Spam filter score", Severity.LOW),
    "x-spamd-result": ("Spamd verdict", Severity.LOW),
    "x-authentication-results": ("Non-standard authentication header", Severity.LOW),
    "x-enigmid": ("Internal message id, suggests a gateway rewrite", Severity.INFO),
    "x-apr": ("Apache mod_jk routing header", Severity.INFO),
    "x-spf-headers": ("Header added by a spam filter", Severity.LOW),
}

_URL_HEADER_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def inspect_headers(message: Message) -> None:
    """Look for header-level oddities that are cheap to check and hard to fake."""
    analyse_received_chain(message)
    extract_auth_results(message)
    parse_received_spf(message)
    parse_dkim_signature(message)

    for name, values in message.header_map.items():
        if name in _SUSPICIOUS_HEADERS:
            title, severity = _SUSPICIOUS_HEADERS[name]
            message.add_finding(Finding(
                severity, Category.HEADERS, title,
                f"The {name} header is worth correlating against your own logs; "
                "it is emitted by specific gateways and mail clients.",
                evidence=one_line(values[0], 240), location=name))

    # Missing standard headers.
    for required in ("date", "message-id", "from"):
        if not message.has(required):
            message.add_finding(Finding(
                Severity.LOW, Category.HEADERS, f"Missing {required.title()} header",
                f"A legitimate mail client always stamps {required}. Its absence "
                "suggests hand-crafted or header-stripped mail.",
                location="headers"))

    # Subject tricks.
    subject = message.subject or ""
    if not subject.strip():
        message.add_finding(Finding(
            Severity.MEDIUM, Category.HEADERS, "Empty subject line",
            "Blank subjects are a common way to bypass keyword filters and to "
            "force the reader to open the message before showing anything.",
            location="Subject"))
    else:
        for label, pattern, severity, why in (
            ("subject fakes a reply", r"^\s*(?:re|fw|fwd|aw|sv)\s*[:\]]", Severity.LOW,
             "Reply/forward prefixes are used to make a first contact look like an ongoing thread."),
            ("subject claims an unread message", r"\[\s*external\s*\]|\[\s*unread\s*\]|external\s+sender", Severity.MEDIUM,
             "External-sender tags are added by some filters; forging them is a social engineering trick."),
            ("subject contains zero-width characters", r"[\u200b-\u200f\ufeff\u00ad]", Severity.MEDIUM,
             "Invisible characters in the subject break keyword matching and can hide text."),
            ("subject is padded with spaces", r"^\s{3,}|\s{4,}$", Severity.LOW,
             "Leading/trailing whitespace pads the subject so it is truncated on narrow clients."),
        ):
            if re.search(pattern, subject, re.IGNORECASE):
                message.add_finding(Finding(
                    severity, Category.HEADERS, label.capitalize(), why,
                    evidence=repr(subject[:120]), location="Subject"))

    if subject and re.search(r"https?://|www\.|\S+\.(?:com|net|org|ru|cn|xyz|top|info)\b",
                             subject, re.IGNORECASE):
        message.add_finding(Finding(
            Severity.MEDIUM, Category.HEADERS, "URL in the subject line",
            "Marketing senders avoid bare URLs in subjects because they trip spam "
            "filters. A bare link in the subject is a strong phishing indicator.",
            evidence=one_line(subject, 200), location="Subject"))

    # Header-injection shape: newlines inside a single logical header value.
    # Folding is normal and expected in the structured MIME headers and in
    # Received, so only the headers where a continuation line has no legitimate
    # meaning are reported. Flagging a folded Content-Type was pure noise.
    routinely_folded = {
        "content-type", "content-disposition", "content-transfer-encoding",
        "content-id", "content-description", "mime-version",
        "received", "dkim-signature", "authentication-results",
        "arc-authentication-results", "arc-message-signature", "arc-seal",
        "x-authentication-results", "x-original-authentication-results",
        "list-unsubscribe", "list-help", "list-subscribe",
    }
    for name, value in message.raw_headers:
        if "\n" not in value and "\r" not in value:
            continue
        if name.strip().lower() in routinely_folded:
            continue
        message.add_finding(Finding(
            Severity.LOW, Category.HEADERS, f"Multi-line value in {name}",
            "The header is folded or contains embedded newlines. Legitimate "
            "clients fold long headers; unexpected folding can hide content "
            "from some parsers (header smuggling).",
            evidence=repr(value[:160]), location=name))

    # Route / account headers.
    for name in ("x-originating-ip", "x-originating-email", "x-actual-sender",
                 "x-sender-ip", "x-mailer-ip"):
        for value in message.get_all(name):
            for url in _URL_HEADER_RE.findall(value):
                message.extra.setdefault("header_urls", []).append({"header": name, "url": url})

    # Return-Path ownership is often the giveaway: MAIL FROM on a spoofed From.
    from .net_util import registrable_domain

    if message.return_path:
        rp_domain = message.return_path.rsplit("@", 1)[-1].split(">")[0].lower()
        if message.from_addresses and "@" in message.from_addresses[0]:
            from_domain = message.from_addresses[0].rsplit("@", 1)[-1]
            rp_reg = registrable_domain(rp_domain)
            from_reg = registrable_domain(from_domain)
            if rp_reg and from_reg and rp_reg != from_reg:
                message.extra["return_path_mismatch"] = {
                    "return_path": message.return_path, "from_domain": from_domain}


def check_date_consistency(message: Message) -> None:
    """A Date far in the past/future, or older than the first hop, is suspicious."""
    if not message.date:
        return
    try:
        parsed = parsedate_to_datetime(message.date)
    except (TypeError, ValueError):
        message.add_finding(Finding(
            Severity.LOW, Category.HEADERS, "Unparseable Date header",
            "The Date header could not be parsed, which means it was crafted by "
            "hand or written by a broken client.",
            evidence=repr(message.date[:120]), location="Date"))
        return
    if parsed is None:
        return
    from datetime import datetime, timezone

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    delta_days = (now - parsed).total_seconds() / 86400.0
    if delta_days > 730:
        message.add_finding(Finding(
            Severity.LOW, Category.HEADERS, "Date header is years old",
            f"The message claims to have been sent {int(delta_days)} days ago. "
            "Replayed old mail with a fresh Date is a way to defeat "
            "recent-message heuristics.",
            evidence=message.date, location="Date"))
    elif delta_days < -1:
        message.add_finding(Finding(
            Severity.MEDIUM, Category.HEADERS, "Date header is in the future",
            "A future timestamp indicates a deliberately falsified clock, often "
            "used to control expiry of a link or to confuse timeline analysis.",
            evidence=message.date, location="Date"))

    if message.received_chain:
        oldest = message.received_chain[0]
        stamp = oldest.get("date")
        if stamp:
            try:
                hop = parsedate_to_datetime(str(stamp))
                if hop and hop.tzinfo is None:
                    hop = hop.replace(tzinfo=timezone.utc)
                if hop and hop > parsed:
                    message.add_finding(Finding(
                        Severity.MEDIUM, Category.HEADERS, "Date predates the first Received hop",
                        "The oldest server hop claims to have handled the message "
                        "before the sender's own Date claims it was written. One of "
                        "the two is forged.",
                        evidence=f"Date={message.date} | hop={stamp}",
                        location="Date / Received"))
            except (TypeError, ValueError):
                pass