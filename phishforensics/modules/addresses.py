"""Compare every address in the envelope: From, Reply-To, Return-Path.

The central question is *which domain actually controls the reply path*. A
message claiming to be from ``paypal.com`` while ``Reply-To`` points at
``paypal-security.ru`` is stealing credentials regardless of how well the From
header is formatted. Return-Path is compared too, because the MAIL FROM domain
is what SPF authorises -- so From != Return-Path is exactly the condition SPF
is designed to catch.
"""

from __future__ import annotations

import re

from ..model import Category, Finding, Message, Severity
from ..util import decode_mime_words
from .net_util import (
    detect_address_obfuscation, deobfuscate_domain, find_homoglyphs, from_ascii_host,
    is_known_legitimate_domain, parse_address, registrable_domain, skeleton,
    to_ascii_host, typosquat_candidates,
)

# Local parts that should never appear in a legitimate From header.
SUSPICIOUS_LOCAL_PARTS = {
    "postmaster": None, "abuse": None, "noreply": None, "no-reply": None,
    "donotreply": None, "do-not-reply": None, "bounce": None, "bounces": None,
    "mailer-daemon": None, "automated": None, "notification": None,
}

FREE_MAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "hotmail.com",
    "outlook.com", "live.com", "msn.com", "aol.com", "icloud.com", "me.com",
    "mac.com", "protonmail.com", "proton.me", "pm.me", "mail.com", "gmx.com",
    "mail.ru", "yandex.ru", "yandex.com", "zoho.com", "fastmail.com",
    "tutanota.com", "qq.com", "163.com", "126.com", "naver.com", "web.de",
}

BULK_LOCAL_RE = re.compile(r"^(?:noreply|no[-_.]?reply|donotreply|do[-_.]?not[-_.]?reply|"
                           r"notifications?|alerts?|updates?|news|newsletter|"
                           r"mailer|automated|system|admin|support|careers|"
                           r"jobs|billing|accounts|payments?|verify|security)[0-9._-]*$",
                           re.IGNORECASE)


def _describe(value: str) -> dict[str, str]:
    parsed = parse_address(decode_mime_words(value or ""))
    return parsed


def analyse_addresses(message: Message) -> None:
    """Populate ``message.extra['addresses']`` and emit comparison findings."""
    from_values = message.get_all("From") or message.from_addresses
    from_parsed = [_describe(v) for v in from_values]
    reply_parsed = [_describe(v) for v in (message.get_all("Reply-To") or [])]
    return_parsed = _describe(message.return_path) if message.return_path else {}
    sender_parsed = _describe(message.sender) if message.sender else {}

    message.extra["addresses"] = {
        "from": from_parsed,
        "reply_to": reply_parsed,
        "return_path": return_parsed,
        "sender": sender_parsed,
    }

    from_domain = from_parsed[0]["domain"] if from_parsed else ""
    reply_domains = [r["domain"] for r in reply_parsed if r["domain"]]
    return_domain = return_parsed.get("domain", "")
    sender_domain = sender_parsed.get("domain", "")

    from_reg = registrable_domain(from_domain) if from_domain else ""
    reply_regs = {registrable_domain(d) for d in reply_domains if d}
    return_reg = registrable_domain(return_domain) if return_domain else ""

    message.extra["domain_map"] = {
        "from": from_domain,
        "from_registrable": from_reg,
        "sender": sender_domain,
        "sender_registrable": registrable_domain(sender_domain) if sender_domain else "",
        "reply_to": reply_domains,
        "reply_to_registrable": sorted(reply_regs),
        "return_path": return_domain,
        "return_path_registrable": return_reg,
    }

    # ---- 1. Sender header vs From header -------------------------------
    if sender_domain and from_domain and sender_domain.lower() != from_domain.lower():
        message.add_finding(Finding(
            Severity.HIGH, Category.ADDRESSES, "Sender and From domains differ",
            "The Sender: header is the only address the sending MTA will accept "
            "bounces for, while From: is display text the sender fully controls. "
            "When they diverge, replies and bounces go somewhere else.",
            evidence=f"Sender={sender_domain} From={from_domain}",
            location="Sender / From"))

    # ---- 2. Reply-To divergence ---------------------------------------
    if reply_domains:
        mismatch = [d for d in reply_domains
                    if from_reg and registrable_domain(d) != from_reg]
        if mismatch:
            for domain in mismatch:
                message.add_finding(Finding(
                    Severity.HIGH, Category.ADDRESSES,
                    "Reply-To points to a different organisation",
                    f"Replying goes to {domain}, not to {from_domain}. This is "
                    "the payload of credential-harvesting mail: the user reads "
                    "the From, the client honours the Reply-To. Treat the "
                    "Reply-To domain as the real sender.",
                    evidence=f"From={from_domain} Reply-To={domain} "
                             f"(registrable {from_reg} vs {registrable_domain(domain)})",
                    location="Reply-To", tags=["reply-to-redirect"]))
                for hit in ([] if is_known_legitimate_domain(domain)
                            else typosquat_candidates(domain)[:2]):
                    message.add_finding(Finding(
                        Severity.HIGH, Category.ADDRESSES,
                        f"Reply-To domain imitates {hit['brand']}",
                        f"{hit['detail']}. The reply-to host is a lookalike of a "
                        "brand the message is pretending to be.",
                        evidence=f"{domain} -> {hit['brand']}", location="Reply-To"))
                if reply_regs and from_reg and registrable_domain(domain) != registrable_domain(
                        next(iter(reply_regs))):
                    message.add_finding(Finding(
                        Severity.MEDIUM, Category.ADDRESSES,
                        "Multiple Reply-To domains present",
                        "Several Reply-To addresses in different domains means "
                        "delivery of the reply is split or load-balanced between "
                        "attacker and legitimate infrastructure.",
                        evidence=", ".join(reply_domains), location="Reply-To"))
        else:
            message.extra.setdefault("notes", []).append(
                "Reply-To matches the From organisation.")

    # ---- 3. Return-Path divergence (SPF territory) --------------------
    if return_reg and from_reg and return_reg != from_reg:
        # A +detail/+bounce sub-address is normal for mailing lists, so only
        # raise a signal when the Return-Path is absent or unrelated.
        if return_reg.split(".")[0] in ("bounce", "bounces", "list", "mailer"):
            message.extra.setdefault("notes", []).append(
                "Return-Path uses a bounce/mailing-list domain, which is normal.")
        else:
            message.add_finding(Finding(
                Severity.MEDIUM, Category.ADDRESSES,
                "Return-Path domain differs from the From domain",
                f"MAIL FROM was {return_reg} while the header claims {from_reg}. "
                "SPF checks MAIL FROM, not From:, so a mismatch here is exactly "
                "what SPF fails on -- and it means the bounce address belongs "
                "to the attacker.",
                evidence=f"Return-Path={message.return_path} From={from_domain}",
                location="Return-Path"))

    # ---- 4. Per-address deep checks ------------------------------------
    for label, parsed_list in (("From", from_parsed), ("Reply-To", reply_parsed),
                               ("Return-Path", [return_parsed] if return_parsed else []),
                               ("Sender", [sender_parsed] if sender_parsed else [])):
        for parsed in parsed_list:
            _inspect_one(message, label, parsed, from_reg)


def _inspect_one(message: Message, header: str, parsed: dict[str, str],
                 from_reg: str) -> None:
    domain = parsed.get("domain", "")
    local = parsed.get("local", "")
    display = parsed.get("display", "")

    if not parsed.get("address"):
        if parsed.get("raw"):
            message.add_finding(Finding(
                Severity.LOW, Category.ADDRESSES, f"Unparseable {header} address",
                "The address could not be parsed as local@domain, which can hide "
                "the real recipient.",
                evidence=repr(parsed["raw"][:160]), location=header))
        return

    # Homoglyphs / IDN
    if domain:
        for hit in find_homoglyphs(domain):
            message.add_finding(Finding(
                Severity.CRITICAL, Category.ADDRESSES,
                f"Non-ASCII lookalike character in the {header} domain",
                f"Character {hit['display']} renders as '{hit['looks_like']}' but is "
                f"{hit['unicode_name']}. This defeats visual inspection and most "
                "string-based filters while still resolving to an attacker domain.",
                evidence=f"domain={domain} char={hit['display']} "
                         f"at index {hit['index']}",
                location=header, tags=["homoglyph"]))

        ascii_host, notes = to_ascii_host(domain)
        if notes and any("punycode" in n for n in notes):
            message.add_finding(Finding(
                Severity.HIGH, Category.ADDRESSES,
                f"Punycode domain in {header}",
                "The domain contains non-ASCII characters encoded as punycode. "
                f"It renders as {from_ascii_host(ascii_host)[0]!r} but resolves as "
                f"{ascii_host}. Punycode is the standard way to smuggle a "
                "lookalike past a reader who cannot spot confusables.",
                evidence=f"{domain} -> {ascii_host}",
                location=header, tags=["idn"]))

        scripts = _mixed_scripts(domain)
        if len(scripts) > 1:
            message.add_finding(Finding(
                Severity.MEDIUM, Category.ADDRESSES,
                f"Mixed Unicode scripts in the {header} domain",
                "Domains combine characters from more than one script, which no "
                "legitimate brand domain does.",
                evidence=f"{domain}: {scripts}", location=header))

        if _has_ip_literal(domain):
            message.add_finding(Finding(
                Severity.CRITICAL, Category.ADDRESSES,
                f"{header} domain is a bare IP address",
                "No domain name means no certificate name to check and no SPF "
                "policy to consult. Phishing mail addressed to an IP literal is "
                "almost always malicious.",
                evidence=parsed["address"], location=header, tags=["ip-literal"]))

        if _has_embedded_url(domain) or _has_embedded_url(local):
            message.add_finding(Finding(
                Severity.CRITICAL, Category.ADDRESSES,
                f"URL embedded in the {header} address",
                "The address field contains an http(s) URL. Clients and gateways "
                "disagree on which part is the address, so the visible text and "
                "the actual destination differ.",
                evidence=parsed["address"], location=header))

        # Brand impersonation. A sub-label on a genuinely owned brand domain is
        # normal and must not read as impersonation of another brand.
        typo_hits = ([] if is_known_legitimate_domain(domain)
                     else typosquat_candidates(domain)[:3])
        for hit in typo_hits:
            if hit["brand"] in domain.lower():
                continue
            message.add_finding(Finding(
                Severity.HIGH, Category.ADDRESSES,
                f"{header} domain imitates {hit['brand']}",
                f"{hit['detail']}. Legitimate {hit['brand']} mail never arrives "
                "from a different registrable domain.",
                evidence=f"{domain} vs {hit['brand']} ({hit['relation']})",
                location=header, tags=["typosquat"]))

        deobf = deobfuscate_domain(domain)
        if deobf != domain and registrable_domain(deobf) == from_reg and from_reg:
            message.add_finding(Finding(
                Severity.CRITICAL, Category.ADDRESSES,
                f"Obfuscated {header} domain resolves to {from_reg}",
                "Bracketed or escaped characters are only there to hide the real "
                f"domain from filters. Decoded, it is {deobf} -- the same brand "
                "the message claims to be from.",
                evidence=f"{domain} -> {deobf}", location=header,
                tags=["deobfuscation"]))

        # Free-mail provider used for a corporate persona
        if domain in FREE_MAIL and header in ("From", "Reply-To") and from_reg not in FREE_MAIL:
            message.add_finding(Finding(
                Severity.LOW, Category.ADDRESSES,
                f"Corporate-looking {header} on a free mail provider",
                f"{domain} is a consumer mailbox provider. Bulk mail impersonating "
                "an organisation rarely uses one, but it does happen.",
                evidence=parsed["address"], location=header))

    # Local part analysis
    if local:
        if BULK_LOCAL_RE.match(local):
            message.extra.setdefault("notes", []).append(
                f"{header} local part '{local}' is a typical no-reply/automated name.")
        if len(local) > 64:
            message.add_finding(Finding(
                Severity.LOW, Category.ADDRESSES, f"Overlong local part in {header}",
                f"The local part is {len(local)} characters; RFC 5321 caps it at "
                "64, so some parsers will truncate or reject it differently.",
                evidence=parsed["address"], location=header))
        if re.search(r"[\u200b-\u200f\ufeff\u00ad\u2060-\u2069]", local + parsed.get("domain", "")):
            message.add_finding(Finding(
                Severity.CRITICAL, Category.ADDRESSES,
                f"Invisible character inside the {header} address",
                "Zero-width characters inside an address make two visually "
                "identical strings different to a mail client, so the reply goes "
                "somewhere unexpected.",
                evidence=repr(parsed["address"]), location=header,
                tags=["invisible"]))

    for note in detect_address_obfuscation(parsed.get("raw", "")):
        if note == "display name precedes the real address":
            continue  # normal, ubiquitous, not a finding
        message.add_finding(Finding(
            Severity.HIGH, Category.ADDRESSES, f"Address obfuscation in {header}",
            f"The {header} address uses a parsing trick ({note}). These exist "
            "solely to make the address look like one thing to the reader and "
            "another to the mail client.",
            evidence=repr(parsed.get("raw", ""))[:200], location=header,
            tags=["obfuscation"]))

    # Display name vs address: the classic "PayPal" name on an evil domain
    if display and domain:
        ascii_display, _ = to_ascii_host(display)
        folded = skeleton(ascii_display.replace(" ", ""))
        if len(folded) >= 4:
            for brand in _brands_in_display(display):
                if registrable_domain(domain) == registrable_domain(brand):
                    continue
                if brand in folded:
                    message.add_finding(Finding(
                        Severity.MEDIUM, Category.ADDRESSES,
                        f"Display name claims {brand} but the domain is {domain}",
                        "The display name is the only thing most users verify. A "
                        "brand name in the display name paired with an unrelated "
                        "domain is a deliberate impersonation.",
                        evidence=f'"{display}" <{parsed["address"]}>',
                        location=header, tags=["display-name-spoof"]))


_BRAND_IN_DISPLAY = re.compile(
    r"\b(paypal|apple|icloud|microsoft|outlook|office\s*365|netflix|amazon|google|"
    r"gmail|facebook|instagram|whatsapp|linkedin|twitter|tiktok|dropbox|docusign|"
    r"adobe|we\s*transfer|wetransfer|coinbase|binance|metamask|kraken|revolut|wise|"
    r"chase|wells\s*fargo|bank\s*of\s*america|citibank|american\s*express|hsbc|"
    r"barclays|santander|royal\s*bank|visa|mastercard|fedex|ups|usps|dhl|royal\s*mail|"
    r"dropbox\s*sign|onedrive|sharepoint|verizon|t-mobile|comcast|xfinity|"
    r"steam|roblox|discord|telegram|zoom|okta|lastpass|1password|bitwarden|"
    r"norton|mcafee|kaspersky|irs|hmrc|gov|nhs)\b", re.IGNORECASE)


def _brands_in_display(display: str) -> list[str]:
    out = []
    for match in _BRAND_IN_DISPLAY.finditer(display or ""):
        out.append(re.sub(r"\s+", "", match.group(1)).lower())
    return [b for b in out if len(b) >= 4]


def _mixed_scripts(domain: str) -> dict[str, int]:
    from .net_util import detect_scripts
    return detect_scripts(domain)


def _has_ip_literal(domain: str) -> bool:
    from .net_util import is_ip
    cleaned = deobfuscate_domain(domain)
    return bool(cleaned) and is_ip(cleaned)


def _has_embedded_url(value: str) -> bool:
    return bool(re.search(r"(?:https?|ftp)://|www\.", value or "", re.IGNORECASE))


def summarise_domain_map(message: Message) -> str:
    """One-line verdict used by the report header."""
    dmap = message.extra.get("domain_map", {})
    if not dmap:
        return "(no addresses)"
    parts = [f"From={dmap.get('from') or '-'}"]
    if dmap.get("sender"):
        parts.append(f"Sender={dmap['sender']}")
    reply = dmap.get("reply_to") or []
    parts.append(f"Reply-To={','.join(reply) if reply else '-'}")
    parts.append(f"Return-Path={dmap.get('return_path') or '-'}")
    return "  ".join(parts)