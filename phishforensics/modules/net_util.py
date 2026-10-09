"""Domain, address and IP intelligence primitives.

Everything here is deliberately offline: no network lookups, no reputation
services. The techniques are the ones that work fully disconnected --
structural comparison of names, IDNA decoding, confusable detection and
distance-to-brand measurement.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Iterable

from ..util import levenshtein

try:
    import tldextract
    _TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
except Exception:  # pragma: no cover
    _TLD_EXTRACT = None

# Minimal public-suffix fallback so registrable-domain extraction still works
# if tldextract is unavailable or its snapshot is missing.
_MULTI_PART_TLDS = {
    "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "co.jp", "ne.jp", "or.jp",
    "com.au", "net.au", "org.au", "co.nz", "com.br", "com.cn", "com.mx",
    "co.in", "co.za", "com.tr", "com.sg", "com.hk", "com.tw", "co.kr",
}
_DEFAULT_TLDS = {"com", "net", "org", "edu", "gov", "mil", "int", "io", "co",
                 "info", "biz", "dev", "app", "xyz", "top", "online", "site",
                 "shop", "store", "blog", "cloud", "tech", "space", "website",
                 "live", "me", "tv", "cc", "ru", "cn", "de", "uk", "fr", "jp",
                 "br", "in", "nl", "se", "no", "es", "it", "ch", "be", "at",
                 "cz", "dk", "fi", "pl", "pt", "ro", "hu", "ua", "tr", "gr",
                 "us", "ca", "au", "nz", "za", "kr", "il", "ae", "sa", "mx",
                 "eu", "asia", "pro", "name", "mobi", "cat", "asia", "tel",
                 "travel", "jobs", "aero", "coop", "museum"}

# Homoglyph sets: characters that render like an ASCII letter they are not.
_HOMOGLYPHS = {
    "a": "\u0430\u04d1\u0250\u1d43",          # cyrillic a
    "c": "\u0441\u0421",
    "e": "\u0435\u04bb",
    "i": "\u0456\u0438\u03b9",
    "j": "\u0458",
    "n": "\u0578\u043d",
    "o": "\u043e\u039e\u03bf",
    "p": "\u0440\u03c1",
    "s": "\u0455\u0501",
    "t": "\u0442",
    "x": "\u0445\u03c7",
    "y": "\u0443\u03c5",
    "d": "\u0501",
    "h": "\u04bb",
    "g": "\u0452",
    "q": "\u0563",
    "w": "\u04bf",
    "v": "\u03bd",
    "z": "\u03b6\u0437",
    "l": "\u04cf",
    "u": "\u0443",
    "k": "\u04aa",
    "m": "\u043c",
    "r": "\u0456",
}

# Unicode scripts that appear in ASCII-lookalike domains.
_SUSPICIOUS_RANGES = [
    (0x0370, 0x03FF, "Greek"),
    (0x0400, 0x04FF, "Cyrillic"),
    (0x0500, 0x052F, "Cyrillic Supplement"),
    (0x2DE0, 0x2DFF, "Cyrillic Extended-A"),
    (0xA640, 0xA69F, "Cyrillic Extended-B"),
    (0x1E00, 0x1EFF, "Latin Extended Additional"),
    (0xFF01, 0xFF5E, "Fullwidth Forms"),
    (0x0130, 0x0131, "Latin Extended-A"),
    (0x0250, 0x02FF, "IPA Extensions"),
]

# Brands most often impersonated in phishing. Short enough to keep distances
# meaningful, and deliberately biased toward words with confusable characters.
_BRAND_TARGETS = [
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "netflix",
    "amazon", "google", "gmail", "facebook", "instagram", "whatsapp", "linkedin",
    "twitter", "tiktok", "snapchat", "dropbox", "docusign", "adobe", "wetransfer",
    "we_transfer", "coinbase", "binance", "metamask", "blockchain", "kraken",
    "revolut", "wise", "chase", "wellsfargo", "bankofamerica", "citibank",
    "americanexpress", "hsbc", "barclays", "santander", "natwest", "lloyds",
    "royalbank", "hsbcbank", "visa", "mastercard", "discover", "chasebank",
    "fedex", "ups", "usps", "dhl", "royalmail", "dropboxsign", "onedrive",
    "sharepoint", "att", "verizon", "tmobile", "comcast", "xfinity", "spectrum",
    "steam", "epicgames", "roblox", "discord", "telegram", "signal", "zoom",
    "webex", "okta", "authy", "lastpass", "1password", "bitwarden", "norton",
    "mcafee", "kaspersky", "avast", "irs", "hmrc", "govuk", "nhs", "ssa",
]

# Registrable domains genuinely operated by the brands above. A sub-label on one
# of these is normal (``teams.microsoft.com``, ``login.paypal.com``) and must not
# be reported as a lookalike of an unrelated brand. Kept deliberately small and
# curated: an over-broad allowlist is a security hole, so only domains that are
# unambiguously owned by the brand are listed.
_KNOWN_LEGITIMATE_DOMAINS = {
    "microsoft.com", "office.com", "office365.com", "microsoftonline.com",
    "live.com", "outlook.com", "sharepoint.com", "onedrive.com", "windows.com",
    "google.com", "gmail.com", "youtube.com", "googlemail.com",
    "paypal.com", "apple.com", "icloud.com", "amazon.com", "amazonaws.com",
    "facebook.com", "instagram.com", "whatsapp.com", "linkedin.com",
    "twitter.com", "x.com", "tiktok.com", "dropbox.com", "docusign.com",
    "adobe.com", "wetransfer.com", "coinbase.com", "binance.com",
    "metamask.io", "blockchain.com", "kraken.com", "revolut.com", "wise.com",
    "chase.com", "wellsfargo.com", "bankofamerica.com", "citibank.com",
    "americanexpress.com", "hsbc.com", "hsbc.co.uk", "barclays.co.uk",
    "santander.com", "natwest.com", "lloydsbank.com", "royalbank.com",
    "visa.com", "mastercard.com", "discover.com", "fedex.com", "ups.com",
    "usps.com", "dhl.com", "royalmail.com", "verizon.com", "t-mobile.com",
    "comcast.com", "xfinity.com", "spectrum.com", "steampowered.com",
    "steamcommunity.com", "epicgames.com", "roblox.com", "discord.com",
    "telegram.org", "signal.org", "zoom.us", "webex.com", "okta.com",
    "authy.com", "lastpass.com", "1password.com", "bitwarden.com",
    "norton.com", "mcafee.com", "kaspersky.com", "avast.com",
    "irs.gov", "gov.uk", "nhs.uk",
}

# URL shorteners used to hide the true destination.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id",
    "lnkd.in", "ffm.to", "amzn.to", "youtu.be", "t.ly", "short.io", "bl.ink",
    "clck.ru", "v.gd", "x.co", "soo.gd", "u.to", "1url.com", "trib.al",
    "shrtco.de", "shrinke.me", "adf.ly", "bc.vc", "j.gs", "q.gs", "vzturl.com",
    "urx.cz", "smarturl.it", "linktr.ee", "surl.li", "trib.al", "shorturl.com",
    "spoo.me", "gplinks.in", "shrinkearn.com", "mcaf.ee", "dub.sh", "zpr.io",
    "shorturl.gg", "urlz.fr", "kutt.it", "chilp.it", "0x0.st", "anonfiles",
    "transfer.sh", "termbin.com", "0x0.st", "file.io", "gofile.io", "wetransfer",
    "tinyurl.hu", "urlz.fr", "shrturi.com", "gg.gg", "shorturl.gg", "1link.in",
    "apollo.app", "dub.co", "linklyhq.com", "snip.ly", "polr.co", "trib.al",
}

URL_SAFE_HOST = re.compile(r"^[a-z0-9](?:[a-z0-9\-_]{0,61}[a-z0-9])?$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# registrable domains
# ---------------------------------------------------------------------------

def _fallback_split(host: str) -> tuple[str, str, str]:
    """Public-suffix split without tldextract.

    For a two-label name the TLD is unknown, so no suffix is claimed and the
    whole host is returned as the registrable domain. Returning the last label
    instead would make ``base.test`` look like it belonged to ``test``.
    """
    labels = host.split(".")
    if len(labels) >= 3:
        last_two = ".".join(labels[-2:])
        if last_two in _MULTI_PART_TLDS:
            return ".".join(labels[:-3]), last_two, ".".join(labels[-2:])
        return ".".join(labels[:-2]), labels[-2], ".".join(labels[-2:])
    return "", "", host


def split_host(host: str) -> tuple[str, str, str]:
    """Return (subdomain, suffix, registrable_domain)."""
    if not host:
        return "", "", ""
    host = host.strip().strip(".").lower().rstrip(".")
    if not host or _is_ip(host):
        return "", "", host
    if _TLD_EXTRACT is not None:
        try:
            ext = _TLD_EXTRACT(host)
            if ext.suffix and ext.domain:
                sub = ".".join(ext.subdomain.split(".")) if ext.subdomain else ""
                reg = f"{ext.domain}.{ext.suffix}"
                return sub, ext.suffix.lower(), reg
            if ext.suffix:
                return "", ext.suffix.lower(), host
        except Exception:
            pass
    sub, suffix, reg = _fallback_split(host)
    return sub, suffix.lower(), reg


def registrable_domain(host: str) -> str:
    """Organisational domain (``example.co.uk`` for ``mail.example.co.uk``)."""
    return split_host(host)[2]


def is_known_legitimate_domain(host: str) -> bool:
    """True when the host belongs to a major brand's real domain.

    Used to suppress lookalike findings on sub-labels of a genuinely owned
    domain, such as ``teams.microsoft.com`` matching ``steam``. The check is on
    the registrable domain, so ``microsoft.com.evil.test`` is not exempt.
    """
    return registrable_domain(host) in _KNOWN_LEGITIMATE_DOMAINS


def is_ip(host: str) -> bool:
    return _is_ip(host)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip().strip("[]"))
        return True
    except ValueError:
        return False


def is_private_ip(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(host.strip().strip("[]"))
    except ValueError:
        return False
    return (addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_reserved or addr.is_multicast or addr.is_unspecified)


# ---------------------------------------------------------------------------
# IDN / confusables
# ---------------------------------------------------------------------------

def to_ascii_host(host: str) -> tuple[str, list[str]]:
    """Punycode-encode a Unicode host. Returns (ascii_host, notes)."""
    notes: list[str] = []
    host = (host or "").strip()
    if not host:
        return "", notes
    if any(ord(ch) > 127 for ch in host):
        notes.append("host contains non-ASCII characters")
    labels_out = []
    for label in host.rstrip(".").split("."):
        if not label:
            labels_out.append("")
            continue
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except UnicodeError:
            try:
                ascii_label = label.encode("punycode").decode("ascii")
                notes.append(f"label encoded via punycode: xn--{ascii_label}")
            except Exception:
                ascii_label = label
                notes.append(f"label could not be IDNA-encoded: {label!r}")
        if ascii_label.lower().startswith("xn--"):
            notes.append(f"punycode label: {ascii_label}")
        labels_out.append(ascii_label)
    return ".".join(labels_out), notes


def from_ascii_host(host: str) -> tuple[str, list[str]]:
    """Decode punycode labels back to Unicode for display. Returns (unicode, notes)."""
    notes: list[str] = []
    out = []
    for label in (host or "").split("."):
        if label.lower().startswith("xn--"):
            try:
                decoded = label.encode("ascii").decode("idna")
                out.append(decoded)
                notes.append(f"{label} decodes to {decoded!r}")
                continue
            except Exception:
                notes.append(f"{label} is punycode but failed to decode")
                out.append(label)
        else:
            out.append(label)
    return ".".join(out), notes


def detect_scripts(text: str) -> dict[str, int]:
    """Count characters per Unicode block, so mixed-script hosts stand out."""
    counts: dict[str, int] = {}
    for char in text or "":
        cp = ord(char)
        for lo, hi, name in _SUSPICIOUS_RANGES:
            if lo <= cp <= hi:
                counts[name] = counts.get(name, 0) + 1
                break
    return counts


def find_homoglyphs(host: str) -> list[dict[str, str]]:
    """Locate non-ASCII characters that visually mimic an ASCII letter."""
    out: list[dict[str, str]] = []
    lookup = {}
    for ascii_char, confusables in _HOMOGLYPHS.items():
        for ch in confusables:
            lookup.setdefault(ch, ascii_char)
    for index, char in enumerate(host or ""):
        if ord(char) > 127 and char in lookup:
            try:
                name = unicodedata.name(char)
            except Exception:
                name = f"U+{ord(char):04X}"
            out.append({
                "index": str(index),
                "char": char,
                "codepoint": f"U+{ord(char):04X}",
                "unicode_name": name,
                "looks_like": lookup[char],
                "display": f"'{char}' (U+{ord(char):04X}) looks like '{lookup[char]}'",
            })
    return out


def skeleton(host: str) -> str:
    """Fold confusables to ASCII so two visually identical names compare equal.

    ``раураl.com`` (Cyrillic) and ``paypal.com`` reduce to the same skeleton,
    which is exactly how the deception works.
    """
    lookup = {}
    for ascii_char, confusables in _HOMOGLYPHS.items():
        for ch in confusables:
            lookup[ch] = ascii_char
    folded = "".join(lookup.get(ch, ch) for ch in (host or "").lower())
    return "".join(ch for ch in folded if ch.isalnum() or ch in ".-")


_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
                       "7": "t", "8": "b", "$": "s", "@": "a", "!": "i",
                       "|": "l", "+": "t"})


def leet_fold(text: str) -> str:
    """Undo leetspeak substitution so ``micros0ft`` compares as ``microsoft``.

    Kept separate from :func:`skeleton` because folding leet characters creates
    false positives on real words (``micros0ft`` vs ``microsoft`` is a hit,
    but so is ``microlink`` vs ``microsoft`` at distance 1). The distance
    threshold plus the brand list keep that acceptable, and callers can require
    the leet fold only for hosts that also fail a plain comparison.
    """
    return (text or "").lower().translate(_LEET)


def _tokenise(host: str) -> list[str]:
    """Split a host into candidate words: labels, and sub-tokens on - _ ."""
    parts: list[str] = []
    for label in (host or "").split("."):
        if not label:
            continue
        parts.append(label)
        for piece in re.split(r"[-_]+", label):
            if piece and piece != label and len(piece) >= 3:
                parts.append(piece)
    return parts


def typosquat_candidates(host: str, targets: Iterable[str] = tuple(_BRAND_TARGETS),
                         max_distance: int = 2) -> list[dict[str, object]]:
    """Compare a host's skeleton against known brands via edit distance.

    Three comparison passes, cheapest and most specific first:

    1. plain edit distance on the confusable-folded label;
    2. sub-tokens, so ``micros0ft-login.net`` is tested on ``micros0ft``;
    3. a leetspeak fold, so ``micros0ft`` also matches ``microsoft``.
    """
    skel = skeleton(host)
    if not skel or _is_ip(host):
        return []

    labels = [l for l in skel.split(".") if l]
    if not labels:
        return []
    leftmost = labels[0]
    reg = skeleton(registrable_domain(host))
    reg_label = reg.split(".")[0] if reg else ""

    candidates: list[tuple[str, str, str]] = []
    for label, kind in ((leftmost, "leftmost label"), (reg_label, "registrable label")):
        if label:
            candidates.append((label, kind, "plain"))
            for token in _tokenise(label):
                if token != label:
                    candidates.append((token, f"token in {kind}", "plain"))
                    folded = leet_fold(token)
                    if folded != token:
                        candidates.append((folded, f"leet-folded token in {kind}", "leet"))

    hits: list[dict[str, object]] = []
    for brand in targets:
        for candidate, kind, mode in candidates:
            if not candidate or candidate == brand or len(candidate) < 4:
                continue
            relation = ""
            distance = 0
            if brand in candidate and candidate != brand:
                # e.g. "paypalsecure" vs "paypal", or a misspelling that happens
                # to contain the brand ("paypa1" contains "paypa").
                relation = "contains-brand"
                detail = f"{candidate} contains {brand}"
            elif candidate.startswith(brand):
                relation = "brand-prefix"
                detail = f"{candidate} starts with {brand}"
            else:
                distance = levenshtein(candidate, brand)
                if distance > max_distance:
                    continue
                relation = "near-miss"
                detail = (f"{candidate} is {distance} edit(s) from {brand}"
                          + (" (after undoing leetspeak)" if mode == "leet" else ""))
            if mode == "leet" and relation == "near-miss":
                suffix = f" [{kind}, leetspeak]"
            elif mode == "leet":
                continue
            else:
                suffix = f" [{kind}]"
            hits.append({
                "brand": brand,
                "matched": candidate,
                "original": candidate if mode == "plain" else candidate,
                "distance": distance,
                "kind": kind,
                "relation": relation,
                "detail": detail + suffix,
            })

    seen = set()
    unique = []
    for hit in hits:
        key = (hit["brand"], hit["matched"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(hit)
    unique.sort(key=lambda h: (h["distance"], -len(str(h["matched"])), str(h["brand"])))
    return unique


def brand_table() -> list[str]:
    return sorted(set(_BRAND_TARGETS))


# ---------------------------------------------------------------------------
# address parsing
# ---------------------------------------------------------------------------

_ADDR_RE = re.compile(r"^\s*(?P<name>.*?)\s*<(?P<addr>[^<>]+)>\s*$")
_SIMPLE_ADDR_RE = re.compile(r"^\s*([^\s<>,;:]+@[^\s<>,;:]+)\s*$")
_BARE_LOCAL_RE = re.compile(r"^[^@\s<>,;:]+@[A-Za-z0-9.\-\u0080-\uffff]+$")


def parse_address(value: str) -> dict[str, str]:
    """Split ``Display Name <local@domain>`` into its parts.

    Also handles group syntax (``Group: a@b, c@d;``) and the bare-address form,
    because real-world and test messages frequently omit the angle brackets.
    """
    raw = (value or "").strip()
    out = {"raw": raw, "display": "", "address": "", "domain": "", "local": "",
           "has_obfuscation": ""}
    if not raw:
        return out
    match = _ADDR_RE.match(raw)
    if match:
        out["display"] = match.group("name").strip().strip('"')
        out["address"] = match.group("addr").strip()
    else:
        simple = _SIMPLE_ADDR_RE.match(raw)
        if simple:
            out["address"] = simple.group(1)
        elif _BARE_LOCAL_RE.match(raw):
            out["address"] = raw
        else:
            out["display"] = raw
            inner = re.search(r"[\w.\-+]+@[\w.\-\u0080-\uffff]+", raw)
            if inner:
                out["address"] = inner.group(0)
    addr = out["address"]
    if "@" in addr:
        local, _, domain = addr.rpartition("@")
        out["local"] = local
        out["domain"] = domain.lower().strip(">").strip()
    out["has_obfuscation"] = detect_address_obfuscation(raw)
    return out


def detect_address_obfuscation(value: str) -> list[str]:
    """Classic tricks for defeating mail-client address parsing.

    Gmail-style ``dot`` insertion, ``+tag`` suffixes, ``@`` tricks, HTML
    entities, unicode whitespace and comments inside the local part.
    """
    found: list[str] = []
    raw = value or ""
    addr_match = re.search(r"([\w!#$%&'*+/=?^`{|}~\.\-\u0080-\uffff]+)@([\w.\-\u0080-\uffff]+)", raw)
    if not addr_match:
        return found
    local = addr_match.group(1)
    if "<" in raw and raw.index("<") < raw.find("@"):
        found.append("display name precedes the real address")
    if re.search(r"[\u200b-\u200f\ufeff\u00ad\u2060-\u2069]", raw):
        found.append("invisible unicode character present")
    if re.search(r"&#\w+;|&\w+;", raw):
        found.append("HTML entity in address")
    if re.search(r"\(\s*@|\[\s*@", raw):
        found.append("address hidden in a comment before @")
    if local.count(".") >= 2 and not local.startswith(".") and not local.endswith("."):
        found.append("multiple dots in the local part")
    if "%" in local:
        found.append("percent-encoding in the local part")
    if local.count("@") or "＠" in raw:
        found.append("multiple or fullwidth @ signs")
    if re.search(r"[\u3000\u00a0]", raw):
        found.append("non-breaking or ideographic space present")
    domain = addr_match.group(2)
    if re.search(r"\[\s*[.\-@]|[\.\-@]\s*\]|\(\s*[.\-@]", domain):
        found.append("bracketed characters inside the domain")
    if re.search(r"\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|%[0-9a-f]{2}", raw, re.IGNORECASE):
        found.append("escape sequences inside the address")
    if re.search(r"\s*\[|\s*\]", raw):
        found.append("square brackets around the address")
    return found


def deobfuscate_domain(domain: str) -> str:
    """Undo the cheap domain tricks (``paypal[.]com``, ``paypal(.)com``)."""
    cleaned = re.sub(r"\[\s*([.\-@])\s*\]", r"\1", domain or "")
    cleaned = re.sub(r"\(\s*([.\-@])\s*\)", r"\1", cleaned)
    cleaned = re.sub(r"\\x([0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), cleaned, flags=re.IGNORECASE)
    return cleaned


def display_domain(value: str) -> str:
    return parse_address(value).get("domain", "")


def registrable_of_address(value: str) -> str:
    return registrable_domain(parse_address(value).get("domain", ""))


def safe_url_host(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url if "//" in url else "//" + url)
        return (parts.hostname or "").lower()
    except ValueError:
        return ""


def host_is_ip_literal(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url if "//" in url else "//" + url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return ""
    return host if _is_ip(host) else ""