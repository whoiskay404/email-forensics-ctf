"""URL discovery, normalisation, expansion and reputation-free triage.

Three things this module gets right that naive regex scrapers do not:

1. **HTML entities.** ``href="https://x/?a=1&amp;b=2"`` contains ``&amp;``
   literally. Copying the raw attribute value yields a different URL than the
   browser follows. Entities are decoded to a fixpoint.
2. **Balanced punctuation.** ``https://en.wikipedia.org/wiki/X_(Y)`` must keep
   its closing paren, while ``see https://evil.com/x).`` must lose it. Trimming
   blindly mangles the first and leaves the second exploitable.
3. **Redirect expansion.** A shortener or an open redirect hides the real
   destination. ``?url=`` style parameters are unwrapped recursively, and live
   shorteners are resolved over HTTP only when explicitly enabled.
"""

from __future__ import annotations

import html as html_module
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit, urlunsplit

from ..model import Category, Finding, Message, Severity
from ..util import one_line, truncate
from .net_util import (
    SHORTENERS, find_homoglyphs, from_ascii_host, is_ip,
    is_known_legitimate_domain, registrable_domain, safe_url_host, split_host,
    to_ascii_host, typosquat_candidates,
)

# Characters that commonly terminate a URL in running prose.
_TRAILING_JUNK = ".,;:!?'\u2019\u201d\u201c>\"`"
_CLOSERS = {"(": ")", "[": "]", "{": "}", "<": ">"}

# Query parameters that wrap another URL.
_REDIRECT_PARAMS = {
    "url", "u", "q", "to", "target", "redirect", "redirect_uri", "redirect_url",
    "dest", "destination", "next", "continue", "returnurl", "return_url",
    "return", "out", "link", "goto", "go", "r", "forward", "load", "view",
    "checkout", "domain", "callback", "success_url", "continue_url", "target_url",
    "url1", "site", "page", "p", "data", "src",
}

_URL_SCHEMES = r"(?:https?|ftps?|sftp|ws|wss|gopher|nntp|telnet|ldap|file|data|javascript|vbscript|mailto|tel|callto|news|feed|webcal|skype|whatsapp|magnet|bitcoin|ipfs)"

# TLDs seen in the wild, including less common ones. Anything else falls through
# to the low-confidence generic pattern below rather than being missed.
_KNOWN_TLDS = (
    r"com|net|org|edu|gov|mil|int|io|co|info|biz|xyz|top|site|online|shop|store|"
    r"blog|cloud|tech|space|live|me|tv|cc|ru|cn|de|uk|fr|jp|br|in|nl|se|no|es|"
    r"it|ch|be|at|cz|dk|fi|pl|pt|ro|hu|ua|tr|gr|us|ca|au|nz|za|kr|il|ae|sa|mx|"
    r"eu|asia|pro|name|mobi|cat|tel|travel|jobs|aero|coop|museum|club|win|men|"
    r"rest|quest|cyou|sbs|cfd|fit|icu|buzz|monster|beauty|hair|lips|makeup|"
    r"lol|stream|download|racing|review|accountant|loan|zip|mov|kim|gay|"
    # reserved / test / internal names, common in lab and fixture domains
    r"test|local|localhost|example|invalid|home|lan|intranet|corp|internal|localdomain")

# Characters that terminate a URL when it appears inline in prose.
_URL_BODY = r'[^\s<>"\'`{}|\\^\[\]]'

# Bare URLs in text. Three alternatives, most to least confident.
_BARE_URL_RE = re.compile(
    r"""(?P<url>
        [a-z][a-z0-9+.\-]{1,31}://""" + _URL_BODY + r"""+
      | www\.""" + _URL_BODY + r"""+
      | \b(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+(?:""" + _KNOWN_TLDS + r""")(?:/""" + _URL_BODY + r"""*)?
    )""",
    re.IGNORECASE | re.VERBOSE)

# Low-confidence fallback: any dotted name with an alphabetic TLD. Catches
# fixtures using unusual suffixes at the cost of false positives, which is the
# right trade for a forensics tool -- a missed URL is worse than an extra one.
_GENERIC_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+[a-z]{2,24}\b"
    r"(?:/" + _URL_BODY + r"*)?",
    re.IGNORECASE)

# Dotted things that look like domains but never are, in running prose.
_NOT_A_DOMAIN = {
    "e.g", "i.e", "etc", "vs", "and", "the", "no", "yes", "mr", "mrs", "ms", "dr",
    "prof", "inc", "ltd", "co", "corp", "fig", "eq", "approx", "min", "max",
    "al", "pp", "vol", "ch", "sec", "ref", "ed", "eds", "p", "pp",
    # file extensions that appear after a filename
    "pdf", "txt", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "zip",
    "rar", "7z", "gz", "tar", "exe", "msi", "bat", "cmd", "com", "vbs", "js",
    "htm", "html", "xml", "json", "yml", "yaml", "ini", "log", "bak", "tmp",
    "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "svg", "ico", "webp",
    "mp3", "mp4", "avi", "mov", "wav", "ogg", "webm", "css", "php", "asp",
    "aspx", "jsp", "py", "rb", "go", "rs", "c", "h", "cpp", "java", "cs",
    "md", "rtf", "ics", "vcf", "eml", "msg", "pst", "ost",
}

_CSS_URL_RE = re.compile(r"url\(\s*(?P<quote>['\"]?)(?P<url>[^'\")]+)(?P=quote)\s*\)", re.IGNORECASE)

# HTML attributes that carry a URL, plus the ones that only sometimes do.
_URL_ATTRS = ("href", "src", "action", "background", "poster", "cite", "longdesc",
              "data", "formaction", "data-url", "data-href", "data-src",
              "data-action", "data-link", "data-redirect", "data-target",
              "data-urls", "data-href-url", "dynsrc", "lowsrc", "ping",
              "manifest", "archive", "codebase", "usemap", "profile")

_SUSPICIOUS_PATH_WORDS = (
    "login", "signin", "sign-in", "log-in", "verify", "verification", "validate",
    "secure", "security", "account", "update", "confirm", "confirmation",
    "authenticate", "auth", "password", "credential", "recover", "recovery",
    "unlock", "billing", "invoice", "payment", "wallet", "seed", "suspend",
    "suspended", "limited", "unusual", "activity", "webscr", "authorize",
    "authorize2", "challenge", "session-expired", "token", "oauth",
)

_DANGEROUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link",
                   "work", "country", "kim", "cldr", "rest", "quest", "cyou",
                   "sbs", "cfd", "fit", "icu", "buzz", "monster", "beauty",
                   "hair", "lips", "makeup", "lol", "stream", "download",
                   "racing", "review", "accountant", "loan", "zip", "mov",
                   "surf", "wang", "mom", "lol", "gq", "men", "rest", "cam",
                   "porn", "win", "bid", "trade", "date", "faith", "science",
                   "cricket", "party", "gdn", "review", "trade"}

_LEGIT_PORTS = {"http": {80, 8000, 8080, 8888}, "https": {443, 8443}}


@dataclass
class URLRecord:
    url: str = ""
    raw: str = ""
    decoded: str = ""
    scheme: str = ""
    host: str = ""
    ascii_host: str = ""
    unicode_host: str = ""
    port: int | None = None
    path: str = ""
    query: str = ""
    fragment: str = ""
    userinfo: str = ""
    registrable: str = ""
    subdomain: str = ""
    suffix: str = ""
    source: str = ""
    sources: list[str] = field(default_factory=list)
    context: str = ""
    anchor_text: str = ""
    redirects: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "url": self.url, "raw": self.raw, "scheme": self.scheme, "host": self.host,
            "unicode_host": self.unicode_host or self.host, "port": self.port,
            "path": self.path, "query": self.query, "registrable": self.registrable,
            "subdomain": self.subdomain, "suffix": self.suffix,
            "userinfo": self.userinfo, "source": self.source,
            "anchor_text": self.anchor_text, "context": truncate(self.context, 300),
            "expansion_chain": self.redirects, "notes": self.notes,
        }


# ---------------------------------------------------------------------------
# normalisation
# ---------------------------------------------------------------------------

def decode_entities_repeatedly(text: str, max_passes: int = 5) -> tuple[str, int]:
    """Decode HTML entities until the value stops changing.

    Double-encoding (``&amp;amp;``) is used deliberately by some phishers to
    defeat one-pass decoders, so iterate to a fixpoint rather than once.
    """
    passes = 0
    current = text or ""
    for _ in range(max_passes):
        decoded = html_module.unescape(current)
        passes += 1
        if decoded == current:
            break
        current = decoded
    return current, passes


def _trim_trailing(url: str) -> str:
    """Remove prose punctuation from the end of a URL.

    Parens/brackets are only removed when unbalanced, which is what keeps
    ``.../wiki/Foo_(bar)`` intact while stripping the ``).`` in ``.../foo).``
    """
    value = url.rstrip()
    changed = True
    while changed and value:
        changed = False
        last = value[-1]
        if last in _TRAILING_JUNK:
            value = value[:-1].rstrip()
            changed = True
            continue
        if last in _CLOSERS.values():
            opener = [k for k, v in _CLOSERS.items() if v == last]
            if opener and value.count(opener[0]) < value.count(last):
                value = value[:-1].rstrip()
                changed = True
    # Balance unclosed openers from the left, e.g. "(see https://x/y" .
    for opener, closer in _CLOSERS.items():
        if value.count(opener) > value.count(closer):
            value = value + closer * (value.count(opener) - value.count(closer))
    return value


def _percent_decode(text: str) -> tuple[str, bool]:
    """Percent-decode, but only if it does not invent structure.

    Decoding ``%2F`` into ``/`` can fabricate a path that was never in the URL,
    so decode once and report it rather than silently rewriting the target.
    """
    if not text or "%" not in text:
        return text, False
    try:
        return unquote(text, errors="replace"), True
    except Exception:
        return text, False


def normalise_url(raw: str, base: str = "", entity_passes: int = 0,
                  source: str = "", context: str = "") -> URLRecord:
    """Parse one URL into a :class:`URLRecord` with every field normalised."""
    record = URLRecord(raw=raw or "", source=source, context=context)
    record.sources = [source] if source else []
    cleaned = (raw or "").strip().strip("<>").strip()
    cleaned = _trim_trailing(cleaned)
    decoded, passes = decode_entities_repeatedly(cleaned)
    if passes > entity_passes:
        record.notes.append(f"HTML entity decoded ({passes} pass(es) to fixpoint)")
    record.decoded = decoded
    if decoded != cleaned:
        record.notes.append(f"entity-encoded form: {truncate(cleaned, 160)}")

    candidate = decoded
    if candidate.startswith("//"):
        candidate = "https:" + candidate
        record.notes.append("protocol-relative URL (//host/path); assumed https")
    elif not re.match(r"^[a-z][a-z0-9+.\-]*:", candidate, re.IGNORECASE):
        if base:
            try:
                candidate = urljoin(base, candidate)
                record.notes.append(f"resolved relative to base -> {truncate(candidate, 160)}")
            except ValueError:
                pass
        elif re.match(r"^[^/\s]+\.[a-z]{2,}", candidate, re.IGNORECASE):
            candidate = "http://" + candidate
            record.notes.append("no scheme; assumed http")

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        record.notes.append(f"could not be parsed as a URL: {exc}")
        record.url = candidate
        return record

    record.url = candidate
    record.scheme = (parts.scheme or "").lower()
    try:
        record.host = (parts.hostname or "").lower()
        record.port = parts.port
    except ValueError:
        record.notes.append("malformed port; hostname could not be extracted")
        record.host = (parts.hostname or "").lower().split(":")[0]
        record.port = None
    record.userinfo = parts.username or ""
    if parts.password:
        record.userinfo += ":" + ("*" * len(parts.password))
    record.path = parts.path or ""
    record.query = parts.query or ""
    record.fragment = parts.fragment or ""

    if record.host:
        ascii_host, notes = to_ascii_host(record.host)
        record.ascii_host = ascii_host
        record.notes.extend(notes)
        unicode_host, decode_notes = from_ascii_host(ascii_host)
        record.unicode_host = unicode_host
        if unicode_host != ascii_host:
            record.notes.append(f"punycode decodes to {unicode_host!r}")

    sub, suffix, reg = split_host(record.ascii_host or record.host)
    record.subdomain, record.suffix, record.registrable = sub, suffix, reg

    if record.path and re.search(r"%2f|%5c|%00", record.path, re.IGNORECASE):
        record.notes.append("path contains encoded separators (%2f/%5c/NUL) "
                            "-- classic path-confusion filter bypass")
    return record


# ---------------------------------------------------------------------------
# extraction
# ---------------------------------------------------------------------------

def _plausible_domain(token: str) -> bool:
    """Filter the low-confidence generic pattern down to real-looking hosts."""
    lowered = token.lower().rstrip(".")
    if not lowered or " " in lowered:
        return False
    labels = lowered.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if tld in _NOT_A_DOMAIN:
        return False
    # Every label must be a legal LDH label.
    for label in labels:
        if not label or len(label) > 63:
            return False
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?", label, re.IGNORECASE):
            return False
    return True


def extract_urls_from_text(text: str, source: str, context: str = "") -> list[URLRecord]:
    """Find URLs in prose, at two confidence tiers.

    High-confidence matches (explicit scheme, ``www.``, known TLD) are returned
    directly. Everything else is re-scanned with a permissive dotted-name
    pattern and annotated ``low-confidence`` rather than dropped, because in an
    investigation a URL you must not miss is worth a false positive you can
    filter later.
    """
    out: list[URLRecord] = []
    if not text:
        return out

    confident_spans: list[tuple[int, int]] = []
    for match in _BARE_URL_RE.finditer(text):
        raw = _trim_trailing(match.group("url"))
        confident_spans.append(match.span())
        out.append(normalise_url(
            raw, source=source,
            context=context or _context_around(text, match)))

    for match in _GENERIC_DOMAIN_RE.finditer(text):
        if any(start <= match.start() < end for start, end in confident_spans):
            continue
        token = match.group(0)
        if not _plausible_domain(token):
            continue
        record = normalise_url(
            _trim_trailing(token), source=source,
            context=context or _context_around(text, match))
        record.notes.append("low-confidence: matched as a bare domain name, "
                            "no scheme or www prefix")
        record.findings.append("low-confidence")
        out.append(record)

    for match in _CSS_URL_RE.finditer(text):
        raw = match.group("url")
        if raw and not any(r.raw == raw for r in out):
            out.append(normalise_url(
                raw, source=f"{source}:css",
                context=context or _context_around(text, match)))
    return out


def _context_around(text: str, match: re.Match, width: int = 90) -> str:
    start = max(0, match.start() - width)
    end = min(len(text), match.end() + width)
    return one_line(text[start:end], width * 2)


def _merge_records(records: list[URLRecord]) -> list[URLRecord]:
    """De-duplicate by normalised URL, keeping the richest metadata.

    The same link can be seen in an ``href`` (with anchor text), in CSS, and in
    the raw markup. Collapsing them must not lose the anchor text, or the
    link-text-vs-destination check silently stops working.
    """
    out: list[URLRecord] = []
    index: dict[str, URLRecord] = {}
    for record in records:
        key = record.url or record.raw
        existing = index.get(key)
        if existing is None:
            index[key] = record
            out.append(record)
            continue
        if record.anchor_text and not existing.anchor_text:
            existing.anchor_text = record.anchor_text
        for note in record.notes:
            if note not in existing.notes:
                existing.notes.append(note)
        for flag in record.findings:
            if flag not in existing.findings:
                existing.findings.append(flag)
        # Membership must be exact: "html:base" is a prefix of "html:base@href",
        # and a substring test would silently drop the <base> discovery.
        if record.source and record.source not in existing.sources:
            existing.sources.append(record.source)
        existing.source = ", ".join(existing.sources)
        if not existing.context and record.context:
            existing.context = record.context
    return out


def extract_urls_from_html(html_text: str, source: str = "html",
                           use_soup: bool = True) -> list[URLRecord]:
    """Pull URLs from href/src/action attributes, CSS and inline scripts."""
    if not html_text:
        return []

    soup = None
    if use_soup:
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html_text, "html.parser")
        except Exception:
            soup = None

    candidates: list[tuple[str, str, str]] = []  # (value, source, anchor_text)
    base_url = ""

    def push(value, where: str, anchor: str = "") -> None:
        if value is None:
            return
        text = str(value).strip()
        if text:
            candidates.append((text, where, anchor))

    if soup is not None:
        for tag in soup.find_all(True):
            tag_name = (tag.name or "").lower()
            anchor = one_line(tag.get_text(" ", strip=True), 120) if tag_name == "a" else ""
            for attr, value in list(tag.attrs.items()):
                attr_name = attr.lower()
                values = list(value) if isinstance(value, (list, tuple)) else [value]
                if attr_name == "style":
                    # Only url(...) tokens are URLs; "display:none" is not.
                    for match in _CSS_URL_RE.finditer(str(value or "")):
                        push(match.group("url"), f"html:{tag_name}@style")
                    continue
                if attr_name == "srcset":
                    for item in values:
                        # srcset is "url 1x, url 2x"; the URL is the first token.
                        first = str(item or "").strip().split(",")[0].strip()
                        push(first, f"html:{tag_name}@srcset")
                    continue
                if attr_name.startswith("on"):
                    continue  # event handler, reported by the HTML module
                if attr_name in _URL_ATTRS or attr_name.startswith("data-"):
                    for item in values:
                        push(item, f"html:{tag_name}@{attr_name}", anchor)
            if tag_name == "meta":
                equiv = str(tag.get("http-equiv") or "").lower()
                if equiv == "refresh":
                    content = str(tag.get("content") or "")
                    target = re.search(r"url\s*=\s*(.+)$", content, re.IGNORECASE)
                    if target:
                        push(target.group(1).strip().strip("'\""), "html:meta-refresh")
        base_tag = soup.find("base", href=True)
        if base_tag:
            base_url = str(base_tag.get("href") or "").strip()
            if base_url:
                # ``<base href>`` retargets every relative link on the page, so
                # record it as its own URL *and* keep it as the resolution base.
                push(base_url, "html:base")
    else:
        for attr in _URL_ATTRS:
            pattern = re.compile(
                rf"{re.escape(attr)}\s*=\s*[\"'](?P<u>[^\"']+)[\"']", re.IGNORECASE)
            for match in pattern.finditer(html_text):
                push(match.group("u"), f"html:@{attr}")

    records: list[URLRecord] = []
    for value, where, anchor in candidates:
        low = value.lower()
        if low.startswith(("javascript:", "vbscript:", "#", "mailto:", "tel:", "cid:")):
            continue  # reported separately by the HTML module
        resolved = value
        if base_url and not re.match(r"^[a-z][a-z0-9+.-]*:", value, re.IGNORECASE) \
                and not value.startswith("//"):
            # A relative URL means something different with and without the
            # page's base, and a phishing page can hide the real host in a
            # relative path. Resolve so the absolute target is what gets judged.
            try:
                resolved = urljoin(base_url, value)
            except Exception:
                resolved = value
        record = normalise_url(resolved, source=where)
        if resolved != value:
            record.notes.append(f"resolved from base href: {value!r}")
        record.anchor_text = anchor
        records.append(record)

    records.extend(extract_urls_from_text(html_text, f"{source}:inline-text"))
    return _merge_records(records)


def collect_urls(message: Message) -> list[URLRecord]:
    """Every URL in the message, de-duplicated by normalised URL."""
    records: list[URLRecord] = []
    for index, html_text in enumerate(message.html_bodies):
        records.extend(extract_urls_from_html(html_text, f"html[{index}]"))
    if message.body_text:
        records.extend(extract_urls_from_text(message.body_text, "body-text"))
    for entry in message.extra.get("header_urls", []):
        records.append(normalise_url(entry["url"], source=f"header:{entry['header']}"))
    for att in message.attachments:
        if att.content_type == "text/html" and att.data:
            try:
                records.extend(extract_urls_from_html(
                    att.data.decode("utf-8", errors="replace"),
                    f"attachment:{att.filename}"))
            except Exception:
                pass

    records = _merge_records(records)
    for record in records:
        record.redirects = _unwrap_redirects(record)
    return records


def _unwrap_redirects(record: URLRecord, depth: int = 0) -> list[str]:
    """Peel ``?url=<encoded>`` style wrappers without any network access."""
    if depth > 4 or not record.query:
        return []
    try:
        pairs = parse_qsl(record.query, keep_blank_values=True)
    except ValueError:
        return []
    found: list[str] = []
    for key, value in pairs:
        if not value or len(value) < 8:
            continue
        if key.lower() not in _REDIRECT_PARAMS:
            continue
        inner, _ = decode_entities_repeatedly(value)
        candidate = inner.strip()
        # Values are often fully percent-encoded.
        if "%3A%2F%2F" in candidate.upper() or "%3a%2f%2f" in candidate:
            try:
                candidate = unquote(candidate)
            except Exception:
                pass
        if re.match(r"^[a-z][a-z0-9+.\-]*://", candidate, re.IGNORECASE):
            inner_record = normalise_url(_trim_trailing(candidate), source="redirect-param")
            found.append(inner_record.url)
            found.extend(_unwrap_redirects(inner_record, depth + 1))
    return found


# ---------------------------------------------------------------------------
# live expansion (opt-in)
# ---------------------------------------------------------------------------

def expand_urls(records: list[URLRecord], timeout: float = 8.0,
                user_agent: str = "Mozilla/5.0 (compatible; PhishForensics/1.0)",
                max_redirects: int = 5) -> dict[str, str]:
    """Resolve shorteners over HTTP. Returns {url: final_url}.

    This is the only network-touching code in the tool, and it is opt-in
    (``--expand``). A GET with stream=True is used rather than HEAD because
    several shorteners return 405 for HEAD.
    """
    import requests

    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})
    resolved: dict[str, str] = {}
    pending = [r for r in records
               if r.scheme in ("http", "https")
               and (r.registrable in SHORTENERS or r.ascii_host in SHORTENERS
                    or r.registrable.endswith(".t.co"))]
    for record in pending:
        current = record.url
        chain: list[str] = []
        try:
            for _ in range(max_redirects):
                response = session.get(current, timeout=timeout, allow_redirects=False,
                                       stream=True)
                chain.append(f"{response.status_code} {current}")
                location = response.headers.get("Location") or response.headers.get("URI")
                response.close()
                if response.status_code in (301, 302, 303, 307, 308) and location:
                    current = urljoin(current, location)
                    continue
                break
            resolved[record.url] = current
            record.redirects = chain + ([current] if chain else [])
        except Exception as exc:
            resolved[record.url] = f"ERROR: {exc}"
    return resolved


# ---------------------------------------------------------------------------
# triage
# ---------------------------------------------------------------------------

def analyse_urls(message: Message, records: list[URLRecord],
                 expansion: dict[str, str] | None = None) -> None:
    from_domain = ""
    if message.from_addresses:
        from_domain = message.from_addresses[0].rsplit("@", 1)[-1].lower()
    from_reg = registrable_domain(from_domain)

    message.extra["urls"] = [r.to_dict() for r in records]
    external = []
    for record in records:
        if record.registrable and record.registrable != from_reg:
            external.append(record.url)

    for record in records:
        host = record.ascii_host or record.host
        label = truncate(record.url, 150)

        if record.scheme in ("javascript", "vbscript", "data", "file", "gopher",
                            "ldap", "telnet", "jar"):
            severity = Severity.CRITICAL if record.scheme in (
                "javascript", "vbscript", "file", "gopher", "jar") else Severity.MEDIUM
            message.add_finding(Finding(
                severity, Category.URLS, f"{record.scheme}: URI in message",
                f"The message links to a {record.scheme} URI. "
                + ("These execute code or read local files rather than opening a "
                   "site, and mail clients should never render them."
                   if record.scheme in ("javascript", "vbscript", "file", "jar")
                   else "Unusual scheme, worth confirming it is intended."),
                evidence=label, location=record.source,
                tags=["dangerous-scheme"]))

        if record.userinfo:
            message.add_finding(Finding(
                Severity.CRITICAL, Category.URLS,
                "URL contains userinfo before the host",
                f"The URL is https://{record.userinfo}@{host}/... The part before "
                f"the @ sign is a decoy username; the actual host is "
                f"{host or 'unknown'}. This is the single most effective way to "
                "disguise a destination, because readers scan the whole string "
                "and see the brand at the front.",
                evidence=label, location=record.source, tags=["userinfo-trick"]))

        if record.port and record.scheme in _LEGIT_PORTS and \
                record.port not in _LEGIT_PORTS[record.scheme]:
            message.add_finding(Finding(
                Severity.MEDIUM, Category.URLS, "Non-standard port",
                f"Port {record.port} on {record.scheme} is not the default. "
                "Non-standard ports evade destination allowlists and often front "
                "an exploit kit or a credential harvester.",
                evidence=label, location=record.source))

        if record.registrable:
            if is_ip(record.host):
                message.add_finding(Finding(
                    Severity.HIGH, Category.URLS, "Link target is a bare IP address",
                    "No hostname means no domain to validate and no certificate "
                    "name to match; the address itself is the destination.",
                    evidence=label, location=record.source))

            if record.suffix in _DANGEROUS_TLDS:
                message.add_finding(Finding(
                    Severity.LOW, Category.URLS,
                    f"Host uses the .{record.suffix} TLD",
                    "Some suffixes are heavily abused for disposable phishing "
                    "infrastructure because registration is cheap and unmoderated.",
                    evidence=label, location=record.source))

            if record.subdomain and len(record.subdomain.split(".")) >= 4:
                message.add_finding(Finding(
                    Severity.LOW, Category.URLS, "Unusually deep subdomain chain",
                    f"{record.subdomain} stacks many labels. Attackers bury the "
                    "real host name in a long subdomain so the visible text "
                    "matches the brand.",
                    evidence=label, location=record.source))

            for hit in find_homoglyphs(record.host):
                message.add_finding(Finding(
                    Severity.CRITICAL, Category.URLS,
                    "Homoglyph character in the link host",
                    f"{hit['display']} is {hit['unicode_name']} but reads as "
                    f"'{hit['looks_like']}'.",
                    evidence=label, location=record.source, tags=["homoglyph"]))

            if record.ascii_host != record.host or "punycode" in " ".join(record.notes):
                message.add_finding(Finding(
                    Severity.HIGH, Category.URLS, "Punycode/IDN link host",
                    f"Resolves as {record.ascii_host}, displays as "
                    f"{record.unicode_host or record.host}. Punycode hides the "
                    "lookalike from anyone reading the rendered link.",
                    evidence=label, location=record.source, tags=["idn"]))

            typo_hits = typosquat_candidates(record.host)
            # A sub-label on a genuinely owned brand domain (teams.microsoft.com)
            # is normal and must not read as impersonation of another brand.
            legit_domain = is_known_legitimate_domain(record.registrable)
            for hit in typo_hits[:3]:
                if hit["brand"] in record.registrable:
                    continue
                if legit_domain:
                    continue
                message.add_finding(Finding(
                    Severity.HIGH, Category.URLS,
                    f"Link host imitates {hit['brand']}",
                    f"{hit['detail']}. The destination is {record.registrable}, "
                    f"not {hit['brand']}.",
                    evidence=label, location=record.source, tags=["typosquat"]))

            # The message talks about a brand, and links to an unrelated domain
            # that resembles that brand. Cross-domain is only interesting when
            # the claimed brand and the actual host have a visible relationship,
            # otherwise every newsletter would trip it.
            if from_reg and record.registrable != from_reg and not legit_domain:
                claimed = set()
                for hit in typo_hits:
                    claimed.add(str(hit["brand"]))
                mentioned = _brands_in_message_context(message)
                overlap = claimed & set(mentioned)
                if overlap:
                    brand = sorted(overlap)[0]
                    message.add_finding(Finding(
                        Severity.MEDIUM, Category.URLS,
                        f"Message mentions {brand} but links to {record.registrable}",
                        f"The body presents itself as {brand} while the link goes "
                        f"to {record.registrable}. The claimed brand and the real "
                        "destination only resemble each other, which is the point.",
                        evidence=label, location=record.source,
                        tags=["cross-domain"]))
                else:
                    message.extra.setdefault("notes", []).append(
                        f"External link to {record.registrable} "
                        f"(message claims {from_reg}).")

        path_lower = (record.path or "").lower()
        query_lower = (record.query or "").lower()
        haystack = path_lower + "?" + query_lower
        matched_words = sorted({w for w in _SUSPICIOUS_PATH_WORDS if w in haystack})
        if matched_words:
            message.add_finding(Finding(
                Severity.LOW, Category.URLS, "Credential-themed link path",
                "Path or query contains "
                + ", ".join(matched_words)
                + ". Expected on a login page, and worth checking against the real site.",
                evidence=label, location=record.source))

        if re.search(r"\.(?:exe|scr|msi|bat|cmd|com|pif|vbs|js|jar|hta|ps1|iso|img)\b",
                     record.path, re.IGNORECASE):
            message.add_finding(Finding(
                Severity.HIGH, Category.URLS, "Link points at an executable",
                "The path ends in an executable extension. Mail clients that open "
                "links to executables should not; treat this as malware delivery.",
                evidence=label, location=record.source, tags=["executable-link"]))

        if len(record.host) > 60 or record.host.count(".") > 6:
            message.add_finding(Finding(
                Severity.LOW, Category.URLS, "Disproportionately long hostname",
                f"The host is {len(record.host)} characters with "
                f"{record.host.count('.')} labels, which is how a real brand name "
                "gets buried at the end of an unmissable-looking URL.",
                evidence=label, location=record.source))

        for chain in record.redirects[:1]:
            if "ERROR:" in str(chain):
                message.extra.setdefault("notes", []).append(
                    f"Could not expand {truncate(record.url, 80)}: {chain}")

        if record.redirects:
            for hop in record.redirects:
                if hop == record.url:
                    continue
                hop_host = safe_url_host(hop)
                if from_reg and registrable_domain(hop_host) != from_reg:
                    message.add_finding(Finding(
                        Severity.MEDIUM, Category.URLS, "Redirect wrapper hides the real target",
                        f"{truncate(record.url, 90)} ultimately sends the reader to "
                        f"{hop}. Redirecting through a neutral host defeats URL "
                        "filtering and hides the destination from the user.",
                        evidence=f"{record.url} -> {hop}",
                        location=record.source, tags=["open-redirect"]))

        if record.anchor_text:
            _check_anchor(message, record)

    message.extra["url_count"] = len(records)
    message.extra["external_urls"] = sorted(set(external))
    if len(records) == 0:
        message.extra.setdefault("notes", []).append("No URLs found in this message.")


_BRAND_CONTEXT_RE = re.compile(
    r"\b(paypal|apple|icloud|microsoft|outlook|netflix|amazon|google|gmail|facebook|"
    r"instagram|whatsapp|linkedin|twitter|tiktok|dropbox|docusign|adobe|we\s*transfer|"
    r"wetransfer|coinbase|binance|metamask|kraken|revolut|wise|chase|wells\s*fargo|"
    r"citibank|american\s*express|hsbc|barclays|santander|visa|mastercard|fedex|"
    r"usps|dhl|royalmail|onedrive|sharepoint|verizon|comcast|steam|roblox|discord|"
    r"telegram|zoom|okta|lastpass|1password|bitwarden|irs|hmrc|nhs)\b", re.IGNORECASE)


def _brands_in_message_context(message: Message) -> list[str]:
    """Brand names mentioned in the subject, text body and HTML body."""
    haystack = " ".join([message.subject or "", message.body_text or ""]
                        + list(message.html_bodies)).lower()
    brands = []
    for match in _BRAND_CONTEXT_RE.finditer(haystack):
        brand = re.sub(r"\s+", "", match.group(1)).lower()
        if brand and brand not in brands:
            brands.append(brand)
    return brands


def _check_anchor(message: Message, record: URLRecord) -> None:
    """Compare the clickable link text with where the link actually goes."""
    anchor = record.anchor_text or ""
    plain = re.sub(r"\s+", "", anchor).lower()
    if not plain:
        return
    urls_in_text = _BARE_URL_RE.findall(plain)
    if urls_in_text:
        # The anchor shows its own URL; make sure the href is the same one.
        shown = normalise_url(urls_in_text[0]).host
        if shown and record.host and shown != record.host:
            message.add_finding(Finding(
                Severity.CRITICAL, Category.URLS,
                "Link text shows one URL but the link goes elsewhere",
                f"The visible text advertises {shown} but href points at "
                f"{record.host}.",
                evidence=f'text="{truncate(anchor, 100)}" href={truncate(record.url, 120)}',
                location=record.source, tags=["anchor-mismatch"]))
        return
    host_domain = registrable_domain(record.host)
    if not host_domain or host_domain in plain:
        return

    # A link to the sender's own domain is not a mismatch, whatever its text.
    # "Privacy" pointing at the company's own /legal/privacy page is ordinary
    # mail; flagging it would bury the real mismatches in noise.
    sender_domains = set()
    for address in (list(message.from_addresses) + list(message.reply_to)
                    + ([message.return_path] if message.return_path else [])):
        domain = address.rsplit("@", 1)[-1].strip().lower()
        if domain:
            sender_domains.add(registrable_domain(domain))
    if host_domain in sender_domains:
        return

    if len(plain) > 3 and not plain.startswith("http"):
        message.add_finding(Finding(
            Severity.MEDIUM, Category.URLS,
            "Link text does not mention the link's domain",
            f'Text reads "{truncate(anchor, 80)}" but the href resolves to '
            f"{record.registrable}, which is not the sender's domain "
            f"({', '.join(sorted(sender_domains)) or 'unknown'}). Mismatched link "
            "text is the core of phishing: the text is what gets read, the href is "
            "what gets loaded.",
            evidence=f'text="{truncate(anchor, 100)}" href={truncate(record.url, 120)}',
            location=record.source, tags=["anchor-mismatch"]))


def url_summary(records: list[URLRecord]) -> dict:
    hosts: dict[str, int] = {}
    for record in records:
        host = record.registrable or record.host or record.scheme or "?"
        hosts[host] = hosts.get(host, 0) + 1
    return {
        "total": len(records),
        "distinct_hosts": sorted(hosts),
        "host_counts": hosts,
        "shorteners": sorted({r.host for r in records if r.host in SHORTENERS}),
        "redirect_hops": sum(len(r.redirects) for r in records),
    }