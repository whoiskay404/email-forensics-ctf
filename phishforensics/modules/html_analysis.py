"""HTML body forensics.

Phishing mail is rarely about what the user can see. This module looks at what
the markup is *doing* rather than how it renders, because the interesting parts
are almost always the parts a client hides:

* content hidden with CSS, HTML comments, or invisible Unicode characters;
* forms that post credentials to a different origin than the visible link;
* obfuscated ``javascript:``/``data:`` payloads assembled at runtime;
* tiny remote images that confirm the message was opened;
* text hidden behind encodings (base64, hex, rot13, Morse, reversed), which is
  where concealed payloads and hidden markers are usually placed.

Every finding carries the evidence that triggered it, because "something looks
hidden" is not a useful conclusion on its own.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html as html_module
import re
from typing import Any
from urllib.parse import unquote, urlsplit

from ..model import Category, Finding, Message, Severity
from ..util import find_zero_width, one_line, strip_invisible, truncate
from .urls import decode_entities_repeatedly

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

# Styles that remove a run of text from the reader's view while keeping it in
# the DOM, where a later script or a human reading the source can still find it.
_HIDDEN_STYLE_RE = re.compile(
    r"(?:display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|opacity\s*:\s*0(?:\.0+)?\b"
    r"|font-size\s*:\s*0"
    r"|color\s*:\s*(?:#f{3,6}\b|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))"
    r"|text-indent\s*:\s*-\d{3,}"
    r"|(?:left|top|position)\s*:\s*-\d{4,}"
    r"|height\s*:\s*0(?:px)?\b"
    r"|max-height\s*:\s*0"
    r"|clip(?:-path)?\s*:\s*rect\(\s*0"
    r"|overflow\s*:\s*hidden\s*;\s*(?:width|height)\s*:\s*[0-4]px"
    r")",
    re.IGNORECASE,
)

# Interactive elements that accept a secret.
_SENSITIVE_INPUT_RE = re.compile(
    r"<(input|textarea)\b[^>]*\btype\s*=\s*[\"']?(?:password|passwd|tel|cc-number|cvv|"
    r"ssn|social-security|one-time-code|otp)\b",
    re.IGNORECASE,
)

# Runtime string building. Each of these can synthesise a URL or script that
# never appears literally in the markup.
_SCRIPT_OBFUSCATION = (
    (re.compile(r"\beval\s*\(", re.IGNORECASE), "eval()"),
    (re.compile(r"\bnew\s+Function\s*\(", re.IGNORECASE), "new Function()"),
    (re.compile(r"\bsetTimeout\s*\(\s*[\"']", re.IGNORECASE), "setTimeout() with a string body"),
    (re.compile(r"\batob\s*\(", re.IGNORECASE), "atob()"),
    (re.compile(r"\bbtoa\s*\(", re.IGNORECASE), "btoa()"),
    (re.compile(r"\bunescape\s*\(", re.IGNORECASE), "unescape()"),
    (re.compile(r"\bdecodeURIComponent\s*\(", re.IGNORECASE), "decodeURIComponent()"),
    (re.compile(r"\bString\s*\.\s*fromCharCode\b", re.IGNORECASE), "String.fromCharCode()"),
    (re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\(", re.IGNORECASE), "document.write()"),
    (re.compile(r"\bfromCharCode\b", re.IGNORECASE), "fromCharCode()"),
    (re.compile(r"\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){3,}", re.IGNORECASE), "\\x hex escapes"),
    (re.compile(r"\\u00[0-9a-f]{2}(?:\\u00[0-9a-f]{2}){3,}", re.IGNORECASE), "\\u unicode escapes"),
    (re.compile(r"&#x?[0-9a-f]{2,4};", re.IGNORECASE), "numeric character references"),
    (re.compile(r"\bexpression\s*\(", re.IGNORECASE), "CSS expression()"),
    (re.compile(r"behaviou?r\s*:\s*url", re.IGNORECASE), "CSS behaviour:url()"),
)

# Schemes that execute in the page without a navigation.
_DANGEROUS_SCHEME_RE = re.compile(
    r"(?:href|src|action|formaction|data|poster|codebase)\s*=\s*"
    r"[\"']?\s*(javascript|vbscript|data|jar|blob)\s*:",
    re.IGNORECASE,
)

_DATA_URI_RE = re.compile(r"data:(?P<mime>[\w.+-]+/[\w.+-]+)?(?P<b64>;base64)?,(?P<payload>[^\"')\s]{8,})",
                          re.IGNORECASE)

# Deliberate URL mangling used to defeat link scanners.
_URL_OBFUSCATION = (
    (re.compile(r"h(?:xx|XX|\*\*)ps?\s*:\s*//"), "hxxp-style scheme"),
    (re.compile(r"http\s*(?::|&#0*58;|%3A)\s*//", re.IGNORECASE), "colon obfuscated as an entity"),
    (re.compile(r"\[\s*(?:\.\s*){4,}\]"), "dot leader"),
    (re.compile(r"\bjava\s*script\s*:", re.IGNORECASE), "spaced javascript:"),
    (re.compile(r"/{3,}", re.IGNORECASE), "excessive slashes"),
)

# Conditional comments only execute in old IE but are a strong intent signal.
_CONDITIONAL_COMMENT_RE = re.compile(r"<!--\[if[^\]]*\]>", re.IGNORECASE)

_MORSE_TABLE = {
    ".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e", "..-.": "f",
    "--.": "g", "....": "h", "..": "i", ".---": "j", "-.-": "k", ".-..": "l",
    "--": "m", "-.": "n", "---": "o", ".--.": "p", "--.-": "q", ".-.": "r",
    "...": "s", "-": "t", "..-": "u", "...-": "v", ".--": "w", "-..-": "x",
    "-.--": "y", "--..": "z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9",
}

_SCRIPT_TAGS_RE = re.compile(r"<script\b[^>]*>(?P<body>.*?)</script\s*>",
                             re.IGNORECASE | re.DOTALL)
_COMMENT_RE = re.compile(r"<!--(?P<body>.*?)-->", re.DOTALL)
_STYLE_RE = re.compile(r"<style\b[^>]*>(?P<body>.*?)</style\s*>",
                       re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<(?P<name>[a-zA-Z][\w:-]*)(?P<attrs>[^>]*)>")
_ATTR_RE = re.compile(r"""([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")

# Flag bodies are token characters only. Allowing spaces here meant a hexdump
# or a CSS declaration inside the evidence satisfied the pattern and produced a
# "flag" made of hex columns, hiding the real one.
_FLAG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_]{2,20}\{[A-Za-z0-9_\-]{1,120}\}")

# Tag and attribute names that only exist to track or to hide.
_TRACKING_PIXEL_RE = re.compile(r"\b(?:pixel|beacon|track|spacer|blank|clear)\w*\.(?:gif|png)",
                                re.IGNORECASE)


def _iter_tags(html_text: str):
    """Yield ``(name, attrs_dict)`` for every start tag.

    A regex scan is used instead of a parser because HTML in phishing mail is
    routinely malformed enough to break a strict parser, and an unclosed tag
    must not hide the evidence around it.
    """
    for match in _TAG_RE.finditer(html_text):
        attrs: dict[str, str] = {}
        for attr in _ATTR_RE.finditer(match.group("attrs")):
            name = attr.group(1).lower()
            value = attr.group(2) or attr.group(3) or attr.group(4) or ""
            attrs[name] = value
        yield match.group("name").lower(), attrs, match.group(0)


def _text_between(html_text: str, tag: str) -> list[tuple[str, str]]:
    """Return ``(content, raw_block)`` pairs for ``tag`` elements."""
    pattern = re.compile(rf"<{tag}\b[^>]*>(?P<body>.*?)</{tag}\s*>",
                         re.IGNORECASE | re.DOTALL)
    return [(m.group("body"), m.group(0)) for m in pattern.finditer(html_text)]


# ---------------------------------------------------------------------------
# Decoders for concealed text
# ---------------------------------------------------------------------------

def _decode_base64_candidates(text: str) -> list[tuple[str, str]]:
    """Yield ``(decoded, encoded)`` for base64 runs that decode to readable text."""
    out: list[tuple[str, str]] = []
    for match in re.finditer(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        blob = match.group(0)
        padded = blob + "=" * (-len(blob) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded) if decoder is base64.urlsafe_b64decode \
                    else decoder(padded, validate=False)
            except (binascii.Error, ValueError):
                continue
            if len(raw) < 8:
                continue
            decoded = raw.decode("utf-8", errors="replace")
            # Only interesting when it decodes to something a human would read.
            printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded)
            if printable / len(decoded) > 0.85:
                out.append((decoded, blob))
            break
    return out


def _decode_hex_candidates(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for match in re.finditer(r"(?:0x)?(?:[0-9a-fA-F]{2}[\s,:-]*){8,}", text):
        blob = match.group(0)
        digits = re.sub(r"(?:0x)|[\s,:-]", "", blob, flags=re.IGNORECASE)
        if len(digits) % 2:
            digits = digits[:-1]
        try:
            raw = bytes.fromhex(digits)
        except ValueError:
            continue
        decoded = raw.decode("utf-8", errors="replace")
        printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in decoded)
        if printable / max(len(decoded), 1) > 0.85:
            out.append((decoded, blob.strip()))
    return out


def _decode_rot13_candidates(text: str) -> list[tuple[str, str]]:
    """ROT13 a run and keep it only if the result looks more like real words."""
    out: list[tuple[str, str]] = []
    # The token class keeps braces, digits and underscores because a wrapped
    # flag is ``flag{some_part}``: excluding "_" would split the very strings
    # this is looking for into fragments too short to test.
    for match in re.finditer(r"[A-Za-z0-9_{}]{10,}", text):
        blob = match.group(0)
        decoded = codecs.decode(blob, "rot13")
        if _word_score(decoded) > _word_score(blob) + 1:
            out.append((decoded, blob))
    return out


def _decode_morse_candidates(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    # "/" is a word gap in Morse, so it has to be part of the token pattern
    # rather than treated as a separator between letters.
    for match in re.finditer(r"(?:[.\-/]{1,8}[ \t]+){5,}[.\-/]{1,8}", text):
        blob = match.group(0)
        decoded = []
        unknown = 0
        for token in re.split(r"[ \t]+", blob.strip()):
            if "/" in token:
                decoded.append(" ")
                token = token.replace("/", "")
                if not token:
                    continue
            letter = _MORSE_TABLE.get(token)
            if letter:
                decoded.append(letter)
            else:
                decoded.append("?")
                unknown += 1
        text_out = "".join(decoded).strip()
        if not text_out:
            continue
        if unknown <= len(text_out) * 0.2:
            out.append((text_out, blob))
    return out


def _word_score(text: str) -> int:
    """Crude English-likeness score, used to judge whether a decode helped."""
    words = re.findall(r"[a-z]{2,}", text.lower())
    if not words:
        return 0
    common = {
        "the", "and", "you", "your", "for", "flag", "this", "with", "that", "are",
        "http", "com", "www", "index", "html", "php", "click", "here", "login",
        "pass", "word", "user", "name", "account", "verify", "secure", "update",
    }
    score = sum(1 for w in words if w in common)
    # Reward a high ratio of short, vowel-bearing words over long consonant runs.
    ratio = sum(1 for w in words if len(w) <= 8 and re.search(r"[aeiou]", w)) / len(words)
    return score + round(ratio * 4)


def _looks_readable(text: str, minimum: int = 8) -> bool:
    """True when the decoded blob contains enough real characters to read.

    Counting alphanumerics rather than a ``\\w+`` run matters because braces are
    not word characters: a flag can be ``flag{ROT13_}``, whose longest word run
    is only six characters, and a run-length test would throw it away.
    """
    return len(re.findall(r"[A-Za-z0-9]", text)) >= minimum


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def _check_hidden_markup(html_text: str, message: Message, finding) -> None:
    """Content present in the markup but styled to be invisible."""
    for match in re.finditer(r"<(?P<tag>[\w:-]+)(?P<attrs>[^>]*)>", html_text):
        attrs = match.group("attrs")
        style_match = re.search(r"style\s*=\s*([\"'])(?P<style>.*?)\1", attrs, re.IGNORECASE)
        if not style_match:
            continue
        style = style_match.group("style")
        hidden = _HIDDEN_STYLE_RE.search(style)
        if not hidden:
            continue
        # Pull the text that the element actually contains.
        start = match.end()
        end = html_text.lower().find(f"</{match.group('tag')}>", start)
        body = html_text[start:end if end > 0 else start + 400]
        text = re.sub(r"<[^>]+>", "", body)
        text = strip_invisible(text).strip()
        if not text:
            continue
        snippet = one_line(text, 200)
        location = f"html:{match.group('tag')}@style"
        finding(Severity.HIGH, "Text hidden with CSS in the HTML body",
                f"The markup contains {snippet!r} inside a "
                f"<{match.group('tag')}> styled with `{hidden.group(0)}`. The "
                "victim never sees this text, but it is present in the source, so "
                "it is meant for someone reading the raw mail: a second "
                "instruction, a decoy, or the real ask.",
                evidence=f"style=\"{one_line(style, 160)}\"\nhidden content: {snippet}",
                location=location, tags=["hidden-content", "css"])
        for flag in _FLAG_TOKEN_RE.findall(snippet):
            finding(Severity.CRITICAL, "Flag hidden with CSS",
                    f"A flag-like token {flag} is inside CSS-hidden text.",
                    evidence=snippet, location=location, tags=["flag", "hidden-content"])


def _check_hidden_elements(html_text: str, message: Message, finding) -> None:
    """Structural hiding: hidden inputs, hidden iframes and HTML comments."""
    for name, attrs, raw in _iter_tags(html_text):
        if name == "input" and attrs.get("type", "").lower() == "hidden":
            value = attrs.get("value", "")
            if value:
                finding(Severity.LOW, "Hidden form field",
                        f"An invisible input named {attrs.get('name') or '(unnamed)'} "
                        f"carries {value!r}. Hidden fields are normal in web forms, "
                        "but in mail they are often used to smuggle a token or to "
                        "make the victim's submission differ from what is displayed.",
                        evidence=truncate(raw, 200), location="html:input@hidden",
                        tags=["hidden-content", "form"])
        if name in ("iframe", "frame") and not _looks_hidden(attrs):
            src = attrs.get("src", "")
            if src:
                host = urlsplit(src).netloc or src
                finding(Severity.MEDIUM, "Remote content framed inside the mail",
                        f"The body loads <{name} src={one_line(src, 120)!r}>, which "
                        f"resolves to {host}. The framed page is chosen by the "
                        "attacker and is invisible in the text of the mail.",
                        evidence=truncate(raw, 200), location=f"html:{name}@src",
                        tags=["iframe", "remote-content"])

    for match in _COMMENT_RE.finditer(html_text):
        body = match.group("body").strip()
        if not body:
            continue
        location = "html:comment"
        if _CONDITIONAL_COMMENT_RE.match(match.group(0)):
            finding(Severity.MEDIUM, "Conditional comment in the HTML body",
                    f"{truncate(match.group(0), 160)!r} only renders in specific "
                    "old browsers, so its payload is aimed at a specific client.",
                    evidence=one_line(body, 300), location=location,
                    tags=["hidden-content", "conditional-comment"])
        elif len(body) > 12 or _looks_interesting_comment(body):
            finding(Severity.MEDIUM, "Content hidden in an HTML comment",
                    "The mail contains a comment a reader never sees. Comments are "
                    "a standard place to park a decoy link, an alternate payload, "
                    "or instructions for a later step.",
                    evidence=one_line(body, 300), location=location,
                    tags=["hidden-content", "comment"])


def _looks_hidden(attrs: dict[str, str]) -> bool:
    style = attrs.get("style", "")
    if _HIDDEN_STYLE_RE.search(style):
        return True
    if re.search(r"\bwidth\s*=\s*[\"']?[01]?\b", style, re.IGNORECASE):
        return True
    if (attrs.get("width", "") or "").strip() in ("0", "1"):
        return True
    if (attrs.get("height", "") or "").strip() in ("0", "1"):
        return True
    return False


def _looks_interesting_comment(body: str) -> bool:
    return bool(re.search(r"flag\{|https?://|password|secret|admin|@", body, re.IGNORECASE))


def _check_forms(html_text: str, message: Message, finding) -> None:
    """Credential-harvesting forms and where they post to."""
    forms = _text_between(html_text, "form")
    if not forms:
        if _SENSITIVE_INPUT_RE.search(html_text):
            finding(Severity.HIGH, "Password input outside any form element",
                    "The body contains a password field with no surrounding <form>. "
                    "A field with nothing to submit into is either malformed or is "
                    "being assembled by script, which usually means it is not "
                    "meant for the reader to use.",
                    evidence=truncate(_SENSITIVE_INPUT_RE.search(html_text).group(0), 200),
                    location="html:input@password", tags=["credential-harvest"])
        return

    for body, raw in _text_between(html_text, "form"):
        action = re.search(r"<form\b[^>]*\baction\s*=\s*([\"'])(?P<a>.*?)\1", raw,
                           re.IGNORECASE)
        if not action:
            action = re.search(r"<form\b[^>]*\baction\s*=\s*(?P<a>[^\s>]+)", raw,
                               re.IGNORECASE)
        target = action.group("a").strip() if action and action.group("a") else ""
        method_match = re.search(r"<form\b[^>]*\bmethod\s*=\s*([\"']?)([a-z]+)\1", raw,
                                 re.IGNORECASE)
        method_name = method_match.group(2).lower() if method_match else ""
        if target.startswith(("javascript:", "vbscript:")):
            finding(Severity.CRITICAL, "Form posts to a script URL",
                    f"The form action is {target!r}, so submitting it runs script "
                    "rather than navigating. This captures credentials locally "
                    "without sending them anywhere visible.",
                    evidence=truncate(raw, 200), location="html:form@action",
                    tags=["credential-harvest", "javascript-url"])

        sensitive = _SENSITIVE_INPUT_RE.findall(body)
        names = re.findall(r"<(?:input|textarea)\b[^>]*\bname\s*=\s*[\"']([^\"']+)",
                           body, re.IGNORECASE)
        if sensitive or any(re.search(r"user|email|login|pass|account|card|cvv", n, re.IGNORECASE)
                            for n in names):
            destination = urlsplit(target).netloc if target else "(no action; submits to this page)"
            finding(Severity.HIGH, "Form in the mail body asks for credentials",
                    f"The HTML body contains a form with {len(names)} named field(s) "
                    f"({', '.join(names[:6]) or 'unnamed'}) posting to "
                    f"{destination} by {method_name or 'get'}. Credential prompts "
                    "inside mail are a phishing signature: the mail pretends to be "
                    "a service asking you to sign in.",
                    evidence=f"action={target!r} method={method_name or 'get'}\n"
                             f"fields: {', '.join(names[:10])}\n{one_line(body, 240)}",
                    location="html:form", tags=["credential-harvest", "form"],
                    mitre="T1056.002")


def _check_scripts(html_text: str, message: Message, finding) -> None:
    """Script bodies: obfuscation, hidden URLs and data URIs."""
    scripts = _text_between(html_text, "script")
    if not scripts:
        return
    hits: list[str] = []
    for body, raw in scripts:
        if attrs_src := (re.search(r"<script\b[^>]*\bsrc\s*=\s*([\"'])(?P<s>.*?)\1", raw,
                                   re.IGNORECASE)):
            finding(Severity.MEDIUM, "External script loaded by the mail body",
                    f"The body pulls in a remote script from "
                    f"{one_line(attrs_src.group('s'), 140)!r}. Whatever that script "
                    "does is decided by the attacker's server and can change "
                    "after the message was delivered.",
                    evidence=truncate(raw, 200), location="html:script@src",
                    tags=["script", "remote-content"])
        for pattern, label in _SCRIPT_OBFUSCATION:
            if pattern.search(body):
                hits.append(label)
        for decoded_match in _decode_base64_candidates(body):
            decoded, encoded = decoded_match
            finding(Severity.HIGH, "Script contains a base64-encoded string",
                    f"A base64 blob decodes to {one_line(decoded, 160)!r}. Script "
                    "that hides its strings this way exists to defeat mail-filter "
                    "and gateway signature matching, not to be readable.",
                    evidence=f"encoded: {one_line(encoded, 200)}\n"
                             f"decoded: {one_line(decoded, 300)}",
                    location="html:script", tags=["obfuscation", "base64"])
        for urls in re.findall(r"(?:https?://|www\.)[^\s\"'<>)]+", body):
            finding(Severity.MEDIUM, "URL present only inside a script",
                    f"The markup never shows this link, but a script builds it: "
                    f"{one_line(urls, 160)!r}. A URL that only exists after "
                    "execution is invisible to both the user and most scanners.",
                    evidence=one_line(urls, 200), location="html:script",
                    tags=["obfuscation", "script"])
    if hits:
        unique = sorted(set(hits))
        finding(Severity.HIGH, "HTML body contains obfuscated script",
                f"The script in this mail uses {', '.join(unique)}. These are the "
                "building blocks of a script that assembles its own payload at "
                "runtime, which is how a sender keeps the same message readable "
                "to a scanner and executable to the client.",
                evidence=", ".join(unique), location="html:script",
                tags=["obfuscation", "script"], mitre="T1027")


def _check_dangerous_schemes(html_text: str, message: Message, finding) -> None:
    for match in _DANGEROUS_SCHEME_RE.finditer(html_text):
        scheme = match.group(1).lower()
        severity = Severity.CRITICAL if scheme in ("javascript", "vbscript") else Severity.MEDIUM
        title = {
            "javascript": "javascript: URL in the HTML body",
            "vbscript": "vbscript: URL in the HTML body",
            "data": "data: URI in the HTML body",
            "jar": "Java archive reference in the HTML body",
            "blob": "blob: URI in the HTML body",
        }.get(scheme, f"{scheme}: URI in the HTML body")
        detail = {
            "javascript": "The link executes script in the page instead of "
                          "navigating, so the destination is decided at click time.",
            "vbscript": "A vbscript: URL runs code when the link is followed.",
            "data": "A data: URI carries its payload inline, so nothing on the "
                    "network records the content being delivered.",
            "jar": "A Java archive reference pulls executable content into the page.",
            "blob": "A blob: URI is generated at runtime and points at no fixed "
                    "server-side resource.",
        }.get(scheme, "This scheme bypasses normal URL inspection.")
        finding(severity, title, detail,
                evidence=truncate(match.group(0), 200),
                location=f"html:@{scheme}-uri", tags=[scheme, "scheme"])


def _check_data_uris(html_text: str, message: Message, finding) -> None:
    for match in _DATA_URI_RE.finditer(html_text):
        payload = match.group("payload")
        mime = match.group("mime") or "text/plain"
        is_b64 = bool(match.group("b64"))
        note = "base64 " if is_b64 else ""
        decoded = ""
        if is_b64:
            padded = payload + "=" * (-len(payload) % 4)
            try:
                decoded = base64.b64decode(padded).decode("utf-8", errors="replace")
            except (binascii.Error, ValueError):
                decoded = ""
        if decoded and re.search(r"<script|javascript:|https?://", decoded, re.IGNORECASE):
            finding(Severity.CRITICAL, "Inline data: URI carries an executable payload",
                    f"A {note}data: URI of type {mime} decodes to "
                    f"{one_line(decoded, 200)!r}. The payload ships inside the "
                    "message itself, so no network request reveals it.",
                    evidence=one_line(decoded, 300), location="html:data-uri",
                    tags=["data-uri", "obfuscation"])
        else:
            finding(Severity.LOW, "Inline data: URI in the HTML body",
                    f"A {note}data: URI of type {mime} carries {len(payload)} "
                    "characters inline. Content held inside the mail is invisible "
                    "to web-proxy logging and cannot be fetched again later.",
                    evidence=truncate(payload, 200), location="html:data-uri",
                    tags=["data-uri"])


def _check_tracking(html_text: str, message: Message, finding) -> None:
    """1x1 remote images that confirm the mail was opened."""
    for name, attrs, raw in _iter_tags(html_text):
        if name != "img":
            continue
        src = attrs.get("src", "")
        width = (attrs.get("width") or "").strip().rstrip("px")
        height = (attrs.get("height") or "").strip().rstrip("px")
        tiny = width in ("0", "1") and height in ("0", "1")
        if not (tiny or _TRACKING_PIXEL_RE.search(src)):
            continue
        if not src:
            continue
        if src.lower().startswith("data:"):
            continue
        host = urlsplit(src).netloc or src
        severity = Severity.HIGH if tiny and not _TRACKING_PIXEL_RE.search(src) \
            else Severity.MEDIUM
        finding(severity, "Hidden tracking pixel in the HTML body",
                f"A {width or '?'}x{height or '?'} image is loaded from {host}. "
                "A pixel this small is invisible and still performs a network "
                "request, so opening the mail tells the sender that this "
                "recipient read it, when it was read, and from which IP.",
                evidence=truncate(raw, 220), location="html:img@tracking",
                tags=["tracking", "fingerprint"], mitre="T1437.001")


def _check_obfuscated_urls(html_text: str, message: Message, finding) -> None:
    """URLs mangled on purpose so scanners and humans read something else."""
    for pattern, label in _URL_OBFUSCATION:
        for match in pattern.finditer(html_text):
            window = html_text[max(0, match.start() - 40):match.end() + 60]
            finding(Severity.MEDIUM, f"Deliberately mangled URL ({label})",
                    f"{match.group(0)!r} is not a URL a browser would fetch as "
                    "written. Text like this is used to slip a hostile link past "
                    "a gateway that only inspects literal http:// strings.",
                    evidence=one_line(window, 200), location="html:url-obfuscation",
                    tags=["obfuscation", "url"])
            break  # one example per pattern is enough


def _check_meta_refresh(html_text: str, message: Message, finding) -> None:
    for match in re.finditer(r"<meta\b[^>]*>", html_text, re.IGNORECASE):
        tag = match.group(0)
        if not re.search(r"http-equiv\s*=\s*[\"']?refresh", tag, re.IGNORECASE):
            continue
        delay = re.search(r"content\s*=\s*[\"']?\s*(\d+)", tag)
        url = re.search(r"url\s*=\s*(.+?)[\"']?$", tag, re.IGNORECASE)
        destination = one_line(url.group(1).strip("'\" ") if url else "", 160)
        finding(Severity.HIGH, "meta refresh redirects the mail body",
                f"The body carries a meta refresh{f' after {delay.group(1)}s' if delay else ''}"
                f" pointing at {destination!r}. A meta refresh navigates the "
                "frame without a click, so the visible text of the mail is not "
                "what the reader ends up looking at.",
                evidence=truncate(tag, 220), location="html:meta@refresh",
                tags=["redirect", "open-redirect"])


def _check_invisible_characters(message: Message, finding) -> None:
    """Invisible Unicode inside the visible text, across every body."""
    sources = [("body-text", message.body_text)]
    for index, html_text in enumerate(message.html_bodies):
        # A zero-width space is very often written as an entity or as a UTF-8
        # escape, so decoding first is what makes the check work at all: the
        # raw markup contains no such character to find.
        decoded, _passes = decode_entities_repeatedly(html_text)
        sources.append((f"html[{index}]", decoded))
    for label, text in sources:
        if not text:
            continue
        visible = strip_invisible(text)
        hits = find_zero_width(text)
        if not hits:
            continue
        names = sorted({n for n, _, _ in hits})
        count = len(hits)
        # Show the flag with the invisible characters removed, which is the
        # whole point: it is readable to a parser and invisible to a person.
        for flag in _FLAG_TOKEN_RE.findall(visible):
            start = visible.find(flag)
            index = text.find(flag[:4])
            context = text[max(0, index - 10):index + len(flag) + 10] if index >= 0 else ""
            finding(Severity.CRITICAL, "Flag split by invisible characters",
                    f"{flag} only reads correctly once {count} zero-width "
                    f"character(s) are stripped. As rendered, the recipient sees "
                    "an ordinary word, but a parser recovers the flag.",
                    evidence=f"{count} occurrence(s); codepoints: {[n for _, _, n in hits]}\n"
                             f"visible text: {one_line(visible[max(0, start - 30):start + len(flag) + 20], 200)}\n"
                             f"raw: {context!r}",
                    location=label, tags=["flag", "invisible"])
        finding(Severity.HIGH, "Invisible zero-width characters in the body text",
                f"The {label} body contains {count} zero-width character(s) "
                f"({', '.join(names[:6])}). Removing them changes the text, so "
                "something is being concealed from the reader but not from a "
                "filter: a hidden domain, a spoofed keyword, or a split flag.",
                evidence=f"{count} occurrence(s); codepoints: {[n for _, _, n in hits]}\n"
                         f"context: {one_line(text[max(0, hits[0][1] - 40):hits[0][1] + 60], 200)}\n"
                         f"with invisibles removed: {one_line(visible[max(0, hits[0][1] - 40):hits[0][1] + 60], 200)}",
                location=label, tags=["invisible", "steganography"])


def _check_concealed_text(html_text: str, message: Message, finding) -> None:
    """Encoded blobs: base64, hex, rot13, Morse and reversed strings."""
    b64_results = _decode_base64_candidates(html_text)
    b64_blobs = {encoded.strip("=") for _, encoded in b64_results}
    for decoded, encoded in b64_results:
        if re.search(r"^\s*[\x00-\x08\x0e-\x1f]", decoded) or len(decoded) > 4000:
            continue
        if not _looks_readable(decoded, 10):
            continue
        finding(Severity.HIGH, "Base64-encoded text in the HTML body",
                f"{one_line(encoded, 120)!r} decodes to {one_line(decoded, 200)!r}. "
                "Encoded text in a mail body is either concealed instruction or a "
                "second-stage payload.",
                evidence=f"encoded: {one_line(encoded, 200)}\ndecoded: {one_line(decoded, 400)}",
                location="html:base64", tags=["encoded", "base64"])
    for decoded, encoded in _decode_hex_candidates(html_text):
        if not _looks_readable(decoded, 8):
            continue
        finding(Severity.HIGH, "Hex-encoded text in the HTML body",
                f"A hex byte run decodes to {one_line(decoded, 200)!r}.",
                evidence=f"hex: {one_line(encoded, 200)}\ndecoded: {one_line(decoded, 400)}",
                location="html:hex", tags=["encoded", "hex"])
    for decoded, encoded in _decode_rot13_candidates(html_text):
        # A base64 blob always "decodes" to something under ROT13 too, because
        # ROT13 is defined on every letter. Reporting both would bury the real
        # finding, so a token the base64 pass already handled is skipped.
        if encoded.strip("=") in b64_blobs:
            continue
        finding(Severity.MEDIUM, "ROT13-encoded text in the HTML body",
                f"{one_line(encoded, 120)!r} is ROT13 for "
                f"{one_line(decoded, 200)!r}. ROT13 is trivially reversible and "
                "is only ever used here to hide the text from a casual reader.",
                evidence=f"encoded: {one_line(encoded, 200)}\ndecoded: {one_line(decoded, 300)}",
                location="html:rot13", tags=["encoded", "rot13"])
    for decoded, encoded in _decode_morse_candidates(html_text):
        finding(Severity.MEDIUM, "Morse code in the HTML body",
                f"{one_line(encoded, 120)!r} decodes to {one_line(decoded, 200)!r}.",
                evidence=f"morse: {one_line(encoded, 200)}\ndecoded: {one_line(decoded, 300)}",
                location="html:morse", tags=["encoded", "morse"])
    # Reversed text is worth a cheap check: compare token sets before/after.
    for token in re.findall(r"[A-Za-z0-9_]{14,}", html_text):
        flipped = token[::-1]
        if _word_score(flipped) > _word_score(token) + 1:
            finding(Severity.MEDIUM, "Reversed text in the HTML body",
                    f"{token!r} reads as {flipped!r} backwards. Hidden words are "
                    "used to defeat keyword filters and to smuggle a message past "
                    "a reader who is skimming.",
                    evidence=f"as written: {token}\nreversed: {flipped}",
                    location="html:reversed", tags=["encoded", "reversed"])


def _check_css_imports(html_text: str, message: Message, finding) -> None:
    for body, _raw in _text_between(html_text, "style"):
        for match in re.finditer(r"@import\s+(?:url\()?\s*[\"'](?P<u>[^\"')]+)", body,
                                 re.IGNORECASE):
            finding(Severity.MEDIUM, "Stylesheet imported from a remote host",
                    f"The mail's inline CSS imports {match.group('u')!r}. The "
                    "styling can therefore change after delivery, and a remote "
                    "stylesheet can pull in further remote references.",
                    evidence=one_line(match.group(0), 200), location="html:css@import",
                    tags=["css", "remote-content"])


def _check_title(message: Message, finding) -> None:
    """A <title> that names a different brand than the rest of the mail."""
    for html_text in message.html_bodies:
        titles = [body.strip() for body, _ in _text_between(html_text, "title")]
        titles = [t for t in titles if t]
        if not titles:
            continue
        title = titles[0]
        # The haystack must not include the title itself, or every title
        # trivially "appears in the message text".
        bodies = " ".join(re.sub(r"<title\b[^>]*>.*?</title\s*>", " ", h,
                                 flags=re.IGNORECASE | re.DOTALL)
                          for h in message.html_bodies)
        haystack = " ".join([message.subject, message.body_text, bodies]).lower()
        words = re.findall(r"[a-z]{4,}", title.lower())
        if title and not any(word in haystack for word in words):
            finding(Severity.LOW, "HTML <title> does not appear in the message text",
                    f"The window/tab title is {one_line(title, 120)!r} but none of "
                    "its words occur in the subject or body. Search results and "
                    "tab previews show this title, so it is often a lure that the "
                    "visible mail never mentions.",
                    evidence=one_line(title, 200), location="html:title",
                    tags=["mismatch"])


def _visible_html_text(html_text: str) -> str:
    """Human-visible text of an HTML body.

    ``<script>`` and ``<style>`` bodies are removed before the tags are
    stripped. Their contents are code and CSS, not prose, so leaving them in
    makes every encoded payload look like a sentence that the reader can see.
    """
    cleaned = re.sub(r"<script\b[^>]*>.*?</script\s*>", " ", html_text,
                     flags=re.IGNORECASE | re.DOTALL)
    cleaned = re.sub(r"<style\b[^>]*>.*?</style\s*>", " ", cleaned,
                     flags=re.IGNORECASE | re.DOTALL)
    cleaned = re.sub(r"<!--.*?-->", " ", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"<(br|/p|/div|/tr|/li|/h[1-6])\b[^>]*>", " ", cleaned,
                     flags=re.IGNORECASE)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    # Entities must be resolved before comparing words: "&middot;" would
    # otherwise count as the word "middot", inventing a divergence.
    return html_module.unescape(cleaned)


def _check_html_text_mismatch(message: Message, finding) -> None:
    """Text present in the HTML but absent from text/plain is a hidden ask."""
    if not message.body_text or not message.html_bodies:
        return
    plain = re.sub(r"\s+", " ", strip_invisible(message.body_text)).lower()
    html_visible = strip_invisible(
        " ".join(_visible_html_text(h) for h in message.html_bodies))
    html_words = set(re.findall(r"[a-z]{5,}", html_visible.lower()))
    plain_words = set(re.findall(r"[a-z]{5,}", plain))
    extra = sorted(html_words - plain_words)
    if len(extra) < 3:
        return
    finding(Severity.MEDIUM, "HTML body carries text the plain-text part lacks",
            f"The two parts of this message do not say the same thing: "
            f"{len(extra)} word(s) appear only in the HTML part "
            f"({', '.join(extra[:12])}). Mail clients render whichever part the "
            "user can see, so a divergence is how a single message shows two "
            "different stories.",
            evidence=", ".join(extra[:40]), location="html-vs-text",
            tags=["mismatch", "hidden-content"])


def analyse_html(message: Message) -> None:
    """Run every HTML body check and record results under ``message.sections``."""
    report: dict[str, Any] = {"bodies": len(message.html_bodies)}

    def finding(severity: Severity, title: str, detail: str = "", *,
                evidence: str = "", location: str = "", mitre: str = "",
                tags: list[str] | None = None) -> Finding:
        return message.add_finding(Finding(
            severity, Category.HTML, title, detail, evidence, location, mitre,
            tags or []))

    for index, html_text in enumerate(message.html_bodies):
        if not html_text.strip():
            continue
        _check_hidden_markup(html_text, message, finding)
        _check_hidden_elements(html_text, message, finding)
        _check_forms(html_text, message, finding)
        _check_scripts(html_text, message, finding)
        _check_dangerous_schemes(html_text, message, finding)
        _check_data_uris(html_text, message, finding)
        _check_tracking(html_text, message, finding)
        _check_obfuscated_urls(html_text, message, finding)
        _check_meta_refresh(html_text, message, finding)
        _check_concealed_text(html_text, message, finding)
        _check_css_imports(html_text, message, finding)

    _check_invisible_characters(message, finding)
    _check_title(message, finding)
    _check_html_text_mismatch(message, finding)

    message.sections["html"] = report