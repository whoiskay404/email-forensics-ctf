"""Small shared helpers. Deliberately dependency-free so they are safe to use
from every module without import cycles."""

from __future__ import annotations

import math
import re
import string
import sys
from email.header import decode_header
from typing import Iterable


def enable_utf8_console() -> None:
    """Force UTF-8 on stdout/stderr.

    Windows consoles default to a legacy code page (cp1252/cp437). This tool
    *must* print confusable Cyrillic characters, punycode and decoded CJK
    payloads, and a legacy page raises UnicodeEncodeError instead of degrading.
    Reconfiguring the streams is the reliable fix; ``chcp`` is not, because it
    changes the console but not the already-created Python stream.
    """
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):  # pragma: no cover - exotic streams
            continue

ZERO_WIDTH = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE / BOM",
    0x00AD: "SOFT HYPHEN",
    0x2060: "WORD JOINER",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x061C: "ARABIC LETTER MARK",
}

# Invisible-but-present formatting characters beyond the zero-width family.
INVISIBLE_OTHER = {0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO",
                   0x202E: "RLO", 0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI",
                   0x2069: "PDI"}

PRINTABLE = set(bytes(string.printable, "ascii"))


def decode_mime_words(value: str) -> str:
    """Decode RFC 2047 encoded-words (``=?utf-8?B?...?=``) to plain text.

    ``decode_header`` returns a list of (bytes, charset) pairs which are easy to
    mishandle: the bytes may be None, the charset may be bogus, and adjoining
    encoded-words are separated by whitespace that must be discarded.
    """
    if not value:
        return ""
    if "=?" not in value:
        return value
    try:
        parts = decode_header(value)
    except Exception:
        return value
    out: list[str] = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            for enc in (charset or "utf-8", "utf-8", "cp1252", "latin-1"):
                if not enc:
                    continue
                try:
                    out.append(chunk.decode(enc, errors="replace"))
                    break
                except (LookupError, UnicodeDecodeError):
                    continue
            else:
                out.append(chunk.decode("latin-1", errors="replace"))
        else:
            out.append(chunk)
    return "".join(out)


def shannon_entropy(data: bytes | str) -> float:
    """Bits of entropy per byte. ~8.0 for encrypted/compressed payloads, <4.5
    for plaintext, <3.0 for very repetitive filler."""
    if not data:
        return 0.0
    raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
    if not raw:
        return 0.0
    counts: dict[int, int] = {}
    for byte in raw:
        counts[byte] = counts.get(byte, 0) + 1
    total = len(raw)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def printable_ratio(data: bytes) -> float:
    """Fraction of bytes that are printable ASCII or common whitespace."""
    if not data:
        return 0.0
    good = sum(1 for b in data if b in PRINTABLE or b in (9, 10, 13))
    return good / len(data)


def is_probably_text(data: bytes) -> bool:
    if not data:
        return False
    if data[:2] in (b"MZ", b"PK", b"\x1f\x8b", b"Rar", b"7z", b"\xfd7z"):
        return False
    head = data[:4096]
    nul = head.count(b"\x00")
    return (printable_ratio(head) > 0.85) and (nul / max(1, len(head)) < 0.02)


def find_zero_width(text: str) -> list[tuple[str, int, int]]:
    """Return (name, codepoint, index) for every invisible formatting char."""
    found: list[tuple[str, int, int]] = []
    for index, char in enumerate(text):
        cp = ord(char)
        if cp in ZERO_WIDTH:
            found.append((ZERO_WIDTH[cp], cp, index))
        elif cp in INVISIBLE_OTHER:
            found.append((INVISIBLE_OTHER[cp], cp, index))
    return found


def strip_invisible(text: str) -> str:
    drop = set(ZERO_WIDTH) | set(INVISIBLE_OTHER)
    return "".join(ch for ch in text if ord(ch) not in drop)


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance, iterative with a single row buffer."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def truncate(text: str, limit: int = 400, marker: str = "...") -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[:limit] + marker


def one_line(text: str, limit: int = 300) -> str:
    """Collapse whitespace so a value can live in a table cell."""
    flat = re.sub(r"\s+", " ", (text or "")).strip()
    return truncate(flat, limit)


def hexdump(data: bytes, offset: int = 0, length: int = 128) -> str:
    chunk = data[offset:offset + length]
    lines = []
    for i in range(0, len(chunk), 16):
        row = chunk[i:i + 16]
        hexpart = " ".join(f"{b:02x}" for b in row)
        textpart = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{offset + i:08x}  {hexpart:<47}  {textpart}")
    return "\n".join(lines)


def chunked(items: Iterable, size: int):
    buf = []
    for item in items:
        buf.append(item)
        if len(buf) >= size:
            yield buf
            buf = []
    if buf:
        yield buf