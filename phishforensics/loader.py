"""Turn a file (or stdin) into a normalized :class:`Message`.

Supported inputs
----------------
``.eml``   RFC 5322 text, parsed with the stdlib ``email`` package.
``.msg``   Outlook OLE compound file, parsed with ``extract_msg`` (optional).
``.mbox``  Unix mailbox holding one or more messages.
raw text   Anything else, or stdin, is treated as a single RFC 5322 message.

The goal is to be *lossless about headers* (order, duplicates and defects all
matter for forensics) while normalising the body and attachments.
"""

from __future__ import annotations

import email
import email.policy
import io
import mailbox
import os
import quopri
import re
from email import message_from_bytes, message_from_string
from email.message import EmailMessage as StdEmailMessage
from email.utils import getaddresses

from .model import Attachment, Message
from .util import decode_mime_words

try:  # optional, only needed for .msg
    import extract_msg
    HAS_EXTRACT_MSG = True
except Exception:  # pragma: no cover
    HAS_EXTRACT_MSG = False


class LoadError(Exception):
    pass


# ---------------------------------------------------------------------------
# header plumbing
# ---------------------------------------------------------------------------

def _build_header_map(raw_headers: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Fold duplicate headers into a lowercase multimap.

    Folding is done manually rather than with ``email.headerregistry`` because we
    want the literal on-the-wire bytes, including the continuation lines, so a
    reader can inspect whitespace tricks.
    """
    out: dict[str, list[str]] = {}
    for name, value in raw_headers:
        out.setdefault(name.lower(), []).append(value)
    return out


def _pairs_from_raw_header_block(block: str) -> list[tuple[str, str]]:
    """Parse a raw header block preserving order and duplicates.

    Handles folded continuation lines (RFC 5322 3.2.2) by joining them with a
    newline plus leading whitespace, which is exactly how they appeared.
    """
    pairs: list[tuple[str, str]] = []
    if not block:
        return pairs
    lines = block.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    current: list[str] = []
    current_name = ""
    for line in lines:
        if not line.strip() and not current:
            break  # end of headers
        if line[:1] in (" ", "\t") and current:
            current.append(line)
            continue
        if current:
            pairs.append((current_name, "\n".join(current)))
        if ":" not in line:
            current_name, current = line.strip(), []
            continue
        name, _, value = line.partition(":")
        current_name, current = name.strip(), [value.strip()]
    if current:
        pairs.append((current_name, "\n".join(current)))
    return pairs


# ---------------------------------------------------------------------------
# body / attachment extraction from a stdlib email object
# ---------------------------------------------------------------------------

def _part_is_attachment(part, body_part: bool = False) -> bool:
    disp = (part.get("Content-Disposition") or "").lower()
    if "attachment" in disp:
        return True
    if body_part:
        return False
    filename = part.get_filename()
    if filename:
        return True
    # An inline part with a Content-ID that is not the chosen body is usually a
    # referenced image; keep it out of the "attachment" list but record it in
    # html_bodies instead (handled by the caller).
    return False


def _extract_part_attachments(msg: StdEmailMessage) -> tuple[list[Attachment], list[str], list[str]]:
    """Walk the tree once, collecting text bodies, HTML bodies and attachments."""
    attachments: list[Attachment] = []
    html_bodies: list[str] = []
    text_bodies: list[str] = []

    def decode_payload(part) -> bytes:
        payload = part.get_payload(decode=True)
        if payload is not None:
            return payload
        raw = part.get_payload()
        if isinstance(raw, str):
            cte = (part.get("Content-Transfer-Encoding") or "").lower().strip()
            if cte == "quoted-printable":
                return quopri.decodestring(raw.encode("utf-8", errors="replace"))
            try:
                return raw.encode("utf-8")
            except Exception:
                return raw.encode("latin-1", errors="replace")
        return b""

    def walk(part, in_alternative: bool, depth: int = 0) -> None:
        if part.is_multipart():
            subtype = part.get_content_subtype()
            child_alt = in_alternative or subtype == "alternative"
            children = part.get_payload()
            if isinstance(children, list):
                for child in children:
                    walk(child, child_alt, depth + 1)
            return

        ctype = part.get_content_type()
        disp = (part.get("Content-Disposition") or "").lower()
        filename = decode_mime_words(part.get_filename() or "")
        cid = (part.get("Content-ID") or "").strip("<> \t")

        if _part_is_attachment(part):
            data = decode_payload(part)
            att = Attachment(
                filename=filename or f"attachment_{len(attachments) + 1}",
                content_type=ctype,
                data=data,
                size=len(data),
                content_id=cid,
                is_inline="inline" in disp,
                content_disposition=(part.get("Content-Disposition") or "").strip(),
                raw_header_source="eml",
            )
            attachments.append(att)
            return

        if ctype == "text/html":
            if filename or "attachment" in disp:
                data = decode_payload(part)
                attachments.append(Attachment(
                    filename=filename or "part.html",
                    content_type=ctype, data=data, size=len(data), content_id=cid,
                    is_inline=True, raw_header_source="eml",
                ))
                return
            try:
                text = decode_payload(part).decode(part.get_content_charset() or "utf-8",
                                                   errors="replace")
            except (LookupError, UnicodeDecodeError):
                text = decode_payload(part).decode("latin-1", errors="replace")
            html_bodies.append(text)
            return

        if ctype.startswith("text/"):
            try:
                text = decode_payload(part).decode(part.get_content_charset() or "utf-8",
                                                   errors="replace")
            except (LookupError, UnicodeDecodeError):
                text = decode_payload(part).decode("latin-1", errors="replace")
            text_bodies.append(text)
            return

        # Any other leaf part (image/*, application/*, ...) that was not marked
        # as an attachment is a referenced resource: treat it as an inline
        # attachment so nothing is lost.
        data = decode_payload(part)
        if data:
            attachments.append(Attachment(
                filename=filename or _guess_name_from_ctype(ctype),
                content_type=ctype, data=data, size=len(data), content_id=cid,
                is_inline=True, raw_header_source="eml",
            ))

    walk(msg, False)
    return attachments, html_bodies, text_bodies


def _guess_name_from_ctype(ctype: str) -> str:
    sub = ctype.split("/")[-1].split("+")[0]
    if sub == "vnd.ms-excel":
        return "sheet.xls"
    if sub == "vnd.ms-word":
        return "document.doc"
    if sub == "pdf":
        return "document.pdf"
    if sub.startswith("vnd.oasis.opendocument"):
        return "document.odt"
    return f"part.{sub}"


# ---------------------------------------------------------------------------
# .eml
# ---------------------------------------------------------------------------

def _from_std_email(raw: bytes, msg: StdEmailMessage, source_path: str,
                    source_format: str) -> Message:
    out = Message(source_path=source_path, source_format=source_format, raw_bytes=raw)

    out.raw_headers = [(k, v) for k, v in msg.raw_items()]
    out.header_map = _build_header_map(out.raw_headers)

    out.subject = decode_mime_words(_header(msg, "Subject"))
    out.date = _header(msg, "Date")
    out.message_id = _header(msg, "Message-ID").strip()

    from_values = msg.get_all("From") or []
    out.from_addresses = [addr for _, addr in getaddresses([decode_mime_words(v) for v in from_values]) if addr]
    out.sender = out.from_addresses[0] if out.from_addresses else ""
    out.reply_to = [addr for _, addr in getaddresses(
        [decode_mime_words(v) for v in (msg.get_all("Reply-To") or [])]) if addr]
    out.return_path = decode_mime_words(_header(msg, "Return-Path")).strip().strip("<>")
    out.to = [addr for _, addr in getaddresses(
        [decode_mime_words(v) for v in (msg.get_all("To") or [])]) if addr]
    out.cc = [addr for _, addr in getaddresses(
        [decode_mime_words(v) for v in (msg.get_all("Cc") or [])]) if addr]

    attachments, html_bodies, text_bodies = _extract_part_attachments(msg)
    out.attachments = attachments
    out.html_bodies = html_bodies
    out.body_text = "\n\n".join(text_bodies)

    out.extra["multipart_structure"] = _structure(msg)
    out.extra["preamble"] = msg.preamble or ""
    defects = [f"{d.__class__.__name__}: {d}" for d in (msg.defects or [])]
    if defects:
        out.extra["parse_defects"] = defects
    if msg.get_boundary():
        out.extra["boundary"] = msg.get_boundary()
    return out


def _header(msg, name: str) -> str:
    value = msg.get(name)
    return value if isinstance(value, str) else ""


def _structure(msg, depth: int = 0) -> list:
    if depth > 6:
        return [{"note": "truncated"}]
    entry = {
        "type": msg.get_content_type(),
        "filename": decode_mime_words(msg.get_filename() or ""),
        "content_id": (msg.get("Content-ID") or "").strip("<>"),
        "disposition": msg.get("Content-Disposition"),
        "encoding": msg.get("Content-Transfer-Encoding"),
        "size": len(msg.as_bytes()),
    }
    if msg.is_multipart():
        entry["children"] = [_structure(p, depth + 1) for p in msg.get_payload()
                             if hasattr(p, "get_content_type")]
    return [entry]


def load_eml_bytes(raw: bytes, source_path: str = "<memory>",
                   source_format: str = "eml") -> Message:
    if not raw.strip():
        raise LoadError("input is empty")
    msg = message_from_bytes(raw, policy=email.policy.default)
    return _from_std_email(raw, msg, source_path, source_format)


def load_eml_text(text: str, source_path: str = "<memory>") -> Message:
    return load_eml_bytes(text.encode("utf-8", errors="replace"), source_path, "eml")


# ---------------------------------------------------------------------------
# .msg
# ---------------------------------------------------------------------------

def load_msg(path: str) -> Message:
    if not HAS_EXTRACT_MSG:  # pragma: no cover
        raise LoadError("extract_msg is not installed; cannot read .msg files")
    try:
        msg = extract_msg.Message(path)
    except Exception as exc:
        raise LoadError(f"could not parse {path} as .msg: {exc}") from exc

    with open(path, "rb") as fh:
        raw = fh.read()

    # extract_msg exposes the header block verbatim; re-parsing it with the
    # stdlib gives us ordered, unfolded pairs identical to the .eml path, which
    # keeps every downstream module format-agnostic.
    header_block = getattr(msg, "header", "") or ""
    if isinstance(header_block, bytes):
        header_block = header_block.decode("utf-8", errors="replace")
    raw_headers = _pairs_from_raw_header_block(header_block)
    if not raw_headers:
        for key, value in (getattr(msg, "rawHeaders", None) or {}).items():
            if isinstance(value, (list, tuple)):
                for item in value:
                    raw_headers.append((key, str(item)))
            else:
                raw_headers.append((key, str(value)))

    out = Message(source_path=path, source_format="msg", raw_bytes=raw)
    out.raw_headers = raw_headers
    out.header_map = _build_header_map(raw_headers)

    out.subject = decode_mime_words(getattr(msg, "subject", "") or _header_from(raw_headers, "subject"))
    out.date = str(getattr(msg, "date", "") or "")
    out.message_id = str(getattr(msg, "messageId", "") or _header_from(raw_headers, "message-id"))
    out.sender = str(getattr(msg, "sender", "") or "").strip()
    out.from_addresses = _addr_list(getattr(msg, "sender", "") or _header_from(raw_headers, "from"))
    out.return_path = str(getattr(msg, "returnPath", "") or _header_from(raw_headers, "return-path")).strip().strip("<>")
    out.reply_to = _addr_list(getattr(msg, "replyTo", "") or _header_from(raw_headers, "reply-to"))
    recipients = getattr(msg, "recipients", None) or {}
    to_values = recipients.get("to", []) if isinstance(recipients, dict) else []
    cc_values = recipients.get("cc", []) if isinstance(recipients, dict) else []
    out.to = _addr_list(to_values)
    out.cc = _addr_list(cc_values)

    body = getattr(msg, "body", "") or ""
    out.body_text = body if isinstance(body, str) else str(body)

    html_body = getattr(msg, "htmlBody", None)
    if html_body is None:
        html_body = getattr(msg, "htmlBodyAsString", None)
    if html_body:
        out.html_bodies.append(html_body if isinstance(html_body, str) else str(html_body))

    for part in (getattr(msg, "attachments", None) or []):
        try:
            data = part.data or b""
        except Exception as exc:
            out.extra.setdefault("attachment_errors", []).append(
                f"{getattr(part, 'longFilename', '?')}: {exc}")
            continue
        if data is None:
            continue
        name = (getattr(part, "longFilename", None) or
                getattr(part, "shortFilename", None) or
                _guess_name_from_ctype(getattr(part, "contentType", "") or "") or "attachment")
        att = Attachment(
            filename=str(name),
            content_type=str(getattr(part, "contentType", "") or ""),
            data=bytes(data),
            size=len(data),
            content_id=str(getattr(part, "cid", "") or ""),
            is_inline=bool(getattr(part, "isInline", False)),
            raw_header_source="msg",
        )
        out.attachments.append(att)

    out.extra["properties"] = _msg_properties(msg)
    out.extra["named_properties"] = _msg_named_properties(msg)
    try:
        msg.close()
    except Exception:
        pass
    return out


def _msg_properties(msg) -> dict:
    props = getattr(msg, "properties", None) or {}
    out = {}
    if isinstance(props, dict):
        for key, value in props.items():
            try:
                out[str(key)] = str(value)
            except Exception:
                continue
    return out


def _msg_named_properties(msg) -> dict:
    out = {}
    for attr in ("transport_message_headers", "internetCodepage", "messageCodepage"):
        value = getattr(msg, attr, None)
        if value:
            out[attr] = str(value)[:4000]
    return out


def _header_from(pairs: list[tuple[str, str]], name: str) -> str:
    target = name.lower()
    for key, value in pairs:
        if key.lower() == target:
            return value
    return ""


def _addr_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple)):
        items = []
        for entry in value:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                items.append(str(entry[1]))
            else:
                items.append(str(entry))
    else:
        items = [str(value)]
    cleaned = []
    for item in items:
        if not item:
            continue
        parsed = getaddresses([decode_mime_words(item)])
        if parsed:
            cleaned.append(parsed[0][1])
        elif item.strip():
            cleaned.append(item.strip())
    return [c for c in cleaned if c]


# ---------------------------------------------------------------------------
# mbox / dispatch
# ---------------------------------------------------------------------------

def load_mbox(path: str) -> list[Message]:
    box = mailbox.mbox(path)
    out = []
    for index, key in enumerate(box.keys()):
        try:
            raw = box.get_bytes(key)
        except Exception:
            continue
        try:
            out.append(load_eml_bytes(raw, f"{path}[{index}]", "mbox"))
        except LoadError:
            continue
    return out


def looks_like_msg(path: str) -> bool:
    """A .msg file is an OLE compound document: D0 CF 11 E0 A1 B1 1A E1."""
    try:
        with open(path, "rb") as fh:
            return fh.read(8) == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    except OSError:
        return False


def load_file(path: str) -> list[Message]:
    if not os.path.exists(path):
        raise LoadError(f"no such file: {path}")
    if os.path.isdir(path):
        found: list[Message] = []
        for root, _dirs, files in os.walk(path):
            for name in sorted(files):
                if name.lower().startswith(".") or name.lower().endswith((".pyc", ".txt")):
                    continue
                try:
                    found.extend(load_file(os.path.join(root, name)))
                except LoadError:
                    continue
        if not found:
            raise LoadError(f"no parseable messages found under {path}")
        return found

    ext = os.path.splitext(path)[1].lower()
    if ext == ".msg" or looks_like_msg(path):
        return [load_msg(path)]
    if ext == ".mbox" or ext == ".mbx":
        return load_mbox(path)
    if ext in (".txt", ".log", ""):
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            raise LoadError(str(exc)) from exc
        if b"From: " in raw or b"Received: " in raw:
            if b"\nFrom " in raw and ext != ".eml":
                return load_mbox(path)
            return [load_eml_bytes(raw, path, "eml")]
        raise LoadError(f"{path} does not look like an RFC 5322 message")
    with open(path, "rb") as fh:
        raw = fh.read()
    return [load_eml_bytes(raw, path, ext.lstrip(".") or "eml")]


def load_stdin() -> list[Message]:
    raw = getattr(__import__("sys").stdin, "buffer", None)
    data = raw.read() if raw is not None else b""
    return [load_eml_bytes(data, "<stdin>", "eml")]