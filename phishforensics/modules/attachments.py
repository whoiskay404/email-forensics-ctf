"""Attachment forensics: hashes, true file type, and format-specific metadata.

Two ideas drive this module.

**Never trust the filename.** ``invoice.pdf`` is frequently a PE executable,
``photo.jpg`` is a one-click .lnk, and a ``.docx`` is a zip containing a macro.
The declared MIME type is also attacker-controlled. Both are compared against
the actual magic bytes, and a mismatch is reported as evidence in its own right.

**Read the metadata, because it lies quietly.** Author, creator, producer and
creation timestamps survive copy-paste and are often the only honest signal in
a forged document. For images, EXIF GPS coordinates and the *appended data after
the image end marker* are where CTF flags hide.
"""

from __future__ import annotations

import base64
import binascii
import io
import json
import re
import struct
import zipfile
import zlib
from typing import Any

from ..model import Attachment, Category, Finding, Message, Severity
from ..util import (
    decode_mime_words, find_zero_width, hexdump, is_probably_text, one_line,
    printable_ratio, shannon_entropy, truncate,
)

# --- magic signatures -----------------------------------------------------

MAGIC: list[tuple[bytes, str, str]] = [
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2", "OLE2 compound file (legacy Office, MSI)"),
    (b"\x25\x50\x44\x46", "pdf", "PDF document"),
    (b"\x50\x4b\x03\x04", "zip", "ZIP archive (also OOXML, APK, JAR)"),
    (b"\x50\x4b\x05\x06", "zip-empty", "empty ZIP archive"),
    (b"MZ", "pe", "DOS/Windows executable"),
    (b"\x7fELF", "elf", "Linux/Unix executable"),
    (b"\xca\xfe\xba\xbe", "machofat", "Mach-O executable (32/64 bit)"),
    (b"\xcf\xfa\xed\xfe", "macho", "Mach-O executable (64 bit)"),
    (b"\xce\xfa\xed\xfe", "macho", "Mach-O executable (32 bit)"),
    (b"#!", "script", "script with a shebang"),
    (b"{\\rtf", "rtf", "RTF document"),
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image"),
    (b"\xff\xd8\xff", "jpeg", "JPEG image"),
    (b"GIF87a", "gif", "GIF image"),
    (b"GIF89a", "gif", "GIF image"),
    (b"BM", "bmp", "BMP image"),
    (b"II*\x00", "tiff", "TIFF image"),
    (b"MM\x00*", "tiff", "TIFF image"),
    (b"\x00\x00\x01\x00", "ico", "Windows icon"),
    (b"L\x00\x00\x00", "lnk-legacy", "possible LNK shortcut"),
    (b"[InternetShortcut]", "url-file", "Windows internet shortcut (.url)"),
    (b"Rar!\x1a\x07", "rar", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (b"\x1f\x8b", "gzip", "GZIP stream"),
    (b"BZh", "bzip2", "bzip2 stream"),
    (b"\xfd7zXZ\x00", "xz", "XZ stream"),
    (b"\x04\x22\x4d\x18", "lz4", "LZ4 stream"),
    (b"\x28\xb5\x2f\xfd", "zstd", "Zstandard stream"),
    (b"\x00asm", "wasm", "WebAssembly module"),
    (b"\xed\xab\xee\xdb", "rpm", "RPM package"),
    (b"!<arch>", "ar", "AR archive"),
    (b"SQLite format 3\x00", "sqlite", "SQLite database"),
    (b"\xd4\xc3\xb2\xa1", "pcap", "pcap capture"),
    (b"\xa1\xb2\xc3\xd4", "pcap", "pcap capture (byte-swapped)"),
    (b"\x0a\x0d\x0d\x0a", "pcapng", "pcapng capture"),
    (b"-----BEGIN", "pem", "PEM certificate or key"),
    (b"-----BEGIN CERTIFICATE-----", "pem-cert", "PEM certificate"),
    (b"\x30\x82", "der", "possible DER-encoded certificate"),
    (b"ustar", "tar", "TAR archive"),
    (b"\x00\x01\x00\x00Standard", "ttf", "TrueType font"),
    (b"OTTO", "otf", "OpenType font"),
    (b"\x00asm\x01\x00\x00\x00", "wasm", "WebAssembly module"),
    (b"conectix", "vhd", "Virtual hard disk"),
    (b"vhdxfile", "vhdx", "VHDX disk image"),
    (b"\x78\x01", "zlib", "zlib-compressed data"),
    (b"\x78\x9c", "zlib", "zlib-compressed data"),
    (b"\x78\xda", "zlib", "zlib-compressed data"),
]

_PACKAGE_DESCRIPTIONS = {
    "ooxml-doc": "OOXML word processing package (.docx/.docm)",
    "ooxml-xls": "OOXML spreadsheet package (.xlsx/.xlsm)",
    "ooxml-ppt": "OOXML presentation package (.pptx/.pptm)",
    "apk": "Android application package (.apk)",
    "jar": "Java archive (.jar)",
    "epub": "EPUB electronic book",
    "oasis-odt": "OpenDocument text document (.odt)",
    "oasis-ods": "OpenDocument spreadsheet (.ods)",
    "oasis-odp": "OpenDocument presentation (.odp)",
    "odf": "OpenDocument package",
}

EXTENSION_KIND = {
    "exe": "pe", "dll": "pe", "scr": "pe", "com": "pe", "sys": "pe", "drv": "pe",
    "msi": "msi", "msp": "msi", "ocx": "pe", "cpl": "pe", "efi": "pe",
    "doc": "ole2-doc", "docm": "ooxml-doc", "dot": "ole2-doc", "dotm": "ooxml-doc",
    "xls": "ole2-xls", "xlsb": "ooxml-xls", "xlsm": "ooxml-xls", "xlsx": "ooxml-xls",
    "xlt": "ole2-xls", "xltm": "ooxml-xls",
    "ppt": "ole2-ppt", "pptm": "ooxml-ppt", "pptx": "ooxml-ppt", "ppsm": "ooxml-ppt",
    "one": "one", "pub": "mspub",
    "lnk": "lnk", "url": "url-file", "website": "url-file",
    "iso": "iso", "img": "iso", "vhd": "vhd", "vhdx": "vhdx",
    "js": "js", "jse": "js", "vbs": "vbs", "vbe": "vbs", "wsf": "js", "wsh": "js",
    "ps1": "ps", "psm1": "ps", "psd1": "ps", "bat": "bat", "cmd": "bat",
    "hta": "hta", "jar": "jar", "apk": "apk", "py": "py", "pl": "pl",
    "php": "php", "sh": "sh", "reg": "reg", "inf": "inf", "scf": "lnk",
    "pif": "pe", "chm": "chm", "gadget": "pe", "xll": "pe", "hta": "hta",
    "wsf": "js", "pif": "pe", "mst": "msi", "cab": "cab", "ace": "archive",
    "gz": "gzip", "rar": "rar", "7z": "7z", "zip": "zip", "tar": "tar",
}

HIGH_RISK_EXTENSIONS = {
    "exe": "an executable that runs on double click",
    "scr": "a legacy screensaver executable format, still run on double click",
    "com": "a legacy DOS executable",
    "pif": "a legacy program-information file that also runs on double click",
    "bat": "a batch script",
    "cmd": "a batch script",
    "js": "a script that some clients still execute",
    "jse": "an encoded script",
    "vbs": "a VBScript file",
    "vbe": "an encoded VBScript file",
    "wsf": "a Windows Script File",
    "wsh": "a Windows Script Host file",
    "ps1": "a PowerShell script",
    "psm1": "a PowerShell script module",
    "psd1": "a PowerShell profile",
    "hta": "an HTML application, which runs script with no prompt",
    "msi": "a Windows installer",
    "mst": "a Windows installer transform",
    "jar": "a Java archive",
    "chm": "a compiled help file that can execute script",
    "reg": "a registry file that writes keys on double click",
    "lnk": "a shortcut, whose target can be a command line",
    "iso": "a disk image, used to bypass size and extension filters",
    "img": "a disk image",
    "cab": "an archive that can contain executables",
    "gadget": "a Windows sidebar gadget, which runs code",
    "mhtml": "a single-file web archive",
    "eml": "a nested message, which can recurse the attack",
}

# Auto-run key = the string form of HKLM\...\Run uses.
AUTORUN_RE = re.compile(
    r"HK(?:LM|CU|CR|U|CC)\\(?:Software\\)?(?:Microsoft\\Windows\\)?"
    r"(?:CurrentVersion\\)?Run(?:Once)?\b", re.IGNORECASE)

INTERESTING_STRINGS = (
    "powershell", "-enc", "-encodedcommand", "-nop", "-w hidden", "-windowstyle hidden",
    "frombase64string", "downloadstring", "downloadfile", "invoke-expression", "iex",
    "webclient", "system.net.webclient", "start-process", "cmd.exe", "/c ", "wscript.shell",
    "rundll32", "regsvr32", "mshta", "certutil", "bitsadmin", "schtasks", "reg add",
    "net user", "net localgroup", "netsh", "vssadmin", "bcdedit", "vssadmin delete",
    "mimikatz", "mimilib", "lsass", "sekurlsa", "kerberos", "ntds.dit",
    "winhttp", "shell32", "userinit", "appinit_dlls", "securitydescriptor",
    "currentversion\\run", "startup", "taskkill", "defender", "amsi", "etw",
)

# The body must not span a hexdump column, otherwise a real flag recovered from
# an "offset 45 4e 44 45 44  _FLAG_" block is reported as "flag{45 4e 44 45 44
# _FLAG_}" and the actual flag is never shown.
FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,20}\{[A-Za-z0-9_\-]{1,80}\}")
CTF_FLAG_RE = re.compile(
    r"\b(?:flag|FLAG|ctf|CTF|key|secret|token|hint)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{4,64})")


def sniff_type(data: bytes) -> tuple[str, str]:
    """Return (kind, description) from the leading bytes."""
    for signature, kind, description in MAGIC:
        if data.startswith(signature):
            kind, description = _refine_kind(data, kind, description)
            return kind, description
    if len(data) >= 2 and data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf16-text", "UTF-16 encoded text"
    if data[:1] in (b"{", b"[") and is_probably_text(data):
        return "json-ish", "possible JSON"
    if is_probably_text(data):
        return "text", "plain text"
    return "unknown", "unrecognised format"


def _refine_kind(data: bytes, kind: str, description: str) -> tuple[str, str]:
    """Confirm weak magic matches before committing to a format.

    ``L\\x00\\x00\\x00`` is only four bytes and occurs in plenty of non-LNK
    files, so the HeaderSize field is checked before declaring a shell link.
    """
    if kind == "lnk-legacy":
        if len(data) >= 0x4C and struct.unpack_from("<I", data, 0)[0] == 0x4C:
            return "lnk", "Windows shell shortcut (.lnk)"
        return "unknown", "unrecognised format"
    if kind == "bmp":
        if len(data) >= 6:
            declared = int.from_bytes(data[2:6], "little")
            if declared != len(data):
                return "bmp", "BMP image (pixel-data size field disagrees with file size)"
        return kind, description
    if kind == "pe":
        if len(data) >= 0x40:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if e_lfanew + 4 <= len(data) and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
                return "pe", "Windows PE executable"
            return "mz", "MZ executable stub with no valid PE header"
        return "mz", "truncated MZ executable stub"
    return kind, description


def extension_of(filename: str) -> str:
    name = (filename or "").strip().strip('"')
    if "." not in name:
        return ""
    return "." + name.rsplit(".", 1)[1].lower()


def double_extension(filename: str) -> list[str]:
    """Detect ``name.pdf.exe`` style tricks."""
    name = (filename or "").strip()
    parts = [p for p in name.replace("\\", "/").split("/")[-1].split(".") if p]
    exts = ["." + p.lower() for p in parts[1:]]
    return exts if len(exts) > 1 else []


def analyse_attachments(message: Message) -> None:
    message.extra["attachment_count"] = len(message.attachments)
    if not message.attachments:
        return
    records = []
    for att in message.attachments:
        records.append(analyse_attachment(att, message))
    message.extra["attachments"] = records
    _embedded_archive_review(message)


# ---------------------------------------------------------------------------

def analyse_attachment(att: Attachment, message: Message) -> dict[str, Any]:
    data = att.data or b""
    att.compute_hashes()
    att.size_entropy = shannon_entropy(data[:262144])
    kind, description = sniff_type(data)
    refined = _classify_package(data, kind)
    if refined != kind:
        kind = refined
        description = _PACKAGE_DESCRIPTIONS.get(kind, description)
    ext = att.extension
    expected = EXTENSION_KIND.get(ext.lstrip("."), "")
    exts = double_extension(att.filename)
    meta: dict[str, Any] = {}
    hashes = {"md5": att.md5, "sha1": att.sha1, "sha256": att.sha256,
              "size": att.size}

    def finding(severity, title, detail, evidence="", location="", tags=None):
        att.findings.append(Finding(
            severity, Category.ATTACHMENTS, title, detail,
            evidence=evidence or truncate(att.filename, 160),
            location=location or att.filename, tags=tags or []))
        message.add_finding(Finding(
            severity, Category.ATTACHMENTS, title, detail,
            evidence=evidence or truncate(att.filename, 160),
            location=location or att.filename, tags=tags or []))

    if ext.lstrip(".") in HIGH_RISK_EXTENSIONS:
        finding(Severity.HIGH,
                f"Attachment type .{ext.lstrip('.')} is high risk",
                f"{att.filename!r} is {HIGH_RISK_EXTENSIONS[ext.lstrip('.')]}. "
                "This class of file executes without a clear prompt, so its "
                "presence in mail is a strong indicator on its own.",
                tags=["dangerous-extension"])

    if exts:
        trail = " then ".join(exts)
        if EXTENSION_KIND.get(exts[-1].lstrip(".")) == "pe" and \
                EXTENSION_KIND.get(exts[-2].lstrip(".")) not in ("pe", ""):
            finding(Severity.CRITICAL, "Double extension hides the real type",
                    f"{att.filename!r} ends in {trail}. Windows resolves the "
                    f"rightmost extension, so this opens as "
                    f"{exts[-1].lstrip('.').upper()} while looking like "
                    f"{exts[-2].lstrip('.').upper()}.",
                    evidence=f"filename={att.filename} magic={kind} ({description})",
                    tags=["double-extension"])

    # Declared MIME type vs reality
    ctype = (att.content_type or "").lower()
    if ctype:
        mismatches = _mime_mismatch(ctype, kind, ext)
        for expected_type in mismatches:
            finding(Severity.HIGH, "Declared MIME type does not match the content",
                    f"The part is labelled {ctype} but the bytes say "
                    f"{description}. Both the filename and the MIME type are "
                    "chosen by the sender and are routinely wrong.",
                    evidence=f"declared={ctype} actual={kind} ({description}) "
                             f"filename={att.filename}",
                    tags=["type-confusion"])

    if kind == "pe":
        meta.update(_analyse_pe(data, att, message, finding))
    elif kind == "mz":
        finding(Severity.MEDIUM, "MZ stub without a valid PE header",
                "The file begins with MZ but the PE header pointer does not lead "
                "to a PE signature. This is a shellcode stub, a truncated dropper, "
                "or a deliberate polyglot.",
                evidence=f"magic={description}", tags=["polyglot"])
        strings, hits = _scan_interesting_strings(data)
        if hits:
            meta["strings_of_interest"] = hits[:40]
    elif kind in ("lnk", "lnk-legacy", "url-file"):
        meta.update(_analyse_shortcut(data, att, message, finding))
    elif kind == "ooxml-doc":
        meta.update(_analyse_ooxml(data, att, message, finding))
    elif kind in ("ooxml-xls", "ooxml-ppt"):
        meta.update(_analyse_ooxml(data, att, message, finding))
    elif kind in ("ole2-doc", "ole2-xls", "ole2-ppt"):
        meta.update(_analyse_ole2(data, att, message, finding))
    elif kind in ("zip", "jar", "apk"):
        meta.update(_analyse_zip(data, att, message, finding))
    elif kind == "ole2":
        meta.update(_analyse_ole2(data, att, message, finding))
    elif kind == "pdf":
        meta.update(_analyse_pdf(data, att, message, finding))
    elif kind in ("png", "jpeg", "gif", "tiff", "bmp", "ico"):
        meta.update(_analyse_image(data, att, message, finding))
    elif kind == "rtf":
        meta.update(_analyse_rtf(data, att, message, finding))
    elif kind in ("text", "utf16-text", "json-ish", "script"):
        meta.update(_analyse_text_attachment(data, att, message, finding))
    elif kind in ("gzip", "bzip2", "xz", "zstd", "zlib", "lz4"):
        finding(Severity.LOW, "Compressed attachment",
                f"{description}. Compressed payloads defeat signature scanners "
                "and are used to hide a second-stage executable.",
                tags=["compressed"])

    if kind == "unknown" and att.size > 0:
        finding(Severity.LOW, "Attachment format not recognised",
                "No known magic signature matched. Either a bespoke format, an "
                "encrypted blob, or deliberate obfuscation.",
                evidence=hexdump(data, 0, 48))

    # High entropy on a nominal document is a packing indicator.
    if att.size > 8192 and att.size_entropy > 7.7 and kind in ("zip", "ole2", "pe", "unknown"):
        finding(Severity.LOW, "Very high entropy payload",
                f"{att.size_entropy:.2f} bits/byte is close to random, which "
                "means the content is encrypted or densely packed.",
                evidence=f"entropy={att.size_entropy:.3f} size={att.size}")

    if att.size == 0:
        finding(Severity.MEDIUM, "Zero-length attachment",
                f"{att.filename!r} has no content. Used as a marker, to test "
                "which links the reader follows, or as a decoder table.",
                tags=["empty"])

    return {
        "filename": att.filename,
        "content_type": att.content_type,
        "size": att.size,
        "type": kind,
        "type_description": description,
        "extension": ext,
        "double_extensions": exts,
        "is_inline": att.is_inline,
        "content_id": att.content_id,
        "entropy": round(att.size_entropy, 3),
        "printable_ratio": round(printable_ratio(data[:4096]), 3),
        "hashes": hashes,
        "metadata": meta,
        "findings": [f.to_dict() for f in att.findings],
    }


def _mime_mismatch(ctype: str, kind: str, ext: str) -> list[str]:
    """Return the expected type when the declared MIME type is wrong."""
    expected_by_ctype = {
        "application/pdf": {"pdf"},
        "image/png": {"png"},
        "image/jpeg": {"jpeg"},
        "image/jpg": {"jpeg"},
        "image/gif": {"gif"},
        "image/bmp": {"bmp"},
        "image/tiff": {"tiff"},
        "application/msword": {"ole2"},
        "application/vnd.ms-excel": {"ole2"},
        "application/vnd.ms-powerpoint": {"ole2"},
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": {"zip"},
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": {"zip"},
        "application/vnd.openxmlformats-officedocument.presentationml.presentation": {"zip"},
        "application/zip": {"zip"},
        "application/x-msdownload": {"pe"},
        "application/x-executable": {"pe"},
        "application/x-dosexec": {"pe"},
        "application/x-sh": {"text", "script"},
        "text/plain": {"text", "utf16-text", "json-ish", "script"},
        "text/html": {"text", "utf16-text"},
    }
    family = {kind}
    if kind in ("ooxml-doc", "ooxml-xls", "ooxml-ppt", "ole2-doc", "ole2-xls", "ole2-ppt"):
        family = {"zip", "ole2"}
    if kind in ("vbs", "js", "bat", "hta"):
        family = {"text", "utf16-text"}
    allowed = expected_by_ctype.get(ctype)
    if allowed and not (family & allowed):
        return [allowed]
    return []


# ---------------------------------------------------------------------------
# PE
# ---------------------------------------------------------------------------

def _classify_package(data: bytes, kind: str) -> str:
    """Refine a generic 'zip' into the Office/other format it actually is.

    A ``.docm`` and a ``payload.zip`` are both PKZIP, so the extension and the
    declared MIME type say nothing useful. Only the entries do, so they are read
    before dispatching to a parser.
    """
    if kind not in ("zip", "zip-empty"):
        return kind
    try:
        names = set(zipfile.ZipFile(io.BytesIO(data)).namelist())
    except (zipfile.BadZipFile, OSError):
        return kind
    if "word/document.xml" in names or any(n.startswith("word/") for n in names):
        return "ooxml-doc"
    if "xl/workbook.xml" in names or any(n.startswith("xl/") for n in names):
        return "ooxml-xls"
    if "ppt/presentation.xml" in names or any(n.startswith("ppt/") for n in names):
        return "ooxml-ppt"
    if "AndroidManifest.xml" in names:
        return "apk"
    if "META-INF/MANIFEST.MF" in names:
        return "jar"
    if "mimetype" in names and "content.opf" in names:
        return "epub"
    if "mimetype" in names:
        try:
            mimetype = zipfile.ZipFile(io.BytesIO(data)).read("mimetype")
            return "oasis-" + mimetype.decode("ascii", errors="replace").strip().split("/")[-1]
        except Exception:
            return "odf"
    return kind


def _analyse_pe(data: bytes, att: Attachment, message: Message, finding) -> dict[str, Any]:
    out: dict[str, Any] = {}
    out["dos_header"] = "present"
    if len(data) < 0x40:
        return out
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    except struct.error:
        return out
    out["e_lfanew"] = hex(e_lfanew)
    if e_lfanew + 0x40 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        out["note"] = "MZ header present but no PE signature found"
        finding(Severity.MEDIUM, "MZ header with no valid PE signature",
                "The file starts with MZ but the PE header pointer is wrong. "
                "This is what a shellcode stub or a truncated/corrupted dropper "
                "looks like.",
                evidence=f"e_lfanew={out['e_lfanew']}")
        return out

    try:
        machine, nsections, timestamp = struct.unpack_from("<HHI", data, e_lfanew + 4)
        opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
        characteristics = struct.unpack_from("<H", data, e_lfanew + 22)[0]
        opt_magic = struct.unpack_from("<H", data, e_lfanew + 24)[0]
        entry_point = struct.unpack_from("<I", data, e_lfanew + 24 + 16)[0]
    except struct.error:
        return out
    pe32plus = opt_magic == 0x20B

    machines = {0x14c: "i386 (32-bit)", 0x8664: "AMD64 (64-bit)", 0x1c0: "ARM",
                0xaa64: "ARM64", 0x200: "IA64"}
    out["machine"] = machines.get(machine, hex(machine))
    out["optional_header_magic"] = hex(opt_magic)
    out["pe32plus"] = pe32plus
    out["entry_point"] = hex(entry_point)
    out["sections"] = nsections
    out["characteristics"] = hex(characteristics)
    out["is_dll"] = bool(characteristics & 0x2000)
    out["is_exe"] = bool(characteristics & 0x0002)
    if timestamp:
        out["compile_timestamp"] = timestamp
        out["compile_time"] = _ts_to_iso(timestamp)
        finding(Severity.INFO, "PE compilation timestamp",
                f"The header claims compilation at {out['compile_time']}. "
                "Cross-check against the message Date: an executable that was "
                "'compiled' after the mail was sent means the timestamp is forged.",
                evidence=str(out["compile_time"]))

    import datetime as _dt
    if timestamp and message.date:
        try:
            from email.utils import parsedate_to_datetime
            sent = parsedate_to_datetime(message.date)
            if sent is not None:
                if sent.tzinfo is None:
                    sent = sent.replace(tzinfo=_dt.timezone.utc)
                compiled = _dt.datetime.fromtimestamp(timestamp, tz=_dt.timezone.utc)
                delta = (compiled - sent).total_seconds()
                if delta > 86400:
                    finding(Severity.MEDIUM, "Executable compiled after the message was sent",
                            f"The PE header claims a compile time "
                            f"{delta / 86400:.1f} days after the message Date, "
                            "which is impossible unless the timestamp was forged.",
                            evidence=f"compiled={out['compile_time']} sent={message.date}")
                elif delta < -86400:
                    finding(Severity.LOW, "Executable predates the message by a long time",
                            f"The PE header claims a compile time "
                            f"{abs(delta) / 86400:.0f} days before the message. "
                            "Old build tools are commonly repackaged to add "
                            "plausible timestamps.",
                            evidence=f"compiled={out['compile_time']} sent={message.date}")
        except (TypeError, ValueError, OverflowError, OSError):
            pass

    # section table: hunt for anomalies
    section_offset = e_lfanew + 24 + opt_size
    sections = []
    for i in range(min(nsections, 32)):
        base = section_offset + i * 40
        if base + 40 > len(data):
            break
        name = data[base:base + 8].rstrip(b"\x00").decode("latin-1", errors="replace")
        vsize, vaddr, rawsize, rawaddr = struct.unpack_from("<IIII", data, base + 8)
        chars = struct.unpack_from("<I", data, base + 36)[0]
        entropy = 0.0
        if rawsize and rawaddr and rawaddr + rawsize <= len(data):
            entropy = shannon_entropy(data[rawaddr:rawaddr + rawsize][:131072])
        sections.append({"name": name, "virtual_size": vsize, "virtual_address": hex(vaddr),
                         "raw_size": rawsize, "raw_offset": hex(rawaddr),
                         "entropy": round(entropy, 3),
                         "executable": bool(chars & 0x20000000),
                         "writable": bool(chars & 0x80000000)})
    out["section_table"] = sections
    for section in sections:
        if section["executable"] and section["writable"]:
            finding(Severity.MEDIUM, f"Section '{section['name']}' is writable and executable",
                    "Writable-and-executable memory is how a packer unpacks code "
                    "at runtime; ordinary compilers do not emit it.",
                    evidence=f"{section['name']} entropy={section['entropy']}",
                    tags=["packer-indicator"])
        elif section["entropy"] > 7.2 and section["raw_size"] > 512:
            finding(Severity.LOW, f"Section '{section['name']}' has high entropy",
                    f"{section['entropy']} bits/byte suggests packed or encrypted "
                    "content in this section.",
                    evidence=f"{section['name']} size={section['raw_size']}",
                    tags=["packer-indicator"])
    packed = [s["name"] for s in sections if s["name"] in ("UPX0", "UPX1", ".aspack", ".themida", ".vmp0", ".vmp1")]
    if packed:
        finding(Severity.HIGH, "Executable is packed",
                f"Section names {packed} identify a known packer. Packing hides "
                "the real code from static analysis and is a strong malware signal.",
                evidence=" ".join(packed), tags=["packed"])

    strings, hits = _scan_interesting_strings(data)
    out["strings_of_interest"] = hits[:60]
    for needle, context in hits[:25]:
        severity = Severity.CRITICAL if needle in (
            "powershell", "-enc", "frombase64string", "downloadstring",
            "invoke-expression", "certutil", "mimikatz", "lsass", "sekurlsa",
            "ntds.dit", "bitsadmin", "vssadmin", "bcdedit") else Severity.MEDIUM
        finding(severity, f"Executable contains '{needle}'",
                "This string indicates the binary can fetch or execute further "
                "payloads, or interact with credential stores.",
                evidence=context[:300], tags=["malicious-string"])

    imports = _pe_imports(data, e_lfanew, opt_size, pe32plus)
    if imports:
        out["imported_dlls"] = sorted({dll for dll, _ in imports})
        suspicious = {"ws2_32.dll", "wininet.dll", "winhttp.dll", "crypt32.dll",
                      "advapi32.dll", "shell32.dll", "urlmon.dll", "winsock.dll"}
        overlap = suspicious & {d.lower() for d, _ in imports}
        if overlap:
            finding(Severity.MEDIUM, "Executable imports network/crypto libraries",
                    f"Imports {sorted(overlap)}, which together are what a "
                    "downloader or a credential stealer needs.",
                    evidence=", ".join(sorted(overlap)), tags=["suspicious-import"])

    overlay_offset = _pe_overlay_offset(data, sections)
    if overlay_offset and len(data) - overlay_offset > 32:
        appended = len(data) - overlay_offset
        out["overlay_offset"] = overlay_offset
        out["overlay_bytes"] = appended
        out["overlay_preview"] = _tail_preview(data, overlay_offset)
        finding(Severity.HIGH, "Data appended after the PE image",
                f"{appended} bytes follow the end of the last section. The file "
                "opens and runs normally, and the trailing bytes are never mapped "
                "into memory -- the standard place to hide a second payload or "
                "an encrypted configuration block.",
                evidence=f"offset={overlay_offset:#x} ({appended} bytes)\n"
                         f"{hexdump(data, overlay_offset, 96)}\n"
                         f"as text: {out['overlay_preview']}",
                tags=["appended-data"])
        # An overlay is exactly where a CTF flag gets parked, and a preview in
        # the metadata is not the same as telling the reader it is there.
        overlay_text = out["overlay_preview"]
        overlay_flag = FLAG_RE.search(overlay_text) or CTF_FLAG_RE.search(overlay_text)
        if overlay_flag:
            finding(Severity.INFO, "Flag-shaped content in the PE overlay",
                    f"{overlay_flag.group(0)} sits in the {appended} bytes "
                    "appended after the PE image, where no code references it.",
                    evidence=one_line(overlay_text, 300),
                    location=att.filename, tags=["flag", "appended-data"])
        for needle, context in _scan_interesting_strings(data[overlay_offset:])[1]:
            finding(Severity.MEDIUM,
                    f"PE overlay contains '{needle}'",
                    f"Found inside the {appended} bytes appended after the PE "
                    f"image in {att.filename!r}.",
                    evidence=one_line(context, 260),
                    location=att.filename, tags=["appended-data", "malicious-string"])
    return out


def _pe_overlay_offset(data: bytes, sections: list[dict]) -> int:
    """First byte past the end of every section, i.e. where an overlay starts."""
    end = 0
    for section in sections:
        try:
            rawaddr = int(section["raw_offset"], 16)
            rawsize = int(section["raw_size"])
        except (KeyError, ValueError):
            continue
        if rawsize:
            end = max(end, rawaddr + rawsize)
    return end if 0 < end < len(data) else 0


def _tail_preview(data: bytes, offset: int, limit: int = 160) -> str:
    return one_line(data[offset:offset + limit].decode("utf-8", errors="replace"), limit)


def _ts_to_iso(timestamp: int) -> str:
    try:
        import datetime
        return datetime.datetime.fromtimestamp(timestamp, tz=datetime.timezone.utc).isoformat()
    except (ValueError, OSError, OverflowError):
        return "invalid"


def _pe_imports(data: bytes, e_lfanew: int, opt_size: int,
                pe32plus: bool = False) -> list[tuple[str, str]]:
    """Parse the PE import directory. Best-effort; failures are silent."""
    try:
        dir_base = e_lfanew + 24 + (112 if pe32plus else 96)
        import_rva, import_size = struct.unpack_from("<II", data, dir_base + 8)
        if not import_rva or not import_size:
            return []
        nsections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
        section_offset = e_lfanew + 24 + opt_size
        sections = []
        for i in range(nsections):
            base = section_offset + i * 40
            if base + 40 > len(data):
                break
            vsize, vaddr, rawsize, rawaddr = struct.unpack_from("<IIII", data, base + 8)
            sections.append((vaddr, vsize, rawaddr, rawsize))

        def to_offset(rva: int) -> int | None:
            for vaddr, vsize, rawaddr, rawsize in sections:
                if vaddr <= rva < vaddr + max(vsize, rawsize):
                    return rawaddr + (rva - vaddr)
            return None

        offset = to_offset(import_rva)
        if offset is None:
            return []
        out = []
        for _ in range(128):
            if offset + 20 > len(data):
                break
            fields = struct.unpack_from("<IIIII", data, offset)
            if not any(fields):
                break
            name_rva = fields[3]
            name_offset = to_offset(name_rva)
            if name_offset is None:
                break
            end = data.find(b"\x00", name_offset, name_offset + 256)
            dll = data[name_offset:end if end > 0 else name_offset + 256].decode(
                "latin-1", errors="replace")
            out.append((dll, ""))
            offset += 20
        return out
    except (struct.error, IndexError, ValueError):
        return []


# ---------------------------------------------------------------------------
# LNK
# ---------------------------------------------------------------------------

def _analyse_shortcut(data: bytes, att: Attachment, message: Message, finding) -> dict[str, Any]:
    """Parse a Windows Shell Link: flags, targets, and the argument string.

    Field offsets follow MS-SHLLINK 2.3. Rather than hardcoding the header
    length, the ``HeaderSize`` field at offset 0 is trusted as the base for the
    trailing blocks, which keeps the parser correct across header revisions.
    """
    out: dict[str, Any] = {}
    if len(data) < 0x4C or data[:4] != b"L\x00\x00\x00":
        if is_probably_text(data):
            return _analyse_url_file(data, att, message, finding)
        return out
    try:
        header_size = struct.unpack_from("<I", data, 0x00)[0]
        link_cls_id = data[0x04:0x14]
        flags = struct.unpack_from("<I", data, 0x14)[0]
        file_attrs = struct.unpack_from("<I", data, 0x18)[0]
        creation = struct.unpack_from("<Q", data, 0x1C)[0]
        access = struct.unpack_from("<Q", data, 0x24)[0]
        file_size = struct.unpack_from("<I", data, 0x2C)[0]
        icon_index = struct.unpack_from("<I", data, 0x30)[0]
        show_cmd = struct.unpack_from("<I", data, 0x34)[0]
        hotkey = struct.unpack_from("<I", data, 0x38)[0]
    except struct.error as exc:
        out["parse_error"] = str(exc)
        return out

    out["header_size"] = header_size
    out["link_clsid"] = link_cls_id.hex()
    out["flags"] = hex(flags)
    out["has_link_target"] = bool(flags & 0x01)
    out["has_link_info"] = bool(flags & 0x02)
    out["has_name"] = bool(flags & 0x04)
    out["has_relative_path"] = bool(flags & 0x08)
    out["has_arguments"] = bool(flags & 0x20)
    out["has_icon_location"] = bool(flags & 0x40)
    out["is_unix_path"] = bool(flags & 0x80)
    out["run_as_admin_flag"] = bool(flags & 0x2000)
    out["file_attributes"] = hex(file_attrs)
    out["icon_index"] = icon_index
    out["hotkey"] = hotkey
    out["creation_time"] = _filetime_to_iso(creation)
    out["access_time"] = _filetime_to_iso(access)
    out["file_size_field"] = file_size
    out["show_command"] = show_cmd

    # StringData (NAME_STRING, RELATIVE_PATH, COMMAND_LINE_ARGUMENTS) can appear
    # before LinkInfo in files produced by some tools, so scan for it first when
    # the LinkInfo block does not look well formed.
    offset = header_size if 0x4C <= header_size <= len(data) else 0x4C
    name = rel_path = arguments = target = ""
    if flags & 0x01:  # LinkTargetIDList: 2-byte size then that many bytes
        if offset + 2 <= len(data):
            idlist_size = struct.unpack_from("<H", data, offset)[0]
            out["link_target_idlist_size"] = idlist_size
            offset += 2 + idlist_size
    if flags & 0x02:  # LinkInfo
        try:
            if offset + 8 <= len(data):
                link_info_size, link_info_header_size = struct.unpack_from("<II", data, offset)
                out["link_info_size"] = link_info_size
                if link_info_header_size >= 0x1C and link_info_size >= link_info_header_size \
                        and offset + link_info_header_size <= len(data):
                    # Layout after the two size fields:
                    #   +0x08 LinkInfoFlags, +0x0C VolumeIDOffset,
                    #   +0x10 LocalBasePathOffset,
                    #   +0x14 CommonNetworkRelativeLinkOffset,
                    #   +0x18 CommonPathSuffixOffset
                    volume_id_off = struct.unpack_from("<I", data, offset + 0x0C)[0]
                    local_path_off = struct.unpack_from("<I", data, offset + 0x10)[0]
                    network_rel_off = struct.unpack_from("<I", data, offset + 0x14)[0]
                    common_path_suffix_off = struct.unpack_from("<I", data, offset + 0x18)[0]
                    if volume_id_off:
                        out["volume_id_offset"] = volume_id_off
                    target = _read_cstring_at(data, offset + common_path_suffix_off, skip=4)
                    if local_path_off:
                        local_path = _read_cstring_at(data, offset + local_path_off, skip=4)
                        if local_path:
                            out["local_path"] = local_path
                            if target and not local_path.endswith(target):
                                out["network_path"] = target
                    elif network_rel_off:
                        net = _read_cstring_at(data, offset + network_rel_off, skip=4)
                        if net:
                            out["network_path"] = net
                    if target and "network_path" not in out:
                        out["target_suffix"] = target
            offset += link_info_size
        except (struct.error, IndexError):
            pass

    def read_string_data() -> tuple[str, str, str]:
        nonlocal offset
        nm = rl = ar = ""
        if flags & 0x04:
            count = struct.unpack_from("<H", data, offset)[0] if offset + 2 <= len(data) else 0
            offset += 2
            nm = data[offset:offset + count * 2].decode("utf-16-le", errors="replace")
            offset += count * 2
        if flags & 0x08:
            count = struct.unpack_from("<H", data, offset)[0] if offset + 2 <= len(data) else 0
            offset += 2
            rl = data[offset:offset + count * 2].decode("utf-16-le", errors="replace")
            offset += count * 2
        if flags & 0x20:
            count = struct.unpack_from("<H", data, offset)[0] if offset + 2 <= len(data) else 0
            offset += 2
            ar = data[offset:offset + count * 2].decode("utf-16-le", errors="replace")
            offset += count * 2
        return nm, rl, ar

    try:
        name, rel_path, arguments = read_string_data()
    except (struct.error, IndexError, UnicodeDecodeError):
        pass

    out["name"] = name
    out["relative_path"] = rel_path
    out["arguments"] = arguments
    if target and "target" not in out:
        out["target"] = target
    if out.get("local_path"):
        out["resolved_target"] = out["local_path"] + (arguments or "")
    else:
        out["resolved_target"] = (target or rel_path or name) + (arguments or "")

    resolved = out.get("resolved_target") or ""
    out["resolved_target"] = resolved
    if arguments:
        finding(Severity.HIGH, "Shortcut carries a command-line argument string",
                "The .lnk embeds arguments, so opening it runs a command rather "
                f"than showing a document. Full invocation: {truncate(resolved, 300)}",
                evidence=f"target={target or rel_path!r} arguments={arguments!r}",
                tags=["lnk-execution"])
    lowered = resolved.lower()
    for needle in ("powershell", "cmd.exe", "cmd /c", "mshta", "wscript",
                   "cscript", "rundll32", "regsvr32", "certutil", "-enc",
                   "vssadmin", "bcdedit", "schtasks", "bitsadmin", "explorer.exe",
                   "http://", "https://"):
        if needle in lowered:
            finding(Severity.CRITICAL, f"Shortcut target invokes '{needle}'",
                    "A shortcut that runs a script host or reaches the network is "
                    "malware delivery, not a document shortcut.",
                    evidence=truncate(resolved, 300), tags=["lnk-execution"])
    for ext in (".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
                ".hta", ".msi", ".jar", ".hta", ".com"):
        if lowered.endswith(ext) or ext in lowered:
            finding(Severity.HIGH, f"Shortcut points at a {ext} file",
                    "The shortcut's target is an executable, not a document.",
                    evidence=truncate(resolved, 300), tags=["lnk-execution"])
            break
    if out.get("run_as_admin_flag"):
        finding(Severity.HIGH, "Shortcut requests elevation",
                "The 'run as administrator' flag (0x00002000) is set, so opening "
                "this shortcut prompts for a UAC elevation.",
                evidence=out["flags"], tags=["privilege-escalation"])
    if out.get("file_size_field") and out["file_size_field"] > len(data) * 4:
        finding(Severity.LOW, "Shortcut declares an implausible target file size",
                f"Header claims {out['file_size_field']} bytes for a target while "
                f"the shortcut is {len(data)} bytes. Often an evasion attempt.",
                evidence=str(out["file_size_field"]))
    return out


def _read_cstring_at(data: bytes, offset: int, skip: int = 0) -> str:
    """Read a NUL-terminated UTF-16LE string.

    ``skip`` accounts for a length prefix. LinkInfo's ``CommonPathSuffix`` and
    ``LocalBasePath`` both begin with a 4-byte ``PathCharacters`` count, so
    reading from the offset itself yields the length field as the first
    character and garbles the path.

    The scan walks whole code units rather than searching for a ``\\x00\\x00``
    byte pair: the high byte of an ASCII character is itself zero, so a raw
    search matches inside ordinary text and truncates the final character.
    """
    offset += skip
    if offset <= 0 or offset >= len(data):
        return ""
    chunks: list[bytes] = []
    pos = offset
    limit = min(len(data), offset + 4096)
    while pos + 1 < limit and len(chunks) < 2048:
        unit = data[pos:pos + 2]
        if unit == b"\x00\x00":
            break
        chunks.append(unit)
        pos += 2
    return b"".join(chunks).decode("utf-16-le", errors="replace").rstrip("\x00")


def _analyse_url_file(data: bytes, att: Attachment, message: Message, finding) -> dict[str, Any]:
    out: dict[str, Any] = {"format": "InternetShortcut (.url)"}
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return out
    targets = []
    for match in re.finditer(r"^\s*URL\s*=\s*(.+)$", text, re.IGNORECASE | re.MULTILINE):
        targets.append(match.group(1).strip())
    out["urls"] = targets
    for target in targets:
        finding(Severity.HIGH, "Shortcut (.url) redirects to an external address",
                f"Double-clicking this file opens {target}. A .url shortcut is a "
                "bare redirect and is frequently used to bypass attachment "
                "filters because it looks like a text file.",
                evidence=target, tags=["url-shortcut"])
    icon = re.search(r"^\s*IconFile\s*=\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
    if icon:
        out["icon"] = icon.group(1).strip()
        finding(Severity.MEDIUM, "Shortcut borrows another program's icon",
                f"IconFile points at {icon.group(1).strip()}. Borrowing the icon "
                "of a calculator or a PDF reader is a deliberate disguise.",
                evidence=icon.group(1).strip(), tags=["icon-spoof"])
    return out


def _filetime_to_iso(value: int) -> str:
    if not value or value < 116444736000000000:
        return "unset"
    try:
        import datetime
        seconds = value / 10_000_000 - 11644473600
        return datetime.datetime.fromtimestamp(seconds, tz=datetime.timezone.utc).isoformat()
    except (ValueError, OSError, OverflowError):
        return "invalid"


# ---------------------------------------------------------------------------
# Office: OOXML (zip) and legacy OLE2
# ---------------------------------------------------------------------------

_MACRO_STREAMS = ("macros", "_vba_project", "vba", "vbaproject", "dir",
                  "__SRP_0", "__SRP_1", "__SRP_2", "__SRP_3")


def _analyse_ooxml(data: bytes, att: Attachment, message: Message, finding) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        finding(Severity.MEDIUM, "Declared Office file is not a valid zip package",
                f"{att.filename!r} has a .docx/.xlsx/.pptx name but zipfile "
                f"rejected it ({exc}). A malformed OOXML container is how "
                "polyglots hide a second payload.",
                evidence=str(exc), tags=["polyglot"])
        return out

    names = zf.namelist()
    out["entry_count"] = len(names)
    out["entry_names"] = names[:200]

    macro_entries = [n for n in names
                     if re.search(r"vbaproject\.bin$|/macros?/|macrosheet", n, re.IGNORECASE)]
    out["vba_entries"] = macro_entries
    if macro_entries:
        finding(Severity.CRITICAL, "Office document contains a VBA macro project",
                f"{att.filename!r} embeds {macro_entries}. Macros are the standard "
                "delivery mechanism for document-based phishing, and legacy Office "
                "executes them without a prompt from a bare .doc/.docm.",
                evidence=", ".join(macro_entries), tags=["macro"])
        macros = _olevba_strings(data, att)
        if macros:
            out["macro_analysis"] = macros

    suspicious_parts = []
    for name in names:
        lowered = name.lower()
        if re.search(r"embeddings/|\.bin$|activex|\bcontrol\b|oleobject", lowered):
            suspicious_parts.append(name)
        if re.search(r"(?:external|remote)link", lowered) and lowered.endswith(".xml"):
            suspicious_parts.append(name)
    if suspicious_parts:
        out["suspicious_parts"] = suspicious_parts
        finding(Severity.HIGH, "Office document embeds objects or external links",
                f"The package contains {suspicious_parts[:6]}. Embedded OLE "
                "objects and external references can load remote content or "
                "execute without the user leaving the document.",
                evidence=", ".join(suspicious_parts[:10]), tags=["ole-object"])

    for part in ("word/document.xml", "xl/workbook.xml", "ppt/presentation.xml",
                 "docProps/app.xml", "docProps/core.xml", "word/_rels/document.xml.rels"):
        if part not in names:
            continue
        try:
            xml = zf.read(part).decode("utf-8", errors="replace")
        except (KeyError, zipfile.BadZipFile, OSError):
            continue
        hits = _scan_xml_office(xml, part, att, message, finding)
        if hits:
            out.setdefault("office_xml", {})[part] = hits

    # templates load remote code
    try:
        if "word/settings.xml" in names:
            settings = zf.read("word/settings.xml").decode("utf-8", errors="replace")
            tmpl = re.findall(r'<w:attachedTemplate[^>]*r:id="([^"]+)"', settings)
            if tmpl:
                out["attached_template_rel"] = tmpl
        if "word/_rels/settings.xml.rels" in names:
            rels = zf.read("word/_rels/settings.xml.rels").decode("utf-8", errors="replace")
            externals = re.findall(r'Target="([^"]+)"[^>]*TargetMode="External"', rels)
            if externals:
                out["external_targets"] = externals
                finding(Severity.HIGH, "Document template/external target loads a remote file",
                        f"The document references {externals[:4]}. A remote "
                        "attached template executes macro code the next time the "
                        "document is opened, and it is invisible in the UI.",
                        evidence=", ".join(externals[:6]), tags=["remote-template"])
    except (KeyError, zipfile.BadZipFile, OSError):
        pass

    macros_enabled = _content_types_allow_macros(zf)
    out["document_content_type"] = macros_enabled
    return out


def _content_types_allow_macros(zf: zipfile.ZipFile) -> str | None:
    try:
        data = zf.read("[Content_Types].xml").decode("utf-8", errors="replace")
    except (KeyError, zipfile.BadZipFile, OSError):
        return None
    match = re.search(r'PartName="/word/document\.xml"\s+ContentType="([^"]+)"', data)
    if not match:
        return None
    ctype = match.group(1)
    if "macroEnabled" in ctype:
        return ctype
    return ctype


def _scan_xml_office(xml: str, part: str, att: Attachment, message: Message,
                     finding) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []

    dde_patterns = [
        (r"DDE\s*\(?\s*(?:=|:)\s*", "DDE field"),
        (r"DDEAUTO", "DDEAUTO field (executes without a click)"),
        (r'w:instr="[^"]*(?:HYPERLINK|INCLUDEPICTURE|INCLUDE)\b', "field code"),
        (r"(?:MACROBUTTON|AUTOTEXTLIST)\b", "macro button field"),
    ]
    for pattern, label in dde_patterns:
        for match in re.finditer(pattern, xml, re.IGNORECASE):
            context = xml[max(0, match.start() - 120):match.end() + 200]
            hits.append({"kind": label, "context": one_line(context, 260)})

    if "DDEAUTO" in xml.upper():
        finding(Severity.CRITICAL, "Document contains a DDEAUTO field",
                "A DDEAUTO field makes Word open the linked application and run "
                "the command with no user confirmation beyond the first click. "
                "It is a top-three technique for document-delivered code execution.",
                evidence=one_line(_context_of(xml, "DDEAUTO"), 300),
                tags=["dde", "code-execution"])
    elif re.search(r"\bDDE\b\s*[(:=]", xml, re.IGNORECASE):
        finding(Severity.HIGH, "Document contains a DDE field",
                "DDE fields can launch an external application with an argument "
                "string from inside a Word document.",
                evidence=one_line(_context_of(xml, "DDE"), 300),
                tags=["dde"])

    for match in re.finditer(r'https?://[^\s"\'<>]+', xml):
        url = match.group(0)
        hits.append({"kind": "url", "context": url[:240]})
        if re.search(r"(?:powershell|\.exe|\.dll|\.hta|\.bat|\\\\|%5c)", url, re.IGNORECASE):
            finding(Severity.CRITICAL, "Document references an executable URL",
                    f"{url} points at code, not content. Word will happily fetch "
                    "and run it via DDE, a field code, or an external reference.",
                    evidence=url[:300], tags=["remote-payload"])

    for match in re.finditer(r"\bpowershell\b|\bcmd\.exe\b|\bwscript\b|\bmshta\b",
                             xml, re.IGNORECASE):
        hits.append({"kind": "command", "context": match.group(0)})

    for match in re.finditer(r'<o:OLEObject[^>]*', xml, re.IGNORECASE):
        prog = re.search(r'ProgID="([^"]+)"', match.group(0), re.IGNORECASE)
        hits.append({"kind": "ole-object", "context": prog.group(1) if prog else match.group(0)[:200]})
        if prog and re.search(r"Package|Excel|Word|PowerPoint|Word\.Document", prog.group(1), re.IGNORECASE):
            finding(Severity.MEDIUM, "Embedded OLE object in document body",
                    f"ProgID={prog.group(1)}. Embedded objects are how a document "
                    "carries a second file that the user must click to open.",
                    evidence=match.group(0)[:250], tags=["ole-object"])

    for match in re.finditer(r'<w:vanish\b|webHidden', xml, re.IGNORECASE):
        hits.append({"kind": "hidden-text", "context": match.group(0)})
    if re.search(r'<w:vanish\b', xml):
        finding(Severity.MEDIUM, "Document contains hidden (vanish) text",
                "Hidden text is not shown when the document is opened or printed, "
                "so instructions or data can be carried invisibly.",
                evidence=one_line(_context_of(xml, "vanish"), 260),
                tags=["hidden-text"])

    if part == "docProps/core.xml":
        fields = {}
        for key in ("dc:creator", "cp:lastModifiedBy", "dcterms:created",
                    "dcterms:modified", "cp:revision", "dc:title", "dc:subject",
                    "cp:keywords", "dc:description"):
            match = re.search(rf"<{key}[^>]*>(.*?)</{key}>", xml, re.IGNORECASE | re.DOTALL)
            if match and match.group(1).strip():
                fields[key.split(":")[-1]] = one_line(match.group(1), 200)
        if fields:
            hits.append({"kind": "doc-properties", "context": json.dumps(fields, ensure_ascii=False)})
            _report_doc_properties(message, fields, att, finding)
    return hits


def _context_of(text: str, needle: str, before: int = 160, after: int = 260) -> str:
    index = text.lower().find(needle.lower())
    if index < 0:
        return ""
    return text[max(0, index - before):index + after]


def _report_doc_properties(message: Message, fields: dict, att: Attachment, finding) -> None:
    creator = fields.get("creator") or ""
    modifier = fields.get("lastModifiedBy") or ""
    created = fields.get("created") or ""
    title = fields.get("title") or ""
    for field_name, value in fields.items():
        zero_width = find_zero_width(value)
        if zero_width:
            finding(Severity.HIGH, f"Hidden characters in document {field_name}",
                    "Invisible characters inside document metadata defeat keyword "
                    "search while remaining in the file.",
                    evidence=f"{field_name}={value!r} contains "
                             f"{[n for n, _, _ in zero_width][:4]}",
                    tags=["invisible"])
        if re.search(r"flag\{|ctf\{|HTB\{|picoctf\{|THM\{|FLAG\{", value):
            finding(Severity.INFO, f"Flag-shaped string in document {field_name}",
                    f"A flag-like token is stored in the {field_name} property: {value}",
                    evidence=value, tags=["flag"])
    if creator and modifier and creator.strip().lower() != modifier.strip().lower():
        message.extra.setdefault("doc_authors", []).append(
            {"file": att.filename, "creator": creator, "lastModifiedBy": modifier,
             "created": created, "title": title})


def _olevba_strings(data: bytes, att: Attachment) -> dict:
    """Use oletools' olevba when present; degrade gracefully otherwise."""
    try:
        from oletools.olevba import VBA_Parser
    except Exception:
        return {"error": "oletools not available"}
    out: dict = {}
    try:
        parser = VBA_Parser(att.filename, data=data)
        if not parser.detect_vba_macros():
            out["macros"] = []
            return out
        macro_sources = []
        keywords = []
        for _filetype, vba_filename, vba_code in parser.extract_macros():
            macro_sources.append({"name": vba_filename, "code": vba_code[:20000]})
            for line in vba_code.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                if any(k in stripped.lower() for k in INTERESTING_STRINGS):
                    keywords.append(stripped[:200])
                flag = FLAG_RE.search(stripped)
                if flag:
                    keywords.append("FLAG? " + flag.group(0))
        out["macros"] = macro_sources
        out["keyword_hits"] = keywords[:80]
        parser.close()
    except Exception as exc:
        out["error"] = str(exc)
    return out


def _analyse_ole2(data: bytes, att: Attachment, message: Message, finding) -> dict[str, Any]:
    out: dict[str, Any] = {"container": "OLE2 compound file"}
    try:
        import olefile
    except Exception:
        return out
    try:
        if not olefile.isOleFile(io.BytesIO(data)):
            out["note"] = "signature present but olefile rejected the structure"
            return out
        ole = olefile.OleFileIO(io.BytesIO(data))
        streams = ["/".join(p) for p in ole.listdir(streams=True, storages=True)]
        out["streams"] = streams
        lowered = [s.lower() for s in streams]
        macro_streams = [s for s in streams
                         if any(k in s.lower() for k in ("macros", "_vba_project", "vbaproject"))
                         or s.lower().endswith("/dir")]
        if macro_streams:
            finding(Severity.CRITICAL, "Legacy Office file contains VBA macros",
                    f"{att.filename!r} stores macros in {macro_streams[:6]}. Word "
                    "will run these on open unless macro security blocks them, and "
                    "the user can be socially engineered to enable them.",
                    evidence=", ".join(macro_streams[:8]), tags=["macro"])
            macros = _olevba_strings(data, att)
            if macros:
                out["macro_analysis"] = macros
                for keyword in macros.get("keyword_hits", []):
                    if any(k in keyword.lower() for k in INTERESTING_STRINGS):
                        finding(Severity.CRITICAL, "Macro contains a suspicious command",
                                "The macro references a command that downloads or "
                                "executes further code.",
                                evidence=keyword, tags=["macro", "malicious-string"])
        if any(s.endswith("\\x\\ole10native") or "ole10native" in s.lower() for s in lowered):
            finding(Severity.MEDIUM, "OLE file embeds an embedded object (Ole10Native)",
                    "Ole10Native is the legacy packaging format for an OLE object; "
                    "attachments frequently hide an executable in it.",
                    evidence="Ole10Native stream present", tags=["ole-object"])
        # summary information
        if ole.exists("\x05SummaryInformation"):
            try:
                meta = ole.get_metadata()
                props = {}
                for attr in ("author", "title", "subject", "keywords", "comments",
                             "last_saved_by", "create_time", "last_saved_time",
                             "creating_application", "company"):
                    value = getattr(meta, attr, None)
                    if value:
                        props[attr] = one_line(str(value), 200)
                out["summary_information"] = props
                _report_doc_properties(message, props, att, finding)
                creating_app = props.get("creating_application", "")
                if creating_app and not re.search(
                        r"microsoft|word|excel|powerpoint|openoffice|libreoffice",
                        creating_app, re.IGNORECASE):
                    finding(Severity.LOW, "Document was not created by Office",
                            f"CreatingApplication reports {creating_app!r}. A "
                            "mismatch with the file type is a hint that the file "
                            "was built or rebuilt programmatically.",
                            evidence=creating_app, tags=["metadata"])
            except Exception as exc:
                out["metadata_error"] = str(exc)
        if ole.exists("\x05DocumentSummaryInformation"):
            try:
                dsmeta = ole.get_metadata()
                if getattr(dsmeta, "company", None):
                    out["company"] = one_line(str(dsmeta.company), 200)
            except Exception:
                pass
        ole.close()
    except Exception as exc:
        out["error"] = str(exc)
    return out


# ---------------------------------------------------------------------------
# ZIP / archives
# ---------------------------------------------------------------------------

def _analyse_zip(data: bytes, att: Attachment, message: Message, finding) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        finding(Severity.MEDIUM, "Archive could not be opened",
                f"zipfile failed: {exc}", evidence=str(exc))
        return out
    entries = []
    encrypted = []
    dangerous = []
    bombs = []
    for info in zf.infolist():
        ext = ("." + info.filename.rsplit(".", 1)[1].lower()) if "." in info.filename else ""
        entry = {"name": info.filename, "size": info.file_size,
                 "compressed": info.compress_size, "extension": ext}
        if info.flag_bits & 0x01:
            encrypted.append(info.filename)
        entries.append(entry)
        if ext.lstrip(".") in HIGH_RISK_EXTENSIONS:
            dangerous.append(info.filename)
        ratio = (info.file_size / info.compress_size) if info.compress_size else 0
        if info.file_size > 100 * 1024 * 1024:
            bombs.append(f"{info.filename} claims {info.file_size} bytes")
        if ratio > 200 and info.file_size > 10 * 1024 * 1024:
            bombs.append(f"{info.filename} has a {ratio:.0f}x compression ratio")
    out["entries"] = entries
    out["entry_count"] = len(entries)
    if encrypted:
        out["encrypted_entries"] = encrypted
        finding(Severity.MEDIUM, "Archive contains encrypted entries",
                f"{encrypted[:6]} need a password. Password-protected archives "
                "block scanning and are used to hide payloads.",
                evidence=", ".join(encrypted[:8]), tags=["encrypted"])
    if dangerous:
        out["dangerous_entries"] = dangerous
        finding(Severity.HIGH, "Archive contains a dangerous file type",
                f"{dangerous[:6]} inside {att.filename!r}. The archive itself is "
                "the delivery wrapper.",
                evidence=", ".join(dangerous[:10]), tags=["dangerous-extension"])
    if bombs:
        finding(Severity.MEDIUM, "Suspicious archive compression",
                "; ".join(bombs[:4]) + ". Such ratios indicate a zip bomb or a "
                "high-compression payload.",
                evidence="; ".join(bombs[:4]), tags=["zip-bomb"])

    comment = zf.comment.decode("utf-8", errors="replace") if zf.comment else ""
    if comment:
        out["archive_comment"] = one_line(comment, 300)
        finding(Severity.INFO, "Archive comment present",
                "Comments are rarely used legitimately and can carry hidden data.",
                evidence=one_line(comment, 300))
        flag = FLAG_RE.search(comment)
        if flag:
            finding(Severity.INFO, "Flag-like string in the archive comment",
                    f"Comment contains {flag.group(0)}", evidence=comment, tags=["flag"])

    # look for text payloads inside
    for entry in entries:
        name = entry["name"]
        if entry["size"] > 2_000_000 or not re.search(r"\.(txt|csv|json|xml|log|md|ini|cfg|bat|ps1|vbs|js|py|sh)$",
                                                      name, re.IGNORECASE):
            continue
        try:
            content = zf.read(name).decode("utf-8", errors="replace")
        except (KeyError, RuntimeError, zipfile.BadZipFile, OSError):
            continue
        _found, member_details = _scan_interesting_strings(content.encode("utf-8", "replace"))
        for needle, context in member_details:
            finding(Severity.HIGH, f"Archive member contains '{needle}'",
                    f"Found inside {name!r} within {att.filename!r}.",
                    evidence=one_line(context, 260), tags=["malicious-string"])
        flag = FLAG_RE.search(content)
        if flag:
            finding(Severity.INFO, "Flag-like string in an archive member",
                    f"{name} contains {flag.group(0)}", evidence=one_line(flag.group(0), 200),
                    tags=["flag"])
    return out


def _embedded_archive_review(message: Message) -> None:
    """Flag archives whose *only* contents are executables (a wrapper)."""
    for record in message.extra.get("attachments", []):
        metadata = record.get("metadata") or {}
        entries = metadata.get("entries")
        if not isinstance(entries, list):
            continue
        # Classify in one pass. Membership must be decided per entry by its
        # extension: comparing whole entry dicts by value is wrong because two
        # distinct names can otherwise collide on identical metadata.
        dangerous = [e for e in entries
                     if (e.get("extension") or "").lstrip(".") in HIGH_RISK_EXTENSIONS]
        benign = [e for e in entries
                  if (e.get("extension") or "").lstrip(".") not in HIGH_RISK_EXTENSIONS]
        if dangerous and not benign and len(dangerous) <= 3:
            names = ", ".join(e["name"] for e in dangerous)
            message.add_finding(Finding(
                Severity.HIGH, Category.ATTACHMENTS,
                "Archive contains nothing but executables",
                f"{record['filename']} wraps {len(dangerous)} executable(s) and no "
                "real content ({names}). A zip with a single .exe is a delivery "
                "wrapper, not a document.",
                evidence=names, location=record["filename"], tags=["wrapper"]))


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

_PDF_KEYS = (
    (b"/JavaScript", Severity.CRITICAL, "JavaScript in a PDF runs on open in some viewers"),
    (b"/JS", Severity.CRITICAL, "JavaScript action in a PDF"),
    (b"/OpenAction", Severity.HIGH, "OpenAction fires automatically when the PDF opens"),
    (b"/AA", Severity.HIGH, "An /AA (additional actions) entry fires without user input"),
    (b"/Launch", Severity.CRITICAL, "/Launch starts an external application"),
    (b"/EmbeddedFile", Severity.HIGH, "Embedded file attachment inside the PDF"),
    (b"/RichMedia", Severity.HIGH, "RichMedia executes Flash or JS in the PDF"),
    (b"/SubmitForm", Severity.HIGH, "Form submission can send data to a URL"),
    (b"/ImportData", Severity.HIGH, "ImportData merges external data into the form"),
    (b"/URI", Severity.INFO, "URI action"),
    (b"/GoToR", Severity.LOW, "Remote go-to action"),
    (b"/AcroForm", Severity.LOW, "Contains an interactive form"),
    (b"/XFA", Severity.MEDIUM, "XFA forms can carry script"),
)


def _analyse_pdf(data: bytes, att: Attachment, message: Message, finding) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        import pypdf
    except Exception:
        pypdf = None

    if pypdf is not None:
        try:
            reader = pypdf.PdfReader(io.BytesIO(data))
            if reader.is_encrypted:
                out["encrypted"] = True
                finding(Severity.MEDIUM, "PDF is encrypted",
                        "The document will not render without a password. "
                        "Password-protected PDFs defeat content scanning and are "
                        "a standard way to hide a payload.",
                        evidence="is_encrypted=True", tags=["encrypted"])
                try:
                    if reader.decrypt(""):
                        finding(Severity.HIGH, "PDF opens with an empty password",
                                "The 'encryption' is trivially bypassed with a blank "
                                "password, which hides content from scanners that "
                                "do not try.",
                                evidence="decrypt('') succeeded", tags=["weak-encryption"])
                except Exception:
                    pass
            out["page_count"] = len(reader.pages)
            info = reader.metadata or {}
            props = {}
            for key, value in dict(info).items():
                if value is None:
                    continue
                props[str(key).lstrip("/")] = one_line(str(value), 200)
            if props:
                out["metadata"] = props
                _report_doc_properties(message, props, att, finding)
                producer = props.get("Producer", "")
                if producer and not re.search(
                        r"microsoft|word|acrobat|distiller|acrobat distiller|"
                        r"openoffice|libreoffice|pdftk|wkhtmltopdf|reportlab|"
                        r"fpdf|python|java|ghostscript|itext|itext", producer, re.IGNORECASE):
                    finding(Severity.LOW, "PDF producer is unusual",
                            f"Producer is {producer!r}, which is not a standard PDF "
                            "writer. Generated PDFs often come from a builder "
                            "script rather than a design tool.",
                            evidence=producer, tags=["metadata"])
            if reader.trailer.get("/Root"):
                root = reader.trailer["/Root"].get_object()
                names = root.get("/Names", {})
                names_obj = names.get_object() if hasattr(names, "get_object") else names
                if names_obj and "/JavaScript" in names_obj:
                    out["javascript_names"] = True
        except Exception as exc:
            out["parse_error"] = str(exc)

    # Raw scan: works even without pypdf and on damaged files.
    found_keys: list[str] = []
    for needle, severity, why in _PDF_KEYS:
        if needle in data:
            found_keys.append(needle.decode())
            if needle in (b"/JavaScript", b"/JS", b"/Launch"):
                finding(Severity.CRITICAL, f"PDF contains {needle.decode()}",
                        f"{why}. This is active content that executes when the "
                        "document is opened.",
                        evidence=_pdf_context(data, needle), tags=["pdf-active-content"])
            elif needle in (b"/OpenAction", b"/AA", b"/EmbeddedFile", b"/SubmitForm",
                            b"/ImportData", b"/RichMedia", b"/XFA"):
                finding(Severity.HIGH, f"PDF contains {needle.decode()}", why,
                        evidence=_pdf_context(data, needle), tags=["pdf-active-content"])
    out["active_keys"] = found_keys

    for match in re.finditer(rb"/URI\s*\((?P<uri>[^)]{1,600})\)", data):
        uri = match.group("uri").decode("utf-8", errors="replace")
        out.setdefault("uri_actions", []).append(uri)
    for match in re.finditer(rb"https?://[^\s)<>\]]{4,300}", data):
        url = match.group(0).decode("utf-8", errors="replace")
        out.setdefault("embedded_urls", sorted(set(out.get("embedded_urls", [])) | {url}))

    embedded = re.findall(rb"/EmbeddedFile", data)
    if embedded:
        out["embedded_file_refs"] = len(embedded)

    # Objects after %%EOF hold appended content.
    eof = data.rfind(b"%%EOF")
    if eof >= 0 and len(data) - (eof + 5) > 16:
        tail = data[eof + 5:].strip()
        out["appended_bytes"] = len(tail)
        out["appended_preview"] = one_line(tail[:200].decode("utf-8", errors="replace"), 200)
        severity = Severity.CRITICAL if _looks_like_flag(tail) else Severity.MEDIUM
        finding(severity, "Data appended after %%EOF",
                f"{len(tail)} bytes follow the last %%EOF marker. Anything after "
                "%%EOF is outside the PDF structure, is ignored when the file is "
                "opened, and is a reliable place to hide data.",
                evidence=hexdump(data, eof + 5, 160), tags=["appended-data"])
        if _looks_like_flag(tail):
            finding(Severity.INFO, "Flag-shaped content after %%EOF",
                    "The appended data contains a flag-like token.",
                    evidence=one_line(tail[:300].decode("utf-8", errors="replace"), 300),
                    tags=["flag"])
    return out


def _pdf_context(data: bytes, needle: bytes, before: int = 80, after: int = 200) -> str:
    index = data.find(needle)
    if index < 0:
        return ""
    return one_line(data[max(0, index - before):index + after].decode("latin-1", errors="replace"), 280)


def _looks_like_flag(blob: bytes) -> bool:
    try:
        text = blob.decode("utf-8", errors="ignore")
    except Exception:
        return False
    return bool(FLAG_RE.search(text)) or bool(CTF_FLAG_RE.search(text))


# ---------------------------------------------------------------------------
# images
# ---------------------------------------------------------------------------

def _analyse_image(data: bytes, att: Attachment, message: Message, finding) -> dict[str, Any]:
    out: dict[str, Any] = {}
    _image_with_pil(data, att, message, finding, out)
    if not (out.get("exif") or out.get("exif_strings")):
        # Pillow found the image but no usable EXIF (absent, or a segment it
        # would not parse). Fall back to a hand-rolled block scan so metadata
        # is never silently dropped.
        _image_raw_exif(data, att, message, finding, out)
    _check_appended_after_image(data, att, message, finding, out)
    return out


def _image_with_pil(data: bytes, att: Attachment, message: Message, finding,
                    out: dict[str, Any]) -> None:
    """Read image dimensions and EXIF via Pillow, when it is installed."""
    try:
        from PIL import ExifTags, Image
    except Exception:
        out["pillow"] = "not installed"
        return

    try:
        img = Image.open(io.BytesIO(data))
        out["format"] = img.format
        out["size_pixels"] = list(img.size)
        out["mode"] = img.mode
    except Exception as exc:
        out["pil_error"] = str(exc)
        return

    try:
        img = Image.open(io.BytesIO(data))
        exif = img.getexif()
        if exif:
            tags = {}
            for tag_id, value in exif.items():
                name = ExifTags.TAGS.get(tag_id, str(tag_id))
                if isinstance(value, bytes):
                    value = value[:64].hex()
                tags[name] = one_line(str(value), 200)
            out["exif"] = tags
            gps = tags.get("GPSInfo")
            if gps:
                out["gps"] = gps
                for key in ("GPSLatitude", "GPSLongitude"):
                    if key in tags:
                        try:
                            out.setdefault("gps_decimal", {})[key] = _dms_to_decimal(tags[key])
                        except Exception:
                            pass
                finding(Severity.MEDIUM, "Image carries GPS coordinates in EXIF",
                        f"EXIF GPS data: {gps}. Phishing and sextortion mail often "
                        "includes a geotagged image so the operator can profile "
                        "the recipient, and the coordinates sometimes identify "
                        "the sender's own location.",
                        evidence=json.dumps(out.get("gps_decimal", gps), ensure_ascii=False),
                        location=att.filename, tags=["exif", "geo"])
            for name, value in tags.items():
                if FLAG_RE.search(str(value)) or CTF_FLAG_RE.search(str(value)):
                    finding(Severity.INFO, "Flag-shaped string in EXIF",
                            f"{name} contains a flag-like value: {value}",
                            evidence=str(value), location=att.filename, tags=["flag"])
                zero_width = find_zero_width(str(value))
                if zero_width:
                    finding(Severity.HIGH, f"Hidden characters in EXIF {name}",
                            "Invisible characters embedded in image metadata.",
                            evidence=f"{name}={value!r}", location=att.filename,
                            tags=["invisible"])
            software = tags.get("Software") or ""
            if software and re.search(r"photoshop|gimp|pixelmator|affinity|canva|figma",
                                      software, re.IGNORECASE):
                out["edited_with"] = software
                finding(Severity.LOW, "Image was edited in a graphics editor",
                        f"Software tag reports {software}. Editing leaves tool "
                        "fingerprints and often strips or fakes other metadata.",
                        evidence=software, location=att.filename, tags=["metadata"])
            artist = tags.get("Artist") or tags.get("Copyright") or ""
            if artist:
                out["artist"] = artist
                zero_width = find_zero_width(artist)
                if zero_width:
                    finding(Severity.HIGH, "Invisible characters in the image credit line",
                            f"Artist/Copyright is {artist!r} which contains "
                            f"{[n for n, _, _ in zero_width][:4]}. Metadata that "
                            "looks like a name but is not is a steganographic trick.",
                            evidence=repr(artist), location=att.filename,
                            tags=["invisible", "steganography"])
        else:
            out["exif"] = {}
    except Exception as exc:
        out["exif_error"] = str(exc)


def _dms_to_decimal(value: str) -> str:
    nums = re.findall(r"\d+(?:\.\d+)?", str(value))
    if len(nums) < 3:
        return str(value)
    try:
        degrees, minutes, seconds = (float(n) for n in nums[:3])
    except ValueError:
        return str(value)
    decimal = degrees + minutes / 60.0 + seconds / 3600.0
    return f"{decimal:.6f}"


def _image_raw_exif(data: bytes, att: Attachment, message: Message, finding,
                    out: dict[str, Any]) -> None:
    """Fallback EXIF read: parse the APP1/TIFF block by hand.

    Used when Pillow is absent or declined to parse the block, so a hand-crafted
    EXIF segment is still surfaced instead of silently reported as empty.
    """
    if "pillow" not in out:
        out["pillow"] = "not installed; using built-in EXIF scan"
    else:
        out.setdefault("exif_source", "built-in EXIF scan (Pillow returned no tags)")
        out["exif"] = "no data"
    exif_bytes = b""
    if data[:2] == b"\xff\xd8":
        offset = 2
        while offset + 4 < len(data):
            if data[offset] != 0xFF:
                break
            marker = data[offset + 1]
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                offset += 2
                continue
            if offset + 4 > len(data):
                break
            length = int.from_bytes(data[offset + 2:offset + 4], "big")
            if marker == 0xE1 and data[offset + 4:offset + 10] == b"Exif\x00\x00":
                exif_bytes = data[offset + 10:offset + 2 + length]
                break
            offset += 2 + length
    elif data[:8] == b"\x89PNG\r\n\x1a\n" and b"eXIf" in data[:4096]:
        index = data.find(b"eXIf")
        size = int.from_bytes(data[index + 4:index + 8], "big")
        exif_bytes = data[index + 8:index + 8 + size]
    if not exif_bytes:
        return
    out["exif_raw_bytes"] = len(exif_bytes)
    strings = re.findall(rb"[ -~]{6,}", exif_bytes)
    out["exif_strings"] = [s.decode("latin-1")[:120] for s in strings[:40]]
    for raw in strings:
        text = raw.decode("latin-1", errors="replace")
        flag = FLAG_RE.search(text)
        if flag:
            finding(Severity.INFO, "Flag-shaped string in image metadata",
                    f"Found {flag.group(0)} in the EXIF block.",
                    evidence=text[:200], location=att.filename, tags=["flag"])


def _check_appended_after_image(data: bytes, att: Attachment, message: Message,
                                finding, out: dict[str, Any]) -> None:
    """Data after the image end marker: the classic steganography shortcut."""
    # ``tail_start`` is the offset of the first byte AFTER the format's end
    # marker, so each branch must account for its own marker length.
    tail_start = -1
    kind = ""
    if data[:2] == b"\xff\xd8":
        end = data.rfind(b"\xff\xd9")
        tail_start = end + 2 if end >= 0 else -1
        kind = "JPEG EOI (FFD9)"
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        # The IEND chunk is 4 bytes of type plus a 4-byte CRC, so appended data
        # starts 8 bytes past the "IEND" text and not immediately after it.
        index = data.rfind(b"IEND")
        tail_start = index + 8 if index >= 0 else -1
        kind = "PNG IEND chunk"
    elif data[:6] in (b"GIF87a", b"GIF89a"):
        end = data.rfind(b"\x00\x3b")
        tail_start = end + 2 if end >= 0 else -1
        kind = "GIF trailer"
    elif data[:2] == b"BM":
        size = int.from_bytes(data[2:6], "little") if len(data) > 6 else 0
        if 0 < size <= len(data):
            tail_start = size
            kind = "BMP pixel-data size field"
    elif data[:4] == b"II*\x00":
        try:
            ifd = int.from_bytes(data[4:8], "little")
            count = int.from_bytes(data[ifd:ifd + 2], "little")
            end = ifd + 2 + count * 12 + 4
            next_ifd = int.from_bytes(data[ifd + 2 + count * 12:ifd + 6 + count * 12], "little")
            tail_start = next_ifd if next_ifd > end else end
            kind = "TIFF IFD end"
        except Exception:
            pass
    if tail_start < 0 or tail_start >= len(data) - 8:
        return
    tail = data[tail_start:].strip(b"\x00")
    if not tail:
        return
    out["appended_after_image_bytes"] = len(tail)
    is_flag = _looks_like_flag(tail)
    is_text = printable_ratio(tail[:4096]) > 0.8
    severity = Severity.CRITICAL if is_flag else (
        Severity.HIGH if is_text else Severity.MEDIUM)
    finding(severity, "Data appended after the image end marker",
            f"{len(tail)} bytes follow the {kind}. A viewer ignores everything "
            "after the end marker, so this is a place to hide data or a "
            "second-stage payload with no visible sign.",
            evidence=f"offset={tail_start:#x} ({len(tail)} bytes)\n"
                     f"{hexdump(data, tail_start, 160)}\n"
                     f"as text: {one_line(tail[:200].decode('utf-8', errors='replace'), 200)}",
            location=att.filename, tags=["appended-data", "steganography"])
    if is_flag:
        finding(Severity.INFO, "Flag-shaped content appended to the image",
                "The appended blob contains a flag-like token.",
                evidence=one_line(tail[:300].decode("utf-8", errors="replace"), 300),
                location=att.filename, tags=["flag"])
    # zlib/bzip2/gzip magic in the tail suggests a compressed payload
    if tail[:2] == b"\x78\x9c" or tail[:4] == b"\x1f\x8b\x08\x00" or tail[:3] == b"BZh":
        finding(Severity.HIGH, "Compressed payload appended to the image",
                f"The appended {len(tail)} bytes begin with a compressed-stream "
                "signature, so the real content is a compressed archive or "
                "executable.",
                evidence=hexdump(data, tail_start, 48),
                location=att.filename, tags=["appended-data", "compressed"])
    return None


# ---------------------------------------------------------------------------
# RTF and text attachments
# ---------------------------------------------------------------------------

def _analyse_rtf(data: bytes, att: Attachment, message: Message, finding) -> dict[str, Any]:
    out: dict[str, Any] = {"format": "RTF"}
    text = data.decode("latin-1", errors="replace")
    out["size"] = len(data)
    for pattern, label in (
        (r"\\objemb", "embedded OLE object"),
        (r"\\objdata", "embedded object data"),
        (r"\\pict", "embedded picture"),
        (r"\\field", "field instruction (may use DDE)"),
        (r"DDEAUTO|DDEAUTO", "DDEAUTO"),
        (r"\\objautlink", "auto-linked object"),
        (r"\\mmath", "equation editor object (CVE-2017-11882)"),
    ):
        count = len(re.findall(pattern, text, re.IGNORECASE))
        if count:
            out.setdefault("markers", {})[label] = count
    if out.get("markers", {}).get("DDEAUTO"):
        finding(Severity.CRITICAL, "RTF contains a DDEAUTO field",
                "Word executes DDEAUTO on open. Because the RTF renders as plain "
                "text in many viewers, the payload hides from mail gateways that "
                "do not render Word documents.",
                evidence="DDEAUTO present", location=att.filename,
                tags=["dde", "code-execution"])
    if out.get("markers", {}).get("embedded OLE object"):
        finding(Severity.MEDIUM, "RTF embeds an OLE object",
                "objemb/objdata carry a binary object that Word will activate.",
                evidence=str(out["markers"]), location=att.filename, tags=["ole-object"])
    return out


def _analyse_text_attachment(data: bytes, att: Attachment, message: Message,
                             finding) -> dict[str, Any]:
    out: dict[str, Any] = {}
    charset = "utf-8"
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        charset = "utf-16"
    try:
        text = data.decode(charset, errors="replace")
    except LookupError:
        text = data.decode("latin-1", errors="replace")
    out["charset"] = charset
    out["lines"] = text.count("\n") + 1
    out["preview"] = one_line(text[:400], 400)

    _found, details = _scan_interesting_strings(data)
    hits = [{"needle": needle, "context": context} for needle, context in details]
    out["strings_of_interest"] = hits[:40]

    first_line = text.strip().splitlines()[0] if text.strip() else ""
    if re.match(r"@?echo\s+(off|on)", first_line, re.IGNORECASE) or \
            re.search(r"\.(bat|cmd|ps1|vbs)$", first_line, re.IGNORECASE):
        finding(Severity.MEDIUM, "Text attachment is a batch/script file",
                f"{att.filename!r} starts with {truncate(first_line, 120)!r}, which "
                "is a command script. Scripts run directly from mail when the "
                "client does not neutralise the extension.",
                evidence=truncate(first_line, 200), location=att.filename,
                tags=["script"])
    if re.match(r"<#\s*:|\bpowershell\b", text[:200], re.IGNORECASE):
        finding(Severity.MEDIUM, "Text attachment is a PowerShell script",
                "The file body is a PowerShell script.", evidence=truncate(text[:200], 200),
                location=att.filename, tags=["script"])

    zero_width = find_zero_width(text)
    if zero_width:
        names = [n for n, _, _ in zero_width]
        finding(Severity.CRITICAL, "Invisible characters inside the attachment text",
                f"The text contains {len(zero_width)} invisible character(s): "
                f"{sorted(set(names))[:6]}. Removing them reveals the real content, "
                "which is how invisible-text markers are hidden.",
                evidence=f"{len(zero_width)} occurrence(s); codepoints: "
                         f"{sorted({cp for _, cp, _ in zero_width})[:8]}\n"
                         f"context: {_zero_width_context(text, zero_width)}",
                location=att.filename, tags=["invisible", "flag"])

    for flag in FLAG_RE.finditer(text):
        finding(Severity.INFO, "Flag-shaped string in the attachment text",
                f"Found {flag.group(0)!r}.",
                evidence=_line_containing(text, flag.start()), location=att.filename,
                tags=["flag"])
    return out


def _zero_width_context(text: str, hits: list[tuple[str, int, int]], width: int = 70) -> str:
    parts = []
    for _name, _cp, index in hits[:6]:
        start = max(0, index - width)
        end = min(len(text), index + width)
        segment = text[start:end].replace("\n", " ")
        parts.append(f"@{index}: ...{segment}...")
    return "\n".join(parts)


def _line_containing(text: str, index: int) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    return one_line(text[start:end if end > 0 else len(text)], 300)


def _scan_interesting_strings(data: bytes) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (needles found, [(needle, context)]) over printable ASCII runs.

    Only long enough runs are considered: short fragments produce false matches
    across unrelated binaries.
    """
    found: list[str] = []
    details: list[tuple[str, str]] = []
    seen: set = set()
    for match in re.finditer(rb"[ -~]{5,}", data):
        text = match.group(0).decode("latin-1", errors="replace")
        lowered = text.lower()
        for needle in INTERESTING_STRINGS:
            index = lowered.find(needle.lower())
            if index < 0:
                continue
            key = (needle, match.start())
            if key in seen:
                continue
            seen.add(key)
            found.append(needle)
            context = one_line(text[max(0, index - 40):index + len(needle) + 80], 200)
            details.append((needle, context))
            break
    return found, details