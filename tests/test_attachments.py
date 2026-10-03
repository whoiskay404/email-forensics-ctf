"""Run the attachment analyser over the generated binary fixtures and assert
that the expected evidence is actually recovered."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishforensics.util import enable_utf8_console
enable_utf8_console()

from phishforensics.model import Attachment, Message, Severity
from phishforensics.modules.attachments import analyse_attachments, sniff_type

FIX = Path(__file__).resolve().parent / "fixtures"
failures = []


def check(label, condition, extra=""):
    print(f"{'PASS' if condition else 'FAIL'}  {label}" + (f"  [{extra}]" if extra else ""))
    if not condition:
        failures.append(label)


def analyse(filename: str, content_type: str = "") -> tuple[Message, dict]:
    data = (FIX / filename).read_bytes()
    msg = Message()
    msg.from_addresses = ["billing@paypal-secure.test"]
    msg.date = "Wed, 01 Jan 2026 12:00:00 +0000"
    att = Attachment(filename=filename, content_type=content_type, data=data)
    msg.attachments = [att]
    analyse_attachments(msg)
    return msg, msg.extra["attachments"][0]


def titles(record) -> set:
    return {f["title"] for f in record["findings"]}


def message_titles(msg: Message) -> set:
    """Message-level findings are Finding objects; attachment records are dicts."""
    return {f.title for f in msg.findings}


def tags(record) -> set:
    out = set()
    for f in record["findings"]:
        out.update(f.get("tags") or [])
    return out


print("== magic sniffing ==")
for name, expected in [
    ("invoice.docx.exe", "pe"), ("report.pdf", "pdf"), ("stego.png", "png"),
    ("payload.zip", "zip"), ("invoice.docm", "zip"), ("notes.txt", "text"),
]:
    kind, desc = sniff_type((FIX / name).read_bytes())
    check(f"{name} -> {expected}", kind == expected, f"got {kind} ({desc})")

print("\n== PE: invoice.docx.exe ==")
msg, rec = analyse("invoice.docx.exe", "application/pdf")
print(json.dumps({k: v for k, v in rec.items() if k != "metadata"}, indent=2)[:900])
meta = rec["metadata"]
print("  sections:", meta.get("section_table"))
print("  strings:", meta.get("strings_of_interest"))
print("  appended:", meta.get("appended_after_image_bytes"), meta.get("appended_offset"))
for t in sorted(titles(rec)):
    print("   *", t)
check("double extension flagged", "Double extension hides the real type" in titles(rec))
check("declared pdf vs pe flagged", "Declared MIME type does not match the content" in titles(rec))
check("high-risk .exe flagged", "Attachment type .exe is high risk" in titles(rec))
check("powershell string found", any("powershell" in s for s in meta.get("strings_of_interest", [])))
check("append overlap found", meta.get("overlay_bytes", 0) > 0,
      str({k: v for k, v in meta.items() if "overlay" in k}))
check("sections parsed", len(meta.get("section_table") or []) == 1)
check("entrypoint", meta.get("entry_point") == "0x1000", str(meta.get("entry_point")))

print("\n== LNK ==")
msg, rec = analyse("OpenInvoice.lnk", "application/octet-stream")
meta = rec["metadata"]
print(json.dumps(meta, indent=2)[:1200])
for t in sorted(titles(rec)):
    print("   *", t)
check("lnk detected", rec["type"] == "lnk", rec["type"])
check("arguments recovered", "-enc" in (meta.get("arguments") or ""), str(meta.get("arguments")))
check("target recovered", "powershell.exe" in str(meta.get("target_suffix", "")).lower(),
      f"target_suffix={meta.get('target_suffix')!r} local={meta.get('local_path')!r} "
      f"net={meta.get('network_path')!r}")
check("argument string finding", "Shortcut carries a command-line argument string" in titles(rec))
check("powershell invocation finding", any("powershell" in t.lower() for t in titles(rec)))

print("\n== .url shortcut ==")
msg, rec = analyse("OpenInvoice.url", "text/plain")
meta = rec["metadata"]
for t in sorted(titles(rec)):
    print("   *", t)
check("url shortcut detected", meta.get("format") == "InternetShortcut (.url)", str(meta.get("format")))
check("target url extracted", "paypal-secure-verification.test" in json.dumps(meta))
check("icon spoof flagged", "Shortcut borrows another program's icon" in titles(rec))

print("\n== PDF ==")
msg, rec = analyse("report.pdf", "application/pdf")
meta = rec["metadata"]
print("  active keys:", meta.get("active_keys"))
print("  pages:", meta.get("page_count"), "metadata:", meta.get("metadata"))
for t in sorted(titles(rec)):
    print("   *", t)
check("javascript flagged", any("JavaScript" in t for t in titles(rec)))
check("openaction flagged", any("OpenAction" in t for t in titles(rec)))
check("launch flagged", any("/Launch" in t for t in titles(rec)))
check("after-eof flagged", "Data appended after %%EOF" in titles(rec))
check("producer read", (meta.get("metadata") or {}).get("Producer") == "malicious-pdf-builder",
      str(meta.get("metadata")))

print("\n== DOCM ==")
msg, rec = analyse("invoice.docm",
                   "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
meta = rec["metadata"]
for t in sorted(titles(rec)):
    print("   *", t)
print("  office xml:", json.dumps(meta.get("office_xml", {}), indent=2)[:600])
print("  external:", meta.get("external_targets"))
check("vba detected", bool(meta.get("vba_entries")), str(meta.get("vba_entries")))
check("macro finding", "Office document contains a VBA macro project" in titles(rec))
check("DDEAUTO critical", "Document contains a DDEAUTO field" in titles(rec))
check("hidden vanish text", "Document contains hidden (vanish) text" in titles(rec))
check("remote template", any("template" in t.lower() for t in titles(rec)), str(sorted(titles(rec))))
check("embedded object", any("OLE object" in t for t in titles(rec)))
check("doc props captured", bool(meta.get("office_xml", {}).get("docProps/core.xml")),
      str(meta.get("office_xml", {}).keys()))

print("\n== PNG with appended data ==")
msg, rec = analyse("stego.png", "image/png")
meta = rec["metadata"]
for t in sorted(titles(rec)):
    print("   *", t)
print("  appended:", meta.get("appended_after_image_bytes"))
check("png image type", rec["type"] == "png", rec["type"])
check("appended data flagged", "Data appended after the image end marker" in titles(rec))
check("compressed appended flagged", "Compressed payload appended to the image" in titles(rec))
check("flag in appended", any("flag" in t.lower() for t in titles(rec)))

print("\n== JPEG with EXIF + appended flag ==")
msg, rec = analyse("photo_with_appended_flag.jpg", "image/jpeg")
meta = rec["metadata"]
for t in sorted(titles(rec)):
    print("   *", t)
print("  exif:", meta.get("exif"), "gps:", meta.get("gps_decimal"))
check("jpeg type", rec["type"] == "jpeg", rec["type"])
check("appended flagged", "Data appended after the image end marker" in titles(rec))
check("flag surfaced", any("DELTARUNNER" in str(f) for f in rec["findings"]),
      str([f["evidence"][:80] for f in rec["findings"]])[:300])
check("exif parsed or raw", bool(meta.get("exif")) or bool(meta.get("exif_strings")), str(meta)[:200])

print("\n== ZIP with nested exe ==")
msg, rec = analyse("payload.zip", "application/octet-stream")
meta = rec["metadata"]
for t in sorted(titles(rec)):
    print("   *", t)
check("zip type", rec["type"] == "zip", rec["type"])
check("nested exe flagged", "Archive contains a dangerous file type" in titles(rec))
check("mixed archive is not called a wrapper",
      "Archive contains nothing but executables" not in titles(rec))
check("nested flag found", any("ZIP_NESTED_EXE" in str(f) for f in rec["findings"]))

print("== ZIP wrapper containing only executables ==")
msg, rec = analyse("wrapper.zip")
# This review runs across the whole message, so the finding lands at message level.
msg_titles = message_titles(msg)
check("wrapper flagged", "Archive contains nothing but executables" in msg_titles,
      sorted(msg_titles))

print("\n== TXT with zero-width characters ==")
msg, rec = analyse("notes.txt", "text/plain")
meta = rec["metadata"]
for t in sorted(titles(rec)):
    print("   *", t)
check("zero-width flagged", any("Invisible" in t for t in titles(rec)))
check("flag after zero-width found", any("ZERO_WIDTH" in str(f) for f in rec["findings"]),
      str([f["evidence"][:120] for f in rec["findings"]])[:400])

print("\n== double extension on xlsx.exe ==")
msg, rec = analyse("quarterly.xlsx.exe", "application/vnd.ms-excel")
for t in sorted(titles(rec)):
    print("   *", t)
check("xlsx->exe mismatch", "Declared MIME type does not match the content" in titles(rec))

print("\n" + ("ALL PASS" if not failures else f"{len(failures)} FAILURES:"))
for f in failures:
    print("  -", f)
sys.exit(1 if failures else 0)