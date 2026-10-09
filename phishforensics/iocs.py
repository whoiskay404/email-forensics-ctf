"""Indicator-of-compromise (IOC) extraction.

Analysts and automated feeds do not want prose; they want the concrete
artefacts an attacker used -- URLs, domains, IPs, addresses and file hashes --
in a form they can copy into a blocklist or a threat-hunting query. This module
collects them from the already-structural parts of the analysis (URL records,
address fields and attachment records) rather than scraping prose, so an
indicator can never appear because of a coincidence in a hex dump.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from .model import Message


def _dedupe(values: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for value in values:
        value = (value or "").strip()
        if value:
            seen.setdefault(value, None)
    return sorted(seen)


def collect_iocs(message: Message) -> dict[str, Any]:
    """Return the structured indicators for one message."""
    urls: list[dict[str, str]] = []
    domains: list[str] = []
    ips: list[str] = []

    for raw in message.extra.get("urls", []) or []:
        url = (raw or {}).get("url", "")
        if not url:
            continue
        urls.append({
            "url": url,
            "scheme": (raw or {}).get("scheme", ""),
            "host": (raw or {}).get("host", ""),
            "registrable": (raw or {}).get("registrable", ""),
            "source": (raw or {}).get("source", ""),
        })
        host = (raw or {}).get("host") or ""
        registrable = (raw or {}).get("registrable") or ""
        try:
            ipaddress.ip_address(host.strip("[]"))
            ips.append(host)
        except ValueError:
            if registrable:
                domains.append(registrable)
            elif host:
                domains.append(host)

    emails = [*message.from_addresses, *message.reply_to]
    if message.return_path:
        emails.append(message.return_path)
    emails.extend(message.to or [])
    emails.extend(message.cc or [])

    file_hashes = []
    for record in message.extra.get("attachments", []) or []:
        hashes = (record or {}).get("hashes") or {}
        file_hashes.append({
            "filename": (record or {}).get("filename", "?"),
            "type": (record or {}).get("type", ""),
            "size": (record or {}).get("size", 0),
            "md5": hashes.get("md5", ""),
            "sha1": hashes.get("sha1", ""),
            "sha256": hashes.get("sha256", ""),
        })

    source_hash = message.extra.get("source_sha256", "")
    return {
        "urls": urls,
        "domains": _dedupe(domains),
        "ip_addresses": _dedupe(ips),
        "email_addresses": _dedupe(emails),
        "file_hashes": file_hashes,
        "source_sha256": source_hash,
        "source": message.source_path,
    }


def merge_iocs(results: list) -> dict[str, Any]:
    """Combine per-message indicators into one case-level set, de-duplicated."""
    merged: dict[str, Any] = {
        "urls": [], "domains": [], "ip_addresses": [],
        "email_addresses": [], "file_hashes": [], "sources": [],
    }
    seen_urls: set[str] = set()
    seen_hashes: set[str] = set()
    for result in results:
        message = result.message
        iocs = collect_iocs(message)
        for url in iocs["urls"]:
            if url["url"] not in seen_urls:
                seen_urls.add(url["url"])
                merged["urls"].append({**url, "source": message.source_path})
        merged["domains"].extend(iocs["domains"])
        merged["ip_addresses"].extend(iocs["ip_addresses"])
        merged["email_addresses"].extend(iocs["email_addresses"])
        for record in iocs["file_hashes"]:
            key = record.get("sha256") or record.get("filename")
            if key and key not in seen_hashes:
                seen_hashes.add(key)
                merged["file_hashes"].append({**record, "message": message.source_path})
        if iocs["source_sha256"]:
            merged["sources"].append({
                "path": message.source_path,
                "sha256": iocs["source_sha256"],
            })
    for key in ("domains", "ip_addresses", "email_addresses"):
        merged[key] = _dedupe(merged[key])
    return merged
