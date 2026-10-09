"""Smoke tests for net_util: registrable domains, IDN, confusables, brands."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishforensics.util import enable_utf8_console
enable_utf8_console()

from phishforensics.modules.net_util import (
    registrable_domain, split_host, to_ascii_host, from_ascii_host, find_homoglyphs,
    skeleton, typosquat_candidates, parse_address, detect_address_obfuscation,
    is_private_ip, is_ip, is_known_legitimate_domain,
)

CASES = [
    ("mail.a.b.paypal.com", "paypal.com"),
    ("x.co.uk", "x.co.uk"),
    ("www.a.b.example.co.uk", "example.co.uk"),
    ("1.2.3.4", "1.2.3.4"),
    ("paypal.com.evil.net", "evil.net"),
    ("paypal.com", "paypal.com"),
    ("s3.amazonaws.com", "amazonaws.com"),
    ("a.b.gov", "b.gov"),
    ("", ""),
]

failures = []


def check(label, got, want):
    ok = got == want
    print(f"{'PASS' if ok else 'FAIL'}  {label}: {got!r}" + ("" if ok else f"  (want {want!r})"))
    if not ok:
        failures.append(label)


print("== registrable_domain ==")
for host, want in CASES:
    check(host, registrable_domain(host), want)

print("\n== split_host ==")
print(split_host("a.b.paypal.com"))
print(split_host("example.co.uk"))
print(split_host("8.8.8.8"))

print("\n== IDN / punycode ==")
cyrillic = "p\u0430ypal.com"          # Cyrillic a
ascii_form, notes = to_ascii_host(cyrillic)
print("cyrillic 'paypal' ->", ascii_form, notes)
back, decode_notes = from_ascii_host(ascii_form)
print("decoded back ->", back, decode_notes)

print("\n== homoglyphs ==")
for hit in find_homoglyphs(cyrillic):
    print(hit)
check("skeleton matches real brand", skeleton(cyrillic), skeleton("paypal.com"))

print("\n== typosquat distance ==")
for host in ("paypa1.com", "paypal-secure.co", "micros0ft-login.net",
             "amazonn.com", "g00gle.com", "faceboolk.com", "legit.example.org"):
    hits = typosquat_candidates(host)
    print(f"{host}: {[(h['brand'], h['distance'], h['relation']) for h in hits[:3]]}")

print("\n== known-legitimate domains are not lookalikes ==")
# A sub-label on a brand's real domain is normal; only the real domain owner is
# exempt, so an attacker domain that merely contains the brand name is not.
check("teams.microsoft.com is legitimate",
      is_known_legitimate_domain("teams.microsoft.com"), True)
check("login.paypal.com is legitimate",
      is_known_legitimate_domain("login.paypal.com"), True)
check("microsoft.com.evil.test is not legitimate",
      is_known_legitimate_domain("microsoft.com.evil.test"), False)
check("paypa1-secure-login.test is not legitimate",
      is_known_legitimate_domain("paypa1-secure-login.test"), False)

print("\n== addresses ==")
for raw in ("Microsoft Support <support@micros0ft-verify.tk>",
            "no-reply@paypal.com",
            "\"Doe, John\" <j.doe@corp.example>",
            "jo.h.n.smith+tag@evil.com",
            "paypal@paypal[.]com",
            "Groupon <no-reply@e.groupon.com>"):
    parsed = parse_address(raw)
    print(f"{raw!r}\n   -> display={parsed['display']!r} addr={parsed['address']!r} "
          f"domain={parsed['domain']!r} obf={parsed['has_obfuscation']}")

print("\n== obfuscation ==")
for raw in ('jo.h.n.smith+tag@evil.com',
            'a@evil.com spoof@gmail.com',
            '"x"@evil.com',
            'a.b.c@evil.com'):
    print(raw, "->", detect_address_obfuscation(raw))

print("\n== ip ==")
check("private 10.x", is_private_ip("10.0.0.1"), True)
check("public 8.8.8.8", is_private_ip("8.8.8.8"), False)
check("is ip", is_ip("8.8.8.8"), True)
check("not ip", is_ip("example.com"), False)

print("\n" + ("ALL PASS" if not failures else f"{len(failures)} FAILURES: {failures}"))
sys.exit(1 if failures else 0)