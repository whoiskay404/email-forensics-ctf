"""Tests for URL normalisation, extraction and redirect unwrapping."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishforensics.util import enable_utf8_console
enable_utf8_console()

from phishforensics.modules.urls import (
    URLRecord, normalise_url, extract_urls_from_text, extract_urls_from_html,
    decode_entities_repeatedly, collect_urls, url_summary, SHORTENERS,
)
from phishforensics.model import Message

failures = []


def check(label, got, want):
    ok = got == want
    print(f"{'PASS' if ok else 'FAIL'}  {label}\n      got  {got!r}\n      want {want!r}"
          if not ok else f"PASS  {label}: {got!r}")
    if not ok:
        failures.append(label)


print("== recursive entity decoding ==")
for raw, want in [
    ("https://x.test/?a=1&amp;b=2", "https://x.test/?a=1&b=2"),
    ("https://x.test/?a=1&amp;amp;b=2", "https://x.test/?a=1&b=2"),
    ("https://x.test/?a=&lt;b&gt;", "https://x.test/?a=<b>"),
    ("https://x.test/?a=1&b=2", "https://x.test/?a=1&b=2"),
]:
    check(repr(raw), decode_entities_repeatedly(raw)[0], want)

print("\n== trailing punctuation ==")
for raw, want in [
    ("https://x.test/a.", "https://x.test/a"),
    ("https://x.test/a).", "https://x.test/a"),
    ("https://en.wikipedia.org/wiki/Foo_(bar)", "https://en.wikipedia.org/wiki/Foo_(bar)"),
    ("https://x.test/a),", "https://x.test/a"),
    ("see https://evil.test/x.", "see https://evil.test/x"),
]:
    check(repr(raw), normalise_url(raw).url if raw.startswith(("http", "see")) else raw, want)

print("\n== field parsing ==")
r = normalise_url("HTTPS://User:SECRET@PayPal.COM:8443/secure/login?x=1&y=2#frag")
check("scheme", r.scheme, "https")
check("host lowercased", r.host, "paypal.com")
check("port", r.port, 8443)
check("userinfo masked", r.userinfo, "User:******")
check("path", r.path, "/secure/login")
check("query", r.query, "x=1&y=2")
check("registrable", r.registrable, "paypal.com")

print("\n== protocol relative + scheme-less ==")
r = normalise_url("//evil.test/x")
check("proto-relative", r.url, "https://evil.test/x")
r = normalise_url("www.evil.test/x")
check("no scheme -> http", r.url, "http://www.evil.test/x")
check("notes present", any("no scheme" in n for n in r.notes), True)

print("\n== entity-encoded href keeps meaning ==")
r = normalise_url("https://evil.test/redirect?url=https%3A%2F%2Fpaypal-secure.test%2F&amp;id=9")
print("  url:", r.url)
print("  notes:", r.notes)

print("\n== punycode host ==")
r = normalise_url("https://xn--pypal-4ve.com/login")
check("ascii host", r.ascii_host, "xn--pypal-4ve.com")
check("unicode host", r.unicode_host, "p\u0430ypal.com")

print("\n== text extraction ==")
text = ("Visit https://good.test/page now. "
        "Also http://bad.test:8081/a.exe and www.short.io/x. "
        "Bare: evil.test/download. Ends with punctuation https://z.test/q, ok?")
recs = extract_urls_from_text(text, "body")
for rec in recs:
    print(f"  {rec.url}   [host={rec.host} port={rec.port} src={rec.source}]")
check("count", len(recs), 5)

print("\n== html extraction ==")
html = """
<html><head>
<base href="https://base.test/mail/">
<meta http-equiv="refresh" content="0;url=https://evil.test/refreshed">
<style>body{background:url('https://track.test/pixel.gif')}</style>
</head><body>
<a href="https://paypal-secure.test/login?user=victim&amp;x=1">Click here to verify</a>
<a href="http://real.test">https://shown.test/visible</a>
<form action="https://collect.test/steal" method="post">
  <input name="pw">
</form>
<img src="cid:image001" width="1" height="1">
<div data-url="https://hidden.test/from-data-attr">x</div>
<script>var u="https://inscript.test/a";</script>
<iframe src="https://frame.test/invisible" style="display:none"></iframe>
</body></html>
"""
recs = extract_urls_from_html(html)
for rec in recs:
    print(f"  [{rec.source}] {rec.url}  anchor={rec.anchor_text!r}")
by_url = {r.url: r for r in recs}
check("entity decoded in href", "https://paypal-secure.test/login?user=victim&x=1" in by_url, True)
check("meta refresh found", "https://evil.test/refreshed" in by_url, True)
check("css url found", "https://track.test/pixel.gif" in by_url, True)
check("form action found", "https://collect.test/steal" in by_url, True)
check("data-attr found", "https://hidden.test/from-data-attr" in by_url, True)
check("base href captured", any("html:base" in r.sources for r in recs), True)
check("script url found", "https://inscript.test/a" in by_url, True)
anchor_rec = by_url.get("https://paypal-secure.test/login?user=victim&x=1")
check("anchor text captured", anchor_rec.anchor_text if anchor_rec else None, "Click here to verify")

print("\n== redirect unwrapping ==")
msg = Message()
r = normalise_url("https://short.io/abc?url=https%3A%2F%2Ffinal-evil.test%2Flogin%3Fa%3D1")
from phishforensics.modules.urls import _unwrap_redirects
chain = _unwrap_redirects(r)
print("  unwrapped:", chain)
check("one hop unwrapped", len(chain) >= 1, True)

r2 = normalise_url("https://go.test/r?to=https://a.test/1&next=https://b.test/2")
chain2 = _unwrap_redirects(r2)
print("  multi-param:", chain2)
check("two params unwrapped", len(chain2) >= 2, True)

print("\n== summary ==")
summary = url_summary(recs)
print(" ", summary)

print("\n" + ("ALL PASS" if not failures else f"{len(failures)} FAILURES: {failures}"))
sys.exit(1 if failures else 0)