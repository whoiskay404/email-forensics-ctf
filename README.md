# phishforensics

Forensic analysis of phishing email, built for CTF challenges.

It reads `.eml`, `.msg`, mbox files, directories, or stdin, then reports what is
actually suspicious — with the evidence attached to every claim. The goal is
narrow on purpose: recover the hidden thing (usually a flag) and show your work.

```
$ python -m phishforensics mail.eml --flags-only
flag{PDF_META_TITLE_b21c}
flag{HTML_HIDDEN_NOTE_3b81}
flag{PE_SAMPLE_9d41}
```

---

## Contents

- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
  - [Input](#input)
  - [Output](#output)
  - [Options](#options)
  - [Exit codes](#exit-codes)
- [Finding flags](#finding-flags)
- [What it checks](#what-it-checks)
- [Scripting](#scripting)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Project layout](#project-layout)

---

## Requirements

- **Python 3.10 or newer.** Developed and tested on 3.12.
- No network access needed. Nothing is uploaded; outbound requests happen only
  if you explicitly pass `--expand`.

## Installation

Clone or copy the project, then install the dependencies:

```bash
git clone https://github.com/whois kay404/email-forensics.git
cd email-forensics
python -m pip install -r requirements.txt
```

Verify the install:

```bash
python -m phishforensics --version
# phishforensics 1.0.0
```

Using a virtual environment is recommended but not required:

```bash
# Linux / macOS
python3 -m venv .venv && source .venv/bin/activate

# Windows PowerShell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
```

### Running it

There is no packaging step and nothing to install into `site-packages`, so run
it from the project root as a module:

```bash
python -m phishforensics <path>
```

Running it from another directory requires the project root on `PYTHONPATH`:

```bash
# Linux / macOS
PYTHONPATH=/path/to/email-forensics python -m phishforensics mail.eml

# Windows PowerShell
$env:PYTHONPATH = "C:\path\to\email-forensics"; python -m phishforensics mail.eml
```

The package is named `phishforensics` and the repository is
`email-forensics`; `python -m phishforensics` is the only supported entry point.

### Dependencies

All are pure analysis libraries, and every one is optional: if any is missing the
tool still runs to completion rather than crashing.

| Package | Used for | If missing |
| --- | --- | --- |
| `pypdf` | PDF metadata, JavaScript, launch actions | PDF checks fall back to raw byte scanning, so some PDF findings are lost |
| `beautifulsoup4` | HTML DOM parsing | falls back to regex extraction; nested-element checks are weaker |
| `rich` | terminal report layout | falls back to plain text |
| `Pillow` | image EXIF and dimensions | falls back to a built-in EXIF scan |
| `tldextract` | correct public-suffix handling | registered-domain checks degrade on unusual suffixes |
| `requests` | `--expand` redirect following | `--expand` is unavailable |
| `extract-msg` | reading Outlook `.msg` | `.msg` input reports a load error |
| `dnspython` | DNS record lookups | related lookups are skipped |

Install all of them with `pip install -r requirements.txt`, which is what the
steps above do. Note that a silently degraded stage is **not** flagged in the
report: if you suspect a missing package, compare the finding count against a
run with the full dependency set. `extract-msg` pulls in `olefile` for the OLE2
container.

---

## Usage

```
python -m phishforensics [OPTIONS] [PATH ...]
```

`PATH` may be a file, a directory, or `-` for stdin. With no `PATH` at all,
stdin is read.

### Input

```bash
# One message
python -m phishforensics mail.eml
python -m phishforensics mail.msg

# A directory (walked recursively; every message found is analysed)
python -m phishforensics ./inbox/
```

Directory walks skip dotfiles and `.pyc` / `.txt`, so pointing the tool at a
whole challenge folder is safe. Files that fail to parse are skipped with a
recorded error rather than aborting the run.

# Several at once (one summary table, then a report each)
python -m phishforensics a.eml b.eml ./inbox/

# mbox, via stdin or as a file
python -m phishforensics archive.mbox
cat archive.mbox | python -m phishforensics -

# Piped input, useful when the challenge hands you a stream
cat mail.eml | python -m phishforensics -
curl -s "$URL" | python -m phishforensics -
```

Extensions are only a hint: content is sniffed, so a message saved as `.txt` is
still parsed, and a `.docx` that is really a Windows executable is reported as a
PE. Attachments are typed the same way, and a mismatch between the declared MIME
type and the real content is itself reported as a finding.

### Output

By default you get a human-readable report: a verdict banner, the authentication
table, then findings grouped by attachment / HTML / URL / address, ordered
most severe first.

```
┌───────────────────────── MALICIOUS ─────────────────────────┐
│ file         mail.eml                                      │
│ format       eml                                           │
│ subject      Urgent: invoice attached - action required     │
│ from         billing@paypa1-secure-login.test               │
└─── active payload or credential theft; treat as hostile ────┘
Authentication
┌───────────┬────────┬─────────────────────┬─────────────────────────────┐
│ mechanism │ result │ domain              │ trusted?                    │
├───────────┼────────┼─────────────────────┼─────────────────────────────┤
│ SPF       │ fail   │ paypa1-secure-logi… │ NO (authentication-results) │
│ SPF       │ pass   │ -                   │ yes                         │
└───────────┴────────┴─────────────────────┴─────────────────────────────┘

Findings (44)

Attachments
Critical  Data appended after %%EOF
          51 bytes follow the last %%EOF marker. Anything after %%EOF is
          outside the PDF structure and is ignored when the file is opened.
          where: statement.pdf
```

`--json` writes the same analysis as machine-readable JSON. It takes a **path**,
which keeps stdout clean for piping:

```bash
python -m phishforensics mail.eml --json report.json    # to a file
python -m phishforensics mail.eml --json -              # to stdout
```

JSON is never truncated. Long hexdumps and string dumps are preserved in full so
nothing is lost to a display limit.

### Options

| Option | Default | What it does |
| --- | --- | --- |
| `-j`, `--json FILE` | off | Write full JSON to `FILE`; `-` means stdout |
| `--flags-only` | off | Print only recovered flag strings, one per line |
| `-q`, `--quiet` | off | Suppress the terminal report |
| `--body` | off | Include the plain-text body in the report |
| `--width N` | `110` | Report width in columns |
| `--max-evidence N` | `400` | Cap each evidence block in the terminal; JSON unaffected |
| `--expand` | off | Follow shorteners and redirect chains **over the network** |
| `--timeout SEC` | `8` | Per-request timeout for `--expand` |
| `--max-redirects N` | `5` | Redirect hops to follow for `--expand` |
| `--user-agent UA` | `PhishForensics/1.0` | User-Agent for `--expand` |
| `--fail-on LEVEL` | `high` | Lowest severity that produces exit code `1` |

`--fail-on` accepts `info`, `low`, `medium`, `high`, `critical`.

`--expand` is the only option that causes outbound traffic, and it is off unless
you ask for it. In a CTF you usually want it when a URL is a shortener or a
redirect chain hides the real host.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Nothing reached `--fail-on` |
| `1` | At least one message reached the threshold |
| `2` | Input could not be read or parsed at all |

```bash
python -m phishforensics mail.eml --quiet --fail-on medium || echo "suspicious"
```

`--flags-only` exits `0` even when flags are found, because recovering a flag is
not a verdict. It returns `2` only if loading failed.

---

## Finding flags

The fastest path in a CTF:

```bash
python -m phishforensics mail.eml --flags-only
```

It prints each distinct flag-shaped string once, in the order first seen, with
nothing else in the output — safe to pipe:

```bash
python -m phishforensics ./inbox/ --flags-only | sort -u
```

To see *where* each flag was hiding, use the normal report or the JSON. Flags
appear in the `evidence` of the finding that recovered them, plus the `location`
saying which attachment or HTML element contained it.

Prefer this over grepping the raw JSON, because a JSON escape such as `\u0000`
directly in front of a flag will otherwise match as a bogus prefix. This form
needs [`jq`](https://jqlang.github.io/jq/); if you would rather not install it,
use `--flags-only`, which does the same job with no external tool:

```bash
# needs jq
python -m phishforensics mail.eml --json - \
  | jq -r '.. | strings' \
  | grep -oE '[A-Za-z0-9_]{2,20}\{[A-Za-z0-9_-]{1,80}\}' | sort -u

# no jq needed
python -m phishforensics mail.eml --flags-only
```

The bundled sample hides five flags in five different places, and all five are
recovered: HTML in a `display:none` element, Base64 in the mail body, PDF
document metadata, data appended after the last `%%EOF`, and data in a PE
overlay after the final section.

---

## What it checks

**Authentication.** Reports SPF, DKIM, and DMARC per hop, and marks each result as
trusted or forgeable. A `spf=pass` inside `Authentication-Results` is attacker
controlled and is labelled `FORGEABLE`; the same result from `Received-SPF` is
labelled as stamped by the receiving MTA. This distinction is the point — do not
trust the first one.

**Headers and routing.** `Received` chain depth and order, missing or duplicated
`Message-Id`, header presence, and results that disagree across hops.

**Addresses.** `From` / `Sender` / `Reply-To` / `Return-Path` comparison,
lookalike domains, IDN and punycode homographs, display-name spoofing, and
near-miss typosquats of the real brand.

**URLs.** Extraction and normalisation, `<base href>` resolution, anchor-versus-
href mismatch, IDN hosts, raw-IP hosts, suspicious ports, known shorteners,
punycode, and — with `--expand` — the real destination behind redirects.

**HTML.** Forms and iframes hidden with CSS, `<meta http-equiv="refresh">`,
data URIs, invisible characters, comments and CSS that contradict the visible
text, obfuscated payloads (Base64, hex, ROT13, Morse, reversed), tracking
pixels, and mismatches between the MIME body and what the headers claim.

**Attachments.** MD5/SHA1/SHA256, entropy, printable ratio, double extensions
(`Invoice.docx.exe`), declared type versus real type, and format-specific
forensics:

| Type | Checks |
| --- | --- |
| PE | Sections, overlay data, imports, compile timestamp, packing, embedded strings |
| LNK | Command-line arguments, LinkInfo paths, icon and environment targets |
| OOXML | Macro-enabled content, external relationships, template and DDE references |
| PDF | Metadata, JavaScript, launch actions, embedded files, data after `%%EOF` |
| Images | EXIF (GPS, camera, software), dimensions, data appended after the image end marker |
| Archives | Nested archives, extension mismatches, password protection, executable members |
| Text | Flags, encoded blobs, credential and command strings |

Findings carry a severity, a category, a human-readable explanation, the raw
evidence, the location inside the message, and tags for filtering. Many also
carry a MITRE ATT&CK technique id.

Every stage is isolated: if one analyser raises, the rest still run and the
failure is reported instead of hiding the remaining evidence.

---

## Scripting

JSON is a stable superset of the terminal report:

```python
import json, subprocess, sys

out = subprocess.run(
    [sys.executable, "-m", "phishforensics", "--json", "-", "mail.eml"],
    capture_output=True, text=True, encoding="utf-8", check=False,
).stdout

data = json.loads(out)

print(data["severity_label"], data["score"])

for finding in data["findings"]:
    if finding["severity"] in ("HIGH", "CRITICAL"):
        print(f"[{finding['severity']}] {finding['title']}")
        print(f"  where: {finding['location']}")
        for technique in filter(None, [finding.get("mitre")]):
            print(f"  ATT&CK: {technique}")
```

Pass `encoding="utf-8"` explicitly. The tool always writes UTF-8, but
`text=True` alone decodes with the system locale, which raises
`UnicodeDecodeError` on Windows (`cp1252`) as soon as a finding contains a
non-ASCII character.

Top-level JSON keys: `source_path`, `source_format`, `subject`, `sender`,
`from_addresses`, `reply_to`, `return_path`, `date`, `message_id`, `severity`,
`severity_label`, `score`, `findings`, `auth`, `sections`, `attachments`,
`errors`.

Scanning a whole mailbox for anything worth reading (needs `jq`):

```bash
for f in ./inbox/*; do
  verdict=$(python -m phishforensics "$f" --json - 2>/dev/null \
            | jq -r '.severity_label')
  printf '%-12s %s\n' "$verdict" "$f"
done
```

Without `jq`, the same triage using only Python:

```bash
for f in ./inbox/*; do
  printf '%s  %s\n' \
    "$(python -m phishforensics "$f" --json - 2>/dev/null \
        | python -c 'import json,sys; print(json.load(sys.stdin)["severity_label"])')" \
    "$f"
done
```

---

## Testing

The suite builds its own binary fixtures and samples, so a fresh checkout is
runnable:

```bash
python tests/run_tests.py
```

```
PASS  test_net_util.py               14 checks
PASS  test_urls.py                   32 checks
PASS  test_attachments.py            49 checks
PASS  test_html_analysis.py          44 checks
PASS  test_end_to_end.py            110 checks

All 5 suites passed (249 checks).
```

Coverage includes the individual analysers plus a full pipeline test: exit codes,
JSON-versus-terminal truncation, pure stdout when piping JSON, stdin, mbox,
directory loading, missing files, and flag recovery.

Malformed input is tested rather than assumed away. Empty bodies, truncated
Base64, undecodable RFC 2047 words, 200 KB header values, and 500-part MIME
messages all analyse without raising.

Run one suite on its own:

```bash
python tests/test_end_to_end.py
```

---

## Troubleshooting

**`UnicodeEncodeError: 'charmap' codec`**
The console is not UTF-8. The tool enables UTF-8 on startup, which fixes output
redirected through the shell; if you pipe to a file, set the encoding explicitly:

```bash
python -m phishforensics mail.eml > report.txt   # PowerShell 5.1 may add a BOM
```

**`No messages found to analyse.`**
Nothing in the given path parsed as a message. An empty or non-mail directory
triggers this. Confirm what the file actually is:

```bash
python -c "print(open('mail.eml','rb').read(16))"
```

**A file is reported as `NOT ANALYSED`**
That is deliberate and not a clean bill of health: the message could not be read,
so nothing was analysed. The banner names the load error, the `errors` array in
JSON has the detail, and the exit code is `2`.

**`.msg` reports a load error**
`extract-msg` is not installed, or the file is not a real Outlook item:

```bash
python -m pip install extract-msg
```

**A URL is not resolved**
`--expand` is off by default. Enable it only when you accept outbound requests:

```bash
python -m phishforensics mail.eml --expand
```

**Findings look too noisy**
Raise the threshold so only serious findings set exit code `1`, and cap the
evidence blocks:

```bash
python -m phishforensics mail.eml --fail-on critical --max-evidence 150
```

**An analysis stage failed**
The message is reported with the stage error listed at the end. Other stages
still ran, so partial evidence is still available. Re-run with `--json` to see
the `errors` array.

---

## Project layout

```
phishforensics/
├── phishforensics/
│   ├── cli.py               argument parsing, exit codes, flag extraction
│   ├── analyzer.py          stage orchestration and error isolation
│   ├── loader.py            .eml, .msg, mbox, directory and stdin input
│   ├── model.py             Message, Attachment, Finding, Severity, scoring
│   ├── report.py            terminal and JSON rendering
│   ├── util.py              decoding, entropy, UTF-8 console helpers
│   └── modules/
│       ├── headers.py       Received, SPF, DKIM, DMARC, header checks
│       ├── addresses.py     From/Sender/Reply-To/Return-Path analysis
│       ├── urls.py          URL extraction, normalisation, expansion
│       ├── html_analysis.py hidden content, forms, obfuscation
│       ├── attachments.py   format-specific attachment forensics
│       └── net_util.py      IDN, homograph, typosquat helpers
├── tests/
│   ├── run_tests.py         runs every suite and prints one summary
│   ├── make_fixtures.py     generates binary attachment fixtures
│   ├── make_samples.py      generates the malicious and benign samples
│   └── samples/             generated .eml files
├── requirements.txt
└── README.md
```

---

"Optimised for CTF forensics, built to be smart and make no mistakes."