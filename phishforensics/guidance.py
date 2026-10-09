"""Plain-language guidance for findings, and the executive narrative.

The analysis modules describe *what* they saw in language written for an
analyst. This module adds the missing half: *why it matters* to the business and
*what to do next*, in wording a non-technical executive can act on.

Two consumers:

* :func:`enrich` walks every finding on a message and fills ``why``/``action``;
* :func:`build_executive` turns the whole message into a short narrative that a
  report can put on page one.

Nothing here decides whether something is suspicious -- that is the analysing
modules' job. This layer only explains findings that already exist, so disabling
it can never change a verdict, only the prose around it.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from .model import Category, Finding, Message, Severity


@dataclass(frozen=True)
class Guidance:
    """The three sentences an executive needs about one finding."""

    what: str  # plain-English restatement of the technical observation
    why: str   # why it matters, in terms of business risk
    action: str  # the single most useful next step


# ---------------------------------------------------------------------------
# tag -> guidance
#
# Keyed by the ``tags`` attached to findings. A tag is a stable contract: it is
# what a finding *is*, independent of the exact sentence the module chose for
# the title. That means new phrasing in a module never silently loses its
# explanation.
# ---------------------------------------------------------------------------

_TAGS: dict[str, Guidance] = {
    # -- credential theft --------------------------------------------------
    "credential-harvest": Guidance(
        "The message is built to collect usernames and passwords.",
        "Credential theft is the most common way an attacker gets a foothold. "
        "A stolen mailbox can read past email, reset passwords on other "
        "services, and send convincing follow-up attacks to colleagues, "
        "customers and suppliers.",
        "Quarantine the message, block the domains involved, and if anyone "
        "entered details, force a password reset and review their sign-in "
        "activity.",
    ),
    "form": Guidance(
        "There is a data-entry form in the message body, not on a website.",
        "Forms legitimised inside an email bypass the address bar entirely: a "
        "user cannot tell which server receives what they type. Forms that ask "
        "for a password are almost always credential harvesting.",
        "Never submit the form. Block the destination and warn recipients.",
    ),
    "javascript-url": Guidance(
        "A link runs embedded JavaScript instead of opening a web page.",
        "Script links can rewrite the page, steal what is typed, or run code in "
        "the context of the mail client. Legitimate senders have no reason to "
        "use them.",
        "Treat the message as hostile and remove it from mailboxes.",
    ),
    # -- disguised executables --------------------------------------------
    "double-extension": Guidance(
        "The attachment name ends in two extensions, for example Invoice.docx.exe.",
        "Windows hides everything except the last extension, so staff see "
        "\u201cInvoice.docx\u201d while the file actually runs as a program. It is "
        "one of the oldest and most effective tricks for delivering malware.",
        "Block the file at the mail gateway, quarantine the message, and search "
        "for other mail from this sender.",
    ),
    "dangerous-extension": Guidance(
        "The attachment is an executable or script file type.",
        "Executable attachments run code when opened. Even when the message "
        "looks routine, an unexpected program attached to an email is the "
        "classic malware delivery path.",
        "Quarantine the attachment and submit its hash to your endpoint or "
        "malware-analysis team.",
    ),
    "executable-link": Guidance(
        "A link points straight at a downloadable program or script.",
        "Downloading and running a file from an emailed link is the same as "
        "opening a malicious attachment, but with no mail-filter inspection of "
        "the payload.",
        "Block the URL and check whether anyone on the recipient list clicked it.",
    ),
    "remote-payload": Guidance(
        "The document reaches out to the internet to fetch more code.",
        "The visible file is only a loader. The real payload is hosted "
        "elsewhere, which lets the attacker swap it after delivery and evade "
        "static scanning.",
        "Block the remote host at the network edge and treat the file as malware.",
    ),
    # -- documents with active content ------------------------------------
    "pdf-active-content": Guidance(
        "The PDF contains JavaScript or an action that runs when it is opened.",
        "PDFs are trusted and opened without a second thought. Active content "
        "turns a document into a program, so a \u201cstatement\u201d can execute code "
        "or start another application.",
        "Do not open it. Quarantine the attachment and run it in a sandbox.",
    ),
    "macro": Guidance(
        "The Office document contains a macro, code that runs when enabled.",
        "Macros are a well-known malware channel. Attackers rely on the user "
        "clicking \u201cEnable Content\u201d, which is why the document usually carries "
        "pressure or a fake protection warning.",
        "Block macros by policy, quarantine the document, and warn recipients "
        "not to enable content.",
    ),
    "remote-template": Guidance(
        "The document loads a template from an external server.",
        "The file looks harmless on disk but pulls its weaponised content from "
        "the attacker at open time. This defeats file-based scanning.",
        "Block the template host and treat the document as malicious.",
    ),
    "dde": Guidance(
        "The document uses Dynamic Data Exchange to run a command.",
        "DDE executes programs through document fields without macros, so it "
        "bypasses macro-blocking controls. It is a deliberate defence-evasion "
        "technique.",
        "Quarantine the document and block DDE by policy.",
    ),
    "code-execution": Guidance(
        "The file is capable of running code on the recipient's machine.",
        "Any artefact that executes rather than displays can install malware, "
        "steal data or move laterally. This is the point at which an email "
        "stops being a message and becomes an intrusion attempt.",
        "Escalate to incident response and isolate any machine that opened it.",
    ),
    "ole-object": Guidance(
        "A legacy embedded object is hidden inside the document.",
        "Embedded OLE objects can carry executables or scripts and often bypass "
        "filters that only inspect the outer file type.",
        "Quarantine the document; inspect the embedded object in a sandbox.",
    ),
    "remote-content": Guidance(
        "The message or document loads content from an external server.",
        "Remote content is used to track who opened the message and can deliver "
        "malicious images, scripts or styles. It also tells the attacker that "
        "the address is live.",
        "Block automatic remote content and block the external host.",
    ),
    "iframe": Guidance(
        "An invisible frame loads a page from another site.",
        "The recipient sees the email body while a different site loads behind "
        "it, which can present a fake login page or drop a tracking beacon.",
        "Block the framed domain and treat the message as hostile.",
    ),
    # -- archive tricks ----------------------------------------------------
    "encrypted": Guidance(
        "The archive is password protected.",
        "Encryption stops mail filters from seeing the contents. Attackers "
        "often send the password in the same thread, so the file arrives "
        "\u201cencrypted\u201d but is still opened by the target.",
        "Do not open it outside a sandbox; inspect the contents there.",
    ),
    "weak-encryption": Guidance(
        "The file uses weak or legacy encryption.",
        "Weak crypto is often a sign of tooling built to hide content from "
        "scanners rather than to protect it, and it can be broken deliberately.",
        "Quarantine the file and analyse it in an isolated environment.",
    ),
    "zip-bomb": Guidance(
        "The archive decompresses to a huge size.",
        "A decompression bomb is used to exhaust memory or disk when a scanner "
        "or the user opens it, taking systems down or hiding other activity.",
        "Do not extract it outside a sandbox with resource limits.",
    ),
    "packed": Guidance(
        "The executable is compressed or packed to hide its real contents.",
        "Packed binaries defeat signature scanning and are almost never used by "
        "legitimate business software distributed by email.",
        "Submit the hash to malware analysis and block it by policy.",
    ),
    "packer-indicator": Guidance(
        "The file shows signs of a known packer or protector.",
        "Packers are used to evade antivirus and hide the payload's true "
        "purpose. Their presence is a strong indicator of malicious intent.",
        "Quarantine the file and treat the sender as hostile.",
    ),
    "suspicious-import": Guidance(
        "The program imports functions associated with credential theft, "
        "injection or keylogging.",
        "These capabilities let malware steal passwords and inject into other "
        "processes -- the technical fingerprint of an information stealer.",
        "Escalate to incident response and hunt for the file across endpoints.",
    ),
    "privilege-escalation": Guidance(
        "The file can raise its own privileges on the host.",
        "Gaining administrator rights lets malware disable defences and persist "
        "across reboots. It turns a single click into a full system compromise.",
        "Isolate affected endpoints and escalate to incident response.",
    ),
    "polyglot": Guidance(
        "The file is valid as two different formats at once, for example an "
        "image that is also an executable.",
        "Polyglots slip past filters that trust the visible extension while the "
        "malicious format executes in another context.",
        "Quarantine the file and analyse both of its formats in a sandbox.",
    ),
    "type-confusion": Guidance(
        "The file's real type does not match the name or type it claims.",
        "A mismatch is deliberate when the goal is to make a dangerous file "
        "pass a check that only looks at the label.",
        "Trust the real type, not the label; quarantine and analyse the file.",
    ),
    "appended-data": Guidance(
        "Data is hidden outside the file's normal structure, where it is ignored "
        "when the file is opened.",
        "Hidden data can smuggle a second payload past scanners or exfiltrate "
        "stolen information. The file 'works' normally, so nothing looks wrong.",
        "Treat the attachment as suspicious and extract the hidden data in a "
        "sandbox.",
    ),
    "steganography": Guidance(
        "Content is concealed inside a file that appears ordinary.",
        "Steganography hides both the payload and the fact that anything was "
        "hidden, making it useful for smuggling data or malware past controls.",
        "Analyse the file with dedicated steganography tooling.",
    ),
    "compressed": Guidance(
        "A compressed blob is embedded in the file.",
        "Compression is used to conceal content from scanners and reviewers, "
        "and often wraps the actual payload.",
        "Extract and inspect the blob in an isolated environment.",
    ),
    # -- impersonation -----------------------------------------------------
    "typosquat": Guidance(
        "The sender or link domain imitates a well-known brand with small "
        "spelling changes.",
        "Lookalike domains fool both users and hurried IT staff. The whole point "
        "is to make a hostile site or sender appear to be a trusted one.",
        "Block the lookalike domain and warn users; never trust the message "
        "because the name looks familiar.",
    ),
    "homoglyph": Guidance(
        "The domain uses characters that look like ordinary letters.",
        "A Cyrillic 'a' or a Greek 'o' looks identical on screen but points to a "
        "different domain, so a link can appear to be a brand while going "
        "somewhere else entirely.",
        "Block the domain and rely on the real, punycode hostname -- not what is "
        "displayed.",
    ),
    "idn": Guidance(
        "The link uses a non-Latin or punycode domain.",
        "Internationalised domains are legitimate in general, but attackers use "
        "them to forge a trusted name with characters the eye cannot tell apart.",
        "Verify the real domain before any interaction; block it if unconfirmed.",
    ),
    "display-name-spoof": Guidance(
        "The display name claims a brand or person, but the address is different.",
        "Most mail clients show only the display name, so a message can appear "
        "to come from the CEO or a bank while the real address is unrelated.",
        "Trust the actual email address, not the display name; confirm "
        "out-of-band if money or access is involved.",
    ),
    "icon-spoof": Guidance(
        "The file uses an icon that belongs to a different program.",
        "A PDF icon on an executable is a deliberate trick to make malware look "
        "like a harmless document at a glance.",
        "Treat the file as an executable and quarantine it.",
    ),
    "reply-to-redirect": Guidance(
        "Replies are sent to a different address than the visible sender.",
        "This is a hallmark of business email compromise: the victim believes "
        "they are replying to a colleague, but the reply -- and any payment or "
        "data -- goes to the attacker.",
        "Verify any request by phone using a known number before acting on it.",
    ),
    # -- links -------------------------------------------------------------
    "anchor-mismatch": Guidance(
        "The text of a link shows one destination while the link actually goes "
        "somewhere else.",
        "Users read the visible text before clicking. Hiding a different "
        "destination behind familiar words is one of the most reliable phishing "
        "tricks.",
        "Never click the link; block the real destination.",
    ),
    "cross-domain": Guidance(
        "The message displays one domain but links to another.",
        "Brand impersonation depends on the mismatch between what is shown and "
        "where the click leads. The real destination is the one that matters.",
        "Block the linked domain and warn recipients.",
    ),
    "userinfo-trick": Guidance(
        "The link puts a trusted-looking name before an '@' to disguise the real "
        "host.",
        "Everything before the '@' is ignored when the browser connects, so "
        "\u201chttps://yourbank.com@evil.test\u201d actually goes to evil.test. The "
        "trick is designed to fool a quick glance.",
        "Block the real host and treat the message as hostile.",
    ),
    "ip-literal": Guidance(
        "A link points at a raw IP address instead of a domain name.",
        "Legitimate services use named domains. An IP address hides who owns the "
        "site and is typical of throwaway attack infrastructure.",
        "Block outbound access to the address and investigate its host.",
    ),
    "open-redirect": Guidance(
        "A link abuses a legitimate site to redirect to an attacker's page.",
        "The first domain is genuinely trusted, which defeats reputation checks; "
        "the user is bounced to the hostile site only after the click.",
        "Block the final destination and report the abused domain to its owner.",
    ),
    "redirect": Guidance(
        "The link redirects through another address before reaching its real "
        "destination.",
        "Redirects hide the true target from the recipient and from simple "
        "filters, and are common in tracking and phishing chains.",
        "Follow the chain only in a sandbox, then block the final host.",
    ),
    "url-shortcut": Guidance(
        "The link uses a URL shortener that conceals the destination.",
        "Shorteners are used to hide hostile destinations behind a short, "
        "familiar-looking link. The user cannot see where they are going.",
        "Expand the link in a sandbox and block the real destination.",
    ),
    "wrapper": Guidance(
        "The link is wrapped in a redirect or tracking service.",
        "Wrappers obscure the true destination and are frequently used to defeat "
        "link scanners and analyst review.",
        "Unwrap the link in a sandbox before making any decision about it.",
    ),
    "dangerous-scheme": Guidance(
        "The message uses an unusual URI scheme that can run code or read local "
        "files.",
        "Schemes such as javascript:, file: or vbscript: escape the normal "
        "sandbox of a web link and should never appear in legitimate mail.",
        "Treat the message as hostile and remove it from mailboxes.",
    ),
    "scheme": Guidance(
        "The message uses a non-standard or unexpected URI scheme.",
        "Unusual schemes may indicate an attempt to launch a local application "
        "or bypass normal link handling.",
        "Confirm the intent before allowing the link; block it if unconfirmed.",
    ),
    # -- concealment in HTML ----------------------------------------------
    "hidden-content": Guidance(
        "Content is hidden from the reader using styling, comments or markup.",
        "What a user sees is not what the message actually contains. Hidden "
        "text can mislead the reader, carry tracking, or smuggle instructions "
        "and payloads past a quick look.",
        "Open the message only in a safe viewer and review the raw HTML.",
    ),
    "hidden-text": Guidance(
        "Text is present but made invisible to the reader.",
        "Invisible text lets a message say two different things at once: one "
        "story for the human, another for filters or automation.",
        "Treat the visible content as unreliable and review the raw source.",
    ),
    "invisible": Guidance(
        "The message contains invisible characters that change how text is "
        "read.",
        "Invisible formatting can hide words, split keywords to defeat filters, "
        "or forge a sender name that looks identical to a trusted one.",
        "Strip and review the raw content before trusting anything it displays.",
    ),
    "data-uri": Guidance(
        "Content is embedded directly in the message as a data: URI.",
        "Embedded content is invisible to link scanners because there is no "
        "external address to check, yet it still renders a page or image.",
        "Treat the embedded content as untrusted and inspect it offline.",
    ),
    "obfuscation": Guidance(
        "Part of the message is deliberately obscured to hide its meaning.",
        "Obfuscation exists to defeat filters and human review. Its presence "
        "means the sender expected the content to be inspected.",
        "Decode the content in a sandbox and treat the message as suspicious.",
    ),
    "deobfuscation": Guidance(
        "The message contains content that was hidden by encoding or "
        "transformation.",
        "Attackers encode payloads so that scanners and tired reviewers miss "
        "them. The fact that content had to be concealed is itself the signal.",
        "Review the decoded content and treat the message as suspicious.",
    ),
    "encoded": Guidance(
        "A block of encoded or encrypted-looking data is embedded in the "
        "message.",
        "Encoded blobs are used to smuggle payloads, credentials or instructions "
        "past content filters.",
        "Decode the block offline and assess what it contains.",
    ),
    "script": Guidance(
        "The message contains a script that runs in the mail client.",
        "Scripts in email can rewrite the page, capture input or redirect the "
        "user. Legitimate marketing mail does not need them.",
        "Read the message in plain text and treat it as hostile.",
    ),
    "tracking": Guidance(
        "The message contains a tracking pixel or fingerprinting element.",
        "Tracking confirms your address is live and records when and how the "
        "message is opened. In a targeted attack it signals the victim took the "
        "bait.",
        "Block remote content by default and treat the sender as untrusted.",
    ),
    "exif": Guidance(
        "Image metadata reveals details about the device or location.",
        "Metadata can leak internal information, confirm a device, or place the "
        "sender at a location -- useful to an attacker profiling the target.",
        "Strip metadata from outgoing images and review the attachment offline.",
    ),
    "geo": Guidance(
        "The file embeds GPS coordinates.",
        "Location data can expose where a device was and help an attacker build "
        "a picture of the target or confirm physical access.",
        "Strip location data and review the file offline.",
    ),
    "metadata": Guidance(
        "Document properties expose internal information such as author, "
        "software or paths.",
        "Metadata routinely leaks usernames, internal system names and software "
        "versions that help an attacker plan further steps.",
        "Sanitise document metadata before sharing files externally.",
    ),
    "mismatch": Guidance(
        "What the message declares does not match what it actually contains.",
        "A mismatch between the label and the content is a deliberate technique "
        "to make a dangerous object pass a check that trusts the label.",
        "Trust the real content, not the declaration, and inspect it offline.",
    ),
    "empty": Guidance(
        "A part of the message is empty.",
        "Empty or hollow parts are often used to carry hidden data or to slip "
        "past parsers that expect content in one location.",
        "Review the raw message rather than the rendered view.",
    ),
    # -- headers / authentication -----------------------------------------
    "forged-header": Guidance(
        "The message contains a header that only the sender can control but that "
        "claims a security check passed.",
        "An attacker can type any result they like into a header they control. "
        "Trusting it means trusting the attacker's own claim that they are "
        "legitimate.",
        "Disregard the claim and verify against your own receiving-mail logs.",
    ),
    "flag": Guidance(
        "A challenge flag was recovered from the message.",
        "This tool is also used for capture-the-flag exercises, where a hidden "
        "flag proves the planted artefact was found.",
        "Record the flag and continue reviewing the remaining evidence.",
    ),
}


# ---------------------------------------------------------------------------
# title -> guidance (for findings that predate a tag, or carry a generic one)
# ---------------------------------------------------------------------------

_TITLE: list[tuple[re.Pattern[str], Guidance]] = [
    (
        re.compile(r"^(SPF|DKIM|DMARC)\s+(fail|softfail|permerror|temperror|none)\b",
                   re.I),
        Guidance(
            "An email authenticity check failed for this message.",
            "SPF/DKIM/DMARC are the mechanisms that prove a sender is allowed to "
            "use a domain. A failure means the message could not be verified, "
            "which is exactly what an impersonation attempt looks like.",
            "Treat the sender as unverified and inspect the message before "
            "delivering it.",
        ),
    ),
    (
        re.compile(r"no (SPF|DKIM|DMARC) verdict present", re.I),
        Guidance(
            "Nothing in the message records this authenticity check.",
            "With no verdict there is no proof the sender was allowed to use the "
            "domain. Combined with a lookalike sender, nothing vouched for this "
            "message at all.",
            "Verify the sender through a known channel before acting on the "
            "message.",
        ),
    ),
    (
        re.compile(r"'pass' asserted only by an untrusted header", re.I),
        Guidance(
            "A message claims an authenticity check passed, but the claim comes "
            "from a header the sender controls.",
            "A self-issued 'pass' is worthless: anyone can write it. It is a "
            "deliberate attempt to make an unfiltered message look verified.",
            "Ignore the claim and verify against your own mail-gateway logs.",
        ),
    ),
    (
        re.compile(r"conflicting (SPF|DKIM|DMARC) verdicts", re.I),
        Guidance(
            "Different servers disagree about whether this message passed its "
            "authenticity check.",
            "Disagreement can happen legitimately after forwarding, but it also "
            "happens when a message is manipulated in transit. It means the "
            "message cannot be taken at face value.",
            "Review the full header chain and confirm the sender another way.",
        ),
    ),
    (
        re.compile(r"display name claims .* but the domain", re.I),
        Guidance(
            "The name shown to the reader belongs to a brand, but the address "
            "behind it does not.",
            "Mail clients often show only the display name, so the message "
            "appears to come from a trusted brand while the real address is "
            "unrelated.",
            "Trust the real address, not the display name.",
        ),
    ),
    (
        re.compile(r"domain is a bare IP address", re.I),
        Guidance(
            "The sender's address is a raw IP address rather than a domain.",
            "Legitimate organisations send from named domains. A raw IP is a way "
            "to avoid owning or exposing a domain name.",
            "Treat the sender as unverified and block the address if it recurs.",
        ),
    ),
    (
        re.compile(r"url embedded in the .* address|url in the subject", re.I),
        Guidance(
            "A web link is hidden inside an address field or the subject line.",
            "These fields cannot be checked by normal link scanners, so the link "
            "reaches the user unfiltered.",
            "Block the URL and treat the message as suspicious.",
        ),
    ),
    (
        re.compile(r"credential-themed link path", re.I),
        Guidance(
            "The link address contains words like login, verify or account.",
            "Attackers name their pages to match the brand they are imitating, "
            "so the URL looks plausible to anyone who glances at it.",
            "Verify the real host before any interaction; block it if "
            "unconfirmed.",
        ),
    ),
    (
        re.compile(r"link points at an executable|points at an executable", re.I),
        Guidance(
            "The link downloads a program or script.",
            "A link to an executable is a delivery mechanism for malware, not a "
            "reference to a document.",
            "Block the URL and check whether anyone clicked it.",
        ),
    ),
    (
        re.compile(r"link text shows one url|link text does not mention", re.I),
        Guidance(
            "The visible link text and the real destination do not agree.",
            "Users judge a link by its text. A mismatch is used to hide a "
            "hostile destination behind familiar words.",
            "Never click the link; block the real destination.",
        ),
    ),
    (
        re.compile(r"non-standard port", re.I),
        Guidance(
            "The link uses a network port that web traffic does not normally use.",
            "Non-standard ports are often used to reach command-and-control or "
            "web services that are trying to avoid standard filtering.",
            "Block the host and investigate the destination.",
        ),
    ),
    (
        re.compile(r"unusually deep subdomain|disproportionately long hostname", re.I),
        Guidance(
            "The link's hostname is unusually long or deeply nested.",
            "Attackers pad the start of a hostname with a trusted brand so the "
            "real, hostile domain is cut off in a narrow address bar.",
            "Read the hostname from the right, not the left.",
        ),
    ),
]


# ---------------------------------------------------------------------------
# category -> guidance, the fallback when no tag or title matches
# ---------------------------------------------------------------------------

_CATEGORY: dict[str, Guidance] = {
    Category.AUTH: Guidance(
        "An email authenticity check or signature needs attention.",
        "Authentication is how the receiving system proves a sender is allowed "
        "to use a domain. A problem here means the sender may be impersonating a "
        "trusted party.",
        "Verify the sender through a known-good channel before acting.",
    ),
    Category.HEADERS: Guidance(
        "Something about the message's routing or headers is unusual.",
        "Headers record where a message travelled and who handled it. Anomalies "
        "can indicate forgery, a stripped chain, or a message that was not sent "
        "through normal mail infrastructure.",
        "Treat the sender as unverified and review the raw headers.",
    ),
    Category.ADDRESSES: Guidance(
        "The sender, reply-to or return address does not look right.",
        "Address mismatches are a core technique in impersonation and invoice "
        "fraud: the message appears to come from a trusted party while replies "
        "or bounces go elsewhere.",
        "Confirm the request by phone using a known number before acting.",
    ),
    Category.URLS: Guidance(
        "A link in the message needs attention.",
        "Links are where phishing lands: a credential page, a malware download "
        "or a tracking beacon. The real destination matters more than the link "
        "text or the display name.",
        "Do not click; verify the host and block it if unconfirmed.",
    ),
    Category.HTML: Guidance(
        "The message's HTML body contains something hidden or misleading.",
        "The rendered view is not the whole message. Hidden markup can turn the "
        "body into a fake login page, load remote content, or conceal payloads.",
        "Read the message in plain text and inspect the raw HTML offline.",
    ),
    Category.ATTACHMENTS: Guidance(
        "An attachment has a property associated with malware delivery.",
        "Attachments are the most direct way to deliver a payload. Unexpected "
        "files, especially documents that run code, should be treated as "
        "hostile until proven otherwise.",
        "Quarantine the attachment and analyse it in a sandbox.",
    ),
    Category.BODY: Guidance(
        "The plain-text body contains something notable.",
        "Hidden or encoded content in the body can carry payloads or "
        "instructions that survive a quick visual review.",
        "Inspect the raw body before trusting what it displays.",
    ),
    Category.IOC: Guidance(
        "An indicator of compromise was identified.",
        "Indicators are the concrete artefacts an attacker used -- addresses, "
        "domains, files. They can be used to hunt for other messages and for "
        "activity on the network.",
        "Add the indicator to blocking controls and search for related activity.",
    ),
}


_SEVERITY_FALLBACK: dict[Severity, Guidance] = {
    Severity.CRITICAL: Guidance(
        "A serious, active threat was identified.",
        "A finding at this level typically means code that runs, credentials "
        "that are stolen, or a payload that is waiting to execute. It should be "
        "treated as an active attack, not a nuisance message.",
        "Escalate to incident response and remove the message from mailboxes.",
    ),
    Severity.HIGH: Guidance(
        "A strong indicator of a phishing or malware attempt was identified.",
        "Findings at this level are the techniques attackers rely on. On their "
        "own each is worrying; together they describe an attack in progress.",
        "Quarantine the message, block the sender, and warn recipients.",
    ),
    Severity.MEDIUM: Guidance(
        "A weakness or suspicious pattern was identified.",
        "This is not proof of an attack, but it is the kind of detail that "
        "becomes meaningful when combined with others.",
        "Review the finding in context before delivering the message.",
    ),
    Severity.LOW: Guidance(
        "A minor anomaly was identified.",
        "On its own this is harmless, but it can support a larger pattern.",
        "Note it, and review the message as a whole.",
    ),
    Severity.INFO: Guidance(
        "An observation with no immediate risk was recorded.",
        "This is context rather than a warning.",
        "No action needed; use it as background.",
    ),
}


def lookup(finding: Finding) -> Guidance:
    """Resolve the best plain-language guidance for a finding."""
    for tag in finding.tags:
        entry = _TAGS.get(tag)
        if entry is not None:
            return entry
    for pattern, entry in _TITLE:
        if pattern.search(finding.title):
            return entry
    category = _CATEGORY.get(finding.category)
    if category is not None:
        return category
    return _SEVERITY_FALLBACK[finding.severity]


def enrich(message: Message) -> None:
    """Fill ``why``/``action`` on every finding. Never adds or removes findings."""
    for finding in message.findings:
        guidance = lookup(finding)
        if not finding.why:
            finding.why = guidance.why
        if not finding.action:
            finding.action = guidance.action
    for attachment in message.attachments:
        for finding in attachment.findings:
            guidance = lookup(finding)
            if not finding.why:
                finding.why = guidance.why
            if not finding.action:
                finding.action = guidance.action
    if message.raw_bytes and "source_sha256" not in message.extra:
        message.extra["source_sha256"] = hashlib.sha256(message.raw_bytes).hexdigest()


# ---------------------------------------------------------------------------
# verdict and executive narrative
# ---------------------------------------------------------------------------

def verdict(message: Message, errors: list[str] | None = None) -> tuple[str, str]:
    """A one-line judgement plus its reason. Shared by every report format."""
    errors = errors or []
    if any(error.startswith("load ") for error in errors):
        first = next(e for e in errors if e.startswith("load "))
        detail = first.split("LoadError:", 1)[-1].strip() or first
        return ("NOT ANALYSED", f"the message could not be read: {detail}")

    severity = message.severity
    critical = sum(1 for f in message.findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in message.findings if f.severity == Severity.HIGH)
    if severity == Severity.CRITICAL:
        return ("MALICIOUS", "active payload or credential theft; treat as hostile")
    if severity == Severity.HIGH:
        return ("SUSPICIOUS", f"{high} high and {critical} critical indicator(s) present")
    if severity == Severity.MEDIUM:
        return ("SUSPICIOUS", "several weak signals that combine into a phishing pattern")
    if severity == Severity.LOW:
        return ("LOW RISK", "minor anomalies only")
    if message.findings:
        return ("INCONCLUSIVE", "only informational observations")
    return ("NO INDICATORS", "nothing in this message stood out")


_RISK_BLURB: dict[Severity, str] = {
    Severity.CRITICAL: (
        "Critical risk. This message is assessed as an active attack. It should "
        "not be delivered, opened or acted upon under any circumstances."
    ),
    Severity.HIGH: (
        "High risk. The message carries strong hallmarks of phishing or malware "
        "and should be treated as hostile until proven otherwise."
    ),
    Severity.MEDIUM: (
        "Medium risk. The message shows several suspicious traits that combine "
        "into a phishing pattern. Review it before delivery."
    ),
    Severity.LOW: (
        "Low risk. Only minor anomalies were found. No urgent action is needed, "
        "but the message is worth a second look."
    ),
    Severity.INFO: (
        "Informational. Nothing in this message stood out as malicious. This is "
        "not a guarantee of safety -- it means no known indicators were present."
    ),
}


def risk_statement(severity: Severity) -> str:
    """The plain-language risk paragraph for a severity level."""
    return _RISK_BLURB[severity]


def _top_titles(message: Message, limit: int = 4) -> list[str]:
    seen: list[str] = []
    for finding in sorted(message.findings,
                          key=lambda f: (-int(f.severity), f.title)):
        if finding.severity < Severity.MEDIUM:
            break
        if finding.title not in seen:
            seen.append(finding.title)
        if len(seen) >= limit:
            break
    return seen


def _impact(message: Message) -> str:
    """Describe the business consequence of the findings, in one paragraph."""
    severity = message.severity
    tags = {tag for finding in message.findings for tag in finding.tags}
    domains = set(message.from_addresses) | set(message.reply_to)
    who = next(iter(domains), "the claimed sender")
    consequences: list[str] = []
    if {"credential-harvest", "form", "javascript-url"} & tags:
        consequences.append(
            "user credentials could be captured and accounts taken over")
    if {"double-extension", "dangerous-extension", "macro", "pdf-active-content",
        "remote-payload", "lnk-execution", "code-execution"} & tags:
        consequences.append(
            "opening an attachment could install malware on the recipient's "
            "device")
    if {"remote-content", "tracking", "iframe", "data-uri"} & tags:
        consequences.append(
            "opening the message could confirm the address is live and load "
            "attacker-controlled content")
    if {"typosquat", "homoglyph", "display-name-spoof", "reply-to-redirect"} & tags:
        consequences.append(
            "staff could be tricked into trusting a message that impersonates "
            f"{who}")
    if not consequences:
        if severity >= Severity.HIGH:
            consequences.append(
                "this message should be treated as part of an attack attempt")
        else:
            consequences.append(
                "this message warrants a closer look but shows no confirmed "
                "compromise")

    if len(consequences) == 1:
        body = consequences[0]
    elif len(consequences) == 2:
        body = f"{consequences[0]}, and {consequences[1]}"
    else:
        body = ", ".join(consequences[:-1]) + f", and {consequences[-1]}"
    return f"If a recipient acted on this message, {body}."


def _recommended_actions(message: Message) -> list[str]:
    actions: list[str] = []
    severity = message.severity
    tags = {tag for finding in message.findings for tag in finding.tags}
    if not message.findings:
        return ["No action required. Retain the analysis record for audit."]
    if severity >= Severity.HIGH:
        actions.append("Quarantine the message and remove it from all recipient "
                       "mailboxes.")
    if "double-extension" in tags or "dangerous-extension" in tags \
            or "code-execution" in tags or "macro" in tags:
        actions.append("Block the attachment by hash and file type at the "
                       "gateway, and hunt for it across endpoints.")
    if "credential-harvest" in tags or "form" in tags:
        actions.append("If anyone entered credentials, force a password reset and "
                       "review their sign-in history for unusual activity.")
    hostile = _hostile_domains(message)
    if hostile:
        preview = ", ".join(sorted(hostile)[:4])
        actions.append(f"Block the associated domain(s): {preview}.")
    if severity >= Severity.HIGH:
        actions.append("Search the estate for other messages and connections "
                       "from the same sender and infrastructure.")
        actions.append("Brief the affected users on the specific lure used, so "
                       "they can recognise repeats.")
    if not actions:
        actions.append("Monitor for repeats and retain this analysis record.")
    return actions


def _hostile_domains(message: Message) -> set[str]:
    domains: set[str] = set()
    for record in message.extra.get("urls", []):
        host = (record or {}).get("registrable") or (record or {}).get("host")
        if host and "." in host:
            domains.add(host)
    for finding in message.findings:
        for tag in finding.tags:
            if tag in ("typosquat", "homoglyph", "idn", "display-name-spoof"):
                if "@" in finding.evidence:
                    domains.add(finding.evidence.rsplit("@", 1)[-1].strip("> "))
    return {d for d in domains if d}


def build_executive(message: Message,
                    errors: list[str] | None = None) -> dict[str, Any]:
    """A short, plain-language brief for the top of a report."""
    label, reason = verdict(message, errors)
    severity = message.severity
    top = _top_titles(message)
    if message.findings and top:
        found = "The most significant observations were: " + "; ".join(top) + "."
    elif message.findings:
        found = "Only informational observations were recorded."
    else:
        found = "No suspicious indicators were present."

    if any((errors or [])):
        found = "The message could not be fully analysed; see the errors section."

    summary = f"{_RISK_BLURB[severity]} {found}"
    return {
        "verdict": label,
        "reason": reason,
        "risk_label": severity.label,
        "risk_score": message.score(),
        "risk_statement": _RISK_BLURB[severity],
        "summary": summary,
        "what_we_found": found,
        "impact": _impact(message) if message.findings else
                  "No business impact is expected from this message.",
        "actions": _recommended_actions(message),
    }
