# Email Risk Analyzer

A command-line program that reads an email message and tells you how dangerous it
is. It looks for the things that give phishing, business-email-compromise and
malware mail away: urgency and threats, requests for passwords / OTPs / card data,
links that lie about where they go, forged senders, failed SPF/DKIM/DMARC,
dangerous attachments, and hidden HTML tricks.

Pure Python 3.9+ standard library. No installs, no network calls, nothing leaves
your machine.

```
$ python -m email_risk_analyzer samples/01_phishing_bank_otp.eml
==============================================================================
 EMAIL RISK ANALYZER 1.0.0   |   score 100/100   |   CRITICAL
==============================================================================
 Subject     : URGENT: Your account will be suspended within 24 hours
 From        : "HDFC Bank Alerts" <alerts@hdfcbank-verify.xyz>
 Links       : 1 (1 suspicious)
 RISK  [############################] 100/100  CRITICAL
 ...
 [CRITICAL] R003  Credential harvesting (password / OTP / PIN)  (credential theft)
     evidence : "To restore access, confirm your account number and share the OTP sent to"
     why      : The email asks you to send or type a secret: OTP / verification code...
     do this  : Never reply with a password or OTP. Change the password if you already did.
```

## Running it

From this folder:

```bash
python -m email_risk_analyzer samples/                     # scan a folder
python -m email_risk_analyzer mail.eml                     # scan one file
python -m email_risk_analyzer mail.eml --json              # JSON to stdout
python -m email_risk_analyzer samples/ --html report.html  # HTML report
python -m email_risk_analyzer samples/ --summary-only      # one line per message
cat mail.eml | python -m email_risk_analyzer -             # from stdin
python -m email_risk_analyzer --list-rules                 # what it detects
```

Options:

| Flag | Meaning |
| --- | --- |
| `--json` | machine-readable output (`results[]` + `summary`) |
| `--html FILE` | write a standalone HTML report (no external assets) |
| `--out FILE` | write the text report to a file |
| `--min-severity LEVEL` | hide findings below `info/low/medium/high/critical` |
| `--fail-on LEVEL` | exit 1 if any message reaches that level (default `high`) |
| `--summary-only` | only the one-line-per-message table |
| `--list-rules` | print the rule catalogue |

Exit codes: `0` nothing at or above `--fail-on`, `1` something was, `2` could not
run (bad path, unreadable input). That makes it usable in a mail gateway or a
cron job.

Accepted inputs: `.eml`, `.txt`, `.mbox`-style files, a folder of them, or stdin.
A plain text file with no mail headers is scanned as a message body.

## The samples

| File | What it is | Verdict |
| --- | --- | --- |
| `01_phishing_bank_otp.eml` | HDFC impersonation: urgency, OTP request, lookalike link, fake login form, SPF/DKIM/DMARC fail | Critical 100 |
| `02_bec_gift_card.eml` | CEO fraud: gift cards, secrecy, reply-to switched to a Gmail address | Critical 100 |
| `03_malware_invoice.eml` | `invoice_2026.pdf.exe` plus a zip containing a `.js` | Critical 80 |
| `04_legit_bank_notice.eml` | genuine HDFC statement notice, signed and passing auth | Clean 0 |
| `05_legit_meeting.eml` | ordinary internal email | Clean 0 |
| `06_text_scam.txt` | pasted lottery scam with no headers at all | Critical 100 |

The two clean samples are there on purpose: a scanner that flags everything is
useless.

## How the score works

Each finding carries a severity, and each severity is worth points:

| Severity | Points |
| --- | --- |
| critical | 40 |
| high | 25 |
| medium | 12 |
| low | 5 |
| info | 0 |

The points are added and capped at 100. One critical finding alone pushes the
message into the top band, so a single decisive signal is never diluted by a
dozen weak ones.

| Score | Verdict | What it means |
| --- | --- | --- |
| 0 | Clean | no indicators |
| 1-19 | Low risk | weak signals only |
| 20-44 | Suspicious | verify the sender before acting |
| 45-69 | High risk | likely phishing: do not click, reply or pay |
| 70-100 | Critical | almost certainly an attack |

## The rules

| ID | Rule | Category |
| --- | --- | --- |
| R001 | Urgency and deadline pressure | social engineering |
| R002 | Threats and scare tactics | social engineering |
| R003 | Credential harvesting (password / OTP / PIN) | credential theft |
| R004 | Request for personal or financial data | data harvesting |
| R005 | Payment or bank-detail change request | financial fraud |
| R006 | Suspicious links | links |
| R007 | Sender identity problems | identity |
| R008 | Failed sender authentication (SPF / DKIM / DMARC) | headers |
| R009 | Dangerous attachment | attachments |
| R010 | Hidden or deceptive HTML | obfuscation |
| R011 | Text obfuscation and shouting | obfuscation |
| R012 | Header anomalies | headers |
| R013 | Too-good-to-be-true offer | social engineering |
| R014 | Secrecy and unusual channel | social engineering |
| R015 | Impersonal greeting | social engineering |

R006 is the deepest one. Every URL is parsed and checked for: raw IP hosts,
punycode and mixed-script (homograph) hosts, `user@host` tricks, URL shorteners,
abuse-heavy TLDs, plain HTTP, deep subdomains, hyphen stuffing, typosquats one
character away from a real brand, brand names inside a domain the brand does not
own (`hdfcbank.secure-login-verify.xyz`, `paypal-secure.com`), and link text that
shows one domain while the href points at another.

## Layout

```
email_risk_analyzer/
    __init__.py     public API: analyze_file / analyze_bytes / analyze_text
    __main__.py     python -m entry point
    cli.py          argument parsing, exit codes
    parser.py       .eml / text / stdin -> ParsedEmail
    links.py        URL + HTML inspection (the link and hidden-text engine)
    rules.py        the 15 detection rules
    scoring.py      weights, score, verdict bands
    report.py       text, JSON and HTML output
samples/            six sample messages, four malicious and two clean
tests/              unittest suite (27 tests)
example_report.html a generated report over samples/
```

## Using it as a library

```python
from email_risk_analyzer import analyze_file

result = analyze_file("mail.eml")
print(result.score, result.verdict)
for finding in result.findings:
    print(finding.rule_id, finding.severity.value, finding.title, "|", finding.evidence)
```

`result.to_dict()` gives the same structure as `--json`.

## Adding a rule

Rules are plain functions registered with a decorator:

```python
from email_risk_analyzer.models import Severity
from email_risk_analyzer.rules import _finding, rule

@rule("R016", "Crypto payment demand", "financial fraud")
def rule_crypto(msg):
    if "usdt" in msg.body_text.lower():
        return [_finding(rule_crypto, Severity.HIGH, evidence="mentions USDT")]
    return []
```

It is picked up automatically by `run_all`, by `--list-rules` and by every output
format. A rule that raises is reported as an info finding and does not stop the
scan.

## Tests

```bash
python -m unittest discover -s tests -v
```

27 tests cover URL analysis, HTML scanning, each sample's expected verdict, the
scoring bands, JSON serialisation and the CLI (exit codes, stdin, file outputs).

## What it does not do

- No network lookups: no WHOIS, no DNS, no reputation feeds, no sandboxing of
  attachments. Everything is judged from the message itself, so it works offline
  and cannot leak the mail to a third party.
- No attachment content scanning. It judges by file type, double extensions and
  what is inside a zip, not by parsing the binary.
- Heuristics produce false positives on aggressive marketing mail, and a
  well-written spear-phish with no links and no pressure language can score low.
  Treat a Clean result as "nothing matched", not as a guarantee.
- `.msg` (Outlook binary) files are not parsed; export to `.eml` first.
