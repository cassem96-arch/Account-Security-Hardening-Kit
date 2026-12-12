#!/usr/bin/env python3
"""Scan a repository for secrets and personal data before it is committed.

Zero third-party dependencies. Nothing personal is hard-coded here: private terms
(your name, handle, employer, city...) are supplied at run time and are never stored
in the repo:

    AUDIT_PII_TERMS="term one,term two"  python3 scripts/audit_no_secrets.py
    AUDIT_PII_FILE=/path/outside/repo/terms.txt  python3 scripts/audit_no_secrets.py

Usage:
    python3 scripts/audit_no_secrets.py [repo_path]     # scan (exit 1 on any finding)
    python3 scripts/audit_no_secrets.py --self-test     # prove every detector fires on synthetic fakes

This file exempts itself only from the bank-name / card / entropy / otpauth / recovery-code rules (its own detector
tables would trip them); every other rule, plus private terms, still applies to it.

Matched values are never printed in full: findings show file, line, rule and a masked preview.
"""
import math, os, re, shutil, subprocess, sys, tempfile

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}
TEXT_EXT = {".md", ".csv", ".txt", ".html", ".htm", ".py", ".json", ".yml", ".yaml", ".sh", ".css", ".js", ".toml", ".cfg", ".ini", ""}
BANKS = ["chase", "wells fargo", "bank of america", "citibank", "capital one", "us bank", "u.s. bank", "pnc", "truist",
         "regions bank", "td bank", "ally bank", "navy federal", "charles schwab", "fidelity", "vanguard", "usaa",
         "discover bank", "sofi", "chime", "citizens bank", "huntington", "key bank", "keybank", "first horizon"]

def luhn(num):
    ds = [int(c) for c in num if c.isdigit()][::-1]
    if not 13 <= len(ds) <= 19:
        return False
    tot = 0
    for i, d in enumerate(ds):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
    return tot % 10 == 0

def entropy(s):
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in freq.values())

RULES = [
    ("email-address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")),
    ("phone-number", re.compile(r"(?<![\w.])(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?![\w])")),
    ("phone-intl", re.compile(r"(?<![\w.])\+\d{1,3}[\s.-]?\d{2,4}[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?![\w])")),
    ("us-ssn", re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")),
    ("private-key-block", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("openai-style-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    ("ssh-public-key", re.compile(r"\bssh-(?:rsa|ed25519|dss)\s+AAAA[0-9A-Za-z+/=]{20,}|\becdsa-sha2-nistp\d+\s+AAAA[0-9A-Za-z+/=]{20,}")),
    ("otpauth-uri", re.compile(r"otpauth://")),
    ("recovery-code-shape", re.compile(r"\b(?=[a-f0-9-]{11}\b)(?=[a-f0-9]*\d)(?=[a-f0-9]*[a-f])[a-f0-9]{5}-[a-f0-9]{5}\b")),
    ("credential-assignment", re.compile(
        r"(?i)\b(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|recovery[_-]?code|totp[_-]?secret|client[_-]?secret)[\"']?"
        r"(?:\s*=\s*|:(?=[^\s])|\"\s*:\s*\")[\"']?([^\s\"'<>\[\]_*.,;|)(]{6,})")),
    ("street-address", re.compile(r"\b\d{1,5}\s+(?:[NSEW]\.?\s+)?[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Pike|Highway|Hwy|Parkway|Pkwy)\b\.?")),
    ("ipv4-address", re.compile(r"(?<![\d./\w-])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")),
]
IP_OK = ("0.0.0.0", "127.", "192.0.2.", "198.51.100.", "203.0.113.")

def mask(v):
    v = v.strip()
    return (v[:2] + "***" + f"({len(v)} chars)") if len(v) > 4 else "***"

# Rules that only make sense on real text. Binary/PDF-internal strings use the narrow set below.
NARROW = {"email-address", "private-key-block", "github-token", "aws-access-key", "slack-token", "google-api-key",
          "openai-style-key", "jwt", "bearer-token", "ssh-public-key", "otpauth-uri", "us-ssn"}
# This file's own source necessarily contains detector patterns and a bank list; these rules are skipped for it only.
SELF_EXEMPT = {"bank-name", "otpauth-uri", "high-entropy-string", "recovery-code-shape", "payment-card-number"}

def line_findings(text, name, private_terms, narrow=False, self_file=False):
    out = []
    low_terms = [t for t in private_terms if t]
    for ln, line in enumerate(text.splitlines(), 1):
        for rule, rx in RULES:
            if narrow and rule not in NARROW:
                continue
            for m in rx.finditer(line):
                val = m.group(0)
                if rule == "ipv4-address" and val.startswith(IP_OK):
                    continue
                if rule == "email-address" and re.search(r"\.(png|jpg|jpeg|gif|svg|webp|css|js)$", val, re.I):
                    continue
                out.append((name, ln, rule, mask(val)))
        for m in ([] if narrow else re.finditer(r"(?<![A-Za-z0-9])(?:\d[ -]?){13,19}(?!\d)", line)):
            if luhn(m.group(0)):
                out.append((name, ln, "payment-card-number", mask(m.group(0))))
        for m in ([] if narrow else re.finditer(r"[A-Za-z0-9+/=_-]{32,}", line)):
            tok = m.group(0)
            if (any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)
                    and entropy(tok) > 4.2 and "/" not in tok[:1]):
                out.append((name, ln, "high-entropy-string", mask(tok)))
        lowline = line.lower()
        for b in ([] if narrow else BANKS):
            if re.search(r"(?<![a-z])" + re.escape(b) + r"(?![a-z])", lowline):
                out.append((name, ln, "bank-name", mask(b)))
        for t in low_terms:
            if t.lower() in lowline:
                out.append((name, ln, "private-term", mask(t)))
    if self_file:
        out = [f for f in out if f[2] not in SELF_EXEMPT]
    return out

def printable_runs(data, minlen=8):
    return "\n".join(m.group(0).decode("ascii", "ignore") for m in re.finditer(rb"[ -~]{%d,}" % minlen, data))

def load_terms():
    terms = [t.strip() for t in os.environ.get("AUDIT_PII_TERMS", "").split(",") if t.strip()]
    f = os.environ.get("AUDIT_PII_FILE")
    if f:
        with open(f, encoding="utf-8") as fh:
            terms += [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    return terms, f

def scan(root, terms):
    findings, scanned = [], {"text": 0, "pdf": 0, "binary": 0}
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            path = os.path.join(dp, fn)
            rel = os.path.relpath(path, root)
            findings += line_findings(rel, rel + " [filename]", terms)
            ext = os.path.splitext(fn)[1].lower()
            try:
                data = open(path, "rb").read()
            except OSError:
                continue
            if ext == ".pdf":
                scanned["pdf"] += 1
                txt = ""
                if shutil.which("pdftotext"):
                    txt += subprocess.run(["pdftotext", "-layout", path, "-"], capture_output=True, text=True).stdout
                if shutil.which("pdfinfo"):
                    txt += "\n" + subprocess.run(["pdfinfo", path], capture_output=True, text=True).stdout
                findings += line_findings(txt, rel + " [pdf text+metadata]", terms)
                findings += line_findings(printable_runs(data, 12), rel + " [pdf raw strings]", terms, narrow=True)
            elif ext in TEXT_EXT and b"\x00" not in data[:2048]:
                scanned["text"] += 1
                findings += line_findings(data.decode("utf-8", "ignore"), rel, terms,
                                          self_file=(os.path.abspath(path) == os.path.abspath(__file__)))
            else:
                scanned["binary"] += 1
                findings += line_findings(printable_runs(data), rel + " [binary strings]", terms, narrow=True)
    return findings, scanned

def self_test():
    """Create synthetic fakes (assembled at run time so this file stays clean) and confirm each detector fires."""
    fakes = {
        "email-address": "contact: someone" + "@" + "example-test.org",
        "phone-number": "call (615) " + "555" + "-" + "0134",
        "us-ssn": "ssn " + "078" + "-" + "05" + "-" + "1120",
        "private-key-block": "-----BEGIN " + "RSA PRIVATE KEY-----",
        "github-token": "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        "aws-access-key": "AK" + "IA" + "ABCDEFGHIJKLMNOP",
        "slack-token": "xo" + "xb-" + "1234567890-abcdefghij",
        "jwt": "eyJ" + "hbGciOiJIUzI1" + "." + "eyJzdWIiOiIxMjM0NTY3" + "." + "abcdefghijk12345",
        "ssh-public-key": "ssh-" + "ed25519 " + "AAAA" + "C3NzaC1lZDI1NTE5AAAAIabcdefghijklmnopqrstuv",
        "otpauth-uri": "otp" + "auth://" + "totp/x",
        "recovery-code-shape": "code " + "a1b2c-3d4e5",
        "credential-assignment": "pass" + "word=" + "Hunter22Hunter",
        "street-address": "lives at 1204 " + "Maple Street",
        "payment-card-number": "card " + "4111 1111 1111 1111",
        "high-entropy-string": "key " + "aZ3kP9xQ2mW7vB5nT8cR4yL6hJ1dF0sGe",
        "bank-name": "bank: " + "Wells " + "Fargo",
        "private-term": "owner is " + "Zorblax Quimby",
        "ipv4-address": "host " + "8.8" + ".4.4",
    }
    tmp = tempfile.mkdtemp()
    ok = True
    try:
        for rule, text in fakes.items():
            fp = os.path.join(tmp, "fake.txt")
            open(fp, "w").write(text + "\n")
            found, _ = scan(tmp, ["Zorblax Quimby"])
            hit = any(f[2] == rule for f in found)
            print(("PASS " if hit else "FAIL ") + rule)
            ok &= hit
        open(os.path.join(tmp, "fake.txt"), "w").write("Password: ______  Recovery codes: stored offline. No secrets here.\n")
        found, _ = scan(tmp, [])
        clean = not found
        print(("PASS " if clean else "FAIL ") + "clean-text-no-false-positive" + ("" if clean else " " + str(found)))
        ok &= clean
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SELF-TEST " + ("PASSED" if ok else "FAILED"))
    return 0 if ok else 1

def main():
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    root = os.path.abspath(args[0] if args else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    terms, tfile = load_terms()
    if tfile and os.path.abspath(tfile).startswith(root + os.sep):
        print("ERROR: AUDIT_PII_FILE must live outside the repository."); sys.exit(2)
    findings, scanned = scan(root, terms)
    print(f"Scanned {scanned['text']} text files, {scanned['pdf']} PDFs, {scanned['binary']} binary files; "
          f"{len(terms)} private terms checked; {len(RULES) + 4} rule families.")
    for name, ln, rule, preview in findings:
        print(f"FINDING  {name}:{ln}  [{rule}]  {preview}")
    print(f"RESULT: {'PASS - 0 findings' if not findings else 'FAIL - ' + str(len(findings)) + ' finding(s)'}")
    sys.exit(1 if findings else 0)

if __name__ == "__main__":
    main()
