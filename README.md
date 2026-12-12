# Small-Business & Personal Account Hardening Kit

A consultant-grade, reusable kit for finding and fixing the account-security gaps that cause most small-business takeovers: reused passwords, no MFA, weak recovery paths and forgotten app access. It includes a client-ready checklist (Markdown, CSV and 2-page PDF), a platform-by-platform playbook, an engagement guide for selling it as a paid audit, and a **completed, redacted, honest** baseline audit.

**Contains zero passwords, tokens, recovery codes, names, emails, phone numbers, institution names or account numbers.** Enforced by an automated scan (see below).

## At a glance

| | |
|---|---|
| **Goal** | Find and fix the account-security gaps that cause most small-business takeovers: reused passwords, no MFA, weak recovery paths and forgotten app access. |
| **Method** | Built a 4-tier MFA strength hierarchy, a 0–100 Account Hardening Score rubric, a client checklist (Markdown, CSV, 2-page PDF), a platform-by-platform playbook, a completed redacted baseline audit, and an automated secret/PII scanner. |
| **Findings** | • One real read-only GitHub API check (2026-12-12): 2FA status unknown from that check (token scope), 0 SSH keys and 0 GPG keys on the public profile<br>• No account was changed by this project; owner-only steps are marked Pending Owner Verification<br>• Repo contains zero passwords, tokens or personal data, enforced by `scripts/audit_no_secrets.py` |
| **Screenshot** | ![Checklist template page 1](screenshots/template_page-1.png) |
| **How to run** | Follow [Quick start](#quick-start-for-a-small-business); verify the repo with `python3 scripts/audit_no_secrets.py`. |

## Template preview

| Page 1 — scoring, MFA hierarchy, how to use | Page 2 — before/after checklist & sign-off |
|---|---|
| ![Checklist template page 1](screenshots/template_page-1.png) | ![Checklist template page 2](screenshots/template_page-2.png) |

Download the PDF: [templates/SMB_Account_Hardening_Checklist.pdf](templates/SMB_Account_Hardening_Checklist.pdf)

## MFA strength hierarchy

| Tier | Method | Verdict |
|---|---|---|
| **T1** | Passkey / FIDO2 security key | **Best.** Phishing-resistant: bound to the real website. |
| **T2** | Authenticator app (TOTP) | **Good.** Stops password theft; a live phishing page can still relay the code. |
| **T3** | SMS / voice code | **Weak.** SIM-swap and interception risk. Last resort, add a carrier port-out PIN. |
| **T4** | None | **Fix first.** One leaked password is a full takeover. |

**Account Hardening Score (0–100 per account):** unique password in a manager 20 · MFA strength up to 40 · passkey enabled where supported 10 · recovery codes stored offline 15 · sessions and connected apps audited 15. Bands: 85–100 Hardened · 70–84 Solid · 50–69 Exposed · 0–49 Critical. **Cap rule:** Primary Email or password-manager vault without MFA caps the overall score at 60.

## Repo map

| Path | What it is |
|---|---|
| [templates/account-hardening-checklist-template.md](templates/account-hardening-checklist-template.md) | Copy-and-fill before/after checklist, scoring rubric, executive sign-off |
| [templates/account-hardening-checklist-template.csv](templates/account-hardening-checklist-template.csv) | Same checklist for Excel / Google Sheets |
| [templates/SMB_Account_Hardening_Checklist.pdf](templates/SMB_Account_Hardening_Checklist.pdf) | 2-page printable client deliverable (built from templates/checklist_template.html) |
| [docs/platform-hardening-playbook.md](docs/platform-hardening-playbook.md) | Step-by-step: password manager, primary email, banking, LinkedIn, GitHub, brokerage |
| [docs/smb-engagement-guide.md](docs/smb-engagement-guide.md) | One-page guide to selling this as a paid Small-Business Account Hardening Audit |
| [completed/redacted-hardening-audit.md](completed/redacted-hardening-audit.md) | Completed, redacted baseline audit (with a real read-only GitHub check) |
| [completed/redacted-hardening-audit.csv](completed/redacted-hardening-audit.csv) | Same audit, spreadsheet-ready |
| [scripts/audit_no_secrets.py](scripts/audit_no_secrets.py) | Secret / PII scanner run before every commit |
| screenshots/ | Rendered previews of the PDF template pages |

## Quick start for a small business

1. Copy the CSV (or Markdown) template and open it with the owner.
2. Fill the *Before* columns **from what the account settings show on screen**. If you cannot show it, write *Unverified*.
3. Follow the [playbook](docs/platform-hardening-playbook.md) in order: password manager → primary email → domain registrar → banking/payroll → the rest.
4. Fill the *After* columns only after a fresh sign-in with the new factor; score with the rubric; sign off.
5. Book the 90-day re-check ([engagement guide](docs/smb-engagement-guide.md)).

## Honesty and redaction notes

- **No account was changed by this project.** Turning on passkeys or authenticator MFA needs the account owner's own phone or hardware key, so those items in the completed audit are marked **Pending Owner Verification / Owner Action Required**, with exact steps and checkboxes. Nothing is shown as "Done" unless it was verified.
- **One real check was run:** read-only GitHub API calls on 2026-12-12. Result: the CLI token lacked the scope needed to read the 2FA flag, so 2FA status is **unknown from that check**; the public profile lists **0 SSH keys and 0 GPG keys**. Full detail in the [completed audit](completed/redacted-hardening-audit.md).
- Accounts are shown only as placeholders such as [REDACTED_EMAIL] and [REDACTED_BANK].
- The author is not claiming the five audited accounts are secure; the completed audit is a *baseline plus action plan*. Update its Pending cells as the owner completes each step.

## Verifying the repo is clean

~~~bash
python3 scripts/audit_no_secrets.py                  # scan every file (incl. PDF text and image strings)
python3 scripts/audit_no_secrets.py --self-test      # prove each detector fires on synthetic fakes
# check private terms without storing them in the repo:
AUDIT_PII_FILE=/path/outside/repo/terms.txt python3 scripts/audit_no_secrets.py
~~~

The scanner covers passwords/credential assignments, private-key headers, API/cloud/GitHub/Slack tokens, JWTs, SSH keys, TOTP URIs, recovery-code shapes, emails, phone numbers, SSNs, card numbers (Luhn), street addresses, public IPs, bank names, high-entropy strings and any private terms you supply at run time. Matches are masked in its output.

## Rebuilding the PDF

~~~bash
google-chrome --headless=new --no-pdf-header-footer --print-to-pdf=templates/SMB_Account_Hardening_Checklist.pdf templates/checklist_template.html
pdfinfo templates/SMB_Account_Hardening_Checklist.pdf | grep Pages     # expect: Pages: 2
pdftoppm -png -r 150 templates/SMB_Account_Hardening_Checklist.pdf screenshots/template_page
~~~

## Disclaimer

General security guidance, not legal or compliance advice. Vendors rename and move settings; confirm steps against current vendor documentation.
