# Completed (Redacted) Account Hardening Audit

**Audit date:** 2026-12-12 &nbsp;|&nbsp; **Template used:** [account-hardening-checklist-template.md](../templates/account-hardening-checklist-template.md) &nbsp;|&nbsp; **Scope:** the five Core account tiers of one individual

## Honesty statement (read first)

- **Only one read-only technical check was run:** the GitHub API, using the already-authenticated command-line tool on the audit workstation. Details and exact results are in section 2.
- **No account setting was changed by the auditor.** No MFA, passkey, password or recovery option was turned on, removed or modified on any account.
- Email, banking, LinkedIn and brokerage accounts were **not accessed**. Enrolling a passkey, authenticator or security key requires the account owner's own phone, hardware key and sign-in, so those fields stay **Pending Owner Verification / Owner Action Required** until the owner completes them and re-runs the check.
- Nothing here is a claim that an account is secure. "Pending" means *unknown*, not *bad* and not *good*.
- This document contains no passwords, codes, tokens, names, handles, email addresses, phone numbers, institution names or account numbers.

## 1. Baseline table

Status key: **Pending Owner Verification** = owner must check on screen · **Owner Action Required** = owner must change a setting on their own device · "Unrated" = no evidence yet.

| Account Category | Platform | In Password Manager? | Unique 16+ Char Password? | MFA Status (Before → After) | MFA Strength Tier | Passkey Supported & Enabled? | Recovery Codes Stored Offline? | Sessions & OAuth Apps Audited? | Risk Rating (Before → After) | Date & Sign-Off |
|---|---|---|---|---|---|---|---|---|---|---|
| Core 1 — Primary Email | [REDACTED_EMAIL] | Pending Owner Verification | Pending Owner Verification | Not verified → Owner Action Required | Not verified → Owner Action Required (target T1 passkey + T2 TOTP backup) | Pending Owner Verification (supported by major providers) | Owner Action Required | Owner Action Required | Unrated → Owner Action Required (default Critical) | Baseline not signed off |
| Core 2 — Banking / Financial | [REDACTED_BANK] | Pending Owner Verification | Pending Owner Verification | Not verified → Owner Action Required | Not verified → Owner Action Required (target: strongest tier offered; avoid SMS if an app/key exists) | Pending Owner Verification (institution-dependent) | Owner Action Required (N/A if none issued) | Owner Action Required | Unrated → Owner Action Required (default Critical) | Baseline not signed off |
| Core 3 — LinkedIn / Professional | [REDACTED_LINKEDIN] | Pending Owner Verification | Pending Owner Verification | Not verified → Owner Action Required | Not verified → Owner Action Required (target T2, T1 if offered) | Pending Owner Verification | Owner Action Required (N/A if none issued) | Owner Action Required | Unrated → Owner Action Required (default High) | Baseline not signed off |
| Core 4 — GitHub / Developer | [REDACTED_GITHUB] | Pending Owner Verification | Pending Owner Verification | **Could not be read by the API check** → Owner Action Required | Not determinable via API → Owner Action Required (target T1 + T2 backup) | Pending Owner Verification (platform supports passkeys and security keys) | Owner Action Required | Owner Action Required | Unrated → Owner Action Required (default High) | Read-only API check 2026-12-12; owner sign-off pending |
| Core 5 — Brokerage / Investment | [REDACTED_ROBINHOOD] | Pending Owner Verification | Pending Owner Verification | Not verified → Owner Action Required | Not verified → Owner Action Required (target T2, T1 if offered) | Pending Owner Verification (platform/app-version dependent) | Owner Action Required (N/A if none issued) | Owner Action Required | Unrated → Owner Action Required (default Critical) | Baseline not signed off |

The same data, spreadsheet-ready, is in [redacted-hardening-audit.csv](redacted-hardening-audit.csv).

## 2. The one real, verified read-only check — GitHub (2026-12-12)

Method: the authenticated GitHub command-line tool made read-only GET requests. No write calls, no settings changes. The account handle, name, email and token are deliberately not recorded here.

| Check | Request | Observed result (redacted) | What it does and does not prove |
|---|---|---|---|
| Authenticated account lookup | GET /user | HTTP 200 OK. The response **did not include** the `two_factor_authentication` field or the plan name. | The CLI token lacks the "user" scope, so GitHub withheld those private fields. **2FA status is therefore unknown from this check — it does not show 2FA is off, and it does not show it is on.** |
| SSH keys (private endpoint) | GET /user/keys | HTTP **404** (endpoint requires the "read:public_key" scope the token does not have). | Count not available this way. A naive "length of the JSON" here would count the error object's fields and produce a **false number**, so it was discarded. |
| SSH authentication keys (public endpoint) | GET /users/{handle}/keys | **0** keys registered. | GitHub publishes every SSH authentication key on a profile, so this is a reliable count for authentication keys: no SSH keys are registered. (Git access from the workstation uses an HTTPS OAuth token instead.) |
| GPG signing keys (public endpoint) | GET /users/{handle}/gpg_keys | **0** keys registered. | No GPG commit-signing keys on the profile. |
| CLI token scopes (response header) | X-OAuth-Scopes | repo, gist, read:org | The CLI authorization is broad (the repo scope grants read/write to all repositories the account can reach). Hygiene item: review and re-authorize with the minimum scopes. |

**Findings from the real check**

1. **2FA state is unverified** by API. Owner must confirm on screen (GitHub → Settings → Password and authentication) and record tier and recovery-code storage.
2. **SSH key hygiene is clean (0 keys)**, so there are no stale keys to remove. Using HTTPS with tokens makes **token hygiene** the priority: broad "repo" scope on the CLI authorization should be reviewed; prefer fine-grained tokens with expiration.
3. **No write access was needed or used** for this check.

To make the check fully automatic next time, the owner can authorize the CLI with the extra read scopes and re-run the two requests; the script-free steps are in the playbook, section 5.

## 3. Hardening Score — before vs. target

Scoring uses the rubric in the template (password manager/unique 20 · MFA strength up to 40 · passkey 10 · recovery codes 15 · sessions/apps audited 15).

| Account | Verified score today | Evidence coverage today (controls verified of 5) | Target score once the owner completes the playbook | Ceiling note |
|---|---|---|---|---|
| Core 1 — Primary Email | Not scorable | 0 / 5 | 100 | Passkey + backup, codes offline, apps audited |
| Core 2 — Banking / Financial | Not scorable | 0 / 5 | 72–90 | Ceiling set by the institution: SMS-only = 12 MFA points (72); authenticator/app MFA = 30 (90) |
| Core 3 — LinkedIn / Professional | Not scorable | 0 / 5 | 100 | If passkey is not offered on the owner's app version: 90 |
| Core 4 — GitHub / Developer | Not scorable | 0 / 5 (SSH key count observed, but it is not a scored control) | 100 | Passkey/security key + TOTP backup, fine-grained tokens, codes offline |
| Core 5 — Brokerage / Investment | Not scorable | 0 / 5 | 90–100 | Authenticator app = 90 if no passkey offered; 100 with passkey/security key |
| **Overall (average)** | **Not scorable (0 / 25 controls verified)** | | **≈ 92–98 / 100** | Cap rule (Email or vault without MFA → max 60) must be cleared first |

"Before" scores are intentionally **not invented**. The owner records the true Before values on screen (about 10 minutes per account), then the score can be calculated.

## 4. Owner action list (about 60–90 minutes on the owner's own phone and computer)

Work top to bottom. Tick a box **only after** signing out and back in with the new factor. Update the CSV/table cells from *Pending* to the verified values, and date them.

### Password manager (do first)
- [ ] Vault chosen; master passphrase of 6 random words created; vault two-step login on (T1 or T2).
- [ ] Vault recovery material printed and stored offline.
- [ ] Browser-saved passwords imported, then browser saving turned off and exports deleted.
- [ ] Health report: reused = 0 and exposed = 0 for the five accounts below.

### Core 1 — Primary email ([REDACTED_EMAIL])
- [ ] Passkey created (plus a second device or key) · [ ] authenticator app added · [ ] backup codes printed
- [ ] Recovery phone and recovery email reviewed · [ ] third-party apps revoked · [ ] forwarding addresses and filters checked
- [ ] Record: tier ____, apps revoked ____, forwarding found ____

### Core 2 — Banking ([REDACTED_BANK])
- [ ] Strongest MFA the institution offers enabled (record offered vs. enabled tier)
- [ ] Alerts on (sign-in, payee, transfers, contact changes) · [ ] carrier port-out PIN set · [ ] unknown linked accounts/devices removed
- [ ] Unique vault password set

### Core 3 — LinkedIn ([REDACTED_LINKEDIN])
- [ ] Authenticator app two-step verification on (passkey too if offered) · [ ] signed out of all sessions · [ ] permitted services reviewed · [ ] unique vault password

### Core 4 — GitHub ([REDACTED_GITHUB])
- [ ] Confirm 2FA is on and record method(s) · [ ] passkey or security key added · [ ] TOTP backup added · [ ] recovery codes stored offline
- [ ] Sessions and security log reviewed · [ ] authorized OAuth apps reviewed · [ ] CLI authorization scopes reviewed
- [ ] Classic personal access tokens removed or replaced with fine-grained tokens with expiry

### Core 5 — Brokerage ([REDACTED_ROBINHOOD])
- [ ] Authenticator-app MFA on (passkey/security key if offered) · [ ] trusted devices reviewed · [ ] linked banks reviewed · [ ] alerts on · [ ] unique vault password

### Close-out
- [ ] Before and After columns filled from evidence, scores calculated, cap rule checked
- [ ] Sign-off line completed · [ ] 90-day re-check booked

## 5. Redaction and integrity notes

- Placeholders [REDACTED_EMAIL], [REDACTED_BANK], [REDACTED_LINKEDIN], [REDACTED_GITHUB] and [REDACTED_ROBINHOOD] stand in for the real accounts.
- The repository is scanned by scripts/audit_no_secrets.py for secrets and personal data before every commit.
- Anything not directly observed is labelled Pending / Unverified; nothing is presented as done unless it was verified.
