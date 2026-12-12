# Account Hardening Checklist — Template (Individuals & Small Businesses)

> Copy this file per client or per person. Fill it in from what the account settings actually show on screen.
> **Never write a password, one-time code, recovery code, API token, phone number, email address or account number in this document.**
> Record *controls* (on/off, strength tier, dates), not *secrets*.

| Field | Value |
|---|---|
| Client / business | ______________________ |
| Prepared by | ______________________ |
| Baseline date | ____ / ____ / ________ |
| 90-day re-check date | ____ / ____ / ________ |

## 1. How to use

1. **Inventory** every in-scope account in the table below (Core 5 for individuals, Core 5 + SMB extensions for businesses).
2. **Baseline.** Fill every *Before* value from evidence you can see in the account's security settings. If you cannot verify a value, write `Unverified` — do not guess.
3. **Harden** in this order: Password Manager Vault → Primary Email → Domain Registrar → Banking & Payroll → everything else. See the [platform playbook](../docs/platform-hardening-playbook.md).
4. **Re-verify.** Fill the *After* values only after signing out and back in with the new factor.
5. **Score** each account (section 3), average them, apply the cap rule, and sign off (section 4).

## 2. Before / After checklist

Legend — MFA Strength Tier: **T1** Passkey / FIDO2 security key · **T2** Authenticator app (TOTP) · **T3** SMS / voice · **T4** None.
Use ☐ (not done) and ☑ (done and verified). Risk rating: Critical / High / Medium / Low.

| Account Category | Platform | In Password Manager? | Unique 16+ Char Password? | MFA Status (Before → After) | MFA Strength Tier (Passkey/FIDO2 > TOTP App > SMS > None) | Passkey Supported & Enabled? | Recovery Codes Stored Offline? | Active Sessions & OAuth Apps Audited? | Risk Rating (Before → After) | Date & Sign-Off |
|---|---|---|---|---|---|---|---|---|---|---|
| **Core 1 — Primary Email** (e.g. Google Workspace / Microsoft 365) | | ☐ Before / ☐ After | ☐ Before / ☐ After | Off/On → Off/On | T__ → T__ | Supported ☐ · Enabled ☐ · N/A ☐ | ☐ Yes · ☐ N/A | Sessions ☐ · Apps ☐ | Default Critical: ____ → ____ | ____ / ____ |
| **Core 2 — Banking / Financial** | | ☐ Before / ☐ After | ☐ Before / ☐ After | Off/On → Off/On | T__ → T__ | Supported ☐ · Enabled ☐ · N/A ☐ | ☐ Yes · ☐ N/A | Sessions ☐ · Apps ☐ | Default Critical: ____ → ____ | ____ / ____ |
| **Core 3 — LinkedIn / Professional** | | ☐ Before / ☐ After | ☐ Before / ☐ After | Off/On → Off/On | T__ → T__ | Supported ☐ · Enabled ☐ · N/A ☐ | ☐ Yes · ☐ N/A | Sessions ☐ · Apps ☐ | Default High: ____ → ____ | ____ / ____ |
| **Core 4 — GitHub / Developer** | | ☐ Before / ☐ After | ☐ Before / ☐ After | Off/On → Off/On | T__ → T__ | Supported ☐ · Enabled ☐ · N/A ☐ | ☐ Yes · ☐ N/A | Sessions ☐ · Apps ☐ | Default High: ____ → ____ | ____ / ____ |
| **Core 5 — Brokerage / Investment** | | ☐ Before / ☐ After | ☐ Before / ☐ After | Off/On → Off/On | T__ → T__ | Supported ☐ · Enabled ☐ · N/A ☐ | ☐ Yes · ☐ N/A | Sessions ☐ · Apps ☐ | Default Critical: ____ → ____ | ____ / ____ |
| **SMB — Domain Registrar / DNS** | | ☐ Before / ☐ After | ☐ Before / ☐ After | Off/On → Off/On | T__ → T__ | Supported ☐ · Enabled ☐ · N/A ☐ | ☐ Yes · ☐ N/A | Sessions ☐ · Apps ☐ | Default Critical: ____ → ____ | ____ / ____ |
| **SMB — Cloud / Billing** | | ☐ Before / ☐ After | ☐ Before / ☐ After | Off/On → Off/On | T__ → T__ | Supported ☐ · Enabled ☐ · N/A ☐ | ☐ Yes · ☐ N/A | Sessions ☐ · Apps ☐ | Default High: ____ → ____ | ____ / ____ |
| **SMB — Payroll / Accounting** | | ☐ Before / ☐ After | ☐ Before / ☐ After | Off/On → Off/On | T__ → T__ | Supported ☐ · Enabled ☐ · N/A ☐ | ☐ Yes · ☐ N/A | Sessions ☐ · Apps ☐ | Default Critical: ____ → ____ | ____ / ____ |
| **SMB — Password Manager Vault** | | ☐ Before / ☐ After | ☐ Before / ☐ After | Off/On → Off/On | T__ → T__ | Supported ☐ · Enabled ☐ · N/A ☐ | ☐ Yes · ☐ N/A | Sessions ☐ · Apps ☐ | Default Critical: ____ → ____ | ____ / ____ |

Add one row per extra account (shared social media, ad platforms, e-commerce, HR/benefits portals, VPN/firewall admin consoles).

### MFA strength hierarchy

| Tier | Method | Why |
|---|---|---|
| **T1** | Passkey / FIDO2 security key | Phishing-resistant: bound to the real site, cannot be typed into a look-alike page. |
| **T2** | Authenticator app (TOTP) | Defeats stolen passwords; a live phishing page can still relay the code. |
| **T3** | SMS / voice code | Exposed to SIM-swap and interception. Last resort; add a carrier port-out PIN. |
| **T4** | None | One leaked or reused password is a full takeover. |

## 3. Account Hardening Score (0–100)

Score every account, then take the average across in-scope accounts.

| Control | Points |
|---|---|
| In password manager with a **unique 16+ character** password | 20 |
| **MFA strength** — Passkey/FIDO2 = 40 · TOTP = 30 · SMS = 12 · None = 0 | 0–40 |
| **Passkey enabled** where supported (award the full 10 if the platform does not offer passkeys) | 10 |
| **Recovery codes stored offline** (award the full 15 if the platform issues none) | 15 |
| **Active sessions & connected apps audited**, stale ones revoked | 15 |
| **Total** | **100** |

**Cap rule:** if Primary Email or the Password Manager Vault has no MFA, the overall score cannot exceed 60, whatever the average says.

| Score | Band | Meaning |
|---|---|---|
| 85–100 | **Hardened** | Phishing-resistant or app-based MFA everywhere it matters, unique passwords, recovery planned. |
| 70–84 | **Solid** | Good coverage with one or two known gaps on a plan. |
| 50–69 | **Exposed** | Meaningful gaps; a targeted attack would likely succeed. |
| 0–49 | **Critical** | Treat as already compromised-in-waiting; remediate this week. |

| Account | Before score | After score |
|---|---|---|
| (one line per account) | ____ / 100 | ____ / 100 |
| **Overall (average, cap rule applied?)** | ____ / 100 | ____ / 100 |

## 4. Executive sign-off

| Role | Name | Signature | Date |
|---|---|---|---|
| Consultant | | | |
| Client executive / owner | | | |

- [ ] All Critical accounts are at MFA Tier 1 or 2 (or the exception is documented with a compensating control).
- [ ] Recovery codes are stored offline and the storage location is known to two trusted people (location only, never the codes).
- [ ] Follow-up actions are logged with owners and dates.
- [ ] 90-day re-check is booked.

**Follow-up actions**

| # | Action | Owner | Due |
|---|---|---|---|
| 1 | | | |
| 2 | | | |
| 3 | | | |
