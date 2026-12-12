# Delivering This as a Paid Small-Business Account Hardening Audit

One-page scope guide for consultants. Pairs with the [checklist template](../templates/account-hardening-checklist-template.md) and the [platform playbook](platform-hardening-playbook.md).

**Offer in one line:** "In half a day we find the weak spots in the accounts that can ruin your business — email, bank, domain, payroll — fix them with you, and hand your leadership a before/after score."

**Who it fits:** 1–50 person businesses, sole proprietors and professional practices with no IT department, usually after a scare (phishing, invoice fraud, lost phone) or because a client or insurer asked about MFA.

## Engagement phases

| Phase | Timing | What happens | Output |
|---|---|---|---|
| 1. Discovery | 30–45 min call before the day | Agree scope, list the accounts and owners, confirm who holds admin rights, identify devices and phones in use, agree rules of engagement (client types their own passwords; consultant never receives credentials). | Signed scope, account inventory. |
| 2. Baseline score | 60–90 min | Walk each account's security settings **on screen with the client**, fill the *Before* columns from evidence, calculate the Account Hardening Score with the rubric. | Baseline checklist and score. |
| 3. Live hardening session | 2–3 hours | Follow the playbook order: password manager vault → primary email → domain registrar → banking and payroll → the rest. Client enrols passkeys / authenticator on their own devices; consultant guides and verifies. Recovery codes printed and stored offline. | Hardened accounts, *After* columns verified by a fresh sign-in. |
| 4. Executive handoff | 30 min | Walk the owner through the before/after score, outstanding risks, and exceptions (for example a bank that only supports SMS). Both sign the sign-off block. | 2-page signed PDF plus follow-up action list with owners and dates. |
| 5. 90-day re-check | 45 min, remote | Re-run the checklist, password manager health report, session/app/token review, test emergency access. | Updated score and short trend note. |

## Scope guardrails

- **In scope:** the accounts on the checklist, the password manager, MFA, recovery paths, connected apps, forwarding rules, tokens and keys, alert settings.
- **Out of scope unless added:** device/endpoint hardening, network or Wi-Fi review, penetration testing, security awareness training, compliance attestations (SOC 2, HIPAA, PCI).
- **Never** collect passwords, one-time codes or recovery codes. Never store client screenshots that show secrets or account numbers. Deliverables contain controls and dates only.
- **Honest scoring:** a control the client could not show on screen is recorded as *Unverified* and scores zero until verified.

## Pricing guidance (illustrative — set your own)

| Package | Scope | Typical range |
|---|---|---|
| Individual / sole proprietor | Core 5 accounts, one session | a few hundred dollars |
| Small business (up to 10 staff) | Core 5 plus SMB extensions, owner plus up to 3 staff accounts, 90-day re-check | roughly one to two thousand dollars |
| Per-employee add-on | Email, vault and MFA enrolment for each extra person | priced per head |

## Selling points to quote

- Passwords reused across sites and missing MFA are the most common root causes in small-business account takeovers, and both are fixable in a day.
- The deliverable is auditable: every "After" value was verified by a fresh sign-in, and unverified items are called out rather than assumed.
- Insurers and customers increasingly ask for proof of MFA; the signed checklist is that proof.

## Definition of done

1. All Critical accounts at MFA Tier 1 or 2 (or documented exception with compensating control).
2. Password manager in use, reused/exposed passwords on Critical accounts = 0.
3. Recovery codes stored offline; location known to two trusted people.
4. Signed before/after PDF delivered; 90-day re-check booked.
