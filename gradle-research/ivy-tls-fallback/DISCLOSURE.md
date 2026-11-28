# Disclosure tracker — Ivy include TLS fallback

**Rule #1: do not publish publicly before coordinated disclosure.** Public disclosure first both
(a) puts real Gradle users at risk and (b) disqualifies the finding from most credit/bounty programs.
Keeping it private is the thing that preserves its value.

## Status

| Field | Value |
| --- | --- |
| Vendor | Gradle (gradle/gradle) |
| Affected (confirmed) | 9.9.2 |
| Reported? | ❌ Not yet submitted |
| Channel | Gradle official private vulnerability reporting (see below) |
| CVE | none yet (assigned by vendor/CNA after triage) |
| Related prior art | GHSA-j5m7-59rp-24f5 (direct SSL fallback, fixed 9.8.1); issue #37163 (HTTP 403 fallback, different path) |

## How to report (research, confirm the current channel at submission time)

- Gradle publishes a security policy / private reporting process (historically GitHub Security
  Advisories on `gradle/gradle`, i.e. "Report a vulnerability" → private advisory draft).
- Submit: the `REPORT.md` write-up + the `poc/` package + `evidence/`. Include affected version,
  the direct-TLS control showing the 9.8.1 fix still holds, and the suggested fix.
- Mention the `IllegalStateException: Can't overwrite cause` as a contributing cause-chain defect.

## Pre-submission checklist

- [ ] Resolve open item #1: find ≥1 real-world example of a remote `url` config-include in published
      Ivy metadata, **or** soften the write-up to "theoretical reachability" and lower impact wording.
- [ ] Re-run PoC on a second OS/JDK (e.g. Linux + another JDK) to confirm behavior, not just message text.
- [ ] Re-confirm on latest Gradle release available at submission time (regression vs. already-fixed).
- [ ] Decide final CVSS (consider High-low..Medium-high; label as researcher-assessed).
- [ ] Confirm all personal identifiers scrubbed from anything attached.
- [ ] Include `CVSS_ASSESSMENT.md` (referenced by REPORT.md; not present in this package).

## Can this earn money / credit? (honest answer)

Legitimately, yes — through responsible disclosure, not public dumping:

- **CVE credit + a GitHub Security Advisory credit** — reputational, real career value, no cash guaranteed.
- **A bounty only if Gradle runs a paying program.** Verify at submission time; many vendors credit
  but do not pay. Do not assume a payout.
- **Third-party platforms** (e.g. huntr / supply-chain-focused programs) sometimes reward OSS tooling
  vulns — check eligibility rules; most require the vuln to be *undisclosed*.

What does **not** make money and causes harm (out of scope — will not help with):

- Publishing the 0-day publicly before the vendor fixes it.
- Pointing the technique at real packages/registries/victims (that is an actual supply-chain attack).
- Selling the exploit on gray/black markets.
