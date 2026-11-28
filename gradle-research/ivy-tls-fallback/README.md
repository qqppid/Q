# Gradle — nested Ivy configuration-include TLS failure permits repository fallback

**Class:** dependency-confusion / repository-fallback variant (plugin RCE at configuration time)
**Target:** Gradle 9.9.2 (reproduced locally)
**Status:** ⚠️ Undisclosed. Keep private until coordinated disclosure with Gradle. Do **not** publish publicly.
**Provisional severity:** researcher-assessed CVSS v4.0 **8.6 (High)** — not vendor-assigned.

---

## One-paragraph summary

Gradle treats a direct TLS handshake failure to a repository as a hard, repository-fatal
error (fixed in 9.8.1, GHSA-j5m7-59rp-24f5). But when a reachable HTTPS Ivy repository serves a
descriptor whose `<configurations><include url="https://…"/></configurations>` points at a second
HTTPS endpoint, a TLS failure at *that* endpoint is wrapped as `MetaDataParseException`. The
exception classifier (`ResolveExceptionAnalyzer`) does not see an `HttpErrorStatusCodeException`
or a transport failure in the cause chain, so it does **not** disable the first repository. Gradle
discards the error and resolves the same coordinate from a later, less-trusted repository — including
for plugin markers, where the later repository's code runs during `Plugin.apply` at configuration time.

## What's here

| Path | What it is |
| --- | --- |
| `SUBMISSION.md` | **Submission-ready** write-up for Gradle's GHSA private form (start here) |
| `REPORT.md` | Original full technical write-up (mechanism, code refs, threat model, fix, CVSS, novelty) |
| `FINDINGS-ADDITIONAL.md` | Source analysis: classifier root cause, `<extends>` second trigger, the exception-type boundary, negative results |
| `VERIFICATION.md` | Independent direct reproduction (Gradle 9.9.2 / JDK 21) incl. the connection-refused control |
| `poc/` | Self-contained local reproduction (loopback HTTPS only, synthetic fixtures) |
| `poc/README.md` | How to run the PoC |
| `poc/evidence/` | Captured summaries + `--debug` logs from a prior local run |
| `DISCLOSURE.md` | Disclosure tracker + pre-submission checklist + how credit/bounty actually works |

## Reproduce (local only — no external services contacted)

```sh
export GRADLE_HOME=/absolute/path/to/gradle-9.9.2
python3 poc/prepare_tls.py
INCLUDE_MODE=tls RUN_BOTH=1 SWAP_SERVER_CERT=1 python3 poc/ivy-include-failure-probe.py   # dependency variant
python3 poc/plugin-fallback-probe.py                                                      # plugin RCE variant
```

Differential is clean: descriptor bytes are byte-identical across phases (same SHA-256); the only
change is the include server's certificate (trusted → untrusted). Trusted phase → first repo used,
later repo gets **zero** requests. Untrusted phase → fallback to later repo, exit 0.

## Review notes (internal)

Verified against the PoC code and `evidence/` logs:

- **Causality is sound.** The trusted-phase control (later repo = 0 requests) proves the fallback is
  *caused by* the include TLS failure, not by the coordinate merely existing in the later repo.
- **Logs match the claim.** `ivy-include-tls-untrusted-run.log` shows
  `Using group:thing:1.0 from Maven repository 'maven'` → `Discarding resolve failure.` →
  `MetaDataParseException … Caused by: SSLHandshakeException … PKIX path validation failed`.
- **Framing as a GHSA-j5m7-59rp-24f5 variant is the strongest angle.** The `OUTER_BAD_CERT=1` control
  exits 1 with no fallback, confirming the direct-TLS case is fixed and this nested path is not.
- **Plugin RCE is demonstrated.** `PLUGIN_APPLIED_SECONDARY` prints from the later repo's `Plugin.apply`.
  `VERIFY_WRONG=1` shows dependency verification blocks it (exit 1).

Open items that most affect real-world severity (see `DISCLOSURE.md` checklist):

1. **Prevalence of remote `url` includes in *published* Ivy metadata is unknown.** Apache Ivy inlines
   includes on publish; a remote-URL include in real published metadata is unusual. This is the single
   biggest determinant of real impact — the author flags it honestly.
2. **CVSS 8.6 may be high** given the AND-chain of preconditions. Defensible range is High-low → Medium-high.
3. **Bonus bug lead:** logs show `IllegalStateException: Can't overwrite cause with … SSLHandshakeException`
   — a cause-chain loss that likely explains why `ResolveExceptionAnalyzer` can't see the TLS cause.
   Worth reporting alongside; strengthens the fix argument.
4. Personal paths/username in evidence were scrubbed in this archive copy.
