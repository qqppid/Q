# Gradle — Repository fallback after a nested Ivy metadata sub-resource TLS failure (CANDIDATE-04)

**Status:** ⚠️ Undisclosed. Keep private until coordinated disclosure with Gradle. Do not publish publicly.
**Confirmed on:** Gradle 9.9.2 (reproduced independently on OpenJDK 25/macOS and OpenJDK 21/Linux).
**Reporter-assessed severity (provisional):** CVSS v4.0 **8.6 (High)** — not vendor-assigned.
**Realistic CVE count:** **1** (one root cause, one fix), conditional on vendor acceptance.
**Date of this summary:** 2026-12-04.

This is a single consolidated write-up of everything found, including direct verification and a
correction to one earlier claim. It supersedes the scattered notes for a first read.

---

## 1. One-paragraph summary

Gradle treats a *direct* TLS/transport failure to a repository as a hard, repository-fatal error
(fixed in 9.8.1, GHSA-j5m7-59rp-24f5). However, when an Ivy module descriptor served by an otherwise
reachable repository references a **remote sub-resource during parsing** — via
`<configurations><include url="https://…"/>` or `<info><extends … location="https://…"/>` — a
**TLS/certificate failure** fetching that sub-resource is wrapped as `MetaDataParseException`. Gradle's
failure classifier then treats it as *malformed metadata* rather than a transport failure, does **not**
disable the first repository, discards the error, and resolves the same coordinate from a later,
less-trusted repository. For plugin resolution this executes the later repository's code in
`Plugin.apply` during build configuration, before any task runs.

## 2. Root cause (it is in the classifier, not the parser)

**(a) The classifier only recognizes transport failures that arrive as `HttpErrorStatusCodeException`.**
`org.gradle.internal.resolve.ResolveExceptionAnalyzer#isCriticalFailure` (HEAD `767e7480`):

```java
public static boolean isCriticalFailure(Throwable throwable) {
    HttpErrorStatusCodeException httpError = findCause(HttpErrorStatusCodeException.class, throwable);
    if (httpError != null) return indicatesUnusableRepository(httpError);
    if (isUnusableMetadata(throwable)) return false;   // MetaDataParseException present => NOT critical
    return true;
}
```

`ConnectionFailureRepositoryDisabler#tryDisableRepository` disables a repository only when
`isCriticalFailure(reason)` is true (or retries are exhausted). Non-critical ⇒ repository stays
enabled ⇒ `RepositoryChainComponentMetaDataResolver` tries the next repository and discards the first
failure after a match.

**(b) The nested sub-resource fetch can never produce `HttpErrorStatusCodeException`.**
`<include url>` / `<extends location>` are fetched by
`org.gradle.internal.resource.transfer.UrlExternalResource#openResource`, which opens a bare
`java.net.URLConnection` and throws raw `java.net`/`javax.net` exceptions. `HttpErrorStatusCodeException`
is produced only by Gradle's Apache-HttpClient transport, which this path does not use.

**(c) The failure is wrapped as `MetaDataParseException` during SAX parsing.**
Both triggers run inside `IvyXmlModuleDescriptorParser.Parser#parse()`, whose `withContent` block does
`catch (Exception e) { throw new MetaDataParseException("Ivy file", getResource(), e); }`.

So a TLS failure of the nested fetch yields a chain with a `MetaDataParseException` and no
`HttpErrorStatusCodeException` ⇒ `isCriticalFailure` returns `false` ⇒ fallback.

## 3. The precise boundary (verified, and it corrects an earlier claim)

Direct reproduction showed the fallback is **specific to the exception type**, not to nested fetching
in general:

- **`javax.net.ssl.SSLHandshakeException` (TLS/certificate) → FALLBACK (vulnerable).** It is an
  `SSLException`/`IOException`, **not** a `SocketException`, so
  `NetworkingIssueVerifier.isLikelyTransientNetworkingIssue(...)` returns false → it is **not retried**
  and **not disabled** → it reaches the `MetaDataParseException` short-circuit → non-critical → silent
  fallback (exit 0).
- **`java.net.ConnectException` (connection refused) → BUILD FAILS, no fallback (safe).** It **is** a
  `SocketException`, so Gradle retries it, then disables the repository
  (`ConnectionFailureRepositoryDisabler … has been disabled … due to connectivity issues`), then fails
  the build (exit 1).

> **Correction (honesty note):** an earlier draft claimed "any nested-fetch failure falls back." That
> was wrong — connection-refused is handled safely. Direct testing fixed this. The original TLS framing
> was correct; the connection-refused run is now a strong **control** that proves the defect is an
> exception-type classification gap. DNS `UnknownHostException` is also a non-`SocketException`
> `IOException` and by the same logic would likely fall back, but this is **not** PoC-proven and is not
> asserted.

## 4. Two triggers (same root cause, same one-change fix)

1. **`<configurations><include url="https://…"/>`** — `IvyXmlModuleDescriptorParser.Parser#includeConfStarted`
   → `UrlExternalResource.open(url)`.
2. **`<info><extends organisation=… module=… revision=… location="https://…"/>`** — `#extendsStarted`
   → `#parseOtherIvyFileOnFileSystem` → `UrlExternalResource.open(url)`, attempted before repository-
   based parent resolution.

Both resolve an **absolute** URL and fetch it inline during parse, hitting the same wrap site. (A
*relative* include/extends resolves against the local cached descriptor `file:` URL and does not reach
the network.)

## 5. Threat model & impact

Preconditions: (1) the build resolves a coordinate whose **Ivy descriptor contains an absolute-URL
`<include url>` or `<extends location>`** from a first (trusted) repository; (2) a **later repository**
in the same build / `pluginManagement` can serve the **same coordinate**; (3) no content filtering or
dependency verification pins the artifact.

An attacker who can induce a **TLS/certificate-class failure** at the sub-resource endpoint (present an
untrusted cert via a network position, or benefit from expiry/misconfiguration) causes Gradle to skip
the first repository and resolve from the later one. If the attacker controls/can publish to the later
repository, they substitute the artifact. For a **plugin**, the substituted code runs in `Plugin.apply`
during configuration. Merely dropping/refusing the connection does **not** work (safe control above).

## 6. Proof of concept & verification

Self-contained, local-only: three loopback HTTPS servers (first Ivy repo, later Maven repo, include
endpoint), synthetic fixtures, no external service. Requires Python 3, OpenSSL, a JDK with
`javac`/`keytool`, and Gradle 9.9.2 at `GRADLE_HOME`.

```sh
export GRADLE_HOME=/absolute/path/to/gradle-9.9.2
python3 poc/prepare_tls.py
INCLUDE_MODE=tls RUN_BOTH=1 SWAP_SERVER_CERT=1 python3 poc/ivy-include-failure-probe.py   # dependency
python3 poc/plugin-fallback-probe.py                                                      # plugin RCE
INCLUDE_MODE=refused python3 poc/ivy-include-failure-probe.py                             # safe control
```

Direct run (Gradle 9.9.2 / OpenJDK 21 / Linux, 2026-11-28):

| Run | Exit | Selected / executed | Fallback? |
| --- | ---: | --- | --- |
| Dep, include TLS **trusted** | 0 | `trusted-first-repository`; later repo 0 requests | no |
| Dep, include TLS **untrusted** (same URL, same descriptor SHA `c05203e1…`) | 0 | `untrusted-secondary-repository` | **yes** |
| Plugin, include TLS **trusted** | 0 | `PLUGIN_APPLIED_TRUSTED`; later repo 0 requests | no |
| Plugin, include TLS **untrusted** | 0 | **`PLUGIN_APPLIED_SECONDARY` executed** | **yes (code ran)** |
| Dep, include **connection-refused** | **1** | build FAILED, later repo 0 requests | **no (safe)** |

Log signatures (untrusted TLS): `Using group:thing:1.0 from Maven repository 'maven'` →
`Discarding resolve failure.` → `MetaDataParseException … Caused by: SSLHandshakeException … PKIX path
validation failed`. Evidence: `poc/evidence/` (original) and `poc/evidence/verify-2026-11-28-jdk21/`.

**Controls:** direct outer-repo TLS failure (`OUTER_BAD_CERT=1`) exits 1 with no fallback (confirms the
9.8.1 fix holds for the direct case, so this nested path is distinct); dependency verification
(`VERIFY_WRONG=1`) blocks the substituted JAR and exits 1 before `Plugin.apply`.

## 7. Suggested fix (one change, at the root)

In `ResolveExceptionAnalyzer#isCriticalFailure`, before returning `false` for `isUnusableMetadata`,
return `true` when a genuine transport failure is present anywhere in the causal chain. Gradle already
owns `NetworkingIssueVerifier#isLikelyTransientNetworkingIssue(Throwable)` (which recurses the chain)
but does not call it on this path. The specific gap, confirmed by the connection-refused control: that
helper matches `SocketException` (so `ConnectException`/`SocketTimeoutException` are already handled)
but **omits `javax.net.ssl.SSLException` and `java.net.UnknownHostException`**. Treating those as
critical closes both triggers at the root. Supporting symptom: the log shows
`IllegalStateException: Can't overwrite cause with … SSLHandshakeException`, a cause-chain-mangling
during wrapping. Suggested regression test: two HTTPS repos, one fixed Ivy descriptor + fixed absolute
include URL, a failure induced only at the include endpoint, assert the later repo is never requested.

## 8. Scope boundary (honest limitations)

- The vulnerable surface is confined to the Ivy parser's **absolute-URL** `<include>`/`<extends>`
  inline fetches. **The prevalence of absolute-URL config includes/extends in *published* Ivy metadata
  is unknown**; Apache Ivy normally inlines includes on publish. This is the central open question and
  the main factor governing real-world exposure — we do not claim it is common.
- **Not affected (verified by source inspection):** Maven parent/imported-BOM POMs (`PomReader` parses
  already-downloaded bytes locally; parents/BOMs resolve as separate dependency resolutions where
  transport errors surface correctly) and Gradle Module Metadata (`.module`, self-contained).
- Only the TLS case is asserted as the vulnerability; DNS is inferred not proven; HTTP-status behavior
  of the bare-`URLConnection` fetch is untested.

## 9. Severity, CWE, CVE

- **CVSS v4.0 (reporter-assessed, provisional):** `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:H/SA:N` = **8.6 High**. Conditional on the scope caveat above; not vendor-assigned.
- **CWE:** primary **CWE-755** (Improper Handling of Exceptional Conditions); secondary **CWE-494**
  (Download of Code Without Integrity Check); related **CWE-829**.
- **CVE count:** realistically **one**. The `<include>` and `<extends>` triggers share a single root
  cause and a single fix → one CVE under standard counting. The `IllegalStateException` cause-mangling
  is a quality bug, not a separate security CVE. Final count and acceptance are the vendor/CNA's call.

## 10. Relationship to prior art

- **GHSA-j5m7-59rp-24f5** (direct SSL-connection fallback, fixed 9.8.1): the `OUTER_BAD_CERT` control
  confirms the direct case is fixed; this is a distinct nested-sub-resource path that remains.
- **Issue #37163** (HTTP 403 fallback): a different error path.
- Public searches did not surface this exact path; private reports are not visible, so originality
  cannot be guaranteed.

## 11. How to disclose (and make it count)

1. `github.com/gradle/gradle` → **Security → "Report a vulnerability"** (private GHSA draft).
2. Paste `SUBMISSION.md`; attach `poc/` (scripts + evidence).
3. The vendor (as CNA) assigns the CVE after triage; your credit lands in the advisory.
4. **Keep private until the vendor fixes/publishes.** Public disclosure first both endangers users and
   disqualifies most credit/bounty programs. Credit is likely; a cash bounty only if Gradle runs a
   paying program (verify at submission time).

### Pre-submission checklist
- [ ] Find ≥1 real-world absolute-URL config include/extends in *published* Ivy metadata, or soften to
      "theoretical reachability" and lower the impact wording. (Open item #1 — the one thing left.)
- [ ] Re-confirm on the latest Gradle release at submission time.
- [ ] Finalize CVSS (High-low … Medium-high defensible), label reporter-assessed.
- [ ] Confirm all personal identifiers scrubbed from attachments.
