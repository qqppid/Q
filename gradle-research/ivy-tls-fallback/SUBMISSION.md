# Security report — Repository fallback after a nested Ivy metadata sub-resource fetch failure (transport errors misclassified as malformed metadata)

> Submission-ready write-up for Gradle's private vulnerability disclosure (GitHub Security
> Advisory "Report a vulnerability" on `gradle/gradle`). Prepared by the reporter; not yet sent.
> Keep private until the vendor responds. A CVE would be assigned by the vendor/CNA after triage.

---

## Advisory form field map (copy into the GHSA form)

| Field | Value |
| --- | --- |
| **Title** | Repository fallback after nested Ivy metadata sub-resource (`<include url>` / `<extends location>`) fetch failure is misclassified as malformed metadata |
| **Affected product** | Gradle (build tool) — dependency & plugin resolution |
| **Affected versions** | Confirmed on **9.9.2**. Mechanism predates the 9.8.1 direct-TLS fix (GHSA-j5m7-59rp-24f5); other versions untested. |
| **Patched versions** | none |
| **Severity (reporter-assessed, provisional)** | CVSS v4.0 **8.6 High** — `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:H/SA:N` |
| **CWE** | Primary **CWE-755** (Improper Handling of Exceptional Conditions); Secondary **CWE-494** (Download of Code Without Integrity Check); related **CWE-829** |
| **Credits** | (reporter) |

---

## Summary

Gradle treats a direct TLS/transport failure to a configured repository as a hard, repository-fatal
error (fixed in 9.8.1, GHSA-j5m7-59rp-24f5). However, when an Ivy module descriptor served by an
otherwise-reachable repository references a **remote sub-resource during parsing** — via
`<configurations><include url="https://…"/>` or `<info><extends … location="https://…"/>` — a
failure fetching that sub-resource is wrapped as `MetaDataParseException`. Gradle's failure
classifier then treats the error as *malformed metadata* rather than a transport failure, does **not**
disable the first repository, discards the error, and resolves the same coordinate from a later,
less-trusted repository. For plugin resolution this executes the later repository's code in
`Plugin.apply` during build configuration.

The root cause is in the failure classifier, not in the Ivy parser: the sub-resource is fetched by a
bare `java.net.URLConnection`, whose failures never become the one exception type the classifier
recognizes as critical, and the classifier short-circuits on the presence of `MetaDataParseException`
before testing for a transport failure.

## Root cause

**1. The classifier only recognizes transport failures that arrive as `HttpErrorStatusCodeException`.**

`org.gradle.internal.resolve.ResolveExceptionAnalyzer#isCriticalFailure`
(`platforms/software/dependency-management/.../resolve/ResolveExceptionAnalyzer.java`, lines 26-39 at
`gradle/gradle` HEAD `767e7480`):

```java
public static boolean isCriticalFailure(Throwable throwable) {
    HttpErrorStatusCodeException httpError = findCause(HttpErrorStatusCodeException.class, throwable);
    if (httpError != null) return indicatesUnusableRepository(httpError);
    if (isUnusableMetadata(throwable)) return false;   // MetaDataParseException present => NOT critical
    return true;
}
private static boolean isUnusableMetadata(Throwable throwable) {
    return findCause(MetaDataParseException.class, throwable) != null;
}
```

`ConnectionFailureRepositoryDisabler#tryDisableRepository` (same package, lines 48-63) only disables a
repository when `isCriticalFailure(reason)` is true (or retries are exhausted). A non-critical failure
leaves the repository enabled, so `RepositoryChainComponentMetaDataResolver` proceeds to the next
repository and discards the first failure once a match is found.

**2. The nested sub-resource fetch can never produce `HttpErrorStatusCodeException`.**

`<include url>` and `<extends location>` sub-resources are fetched by
`org.gradle.internal.resource.transfer.UrlExternalResource#open/openResource`
(`.../internal/resource/transfer/UrlExternalResource.java`, ~line 68), which opens a bare
`java.net.URLConnection` and, on `getInputStream()`, throws raw `java.net`/`javax.net` exceptions via
`ResourceExceptions.getFailed(...)`. `HttpErrorStatusCodeException` is produced only by Gradle's
Apache-HttpClient transport, which this path does not use.

**3. The failure is wrapped as `MetaDataParseException` during SAX parsing.**

Both triggers run inside `IvyXmlModuleDescriptorParser.Parser#parse()`, whose `withContent` block
wraps any exception: `catch (Exception e) { throw new MetaDataParseException("Ivy file", getResource(), e); }`
(`.../ivyresolve/parser/IvyXmlModuleDescriptorParser.java`, ~line 534).

**Net effect:** a **TLS/certificate failure** (`javax.net.ssl.SSLHandshakeException`) of the nested
fetch produces a causal chain with a `MetaDataParseException` and **no** `HttpErrorStatusCodeException`,
and — crucially — the exception is **not** a `java.net.SocketException`, so it is not retried or
disabled by the connectivity-failure path either. `isCriticalFailure` therefore returns `false`, the
first repository is never disabled, and fallback proceeds silently.

This is specific to non-`SocketException` transport failures. A **connection-refused**
(`java.net.ConnectException`, which *is* a `SocketException`) at the same endpoint is handled safely:
Gradle retries it, disables the repository, and fails the build — no fallback (see Controls). DNS
`UnknownHostException` is also a non-`SocketException` `IOException` and by the same logic would likely
fall back, but that is not PoC-proven here and is not asserted.

## Two triggers (same root cause, same fix)

1. **`<configurations><include url="https://…"/>`** — `IvyXmlModuleDescriptorParser.Parser#includeConfStarted`
   (~lines 831-840) → `UrlExternalResource.open(url)`.
2. **`<info><extends organisation=… module=… revision=… location="https://…"/>`** —
   `#extendsStarted` (~line 659) → `#parseOtherIvyFileOnFileSystem` (~lines 791-795) →
   `UrlExternalResource.open(url)`, attempted **before** repository-based parent resolution.

Both resolve an **absolute** URL via `relativeUrlResolver.getURL(...)` and fetch it inline during
parse, hitting the same wrap site. (A *relative* `include`/`extends` resolves against the local cached
descriptor `file:` URL and does not reach the network.)

## Attack scenario / threat model

Preconditions:

1. The victim build resolves a coordinate (dependency or plugin) whose **Ivy descriptor contains an
   absolute-URL `<include url>` or `<extends … location>`** from a first (trusted) repository.
2. A **later repository** declared in the same build (or `pluginManagement`) can serve the **same
   coordinate**.
3. No content filtering (`exclusiveContent`/`content {}`) or dependency verification pins the artifact.

An attacker who can make the nested sub-resource fetch **fail** — by interfering with its network path
(e.g. presenting an untrusted certificate, dropping/refusing the connection, or DNS manipulation), or
who merely benefits from an outage/expiry/misconfiguration at that endpoint — causes Gradle to skip
the first repository and resolve from the later repository. If the attacker controls or can publish to
the later repository, they substitute the artifact. For a **plugin**, the substituted code runs in
`Plugin.apply` during configuration, before any requested task.

The attacker must induce a **TLS/certificate-class** failure specifically (e.g. present an untrusted
certificate via a network position, or benefit from certificate expiry/misconfiguration) — merely
dropping or refusing the connection does **not** trigger the fallback (it is retried and the build
fails safely; see Controls).

## Impact

- **Dependency variant:** silent selection and download of a later repository's artifact for the same
  coordinate after the first repository's nested fetch fails; build succeeds (exit 0).
- **Plugin variant (code execution):** the later repository's plugin executes in `Plugin.apply` at
  configuration time. Demonstrated via a canary print; a real plugin runs arbitrary code on the build
  machine/CI.

## Proof of concept

Self-contained, local-only (three loopback HTTPS servers; synthetic fixtures; no external service).
Requires Python 3, OpenSSL, a JDK with `javac`/`keytool`, and an unpacked Gradle 9.9.2 at `GRADLE_HOME`.

```sh
export GRADLE_HOME=/absolute/path/to/gradle-9.9.2
python3 poc/prepare_tls.py
INCLUDE_MODE=tls RUN_BOTH=1 SWAP_SERVER_CERT=1 python3 poc/ivy-include-failure-probe.py   # dependency
python3 poc/plugin-fallback-probe.py                                                      # plugin RCE
```

The descriptor bytes are byte-identical across both phases (same SHA-256); the only change is the
include server's certificate (trusted → untrusted), restarted on the same port.

| Nested fetch | First (Ivy) repo | Later (Maven) repo | Result |
| --- | --- | --- | --- |
| Succeeds (trusted) | used | **0 requests** | first artifact; exit 0 |
| Fails (untrusted cert, same URL) | descriptor fetched | POM + JAR fetched | **later** artifact; exit 0 |

Plugin phase: trusted → `PLUGIN_APPLIED_TRUSTED`; untrusted → `PLUGIN_APPLIED_SECONDARY` (later
repo's code executed). `--debug` log shows `Using …:…:… from Maven repository 'maven'` →
`Discarding resolve failure.` → `MetaDataParseException … Caused by: SSLHandshakeException … PKIX path
validation failed`. See `poc/evidence/*-summary.json` and `*-run.log`.

**Controls (prove causality, the exception-type boundary, and the GHSA-j5m7-59rp-24f5 distinction):**

- **Direct** outer-repository TLS failure (`OUTER_BAD_CERT=1`) exits 1 with **no** fallback — the
  9.8.1 fix holds for the direct case; this nested path is distinct.
- **Connection-refused** at the nested endpoint (`INCLUDE_MODE=refused`, dead port) exits 1 with **no**
  fallback: the log shows retries (`Waiting 1000ms before next retry`), then
  `ConnectionFailureRepositoryDisabler … Repository … has been disabled … due to connectivity issues`,
  then `Could not resolve group:thing:1.0`. This proves the defect is an **exception-type
  classification gap** — a `SocketException` is retried/disabled correctly, while a non-`SocketException`
  `SSLHandshakeException` wrapped in `MetaDataParseException` is not — not a flaw in nested fetching
  generally.
- Dependency verification (`VERIFY_WRONG=1`) blocks the substituted plugin JAR and exits 1 before
  `Plugin.apply` runs — verification is an effective mitigation when it pins the artifact.

**Independent reproduction:** the TLS dependency fallback, the plugin code-execution variant, and the
connection-refused control were all reproduced from scratch on Gradle 9.9.2 / OpenJDK 21 (Linux),
separate from the original author's JDK 25 / macOS run.

## Suggested fix

In `ResolveExceptionAnalyzer#isCriticalFailure`, before returning `false` for `isUnusableMetadata`,
return `true` when a genuine transport failure appears anywhere in the causal chain. Gradle already
owns `NetworkingIssueVerifier#isLikelyTransientNetworkingIssue(Throwable)` (which recurses the chain)
but does not call it on this path. The specific gap, confirmed by the connection-refused control:
`NetworkingIssueVerifier` matches `SocketException` (so `ConnectException`/`SocketTimeoutException` are
already retried and disabled correctly) but **omits `javax.net.ssl.SSLException` and
`java.net.UnknownHostException`** — the non-`SocketException` transport failures that slip through to
the `MetaDataParseException` short-circuit. Treating those as critical closes both triggers at the root.

Supporting symptom: the debug log also shows `IllegalStateException: Can't overwrite cause with …
SSLHandshakeException`, a cause-chain-mangling during wrapping that hinders downstream inspection of
the underlying transport cause.

Suggested regression test: two HTTPS repositories, one fixed Ivy descriptor with a fixed absolute
include URL, a failure induced only at the include endpoint, and an assertion that the later
repository is never requested.

## Scope boundary (honest limitations)

- The vulnerable surface is confined to the Ivy parser's **absolute-URL** `<include>`/`<extends>`
  inline fetches. The **prevalence of absolute-URL config includes/extends in *published* Ivy
  metadata is unknown**; Apache Ivy normally inlines includes on publish. This is the main factor
  governing real-world exposure, and we do not claim it is common.
- **Not affected (verified by source inspection):** Maven parent/imported-BOM POMs (`PomReader` parses
  already-downloaded bytes locally and does not inline-fetch; parents/BOMs resolve as separate
  dependency resolutions where transport errors surface correctly) and Gradle Module Metadata
  (`.module`, self-contained).
- Reproduced on Gradle 9.9.2 under both OpenJDK 25/macOS (original) and OpenJDK 21/Linux (independent).
  The vulnerable case is a **TLS/certificate** failure (PoC-proven, dependency + plugin). The
  connection-refused case is a proven **safe control** (build fails, no fallback). DNS
  `UnknownHostException` is inferred (same exception-type logic) but not PoC-proven; HTTP-status
  behavior of the bare-`URLConnection` fetch is not tested. Only the TLS case is asserted as the vuln.

## Relationship to prior art

- **GHSA-j5m7-59rp-24f5** (direct SSL-connection fallback, fixed 9.8.1): the `OUTER_BAD_CERT=1` control
  confirms the direct case is fixed; this report is a distinct nested-sub-resource path that remains.
- **Issue #37163** (HTTP 403 fallback): a different error path.
- Public issue/PR searches for Ivy config-include/extends + `MetaDataParseException` + SSL/transport +
  repository fallback did not surface this exact path (as of the research date). Private reports are
  not visible, so originality cannot be guaranteed.

## CVSS rationale (reporter-assessed, provisional — not vendor-assigned)

`CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:H/SA:N` = **8.6 (High)**. Network vector;
high attack complexity and a present attack requirement (the metadata shape + the induced fetch
failure + a later repo with the coordinate); no privileges; passive user interaction (running the
build); high confidentiality/integrity via executed plugin code. The score is conditional on the
scope caveat above and is the reporter's assessment only.
