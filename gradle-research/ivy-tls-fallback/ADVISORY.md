# Security Advisory: Repository fallback after a nested Ivy metadata sub-resource TLS failure in Gradle

| | |
| --- | --- |
| **Reference** | CANDIDATE-04 (internal) |
| **Component** | Gradle build tool — dependency and plugin resolution |
| **Affected versions** | Confirmed on Gradle 9.9.2 |
| **Status** | Undisclosed draft — prepared for coordinated disclosure to the vendor |
| **Vulnerability type** | CWE-755 (Improper Handling of Exceptional Conditions); CWE-494 (Download of Code Without Integrity Check) |
| **Severity (reporter-assessed, provisional)** | CVSS v4.0 Base 8.6 (High) — `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:H/SA:N` |
| **CVE** | Not yet assigned (vendor/CNA to assign after triage) |
| **Document date** | 2026-12-04 |

---

## 1. Overview

Gradle classifies a direct TLS or transport failure to a configured repository as a fatal connectivity
error and disables that repository for the build (hardening introduced in 9.8.1, advisory
GHSA-j5m7-59rp-24f5). This advisory describes a distinct, related weakness that remains present in
Gradle 9.9.2.

When a reachable repository serves an Ivy module descriptor that references a remote sub-resource
*during descriptor parsing* — through `<configurations><include url="https://…"/>` or
`<info><extends … location="https://…"/>` — a TLS/certificate failure while fetching that sub-resource
is wrapped as a `MetaDataParseException`. Gradle's failure classifier interprets the wrapped error as
*malformed metadata* rather than a transport failure. As a result the first repository is not disabled,
the error is discarded, and the same coordinate is resolved from a later, less-trusted repository
declared in the build. For plugin resolution, the later repository's code executes in `Plugin.apply`
during build configuration, before any requested task runs.

The selected artifact can therefore change after a TLS failure in a resource required by the first
repository's metadata, with no build failure.

## 2. Affected versions

Confirmed by reproduction on Gradle 9.9.2. The mechanism predates the 9.8.1 direct-TLS fix; other
versions have not been tested. No fixed version exists.

## 3. Technical description

The root cause is in the failure classifier, not in the Ivy parser.

**3.1 The classifier recognizes transport failures only when they arrive as
`HttpErrorStatusCodeException`.**
`org.gradle.internal.resolve.ResolveExceptionAnalyzer#isCriticalFailure` (source HEAD `767e7480`):

```java
public static boolean isCriticalFailure(Throwable throwable) {
    HttpErrorStatusCodeException httpError = findCause(HttpErrorStatusCodeException.class, throwable);
    if (httpError != null) {
        return indicatesUnusableRepository(httpError);
    }
    if (isUnusableMetadata(throwable)) {   // a MetaDataParseException anywhere in the chain
        return false;                       // => treated as non-critical
    }
    return true;
}
```

`ConnectionFailureRepositoryDisabler#tryDisableRepository` disables a repository only when
`isCriticalFailure(reason)` returns true (or retries are exhausted). A non-critical result leaves the
repository enabled; `RepositoryChainComponentMetaDataResolver` then consults the next repository and
discards the first failure once the coordinate is matched.

**3.2 The nested sub-resource fetch cannot produce `HttpErrorStatusCodeException`.**
`<include url>` and `<extends location>` sub-resources are fetched by
`org.gradle.internal.resource.transfer.UrlExternalResource#openResource`, which opens a bare
`java.net.URLConnection`. Its failures surface as raw `java.net`/`javax.net` exceptions.
`HttpErrorStatusCodeException` is produced only by Gradle's Apache-HttpClient transport, which this
code path does not use.

**3.3 The failure is wrapped as `MetaDataParseException` during parsing.**
Both triggers execute inside `IvyXmlModuleDescriptorParser.Parser#parse()`, whose content handler wraps
any exception: `catch (Exception e) { throw new MetaDataParseException("Ivy file", getResource(), e); }`.

Consequently, a TLS failure of the nested fetch yields a causal chain that contains a
`MetaDataParseException` and no `HttpErrorStatusCodeException`. `isCriticalFailure` returns `false`, the
repository is not disabled, and resolution falls back to a later repository.

## 4. Failure-type dependency

The fallback is specific to the type of the underlying transport exception:

- **TLS/certificate failure (`javax.net.ssl.SSLHandshakeException`): fallback occurs.** This exception
  is an `SSLException`/`IOException` and is not a `SocketException`, so
  `NetworkingIssueVerifier#isLikelyTransientNetworkingIssue` does not classify it as a transient
  connectivity issue. It is not retried and not disabled, and reaches the `MetaDataParseException`
  short-circuit described above.
- **Connection refused (`java.net.ConnectException`): no fallback.** This exception is a
  `SocketException`, so Gradle retries the access, then disables the repository as a connectivity
  failure and fails the build. This case is handled safely and is used below as a control.

The defect is therefore an exception-type classification gap affecting non-`SocketException` transport
failures. TLS/certificate failures are the demonstrated case. DNS resolution failures
(`java.net.UnknownHostException`) are also non-`SocketException` `IOException`s and are expected to
behave identically, but this has not been demonstrated and is not asserted here.

## 5. Triggers

Two descriptor constructs reach the same wrapping site through the same bare-`URLConnection` fetch:

1. `<configurations><include url="https://…"/>` — `IvyXmlModuleDescriptorParser.Parser#includeConfStarted`.
2. `<info><extends organisation=… module=… revision=… location="https://…"/>` —
   `#extendsStarted` → `#parseOtherIvyFileOnFileSystem`, attempted before repository-based parent
   resolution.

Both fetch an absolute URL inline during parsing. A relative `include`/`extends` resolves against the
local cached descriptor (`file:` URL) and does not reach the network.

## 6. Attack scenario

Preconditions:

1. The build resolves a coordinate whose Ivy descriptor, served by a first (trusted) repository,
   contains an absolute-URL `<include url>` or `<extends location>`.
2. A later repository declared in the same build (or in `pluginManagement.repositories`) can serve the
   same coordinate.
3. No content filtering (`exclusiveContent` / repository `content {}`) and no dependency verification
   pins the artifact.

An attacker who can induce a TLS/certificate-class failure at the sub-resource endpoint — for example
by presenting an untrusted certificate from a network position, or by benefiting from certificate
expiry or misconfiguration at that endpoint — causes Gradle to skip the first repository and resolve
the coordinate from the later repository. If the attacker controls, or can publish to, the later
repository, the artifact is substituted. Merely dropping or refusing the connection does not trigger
the behaviour (see Section 4).

## 7. Impact

- **Dependency resolution:** silent selection and download of a later repository's artifact for the
  same coordinate after the first repository's nested fetch fails. The build completes successfully.
- **Plugin resolution:** the later repository's plugin executes in `Plugin.apply` during configuration,
  before any requested task. This constitutes arbitrary code execution on the build or CI host.

## 8. Proof of concept

The proof of concept is self-contained and local only. It starts three loopback HTTPS servers (the
first Ivy repository, the later Maven repository, and the configuration-include endpoint), uses
synthetic fixtures, and contacts no external service. It requires Python 3, OpenSSL, a JDK with
`javac` and `keytool`, and a Gradle 9.9.2 distribution referenced by `GRADLE_HOME`.

```sh
export GRADLE_HOME=/absolute/path/to/gradle-9.9.2
python3 poc/prepare_tls.py
INCLUDE_MODE=tls RUN_BOTH=1 SWAP_SERVER_CERT=1 python3 poc/ivy-include-failure-probe.py   # dependency variant
python3 poc/plugin-fallback-probe.py                                                      # plugin variant
INCLUDE_MODE=refused python3 poc/ivy-include-failure-probe.py                             # connection-refused control
```

The descriptor bytes are identical across the trusted and untrusted phases (same SHA-256); only the
include endpoint's certificate changes, and it is restarted on the same port. Separate Gradle user
homes prevent cache reuse.

## 9. Verification

The finding was reproduced independently on Gradle 9.9.2 with OpenJDK 21 on Linux, separate from the
original environment (OpenJDK 25 on macOS). The exception message text differs by JDK; the behaviour
does not.

| Scenario | Exit | Result | Fallback |
| --- | ---: | --- | --- |
| Dependency — include TLS trusted | 0 | First repository used; later repository receives no requests | No |
| Dependency — include TLS untrusted (same URL, same descriptor SHA-256) | 0 | Later repository's artifact selected | Yes |
| Plugin — include TLS trusted | 0 | `PLUGIN_APPLIED_TRUSTED`; later repository receives no requests | No |
| Plugin — include TLS untrusted | 0 | `PLUGIN_APPLIED_SECONDARY` executed (later repository's code ran) | Yes |
| Dependency — include connection refused | 1 | Build fails; later repository receives no requests | No (control) |

The untrusted-TLS debug log records `Using …:…:… from Maven repository 'maven'`, then
`Discarding resolve failure.`, then `MetaDataParseException … Caused by: SSLHandshakeException … PKIX
path validation failed`. Evidence files accompany this advisory (Appendix A).

Additional controls:

- A direct TLS failure to the outer repository (`OUTER_BAD_CERT=1`) exits with an error and performs no
  fallback, confirming that the 9.8.1 fix holds for the direct case and that this nested path is
  distinct.
- Dependency verification with a mismatched checksum (`VERIFY_WRONG=1`) rejects the substituted plugin
  artifact and fails the build before `Plugin.apply` executes.

## 10. Remediation

Recommended fix (single change, at the classifier): in `ResolveExceptionAnalyzer#isCriticalFailure`,
before returning `false` for `isUnusableMetadata`, return `true` when a genuine transport failure is
present anywhere in the causal chain. Gradle already provides
`NetworkingIssueVerifier#isLikelyTransientNetworkingIssue(Throwable)`, which recurses the chain, but it
is not consulted on this path. That helper matches `SocketException` (so `ConnectException` and
`SocketTimeoutException` are already handled) but omits `javax.net.ssl.SSLException` and
`java.net.UnknownHostException`; these should be treated as critical. The change closes both triggers
at the root, independent of which descriptor construct initiated the fetch.

A related defect observed during wrapping — `IllegalStateException: Can't overwrite cause with …
SSLHandshakeException` — mangles the causal chain and should be addressed so the underlying transport
cause remains inspectable.

Suggested regression test: two HTTPS repositories, one fixed Ivy descriptor with a fixed absolute
include URL, a failure induced only at the include endpoint, and an assertion that the later repository
is never requested after the failure.

## 11. Mitigations for users

Pending a fix, the following reduce or eliminate exposure:

- Enable **dependency verification** (checksum/signature pinning). The control in Section 9 confirms it
  blocks the substituted artifact before execution.
- Apply **repository content filtering** (`exclusiveContent` / `content {}`) so each coordinate is
  served by exactly one repository, removing the ambiguity that fallback relies on.
- Prefer single-source repository configurations for plugins and avoid declaring overlapping
  less-trusted repositories.

## 12. Scope and limitations

- The affected surface is limited to the Ivy parser's absolute-URL `<include>` and `<extends>` inline
  fetches. The prevalence of absolute-URL configuration includes/extends in published Ivy metadata is
  not established; Apache Ivy normally inlines included configuration files on publication. This is the
  primary factor governing real-world exposure and is not claimed to be common.
- Not affected, verified by source inspection: Maven parent and imported-BOM POMs (parsed from
  already-downloaded bytes; parents and BOMs resolve as separate dependency resolutions where transport
  errors are classified correctly) and Gradle Module Metadata (`.module`, self-contained).
- Only the TLS/certificate case is asserted. The DNS case is inferred from the exception hierarchy and
  not demonstrated. HTTP status-code behaviour of the bare-`URLConnection` fetch was not tested.

## 13. Severity assessment

Reporter-assessed, provisional, and not vendor-assigned:
`CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:H/SA:N` = **8.6 (High)**. Network vector; high
attack complexity; a present attack requirement (the descriptor shape, an induced TLS failure, and a
later repository carrying the coordinate); no privileges required; passive user interaction (running
the build); high confidentiality and integrity impact through executed plugin code. The score is
conditional on the scope limitations in Section 12.

## 14. Related advisories and prior art

- **GHSA-j5m7-59rp-24f5** — failure to disable repositories on direct SSL connection errors, fixed in
  9.8.1. The direct-TLS control confirms that fix remains effective; this advisory concerns a distinct
  nested sub-resource path.
- **Issue #37163** — HTTP 403 fallback, a different error path.

Public issue and pull-request searches did not identify this specific path. Private reports are not
visible, so originality cannot be guaranteed.

## 15. Coordinated disclosure

This advisory is prepared for submission through Gradle's private vulnerability reporting process
(GitHub Security Advisory on `gradle/gradle`). It has not been submitted. It should remain confidential
until the vendor has triaged and, if accepted, released a fix. The CVE identifier, if any, will be
assigned by the vendor or a CNA.

---

### Appendix A — Evidence

- `poc/` — reproduction scripts (`prepare_tls.py`, `ivy-include-failure-probe.py`,
  `plugin-fallback-probe.py`).
- `poc/evidence/` — original run summaries and debug logs.
- `poc/evidence/verify-2026-11-28-jdk21/` — independent verification summaries and debug logs
  (Gradle 9.9.2 / OpenJDK 21). Workstation paths have been redacted.
