# Additional findings — source analysis of the classifier root cause

Source: `gradle/gradle` shallow clone, HEAD `767e7480` (analyzed 2026-11-28). Paths below are
current tree locations (the original report's line numbers predate this checkout).

These extend CANDIDATE-04. The headline: **the defect is in the failure *classifier*, not in the
Ivy parser.** The Ivy `<include url>` path in the report is one trigger of a broader misclassification.

---

## Finding A — the boundary is the exception TYPE: non-`SocketException` transport failures (TLS) fall back; `SocketException` ones (connection-refused) are handled safely

> CORRECTED 2026-11-28 after direct reproduction. My earlier "any failure falls back" claim was
> WRONG — `INCLUDE_MODE=refused` fails the build (exit 1), it does not fall back. See `VERIFICATION.md`.

`ResolveExceptionAnalyzer.isCriticalFailure`
(`platforms/software/dependency-management/src/main/java/org/gradle/internal/resolve/ResolveExceptionAnalyzer.java`):

```java
public static boolean isCriticalFailure(Throwable throwable) {
    HttpErrorStatusCodeException httpError = findCause(HttpErrorStatusCodeException.class, throwable);
    if (httpError != null) return indicatesUnusableRepository(httpError);
    if (isUnusableMetadata(throwable)) return false;   // MetaDataParseException anywhere => NOT critical
    return true;
}
```

The nested include/extends resource is fetched by
`UrlExternalResource.open(...)` (`platforms/.../internal/resource/transfer/UrlExternalResource.java`),
which opens a **bare `java.net.URLConnection`** and, on `getInputStream()`, throws raw
`java.net`/`javax.net` exceptions wrapped by `ResourceExceptions.getFailed(...)`. That path **never
produces a `HttpErrorStatusCodeException`** — that type is only minted by Gradle's Apache-HttpClient
transport, which `UrlExternalResource` does not use.

But not every nested-fetch failure reaches branch 2, because an earlier layer handles some of them.
Empirically (direct repro, `VERIFICATION.md`):

- **`javax.net.ssl.SSLHandshakeException` (TLS/certificate) → falls back (VULNERABLE).** It is an
  `SSLException`/`IOException`, **not** a `SocketException`, so
  `NetworkingIssueVerifier.isLikelyTransientNetworkingIssue(...)` returns false → it is **not retried**
  and **not disabled** → it reaches `isCriticalFailure`, where the wrapping `MetaDataParseException`
  short-circuit returns `false` (non-critical) → silent fallback, exit 0.
- **`java.net.ConnectException` (connection refused) → build fails, no fallback (SAFE).** It **is** a
  `SocketException`, so it is treated as a transient connectivity issue → Gradle **retries** it
  (`ErrorHandlingModuleComponentRepository…: Waiting 1000ms before next retry`), then disables the
  repository (`ConnectionFailureRepositoryDisabler: Repository … has been disabled … due to
  connectivity issues`), and the resolution **fails hard** (exit 1). Fallback never happens.

So the precise boundary is the **exception type**: a transport failure that is *not* a
`SocketException` and is *not* an `HttpErrorStatusCodeException`, once wrapped in
`MetaDataParseException`, is misclassified as malformed metadata and triggers fallback. TLS/certificate
failures are the clear case (PoC-proven). DNS `UnknownHostException` is also a non-`SocketException`
`IOException`, so by the same logic it likely falls back too — **untested here; do not assert without a PoC.**

**Impact vs. the report:** this does NOT broaden the attack to generic connectivity loss (I was wrong
about that). It *confirms and sharpens* the report's TLS framing: the attacker must induce a
TLS/certificate-class failure specifically (untrusted cert via MITM, protocol failure, expiry/
misconfig), not merely drop the connection. AT:P (cert manipulation) stands.

**Evidence status:** TLS dependency + plugin fallback, and the connection-refused control, are all
reproduced directly on Gradle 9.9.2 / JDK 21 — see `VERIFICATION.md` and
`evidence/verify-2026-11-28-jdk21/`.

## Finding B — second trigger in the same parser: `<extends location="https://…">`

`IvyXmlModuleDescriptorParser.Parser.extendsStarted` → `parseOtherIvyFileOnFileSystem`
(same file, parent/`<extends>` handling):

```java
String location = elvis(attributes.getValue("location"), "../ivy.xml");
...
parent = parseOtherIvyFileOnFileSystem(location);   // tried FIRST, before repository resolution
...
private ModuleDescriptor parseOtherIvyFileOnFileSystem(String location) {
    URL url = relativeUrlResolver.getURL(descriptorURL, location);
    ExternalResource resource = UrlExternalResource.open(url);   // same bare-URLConnection fetch
    ...
}
```

When `<info><extends … location="https://…"/>` carries an **absolute URL**, `relativeUrlResolver`
returns it as-is and `UrlExternalResource.open` fetches it inline during SAX parse. Any failure is
caught at the parser's `catch (Exception e) { throw new MetaDataParseException("Ivy file", …) }`
(the `parse()` method's `withContent` block) — identical to the `<include url>` path. So the parent-
descriptor (`extends`) mechanism is a **second, independent trigger of the same classifier bug**.

This matters for framing: it proves the issue is a systemic classifier flaw reachable from multiple
parser features, not a one-off in `<configurations><include>`. (Same prevalence caveat: a *relative*
`location` resolves against the local cached descriptor `file:` URL and does not hit the network;
only an absolute-URL `location` in published metadata triggers it.)

## Finding C — the fix the codebase already has but doesn't call here

`NetworkingIssueVerifier.isLikelyTransientNetworkingIssue(Throwable)`
(`platforms/.../repositories/transport/NetworkingIssueVerifier.java`) already recurses the full causal
chain and detects `SocketException` / `SocketTimeoutException` / `NoHttpResponseException` /
`ConnectionClosedException`. **`ResolveExceptionAnalyzer.isCriticalFailure` never calls it on the
non-HTTP path**, and the `MetaDataParseException` short-circuit (`return false`) executes *before* any
transport check.

Precise fix (sharper than the report's prose): in `isCriticalFailure`, before returning `false` for
`isUnusableMetadata`, return `true` if a genuine transport exception is present anywhere in the chain.
The real gap, confirmed by the connection-refused control (Finding A): `NetworkingIssueVerifier`
matches `SocketException` (so `ConnectException`, `SocketTimeoutException` etc. are already handled —
retried and disabled), but **omits `javax.net.ssl.SSLException` and `java.net.UnknownHostException`**,
the non-`SocketException` transport failures. Those are exactly the ones that slip through to the
`MetaDataParseException` short-circuit and fall back. Fixing the classifier to treat those as critical
closes Finding A and Finding B at the root (one change), independent of which parser feature fetched
the resource.

Supporting symptom already in the logs: `evidence/ivy-include-tls-untrusted-run.log` shows
`IllegalStateException: Can't overwrite cause with … SSLHandshakeException` — a cause-chain-mangling
during wrapping that helps explain why the TLS cause is not cleanly inspectable downstream.

## Finding D — negative results (scope-limiting, keeps us honest)

Checked and ruled out as siblings:

- **Maven parent / imported-BOM POMs are NOT vulnerable.** `PomReader`'s `withContent` only does a
  *local* `parseToDom` of already-downloaded bytes; it reads `<parent>` GAV from the DOM but does not
  inline-fetch over the network. Parent/import POMs are resolved as separate dependency resolutions,
  where transport exceptions surface intact and are classified correctly. (This is the lead that, if
  it had held, would have solved the prevalence problem — it does not.)
- **Gradle Module Metadata (`.module`) is self-contained** — `GradleModuleMetadataParser` does no
  inline remote sub-resource fetch, so its `MetaDataParseException` only wraps local parse errors.

Net: the vulnerable surface is confined to the Ivy parser's `<include url>` and `<extends location>`
**absolute-URL** inline fetches. The real-world prevalence of absolute-URL includes/extends in
*published* Ivy metadata remains the central open question (see `DISCLOSURE.md` checklist item #1).

---

## What this changes for the disclosure

1. Re-center the report on the **classifier** (`ResolveExceptionAnalyzer` + `UrlExternalResource`'s
   bare `URLConnection`), with Ivy `<include>`/`<extends>` as two triggers — stronger and more general
   than "nested TLS include."
2. Keep the **TLS/certificate framing** and add the **connection-refused control** (Finding A): it
   proves the defect is an exception-type classification gap, not nested fetching in general, and it
   localizes the fix to non-`SocketException` transport failures (`SSLException`/`UnknownHostException`).
3. Offer the **one-change root fix** (Finding C) with the exact missing call and the exception types to add.
4. Keep Finding D visible so triage sees the honest scope boundary.
