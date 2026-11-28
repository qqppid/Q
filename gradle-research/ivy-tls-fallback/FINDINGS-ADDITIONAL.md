# Additional findings — source analysis of the classifier root cause

Source: `gradle/gradle` shallow clone, HEAD `767e7480` (analyzed 2026-11-28). Paths below are
current tree locations (the original report's line numbers predate this checkout).

These extend CANDIDATE-04. The headline: **the defect is in the failure *classifier*, not in the
Ivy parser.** The Ivy `<include url>` path in the report is one trigger of a broader misclassification.

---

## Finding A — the misclassification covers the ENTIRE failure spectrum of the nested fetch, not just TLS (strongest)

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

Consequence: for *any* failure of the nested fetch — TLS handshake failure, DNS/`UnknownHostException`,
`ConnectException` (connection refused), `SocketTimeoutException`, connection reset, **and even HTTP
4xx/5xx** — the chain contains a `MetaDataParseException` and **no** `HttpErrorStatusCodeException`.
So branch 1 is skipped, branch 2 returns `false` (non-critical), the first repository is never
disabled, and resolution falls back to a later repository.

**Impact vs. the report:** the report scopes this to TLS and to a network-positioned attacker who can
swap/degrade the cert (AT:P, cert manipulation). Finding A shows the precondition is weaker — an
attacker (or mere outage/DNS failure/misconfig) that makes the include endpoint *unreachable at all*
yields the same fallback. Connection-refused / DNS failure can be easier to induce than a cert swap
in some positions. This broadens the attack and pushes the AC/AT discussion toward "easier than the
report states," not harder.

**Evidence status:** TLS is PoC-proven in `evidence/`. The non-TLS variants are inferred from code.
Note the dependency PoC already ships a connection-refused mode: `ivy-include-failure-probe.py`
defaults to `INCLUDE_MODE=refused` (points the include at a dead loopback port). Capturing that run
would empirically confirm the connection-refused variant. **TODO: capture `INCLUDE_MODE=refused` evidence.**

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
Secondary gap: `NetworkingIssueVerifier` itself omits `javax.net.ssl.SSLException`,
`java.net.UnknownHostException`, and `java.net.ConnectException` — so even retry/criticality coverage
under-counts TLS and DNS. Fixing both closes Finding A and Finding B at the root (one classifier
change), independent of which parser feature fetched the resource.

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
2. Add the **connection-refused / non-TLS** framing (Finding A) — it weakens the attacker precondition.
3. Offer the **one-line root fix** (Finding C) with the exact missing call and the exception types to add.
4. Keep Finding D visible so triage sees the honest scope boundary.
