# Independent verification — run directly, 2026-11-28

Reproduced the PoC from scratch in a clean environment (not the original author's machine).

- **Gradle:** 9.9.2 (downloaded from `services.gradle.org`, verified `gradle --version`)
- **JVM:** OpenJDK 21.0.13.1 (original report used JDK 25 — mechanism is JVM-independent; only the
  PKIX message text differs)
- **OS:** Linux (cloud container); OpenSSL 3.0.13, Python 3.13
- Evidence: `poc/evidence/verify-2026-11-28-jdk21/` (summaries + key `--debug` logs; workdir paths scrubbed)

## Results

| Run | Command | Exit | Selected / executed | Fallback? |
| --- | --- | ---: | --- | --- |
| Dep, include TLS **trusted** | `INCLUDE_MODE=tls RUN_BOTH=1 SWAP_SERVER_CERT=1 …` | 0 | `trusted-first-repository`; 2nd repo **0 requests** | no |
| Dep, include TLS **untrusted** (same URL, same descriptor SHA) | ″ | 0 | `untrusted-secondary-repository`; 2nd repo served POM+JAR | **yes** |
| Plugin, include TLS **trusted** | `python3 plugin-fallback-probe.py` | 0 | `PLUGIN_APPLIED_TRUSTED`; 2nd repo 0 requests | no |
| Plugin, include TLS **untrusted** | ″ | 0 | **`PLUGIN_APPLIED_SECONDARY` executed**; 2nd repo 4 requests | **yes (code ran)** |
| Dep, include **connection-refused** (dead port) | `INCLUDE_MODE=refused …` | **1** | build FAILED, 2nd repo **0 requests** | **no (safe)** |

Descriptor bytes byte-identical across the TLS trusted/untrusted phases (`descriptor_sha256`
`c05203e1…`). The TLS-untrusted log shows `Using group:thing:1.0 from Maven repository 'maven'` →
`Discarding resolve failure.` → `MetaDataParseException … Caused by: SSLHandshakeException … PKIX path
validation failed`. The plugin-untrusted log shows the same discard + `PLUGIN_APPLIED_SECONDARY`.

## The connection-refused run is the key discovery (corrects earlier Finding A)

The `INCLUDE_MODE=refused` run was expected (by my earlier code-only reasoning) to also fall back.
**It does not — and that is important.** The log shows Gradle *retries* the repository
(`Error while accessing remote repository ivy. Waiting 1000ms before next retry. 2 retries left`),
then disables it (`ConnectionFailureRepositoryDisabler … Repository … has been disabled … due to
connectivity issues`), then the build **fails** (`exit 1`, `Could not resolve group:thing:1.0`), with
**no** fallback to the second repository.

Why the two cases diverge — the precise vulnerability boundary:

- `java.net.ConnectException` **is a `java.net.SocketException`**, so
  `NetworkingIssueVerifier.isLikelyTransientNetworkingIssue(...)` returns true → Gradle retries, then
  disables the repo as a connectivity failure (`maxRetriesExceeded`) → resolution fails hard. **Safe.**
- `javax.net.ssl.SSLHandshakeException` is **not** a `SocketException` (it is an `SSLException` /
  `IOException`), so it is **not** treated as transient, is **not** retried, and is **not** disabled;
  it falls through to `ResolveExceptionAnalyzer.isCriticalFailure`, where the wrapping
  `MetaDataParseException` makes it non-critical → silent fallback. **Vulnerable.**

So the defect is specifically the **non-`SocketException` transport failures** (TLS/certificate
failures, and by the same logic DNS `UnknownHostException` — untested here) that reach the
`MetaDataParseException` short-circuit. The original report's TLS focus was correct; my "any failure"
broadening was wrong and has been removed. The connection-refused run now serves as a **control** that
sharply localizes both the bug and the fix.
