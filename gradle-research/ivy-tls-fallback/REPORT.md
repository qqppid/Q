# Private draft: nested Ivy configuration include TLS failure permits fallback to a later repository

Status: Reproduced locally on Gradle 9.9.2, including execution of a later repository's test plugin during `Plugin.apply`. Potential high-severity dependency-confusion variant. Public duplicate search found no exact report; private reports and maintainer triage are unknown. Keep private pending coordinated disclosure.

## Summary

Gradle correctly stops dependency resolution when the TLS handshake to a configured repository fails. However, when an otherwise reachable HTTPS Ivy repository serves a normal descriptor containing `<configurations><include url="https://..."/></configurations>`, a TLS certificate failure at that included URL is wrapped as a `MetaDataParseException`. Gradle treats the wrapped failure as malformed metadata, leaves the first repository enabled, discards its error once a later repository resolves the same coordinate, and downloads that later repository's artifact. This can change the selected artifact after a TLS failure in a resource required by the first repository's metadata.

The descriptor and both configured repositories remain unchanged in the controlled reproduction. Only the nested include server's certificate changes from trusted to untrusted while the include URL and client truststore remain fixed.

## Tested version and relevant code

- Runtime: Gradle 9.9.2 on macOS with OpenJDK 25.0.4. Source checkout: `gradle/gradle` master `0f1307feb2c8846c1226d08c64d69a643f34f595` (2026-11-27). Other versions have not been tested.
- `platforms/software/dependency-management/src/main/java/org/gradle/api/internal/artifacts/ivyservice/ivyresolve/parser/IvyXmlModuleDescriptorParser.java:831-841` loads the descriptor's configuration include URL. `UrlExternalResource.java:68-74` opens it through `URLConnection`.
- The parser wraps an exception raised during that load in `MetaDataParseException` at `IvyXmlModuleDescriptorParser.java:527-537`; `AbstractModuleDescriptorParser.java:48-54` also wraps parser exceptions.
- `ResolveExceptionAnalyzer.java:26-42` treats 5xx/408/429 HTTP errors as critical, but returns `false` for a `MetaDataParseException` when no `HttpErrorStatusCodeException` is in its cause chain. The nested `SSLHandshakeException` therefore does not disable the first repository.
- `ErrorHandlingModuleComponentRepository.java:266-275` and `ConnectionFailureRepositoryDisabler.java:49-63` leave this non-transient, noncritical failure without a repository disable. `RepositoryChainComponentMetaDataResolver.java:164-184` then considers the next repository and `:113-121` discards the first failure after finding a match.

## Local reproduction

From this directory, with Python 3, OpenSSL, and the Gradle 9.9.2 binary at the path in the script:

```sh
INCLUDE_MODE=tls RUN_BOTH=1 SWAP_SERVER_CERT=1 python3 ivy-include-failure-probe.py
```

The script starts three loopback HTTPS servers: the first trusted Ivy repository, the later repository, and the Ivy configuration include server. The client uses the same test truststore for both builds, and the first and later repositories keep the same trusted certificates. After the first build, the script restarts only the include server on the same port with a different self-signed certificate. Separate Gradle user homes prevent a cache hit from hiding the request. The first repository's descriptor bytes have the same SHA-256 in both phases.

Observed in the latest run:

| Nested include TLS | First repository | Later repository | Selected JAR marker | Build |
| --- | --- | --- | --- | --- |
| Trusted certificate | Ivy XML and JAR fetched | No request | `trusted-first-repository` | Exit 0 |
| Untrusted certificate, same URL | Ivy XML fetched | POM and JAR fetched | `untrusted-secondary-repository` | Exit 0 |

Both phase summaries record descriptor SHA-256 `f5dafe67c239da9fe0a69f6544e9280c7c4387aed284b67f6bb496d9a45c1d3f` and include URL `https://127.0.0.1:56142/configs.xml`. See `ivy-include-tls-trusted-summary.json`, `ivy-include-tls-untrusted-summary.json`, and corresponding `*-run.log` files. The untrusted-phase debug log records `Using group:thing:1.0 from Maven repository 'maven'`, `Discarding resolve failure`, then a `MetaDataParseException` caused by an `SSLHandshakeException` / PKIX certificate path failure.

Direct-repository TLS failure behaves differently:

```sh
INCLUDE_MODE=tls TRUST_INCLUDE=1 OUTER_BAD_CERT=1 python3 ivy-include-failure-probe.py
```

This control exits 1 and the later repository receives no requests. Its summary is `ivy-include-tls-outerbad-summary.json`.

## Plugin resolution and execution reproduction

The same failure reaches plugin resolution through `pluginManagement.repositories` and `plugins {}`. Run:

```sh
python3 plugin-fallback-probe.py
```

The fixed `settings.gradle` declares an HTTPS Ivy repository first and an HTTPS Maven repository second. The fixed `build.gradle` requests `id 'probe.marker' version '1.0'`. The first repository serves a marker Ivy descriptor whose configuration includes the nested HTTPS URL, plus a harmless plugin whose `Plugin.apply` prints `PLUGIN_APPLIED_TRUSTED`. The second repository serves a marker POM and a different harmless plugin whose `Plugin.apply` prints `PLUGIN_APPLIED_SECONDARY`. Both plugin JARs are compiled locally; neither reads secrets or performs external actions.

| Nested include TLS | First repository | Later repository | Observed `Plugin.apply` | Build |
| --- | --- | --- | --- | --- |
| Trusted certificate | Marker, implementation metadata, and JAR fetched | No request | `PLUGIN_APPLIED_TRUSTED` | Exit 0 |
| Untrusted certificate, same URL | Marker Ivy descriptor fetched | Marker POM and implementation JAR fetched | `PLUGIN_APPLIED_SECONDARY` | Exit 0 |

`plugin-trusted-summary.json` and `plugin-untrusted-summary.json` record the same marker-descriptor SHA-256 `aa663cac52511a8366b6af48e101e04103434ab97b11286d9e0cbd43d67580cf`, settings SHA-256 `50404af77f612468c96282526dbf74f062ac60674372d252bf9c68e7bee2f07d`, and build SHA-256 `0c48aa34690f31f1204a9b2cd2771ec3cbc48e5f218012f264352ca72ab6e580`. The client truststore and include URL are unchanged. In `plugin-untrusted-run.log`, Gradle logs selection of the Maven marker and discards the first Ivy parse failure; the `PLUGIN_APPLIED_SECONDARY` output proves that code from the later repository ran during build configuration. The marker artifact and plugin class are synthetic test fixtures; this demonstrates reachability, not the prevalence of Ivy-based plugin markers.

Dependency verification prevents execution when it pins the selected artifact. Running `VERIFY_WRONG=1 python3 plugin-fallback-probe.py` writes correct checksums for the fixture metadata and a deliberately wrong checksum for each implementation JAR. In the untrusted nested-TLS phase, Gradle reports that `secondary-plugin-1.0.jar` failed verification and exits 1 before `PLUGIN_APPLIED_SECONDARY` appears. The corresponding evidence is `plugin-untrusted-verifywrong-summary.json` and `plugin-untrusted-verifywrong-run.log`.

## Threat model and impact

The first Ivy repository and its descriptor are trusted and unchanged. It legitimately references an HTTPS configuration include. An attacker able to make that include endpoint present an untrusted certificate, for example by interfering with its network path, can cause Gradle to skip the first repository. If the attacker can also publish the same coordinate in a later, less-trusted repository declared by the build, Gradle may select and execute that later artifact without a build failure. The plugin variant demonstrates execution in `Plugin.apply` during configuration, before the requested task runs. A configuration or expiry mistake at the include endpoint can create the same failure condition; an attacker controlling the later repository could then exploit it.

This requires a descriptor with a configuration include, a later repository with the coordinate, and no strict content filtering or dependency verification that rejects the alternate artifact. [Apache Ivy's published `configurations/include` reference](https://ant.apache.org/ivy/history/master/ivyfile/include.html) documents a `file` attribute and says normal Ivy delivery inlines included configuration files into published descriptors. Gradle's parser also accepts a `url` attribute in a remotely fetched descriptor, as the local tests prove, but the prevalence of such remote `url` includes in real published Ivy metadata is unknown. The dependency test shows artifact selection and download; the plugin test shows execution of a harmless `Plugin.apply`. Neither test uses production repositories.

## Novelty boundary

The public [GHSA-j5m7-59rp-24f5](https://github.com/gradle/gradle/security/advisories/GHSA-j5m7-59rp-24f5) covered failure to disable repositories on direct SSL connection errors and was patched in Gradle 9.8.1. The direct-TLS control above confirms that behavior is fixed in 9.9.2; nested include TLS errors still permit fallback because the parser changes their exception type. Public Gradle issue/PR searches for Ivy configuration include, `MetaDataParseException`, SSL handshake, and repository fallback did not find this exact path as of 2026-11-27. The public [issue #37163](https://github.com/gradle/gradle/issues/37163) concerns HTTP 403 fallback, a different error path. Private disclosures are not visible, so originality cannot be confirmed.

## Suggested fix

Preserve the network failure cause when parsing remote Ivy configuration includes, and classify nested TLS/connection errors as repository-fatal before treating a `MetaDataParseException` as ordinary malformed metadata. Add an integration test with two HTTPS repositories, one fixed Ivy descriptor and include URL, a certificate change only at the include server, and an assertion that the later repository is never requested after the TLS failure.

## Disclosure

Prepared for the user to submit through Gradle's official private disclosure channel after review. No report was sent.

## Provisional CVSS

Researcher-assessed **CVSS v4.0 Base 8.6 (High)**: `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:H/SA:N`. This follows Gradle's published direct-TLS-fallback impact profile while applying it to the narrower, reproduced nested Ivy include path. The TLS disruption is an external attack requirement. This is not a Gradle-assigned severity. See [the shared scoring rationale](../CVSS_ASSESSMENT.md).
