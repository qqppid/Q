# Candidate 04: nested Ivy include TLS failure selects a later plugin repository

This self-contained, local-only PoC targets **Gradle 9.9.2**. It starts three HTTPS servers bound to `127.0.0.1`: a trusted Ivy plugin repository, a later Maven plugin repository, and the Ivy descriptor's configuration-include endpoint. No Gradle or third-party service is contacted. Test artifacts only print a canary from `Plugin.apply`.

## Requirements

- macOS or Linux with Python 3, OpenSSL, a JDK with `javac` and `keytool` on `PATH`, and an unpacked Gradle 9.9.2 distribution.
- `GRADLE_HOME` set to the root of that distribution (containing `bin/gradle` and `lib/gradle-core-api-9.9.2.jar`).

```sh
export GRADLE_HOME=/absolute/path/to/gradle-9.9.2
python3 prepare_tls.py
INCLUDE_MODE=tls RUN_BOTH=1 SWAP_SERVER_CERT=1 python3 ivy-include-failure-probe.py
python3 plugin-fallback-probe.py
```

`prepare_tls.py` creates two disposable self-signed certificates. Only `server.crt` is added to the test truststore. The dependency probe runs with the include server trusted, then restarts that server on the **same port** with the untrusted certificate. The Gradle project, first Ivy descriptor bytes and URL, second repository, and client truststore remain fixed. The plugin probe runs the same two phases through `pluginManagement.repositories` and `plugins {}`.

Expected plugin results are in `plugin-trusted-summary.json` and `plugin-untrusted-summary.json` after the run:

| Phase | Exit | `Plugin.apply` canary | Later repository requests |
| --- | ---: | --- | --- |
| Trusted nested include certificate | 0 | `PLUGIN_APPLIED_TRUSTED` | None |
| Untrusted nested include certificate | 0 | `PLUGIN_APPLIED_SECONDARY` | Marker POM and implementation JAR |

Both phases record the same `descriptor_sha256`, `settings_sha256`, and `build_sha256`. The `evidence/` directory contains summaries and debug logs captured from an earlier local run. The scripts write their generated projects, Gradle homes, certificates, summaries, and logs alongside themselves. Rerunning replaces those generated outputs.

The underlying mechanism is an `SSLHandshakeException` from the Ivy configuration include being wrapped as `MetaDataParseException`; Gradle then resolves the marker from the later repository. The full private report is kept separately. The result is conditional on an Ivy descriptor with a remote configuration include and a later repository carrying the same coordinate. Do not publish before coordinated disclosure.
