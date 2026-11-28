"""Create disposable loopback TLS fixtures; no external services are contacted."""

from pathlib import Path
from subprocess import run

base = Path(__file__).resolve().parent

for name in ("server.crt", "server.key", "untrusted-local.crt", "untrusted-local.key", "truststore.p12"):
    (base / name).unlink(missing_ok=True)

for stem in ("server", "untrusted-local"):
    run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(base / f"{stem}.key"),
            "-out", str(base / f"{stem}.crt"),
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
            "-days", "365",
        ],
        check=True, capture_output=True, text=True,
    )

run(
    [
        "keytool", "-importcert", "-noprompt", "-alias", "poc-loopback-trusted",
        "-file", str(base / "server.crt"),
        "-keystore", str(base / "truststore.p12"),
        "-storetype", "PKCS12", "-storepass", "changeit",
    ],
    check=True, capture_output=True, text=True,
)
print("Created one trusted and one untrusted loopback certificate; truststore contains only the trusted certificate.")
