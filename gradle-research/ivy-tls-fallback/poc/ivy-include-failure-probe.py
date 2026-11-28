"""Local-only test of repository fallback after an Ivy include connection failure."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from subprocess import run
from threading import Thread
from zipfile import ZipFile
from hashlib import sha256
import json
import os
import socket
import ssl
import shutil

base = Path(__file__).parent
mode = os.environ.get("INCLUDE_MODE", "refused")
trust_include = os.environ.get("TRUST_INCLUDE", "0") == "1"
variants = [True, False] if os.environ.get("RUN_BOTH") == "1" else [trust_include]
swap_server_cert = os.environ.get("SWAP_SERVER_CERT") == "1"
outer_bad_cert = os.environ.get("OUTER_BAD_CERT") == "1"

with socket.socket() as dead_socket:
    dead_socket.bind(("127.0.0.1", 0))
    dead_port = dead_socket.getsockname()[1]
pom = b'''<project><modelVersion>4.0.0</modelVersion><groupId>group</groupId><artifactId>thing</artifactId><version>1.0</version></project>'''
def marker_jar(marker):
    jar_io = BytesIO()
    with ZipFile(jar_io, "w") as jar:
        jar.writestr("source.txt", marker)
    return jar_io.getvalue()

first_jar = marker_jar("trusted-first-repository")
second_jar = marker_jar("untrusted-secondary-repository")
first_requests = []
second_requests = []
include_requests = []

def start_server(routes, log, tls=False, port=0, certificate=None):
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.reply()

        def do_GET(self):
            self.reply()

        def reply(self):
            log.append((self.command, self.path))
            body = routes.get(self.path)
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        fixture_dir = base
        cert, key = certificate or (fixture_dir / "server.crt", fixture_dir / "server.key")
        context.load_cert_chain(str(cert), str(key))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    Thread(target=server.serve_forever, daemon=True).start()
    return server

def untrusted_certificate():
    bad_cert = base / "untrusted-local.crt"
    bad_key = base / "untrusted-local.key"
    if not bad_cert.exists():
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(bad_key), "-out", str(bad_cert),
             "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
             "-days", "1"], check=True, capture_output=True, text=True)
    return bad_cert, bad_key

include_server = None
if mode == "tls":
    include_server = start_server({"/configs.xml": b'<ivy-module version="2.0"><info organisation="included" module="config" revision="1.0"/><configurations><conf name="default"/></configurations></ivy-module>'}, include_requests, tls=True)
    include_url = f"https://127.0.0.1:{include_server.server_port}/configs.xml"
else:
    include_url = f"http://127.0.0.1:{dead_port}/configs.xml"

ivy = f'''<ivy-module version="2.0">
  <info organisation="group" module="thing" revision="1.0"/>
  <configurations><include url="{include_url}"/></configurations>
</ivy-module>'''.encode()

outer_tls = mode == "tls"
outer_scheme = "https" if outer_tls else "http"
insecure_assignment = "" if outer_tls else "allowInsecureProtocol = true;"
first = start_server({
    "/ivy/group/thing/1.0/ivy-1.0.xml": ivy,
    "/ivy/group/thing/1.0/thing-1.0.jar": first_jar,
}, first_requests, tls=outer_tls, certificate=untrusted_certificate() if outer_bad_cert else None)
second = start_server({
    "/maven/group/thing/1.0/thing-1.0.pom": pom,
    "/maven/group/thing/1.0/thing-1.0.jar": second_jar,
}, second_requests, tls=outer_tls)

build_script = f'''repositories {{
  ivy {{ url = uri('{outer_scheme}://127.0.0.1:{first.server_port}/ivy'); {insecure_assignment}
    patternLayout {{ ivy('[organisation]/[module]/[revision]/ivy-[revision].xml'); artifact('[organisation]/[module]/[revision]/[artifact]-[revision].[ext]') }}
    metadataSources {{ ivyDescriptor() }}
  }}
  maven {{ url = uri('{outer_scheme}://127.0.0.1:{second.server_port}/maven'); {insecure_assignment} metadataSources {{ mavenPom() }} }}
}}
configurations {{ probe }}
dependencies {{ probe 'group:thing:1.0' }}
tasks.register('probe') {{ doLast {{ println configurations.probe.singleFile }} }}
'''
if not os.environ.get("GRADLE_HOME"):
    raise RuntimeError("Set GRADLE_HOME to an unpacked Gradle 9.9.2 distribution")
gradle = str(Path(os.environ["GRADLE_HOME"]).expanduser().resolve() / "bin/gradle")
if not Path(gradle).is_file():
    raise RuntimeError(f"Gradle executable not found: {gradle}")
try:
    for trust_include in variants:
        if mode == "tls" and swap_server_cert and not trust_include:
            original_port = include_server.server_port
            include_server.shutdown()
            include_server.server_close()
            include_server = start_server({"/configs.xml": b'<ivy-module version="2.0"><info organisation="included" module="config" revision="1.0"/><configurations><conf name="default"/></configurations></ivy-module>'},
                                          include_requests, tls=True, port=original_port,
                                          certificate=untrusted_certificate())
        first_requests.clear()
        second_requests.clear()
        include_requests.clear()
        label = f"{mode}-{'outerbad' if outer_bad_cert else ('trusted' if trust_include else 'untrusted')}"
        project = base / f"ivy-include-{label}-project"
        home = base / f"ivy-include-{label}-gradle-home"
        if project.exists():
            shutil.rmtree(project)
        if home.exists():
            shutil.rmtree(home)
        project.mkdir(exist_ok=True)
        home.mkdir(exist_ok=True)
        (project / "settings.gradle").write_text("rootProject.name='ivy-include-failure'\n")
        (project / "build.gradle").write_text(build_script)
        env = dict(os.environ, GRADLE_USER_HOME=str(home))
        if trust_include or swap_server_cert or outer_bad_cert:
            fixture_dir = base
            env["JAVA_TOOL_OPTIONS"] = f"-Djavax.net.ssl.trustStore={fixture_dir / 'truststore.p12'} -Djavax.net.ssl.trustStorePassword=changeit"
        else:
            env.pop("JAVA_TOOL_OPTIONS", None)
        proc = run([gradle, "probe", "--no-daemon", "--console=plain", "--debug"], cwd=project,
                   env=env, capture_output=True, text=True, timeout=120)
        (base / f"ivy-include-{label}-run.log").write_text(proc.stdout + proc.stderr)
        jars = list(home.rglob("thing-1.0.jar"))
        markers = []
        for jar_path in jars:
            with ZipFile(jar_path) as jar:
                markers.append(jar.read("source.txt").decode())
        summary = {"exit": proc.returncode, "first_requests": first_requests.copy(), "second_requests": second_requests.copy(),
                   "include_mode": mode, "trust_include": trust_include, "server_cert_swapped": swap_server_cert and not trust_include,
                   "client_truststore_fixed": swap_server_cert, "outer_bad_cert": outer_bad_cert,
                   "include_requests": include_requests.copy(),
                   "include_url": include_url, "descriptor_sha256": sha256(ivy).hexdigest(),
                   "resolved_jar_markers": markers, "project": str(project)}
        (base / f"ivy-include-{label}-summary.json").write_text(json.dumps(summary, indent=2))
        print(json.dumps(summary, indent=2))
finally:
    first.shutdown()
    second.shutdown()
    if include_server is not None:
        include_server.shutdown()
