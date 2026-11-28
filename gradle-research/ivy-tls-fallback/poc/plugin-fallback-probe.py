"""Local-only Gradle plugin fallback test using a nested Ivy include TLS error."""

from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from subprocess import run
from threading import Thread
from zipfile import ZipFile
import json
import os
import shutil
import ssl

base = Path(__file__).parent
verify_wrong = os.environ.get("VERIFY_WRONG") == "1"
if not os.environ.get("GRADLE_HOME"):
    raise RuntimeError("Set GRADLE_HOME to an unpacked Gradle 9.9.2 distribution")
gradle_dir = Path(os.environ["GRADLE_HOME"]).expanduser().resolve()
gradle = gradle_dir / "bin/gradle"
api_jar = gradle_dir / "lib/gradle-core-api-9.9.2.jar"
if not gradle.is_file() or not api_jar.is_file():
    raise RuntimeError(f"Expected Gradle 9.9.2 executable and core API JAR under {gradle_dir}")
trusted_cert = (base / "server.crt", base / "server.key")
untrusted_cert = (base / "untrusted-local.crt", base / "untrusted-local.key")
if not all(path.exists() for path in (*trusted_cert, *untrusted_cert, base / "truststore.p12")):
    raise RuntimeError("Run ivy-include-failure-probe.py first to generate the local TLS fixtures")


def make_plugin_jar(label):
    output = base / f"plugin-{label}-classes"
    if output.exists():
        shutil.rmtree(output)
    output.mkdir()
    source = output / "ProbePlugin.java"
    source.write_text("package com.example; public class ProbePlugin implements org.gradle.api.Plugin<Object> { "
                      f'public void apply(Object target) {{ System.out.println("PLUGIN_APPLIED_{label.upper()}"); }}' " }")
    run(["javac", "--release", "17", "-cp", str(api_jar), "-d", str(output), str(source)], check=True,
        capture_output=True, text=True)
    jar_path = base / f"plugin-{label}.jar"
    with ZipFile(jar_path, "w") as jar:
        jar.write(output / "com/example/ProbePlugin.class", "com/example/ProbePlugin.class")
        jar.writestr("META-INF/gradle-plugins/probe.marker.properties", "implementation-class=com.example.ProbePlugin\n")
    return jar_path.read_bytes()


trusted_jar = make_plugin_jar("trusted")
secondary_jar = make_plugin_jar("secondary")


class Server:
    def __init__(self, routes, certificate, port=0):
        self.requests = []
        requests = self.requests

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.respond()

            def do_HEAD(self):
                self.respond()

            def respond(self):
                requests.append((self.command, self.path))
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

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(certificate[0]), str(certificate[1]))
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def port(self):
        return self.server.server_port

    def close(self):
        self.server.shutdown()
        self.server.server_close()


included = b'<ivy-module version="2.0"><info organisation="included" module="config" revision="1.0"/><configurations><conf name="default"/></configurations></ivy-module>'
include = Server({"/configs.xml": included}, trusted_cert)
include_url = f"https://127.0.0.1:{include.port}/configs.xml"
marker_ivy = f'''<ivy-module version="2.0">
 <info organisation="probe.marker" module="probe.marker.gradle.plugin" revision="1.0"/>
 <configurations><include url="{include_url}"/></configurations>
 <dependencies><dependency org="com.example" name="trusted-plugin" rev="1.0" conf="default->default"/></dependencies>
</ivy-module>'''.encode()
impl_ivy = b'<ivy-module version="2.0"><info organisation="com.example" module="trusted-plugin" revision="1.0"/><configurations><conf name="default"/></configurations><publications><artifact name="trusted-plugin" type="jar" ext="jar"/></publications></ivy-module>'
marker_pom = b'<project><modelVersion>4.0.0</modelVersion><groupId>probe.marker</groupId><artifactId>probe.marker.gradle.plugin</artifactId><version>1.0</version><packaging>pom</packaging><dependencies><dependency><groupId>com.example</groupId><artifactId>secondary-plugin</artifactId><version>1.0</version></dependency></dependencies></project>'
impl_pom = b'<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>secondary-plugin</artifactId><version>1.0</version></project>'
first = Server({
    "/ivy/probe.marker/probe.marker.gradle.plugin/1.0/ivy-1.0.xml": marker_ivy,
    "/ivy/probe.marker/probe.marker.gradle.plugin/1.0/probe.marker.gradle.plugin-1.0.jar": b"",
    "/ivy/com.example/trusted-plugin/1.0/ivy-1.0.xml": impl_ivy,
    "/ivy/com.example/trusted-plugin/1.0/trusted-plugin-1.0.jar": trusted_jar,
}, trusted_cert)
second = Server({
    "/maven/probe/marker/probe.marker.gradle.plugin/1.0/probe.marker.gradle.plugin-1.0.pom": marker_pom,
    "/maven/com/example/secondary-plugin/1.0/secondary-plugin-1.0.pom": impl_pom,
    "/maven/com/example/secondary-plugin/1.0/secondary-plugin-1.0.jar": secondary_jar,
}, trusted_cert)

settings = f'''pluginManagement {{
 repositories {{
  ivy {{ url = uri('https://127.0.0.1:{first.port}/ivy')
   patternLayout {{ ivy('[organisation]/[module]/[revision]/ivy-[revision].xml'); artifact('[organisation]/[module]/[revision]/[artifact]-[revision].[ext]') }}
   metadataSources {{ ivyDescriptor() }}
  }}
  maven {{ url = uri('https://127.0.0.1:{second.port}/maven'); metadataSources {{ mavenPom() }} }}
 }}
}}
rootProject.name = 'plugin-fallback-probe'
'''
build = "plugins { id 'probe.marker' version '1.0' }; tasks.register('probe') {}\n"

try:
    for phase in ("trusted", "untrusted"):
        if phase == "untrusted":
            port = include.port
            include.close()
            include = Server({"/configs.xml": included}, untrusted_cert, port=port)
        for server in (include, first, second):
            server.requests.clear()
        label = phase + ("-verifywrong" if verify_wrong else "")
        project = base / f"plugin-{label}-project"
        home = base / f"plugin-{label}-gradle-home"
        if project.exists():
            shutil.rmtree(project)
        if home.exists():
            shutil.rmtree(home)
        project.mkdir()
        home.mkdir()
        (project / "settings.gradle").write_text(settings)
        (project / "build.gradle").write_text(build)
        if verify_wrong:
            verification = project / "gradle/verification-metadata.xml"
            verification.parent.mkdir()
            verification.write_text(f'''<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata>
  <configuration><verify-metadata>true</verify-metadata><verify-signatures>false</verify-signatures></configuration>
  <components>
    <component group="probe.marker" name="probe.marker.gradle.plugin" version="1.0">
      <artifact name="ivy-1.0.xml"><sha256 value="{sha256(marker_ivy).hexdigest()}"/></artifact>
      <artifact name="probe.marker.gradle.plugin-1.0.jar"><sha256 value="{sha256(b'').hexdigest()}"/></artifact>
      <artifact name="probe.marker.gradle.plugin-1.0.pom"><sha256 value="{sha256(marker_pom).hexdigest()}"/></artifact>
    </component>
    <component group="com.example" name="trusted-plugin" version="1.0">
      <artifact name="ivy-1.0.xml"><sha256 value="{sha256(impl_ivy).hexdigest()}"/></artifact>
      <artifact name="trusted-plugin-1.0.jar"><sha256 value="{'0' * 64}"/></artifact>
    </component>
    <component group="com.example" name="secondary-plugin" version="1.0">
      <artifact name="secondary-plugin-1.0.pom"><sha256 value="{sha256(impl_pom).hexdigest()}"/></artifact>
      <artifact name="secondary-plugin-1.0.jar"><sha256 value="{'0' * 64}"/></artifact>
    </component>
  </components>
</verification-metadata>
''')
        env = dict(os.environ, GRADLE_USER_HOME=str(home),
                   JAVA_TOOL_OPTIONS=f"-Djavax.net.ssl.trustStore={base / 'truststore.p12'} -Djavax.net.ssl.trustStorePassword=changeit")
        proc = run([str(gradle), "probe", "--no-daemon", "--console=plain", "--debug"], cwd=project,
                   env=env, capture_output=True, text=True, timeout=120)
        log = proc.stdout + proc.stderr
        (base / f"plugin-{label}-run.log").write_text(log)
        summary = {
            "phase": phase, "verify_wrong": verify_wrong, "exit": proc.returncode, "first_requests": first.requests.copy(),
            "second_requests": second.requests.copy(), "include_requests": include.requests.copy(),
            "include_url": include_url, "descriptor_sha256": sha256(marker_ivy).hexdigest(),
            "trusted_apply": "PLUGIN_APPLIED_TRUSTED" in log,
            "secondary_apply": "PLUGIN_APPLIED_SECONDARY" in log,
            "verification_failure": "Dependency verification failed" in log,
            "settings_sha256": sha256(settings.encode()).hexdigest(),
            "build_sha256": sha256(build.encode()).hexdigest(),
        }
        (base / f"plugin-{label}-summary.json").write_text(json.dumps(summary, indent=2))
        print(json.dumps(summary, indent=2))
finally:
    include.close()
    first.close()
    second.close()
