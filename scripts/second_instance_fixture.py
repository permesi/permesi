"""Loopback SMTP capture and native service processes for the two-pair gate."""

import base64
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import selectors
import socketserver
import ssl
import subprocess
from threading import Thread
from urllib.parse import parse_qs, urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, ProxyHandler, build_opener
from uuid import UUID, uuid4

from instance_config import SERVICES


def start(cleanup, server):
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    cleanup.callback(server.server_close)
    cleanup.callback(server.shutdown)
    return server.server_address[1]


def capture(cleanup, work):
    """Deliver only to the in-memory capture used by test_support's Mailpit client."""
    messages = {}
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(work / "server.pem", work / "server.key")

    class Smtp(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            self.wfile.write(b"220 instance fixture\r\n")
            recipient = None
            for line in iter(self.rfile.readline, b""):
                command = line.strip().upper()
                if command.startswith(b"EHLO "):
                    self.wfile.write(b"250-localhost\r\n250 8BITMIME\r\n")
                elif command.startswith(b"MAIL FROM:") or command == b"RSET":
                    recipient = None
                    self.wfile.write(b"250 OK\r\n")
                elif command.startswith(b"RCPT TO:<") and line.count(b"<") == 1:
                    recipient = line.split(b"<", 1)[1].split(b">", 1)[0].decode("ascii")
                    if not recipient.endswith("@example.test"):
                        self.wfile.write(b"550 fixture recipient required\r\n")
                        return
                    self.wfile.write(b"250 OK\r\n")
                elif command == b"DATA" and recipient is not None:
                    self.wfile.write(b"354 Continue\r\n")
                    raw = bytearray()
                    for content in iter(self.rfile.readline, b""):
                        if content == b".\r\n":
                            break
                        raw.extend(content[1:] if content.startswith(b"..") else content)
                        if len(raw) > 65536:
                            return
                    message = BytesParser(policy=policy.default).parsebytes(raw)
                    text = message.get_body(preferencelist=("plain",))
                    key = uuid4().hex
                    messages[key] = {"ID": key, "From": {"Address": message["From"].addresses[0].addr_spec},
                                     "To": [{"Address": recipient}], "Subject": str(message["Subject"]),
                                     "Text": text.get_content()}
                    self.wfile.write(b"250 Accepted\r\n")
                elif command == b"QUIT":
                    self.wfile.write(b"221 Goodbye\r\n")
                    return
                else:
                    self.wfile.write(b"500 Unknown command\r\n")

    class Mail(socketserver.ThreadingTCPServer):
        daemon_threads = True

        def get_request(self):
            conn, addr = super().get_request()
            conn.settimeout(4)
            return context.wrap_socket(conn, server_side=True), addr

        def handle_error(self, _request, _address):
            # TLS can fail before anything is received. No request content goes to a log.
            pass

    class Capture(BaseHTTPRequestHandler):
        def do_GET(self):
            request = urlsplit(self.path)
            if request.path == "/readyz":
                body = {}
            elif request.path == "/api/v1/search":
                query = parse_qs(request.query).get("query", [""])[0]
                body = {"messages": [msg for msg in messages.copy().values()
                                     if query == f'to:"{msg["To"][0]["Address"]}"']}
            elif request.path.startswith("/api/v1/message/"):
                body = messages.get(request.path.rsplit("/", 1)[-1])
            else:
                body = None
            if body is None:
                self.send_error(404)
                return
            raw = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_args):
            pass

    smtp = start(cleanup, Mail(("127.0.0.1", 0), Smtp))
    api = start(cleanup, ThreadingHTTPServer(("127.0.0.1", 0), Capture))
    return smtp, api


def child(cleanup, args, env, **kwargs):
    kwargs.setdefault("stderr", subprocess.DEVNULL)
    process = subprocess.Popen(args, env=env, **kwargs)
    def stop():
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for pipe in (process.stdin, process.stdout):
            if pipe is not None:
                pipe.close()
    cleanup.callback(stop)
    return process


def provision_first_records(backend, process):
    key = base64.b64encode(os.urandom(32)).decode()
    backend.bao("POST", "secret/permesi/data/email-outbox", {"options": {"cas": 0},
                "data": {"active_kid": "fixture", "keys": {"fixture": key}}}, scoped=False)
    env = backend.env | {"BAO_ADDR": backend.origin, "BAO_TOKEN": backend.token, "BAO_CACERT": backend.bao_ca}
    from instance_config import ROOT
    process([ROOT / "scripts/admission-authority", "initialize", "1"], env=env)


def agent(cleanup, backend, directory, svc, named, wait_for):
    role = f"auth/approle/role/{svc}-agent"
    role_id = backend.bao("GET", f"{role}/role-id", scoped=named)["data"]["role_id"]
    secret = backend.bao("POST", f"{role}/secret-id", {}, scoped=named)["data"]["secret_id"]
    (directory / "role").write_text(role_id)
    (directory / "secret").write_text(secret)
    socket = directory / "agent.sock"
    namespace = f'namespace = "{backend.name}"' if named else ""
    config = directory / "agent.hcl"
    config.write_text(f'''
vault {{
  address = "{backend.origin}"
  ca_cert = "{backend.bao_ca}"
}}
auto_auth {{
  method "approle" {{
    {namespace}
    mount_path = "auth/approle"
    exit_on_err = true
    config = {{
      role_id_file_path = "{directory / "role"}"
      secret_id_file_path = "{directory / "secret"}"
    }}
  }}
}}
api_proxy {{
  use_auto_auth_token = true
}}
listener "unix" {{
  address = "{socket}"
  tls_disable = true
}}
''')
    process = child(cleanup, ["bao", "agent", f"-config={config}"], backend.env, stdout=subprocess.DEVNULL)
    wait_for(lambda: process.poll() is None and socket.is_socket(), f"{svc} Agent")
    return str(socket)


def auth_services(cleanup, backend, binaries, work, named, smtp_port, port, wait_for):
    pg_port = backend.database["port"]
    ca = work / "ca.pem"
    bundle = work / "bundle.pem"
    bundle.write_bytes((work / "server.key").read_bytes() + (work / "server.pem").read_bytes())
    ports = {svc: port() for svc in SERVICES}
    urls = {svc: f"https://localhost:{ports[svc]}" for svc in SERVICES}
    client = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=ca)))
    for svc in reversed(SERVICES):
        directory = work / f"{'shop' if named else 'first'}-{svc}"
        directory.mkdir(mode=0o700)
        socket = agent(cleanup, backend, directory, svc, named, wait_for)
        database = backend.db(svc) if named else svc
        env = backend.env | {"SSL_CERT_FILE": str(ca), "RUST_LOG": "info"}
        settings = {"PORT": ports[svc], "TLS_PEM_BUNDLE": bundle, "OPENBAO_URL": socket,
                    "DSN": f"postgres://localhost:{pg_port}/{database}?sslmode=verify-full&sslrootcert={ca}",
                    "ADMISSION_ISS": urls["genesis"], "ADMISSION_AUD": backend.name if named else "permesi"}
        if named:
            settings["OPENBAO_NAMESPACE"] = backend.name
        if svc == "permesi":
            settings.update(OIDC_ISSUER=urls[svc], FRONTEND_BASE_URL=urls[svc],
                            OPAQUE_SERVER_ID="auth.permesi.dev", OIDC_SIGNING_KEY="oidc-signing",
                            SMTP_HOST="localhost", SMTP_PORT=smtp_port, SMTP_TLS="implicit",
                            SMTP_CA_PEM_FILE=ca, SMTP_CREDENTIAL_SOURCE="none", SMTP_FROM="no-reply@example.test",
                            SIGNUP_DEVELOPMENT_DOMAINS="example.test", EMAIL_OUTBOX_POLL_SECONDS=1)
        else:
            settings["ADMISSION_SIGNING_VERSION"] = "1"
        env.update({f"{svc.upper()}_{key}": str(value) for key, value in settings.items()})
        with (directory / "startup").open("wb") as log:
            service = child(cleanup, [binaries / svc], env, stdout=log, stderr=subprocess.STDOUT)
        last = None
        def ready():
            nonlocal last
            if service.poll() is not None:
                raise ChildProcessError(f"{database} exited")
            try:
                with client.open(urls[svc] + "/ready", timeout=2) as response:
                    return response.status == 200
            except HTTPError as error:
                last = f"HTTP {error.code}"
            except URLError as error:
                last = type(error.reason).__name__
            return False
        try:
            wait_for(ready, f"{database} HTTPS service")
        except (ChildProcessError, AssertionError) as error:
            log = (directory / "startup").read_text(errors="replace").lower()
            labels = [word for word in ("tls", "permission denied", "database", "certificate", "openbao",
                                       "argument", "connection refused", "issuer", "namespace",
                                       "readiness", "lease", "token", "expected", "password",
                                       "api proxy", "admission", "smtp", "listening on", "error", "warn") if word in log]
            raise AssertionError(f"{database} did not become ready ({service.poll()}, {last}). "
                                 f"Log categories {', '.join(labels)}") from error
    return urls


def read_record(oracle, selector, expected):
    if not selector.select(60):
        raise AssertionError(f"protocol oracle did not return {expected}")
    line = oracle.stdout.readline()
    if not line:
        raise AssertionError(f"protocol oracle exited before {expected}")
    event = json.loads(line)
    assert event.get("event") == expected, f"protocol oracle did not return {expected}"
    return event


def assert_isolation(cleanup, backend, binaries, work, first_client, port, wait_for):
    smtp, capture_port = capture(cleanup, work)
    first = auth_services(cleanup, backend, binaries, work, False, smtp, port, wait_for)
    second = auth_services(cleanup, backend, binaries, work, True, smtp, port, wait_for)
    oracle = child(cleanup, [binaries / "permesi-oauth-scenario", "--package-signup",
                   "--package-second-instance", "--package-api-origin", first["permesi"],
                   "--package-genesis-origin", first["genesis"], "--package-link-origin", first["permesi"],
                   "--package-client-id", first_client, "--package-ca", work / "ca.pem"],
                   backend.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, text=True)
    oracle.stdin.write(json.dumps({"api_origin": second["permesi"], "genesis_origin": second["genesis"],
                       "client_id": backend.config["web"]["client_id"], "capture_port": capture_port}) + "\n")
    oracle.stdin.flush()
    with selectors.DefaultSelector() as selector:
        selector.register(oracle.stdout, selectors.EVENT_READ)
        signed_in = read_record(oracle, selector, "signed_in")
        uuids = [str(UUID(user)) for user in signed_in["users"]]
        assert uuids[0] != uuids[1], "the two real users must be independent"
        for db, user in zip(("permesi", backend.db("permesi")), uuids):
            backend.sql(f"INSERT INTO public.platform_operators (user_id,note) VALUES ('{user}','fixture');",
                        db, read=False)
        oracle.stdin.write("operators-ready\n")
        oracle.stdin.flush()
        read_record(oracle, selector, "isolated")
    assert oracle.wait(timeout=10) == 0
    print("PASS real signup, email verification and sign-in on both pairs", flush=True)
    print("PASS both pairs reject the other's admission tokens, access tokens and sessions", flush=True)
