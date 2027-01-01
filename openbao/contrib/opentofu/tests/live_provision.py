"""Provision a throwaway OpenBao and PostgreSQL from zero with this module, then check
what the services rely on: encrypted state without root passwords, AppRole and cert
auth, dynamic database credentials, Transit, PKI and quotas, the refusals between
the two services, and that OpenBao's root rotation leaves later applies empty. Then
turn on the optional Kubernetes Agent roles and custom DNS names on the same install,
and at the end turn AppRole off next to an approle mount the module does not own.
PostgreSQL initializes via the canonical SQL with SCRAM and ephemeral owner
inputs. OpenTofu uses the same inputs, and diagnostics report only safe fields."""
import argparse
import base64
from contextlib import ExitStack, contextmanager
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import textwrap
import time
from typing import Final, Literal
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import uuid

MODULE = Path(__file__).resolve().parents[1]
REPO = MODULE.parents[2]
# The permesi-test- prefix lets `just test-clean` and `just doctor` find leftovers.
ID = "permesi-test-e2e-" + uuid.uuid4().hex[:8]
NET, PG, BAO, REVIEW = ID + "-net", ID + "-pg", ID + "-bao", ID + "-review"
ROOT = secrets.token_hex(24)
RETIRED_PASSWORD: Final = "change-me"
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""), flush=True)


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw)


class Bao:
    def __init__(self, addr, ca):
        self.addr, self.ctx = addr, ssl.create_default_context(cafile=ca)

    def call(self, method, path, token=ROOT, body=None, ctx=None, wrap=None):
        headers = {"X-Vault-Token": token} if token else {}
        if wrap:
            headers["X-Vault-Wrap-TTL"] = wrap
        req = Request(self.addr + "/v1/" + path, method=method,
                      data=None if body is None else json.dumps(body).encode(),
                      headers=headers)
        try:
            with urlopen(req, timeout=10, context=ctx or self.ctx) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else {}
        except HTTPError as e:
            body = e.read().decode(errors="replace")
            return e.code, {"errors": body[:300]}


def psql_login(user: str, password: str, db: str) -> Literal["accepted", "refused", "unavailable"]:
    """Classify an authenticated TCP probe without reporting raw server output."""
    env = dict(os.environ, PGUSER=user, PGPASSWORD=password)
    r = subprocess.run(["podman", "exec", "-e", "PGUSER", "-e", "PGPASSWORD",
                        "-e", "LC_ALL=C", "-e", "PGCONNECT_TIMEOUT=2", PG, "psql", "-w", "-X",
                        "-h", "127.0.0.1", "-d", db, "-tAc", "select session_user"],
                       env=env, text=True, capture_output=True, timeout=5)
    if r.returncode == 0 and r.stdout.strip() == user:
        return "accepted"
    if r.returncode == 2 and "password authentication failed" in r.stderr:
        return "refused"
    return "unavailable"


def issuer_login(bao, ca, work_root, service, other):
    """Bootstrap the issuer via its own AppRole and verify its server-enforced boundary."""
    role = f"{service}-agent-secret-id-issuer"
    path = f"auth/approle/role/{role}/secret-id"
    _, bootstrap = bao.call("POST", "auth/token/create-orphan", body={
        "policies": [f"{role}-bootstrap"], "no_default_policy": True, "ttl": "10m",
    })
    bootstrap_token = bootstrap["auth"]["client_token"]
    agent_path = f"auth/approle/role/{service}-agent/secret-id"
    check(f"{service} bootstrap operator can only make wrapped issuer SecretIDs",
          bao.call("POST", path, token=bootstrap_token)[0] == 403
          and bao.call("POST", agent_path, token=bootstrap_token, wrap="1m")[0] == 403)
    _, wrapped = bao.call("POST", path, token=bootstrap_token, wrap="10m")
    _, role_id = bao.call("GET", f"auth/approle/role/{role}/role-id")

    directory = work_root / role
    command = agent_command(bao, ca, directory, role_id["data"]["role_id"], path)
    (directory / "wrapped").write_text(wrapped["wrap_info"]["token"])
    with process(command) as issuer_agent:
        token = wait_for_file(directory / "agent-token", issuer_agent)
        check(f"{service} issuer Agent bootstraps from its own AppRole", bool(token))
    status, lookup = bao.call("POST", "auth/token/lookup", body={"token": token})
    check(f"{service} issuer AppRole has only issuance and self-renewal policies",
          status == 200 and set(lookup["data"]["policies"]) == {role, "agent-secret-id-issuer-renew"})

    check(f"{service} issuer refuses unwrapped, excessive TTL and parameterized requests",
          all(bao.call("POST", agent_path, token=token, wrap=wrap, body=body)[0] == 403
              for wrap, body in ((None, None), ("11m", None), ("1m", {"num_uses": 0}))))
    denied = (f"auth/approle/role/{other}-agent/secret-id", path, f"auth/approle/role/{service}/secret-id")
    check(f"{service} issuer cannot mint for the other Agent, itself or direct login",
          all(bao.call("POST", denied_path, token=token, wrap="1m")[0] == 403 for denied_path in denied))
    reads = (f"database/creds/{service}", "secret/permesi/data/config")
    check(f"{service} issuer cannot obtain service secrets or issue runtime certificates",
          all(bao.call("GET", resource, token=token)[0] == 403 for resource in reads)
          and bao.call("POST", f"pki-int/issue/{service}-runtime", token=token)[0] == 403)
    check(f"{service} issuer can renew its own token",
          bao.call("POST", "auth/token/renew-self", token=token)[0] == 200)
    return token


@contextmanager
def process(command, log=None):
    """Reap each local fixture process even when readiness or an assertion fails.

    An Agent logs every request and stops answering when nobody reads a full pipe, so one that
    runs for long needs a file as its log.
    """
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=log or subprocess.PIPE, text=True,
                             env={k: v for k, v in os.environ.items() if not k.startswith(("VAULT_", "BAO_"))})
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        if child.stderr:
            child.stderr.close()


def wait_for_file(path, child, previous="", seconds=15):
    """Wait for the issuer or Agent to write a fresh fixture credential."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and child.poll() is None:
        try:
            value = path.read_text().strip()
        except FileNotFoundError:
            value = ""
        if value and value != previous:
            return value
        time.sleep(.1)
    return ""


def wait_for_wrapper(bao, path, issuer):
    """Wait for a published wrapper that OpenBao still recognizes."""
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        wrapper = wait_for_file(path, issuer, seconds=1)
        if wrapper and bao.call("GET", "sys/wrapping/lookup", token=wrapper)[0] == 200:
            return True
        time.sleep(.1)
    return False


def agent_command(bao, ca, directory, role_id, creation_path):
    """Configure a fixture Agent and private sink using the documented wrapping contract."""
    directory.mkdir(mode=0o700)
    (directory / "role-id").write_text(role_id)
    agent_config = directory / "agent.hcl"
    agent_config.write_text(f"""
vault {{
  address = "{bao.addr}"
  ca_cert = "{ca}"
}}
auto_auth {{
  method "approle" {{
    mount_path = "auth/approle"
    exit_on_err = true
    config = {{
      role_id_file_path = "{directory / 'role-id'}"
      secret_id_file_path = "{directory / 'wrapped'}"
      remove_secret_id_file_after_reading = false
      secret_id_response_wrapping_path = "{creation_path}"
    }}
  }}
  sink "file" {{
    config = {{ path = "{directory / 'agent-token'}", mode = 0600 }}
  }}
}}
""")
    return ["bao", "agent", f"-config={agent_config}"]


def check_issuer_outage(bao, ca, work_root, role_id, path, issuer_token):
    """Verify five replicas on one RoleID fail before login while delivery is offline."""
    with ExitStack() as fleet:
        replicas = []
        for index in range(5):
            directory = work_root / f"outage-replica-{index}"
            command = agent_command(bao, ca, directory, role_id, path)
            _, pending = bao.call("POST", path, token=issuer_token, wrap="1m")
            (directory / "wrapped").write_text(pending["wrap_info"]["token"])
            child = fleet.enter_context(process(command))
            replicas.append((directory / "agent-token", child))
        started = [bool(wait_for_file(sink, child)) for sink, child in replicas]
        check("five Permesi Agents authenticate before delivery stops", all(started))
        errors = [child.communicate(timeout=35)[1] for _, child in replicas]
        check("all five running Agents exit before AppRole login when only spent wrappers remain",
              all(child.returncode != 0 and "error looking up wrapped secret ID" in diagnostic
                  and "auth/approle/login" not in diagnostic
                  for (_, child), diagnostic in zip(replicas, errors, strict=True)))


def agent_approle(bao, ca, work_root, outputs, tokens, names):
    """Exercise a real Agent, issuer, token renewal and failure handling against the applied module."""
    paths = [f"auth/approle/role/{role}/{endpoint}" for role in (
        "permesi", "genesis", "permesi-agent", "genesis-agent",
        "permesi-agent-secret-id-issuer", "genesis-agent-secret-id-issuer")
        for endpoint in ("secret-id", "custom-secret-id")]

    def check_no_mint(label, token):
        check(f"{label} cannot mint any SecretID",
              all(bao.call("POST", path, token=token, wrap="1m")[0] == 403 for path in paths))

    for service, other in (("permesi", "genesis"), ("genesis", "permesi")):
        issuer_token = issuer_login(bao, ca, work_root, service, other)
        check_no_mint(service, tokens[service])
        agent_path = f"auth/approle/role/{service}-agent"
        _, role = bao.call("GET", agent_path)
        cfg = role["data"]
        check(f"{service} Agent has single-use, one-hour SecretIDs and a one-day non-periodic token cap",
              cfg["bind_secret_id"] and cfg["secret_id_num_uses"] == 1 and cfg["secret_id_ttl"] == 3600
              and cfg["token_max_ttl"] == 86400 and cfg["token_period"] == 0)
        directory = work_root / f"{service}-agent"
        wrapped = directory / "wrapped"
        sink = directory / "agent-token"
        role_id = outputs[f"{service}_agent_role_id"]["value"]
        agent = agent_command(bao, ca, directory, role_id, f"{agent_path}/secret-id")
        issuer_file = work_root / f"{service}-agent-secret-id-issuer" / "agent-token"
        issuer = [sys.executable, "-I", str(REPO / "scripts/openbao-agent-secret-id-issuer.py"),
                  "--service", service, "--openbao-url", bao.addr, "--ca-file", str(ca),
                  "--token-file", str(issuer_file), "--directory", str(directory)]
        # Shorten just this disposable role after verifying the production values and no-op applies.
        if service == "permesi":
            status, _ = bao.call("POST", agent_path, body={"token_ttl": 5, "token_max_ttl": 15})
            check("shortened the disposable Permesi Agent token TTL for reauthentication", status == 204)
        with process(issuer) as delivery:
            initial = wait_for_file(wrapped, delivery)
            check(f"{service} issuer publishes a group-readable wrapper", bool(initial) and
                  wrapped.stat().st_mode & 0o777 == 0o640)
            if not initial:
                continue
            with process(agent) as running:
                started_at = time.monotonic()
                token = wait_for_file(sink, running)
                check(f"{service} Agent consumes the wrapper and authenticates", bool(token))
                if not token:
                    continue
                st, lookup = bao.call("GET", "auth/token/lookup-self", token=token)
                check(f"{service} Agent token has only its service and runtime PKI policies",
                      st == 200 and set(lookup["data"]["policies"]) == {service, f"{service}-agent"})
                check_no_mint(f"{service} Agent", token)
                st, _ = bao.call("POST", f"pki-int/issue/{service}-runtime", token=token,
                                 body={"common_name": names[service]})
                check(f"{service} Agent can issue its runtime certificate and read the CA chain",
                      st == 200 and bao.call("GET", "pki-int/cert/ca_chain", token=token)[0] == 200)
                if service == "permesi":
                    time.sleep(max(0, started_at + 7 - time.monotonic()))
                    check("Permesi Agent renews its original token past the initial TTL",
                          sink.read_text().strip() == token and bao.call("GET", "auth/token/lookup-self", token=token)[0] == 200)
                    renewed = wait_for_file(sink, running, token, seconds=35)
                    check("Permesi Agent reauthenticates with a fresh wrapper at max TTL", bool(renewed))
            sink.unlink(missing_ok=True)
            check(f"{service} issuer replenishes the wrapper before Agent restart",
                  wait_for_wrapper(bao, wrapped, delivery))
            with process(agent) as restarted:
                check(f"{service} restarted Agent logs in with a new token",
                      bool(wait_for_file(sink, restarted)))

        if service == "permesi":
            check_issuer_outage(bao, ca, work_root, role_id, f"{agent_path}/secret-id", issuer_token)

        # Make at least five starts with unusable wrappers, plus a start without a file.
        # A fresh wrapper must still work at the default five-failure lockout threshold.
        wrong_path = f"auth/approle/role/{other}-agent/secret-id"
        _, wrong = bao.call("POST", wrong_path, wrap="1m")
        _, expired = bao.call("POST", f"{agent_path}/secret-id", token=issuer_token, wrap="1s")
        _, intercepted = bao.call("POST", f"{agent_path}/secret-id", token=issuer_token, wrap="1m")
        stolen = intercepted["wrap_info"]["token"]
        st, _ = bao.call("POST", "sys/wrapping/unwrap", token=stolen)
        check(f"{service} interception fixture consumes the wrapper before the Agent can read it", st == 200)
        time.sleep(1.25)
        bad_wrappers = (("spent", initial), ("expired", expired["wrap_info"]["token"]),
                        ("intercepted", stolen), ("wrong-path", wrong["wrap_info"]["token"]),
                        ("replayed", initial), ("missing", None))
        for kind, bad in bad_wrappers:
            if bad is None:
                wrapped.unlink(missing_ok=True)
            else:
                wrapped.write_text(bad)
            with process(agent) as rejected:
                _, diagnostic = rejected.communicate(timeout=12)
                reason = {"wrong-path": "unable to validate wrapping token creation path",
                          "missing": "no known secret ID"}.get(kind, "error looking up wrapped secret ID")
                check(f"{service} Agent exits visibly for {kind} wrapper input",
                      rejected.returncode != 0 and reason in diagnostic and (bad is None or bad not in diagnostic))

        sink.unlink(missing_ok=True)
        with process(issuer) as delivery:
            check(f"{service} issuer recovers after restart", bool(wait_for_file(wrapped, delivery)))
            with process(agent) as recovered:
                check(f"{service} role still accepts a fresh wrapped SecretID after all failed starts",
                      bool(wait_for_file(sink, recovered)))


class AgentSocket(http.client.HTTPConnection):
    """What a service reaches: the Agent's listener, without a credential of its own."""
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(10)
        self.sock.connect(self.path)

    @classmethod
    def call(cls, path, method, target, body=None, token=None):
        connection = cls(path)
        try:
            connection.request(method, f"/v1/{target}", None if body is None else json.dumps(body),
                               {"X-Vault-Token": token} if token else {})
            response = connection.getresponse()
            raw = response.read()
            return response.status, json.loads(raw) if raw else {}
        except (OSError, http.client.HTTPException):
            return 0, {}
        finally:
            connection.close()


def bootstrap_renewal(bao, tofu, env, ca, work_root):
    """Let a certificate Agent outlive its first certificate, and check who else could renew it."""
    script = REPO / "contrib/openbao-agent/openbao-bootstrap-renew"
    names = {"permesi": "auth.permesi.localhost", "genesis": "genesis.permesi.localhost"}
    dirs, configs = {}, {}
    for svc, name in names.items():
        dirs[svc] = work_root / f"{svc}-renewal"
        dirs[svc].mkdir(mode=0o700)
        # Long enough to be due only after ten seconds: OpenBao dates a certificate 30 seconds back.
        st, issued = bao.call("POST", f"pki-int/issue/{svc}-bootstrap", body={"common_name": name, "ttl": "90s"})
        check(f"{svc} gets a bootstrap certificate of 90 seconds", st == 200, str(st))
        (dirs[svc] / "cert_file.pem").write_text(issued["data"]["certificate"])
        (dirs[svc] / "key_file.pem").write_text(issued["data"]["private_key"])
        shutil.copy(ca, dirs[svc] / "ca_cert.pem")
        # The example as it is shipped, with the places of this fixture.
        text = (REPO / f"contrib/openbao-agent/{svc}.hcl").read_text()
        for old, value in (("https://openbao.example.invalid:8200", bao.addr), (f"/etc/{svc}/bootstrap", str(dirs[svc])),
                           (f"/run/{svc}", str(dirs[svc])), (f'socket_user  = "openbao-agent-{svc}"', f'socket_user  = "{os.getuid()}"'),
                           (f'socket_group = "{svc}"', f'socket_group = "{os.getgid()}"')):
            if old not in text:
                raise SystemExit(f"{svc}.hcl has no {old}")
            text = text.replace(old, value)
        configs[svc] = dirs[svc] / "agent.hcl"
        configs[svc].write_text(text)
    first_end = time.time() + 90

    def script_run(action, svc="permesi", directory=None, **extra):
        plain = {k: v for k, v in os.environ.items() if not k.startswith(("VAULT_", "BAO_"))}
        directory = directory or dirs[svc]
        return subprocess.run([str(script), action, svc], text=True, capture_output=True, env={
            **plain, "BAO_ADDR": bao.addr, "BOOTSTRAP_DIR": str(directory), "BOOTSTRAP_TTL": "90s",
            "AGENT_SOCKET": str(directory / "agent.sock"), **extra})

    pair = lambda svc="permesi": [(dirs[svc] / f).read_text() for f in ("cert_file.pem", "key_file.pem")]
    before = pair()
    r = script_run("renew-now")
    check("without the option nothing renews a bootstrap certificate, and the old pair stays",
          r.returncode == 1 and "not renewed" in r.stderr and pair() == before, r.stderr[-200:])

    sock = dirs["permesi"] / "agent.sock"
    agent = ["bao", "agent", f"-config={configs['permesi']}"]
    # An Agent that presents the certificate for the service's requests would share the right to renew.
    shared = dirs["permesi"] / "shared.hcl"
    shared.write_text(configs["permesi"].read_text().replace("vault {", f"""vault {{
  client_cert = "{dirs['permesi'] / 'cert_file.pem'}"
  client_key = "{dirs['permesi'] / 'key_file.pem'}"
""", 1))
    log = work_root / "renewal-agent.log"
    def socket_check(command):
        """The command of the guide, before the module knows a login for the renewal."""
        sock.unlink(missing_ok=True)
        with log.open("a") as out, process(command, out):
            for _ in range(50):
                r = script_run("check-socket")
                if "no socket" not in r.stderr and "cannot tell" not in r.stderr:
                    break
                time.sleep(.2)
        sock.unlink(missing_ok=True)
        return r

    r = socket_check(["bao", "agent", f"-config={shared}"])
    check("before the renewal is allowed, the guide's check finds an Agent that shares its certificate",
          r.returncode == 1 and "presents its certificate" in r.stderr, r.stderr[-200:])
    r = socket_check(agent)
    check("and it accepts the shipped example", r.returncode == 0 and "cannot use" in r.stdout, r.stderr[-200:])

    # The container sees the address of Podman's network or its port forwarder.
    for svc in names:
        env[f"TF_VAR_{svc}_bootstrap_renewal_cidrs"] = '["10.0.0.0/8","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.168.0.0/16"]'
    r = tofu("apply", "-auto-approve", "-input=false")
    check("turning renewal on adds two logins, two policies and two quotas and changes nothing else",
          r.returncode == 0 and "6 added, 0 changed, 0 destroyed" in r.stdout, f"rc={r.returncode}")
    if r.returncode:
        return

    def renew_token(svc, role):
        ctx = ssl.create_default_context(cafile=str(ca))
        ctx.load_cert_chain(str(dirs[svc] / "cert_file.pem"), str(dirs[svc] / "key_file.pem"))
        st, login = bao.call("POST", "auth/cert/login", token=None, body={"name": role}, ctx=ctx)
        return login["auth"]["client_token"] if st == 200 else ""

    def request(name):
        return run(["openssl", "req", "-new", "-key", str(dirs["permesi"] / "key_file.pem"), "-subj", f"/CN={name}",
                    "-addext", f"subjectAltName=DNS:{name}"]).stdout

    for svc, other in (("permesi", "genesis"), ("genesis", "permesi")):
        check(f"{svc} certificate gets no renewal login of {other}", not renew_token(svc, f"{other}-renew"))
        denied = [bao.call("POST", path, token=renew_token(svc, f"{svc}-renew"), body=body)[0] for path, body in (
            (f"pki-int/sign/{other}-bootstrap", {"csr": request(names[other])}),
            (f"pki-int/issue/{svc}-bootstrap", {"common_name": names[svc]}),
            (f"pki-int/sign/{svc}-runtime", {"csr": request(names[svc])}),
            (f"pki-int/sign/{svc}-bootstrap", {"csr": request(names[svc]), "alt_names": names[svc]}))]
        denied += [bao.call("GET", path, token=renew_token(svc, f"{svc}-renew"))[0]
                   for path in (f"database/creds/{svc}", "auth/token/lookup-self")]
        check(f"{svc} renewal login can only sign a request for its own bootstrap role", denied == [403] * 6, str(denied))
        st, _ = bao.call("POST", f"pki-int/sign/{svc}-bootstrap", token=renew_token(svc, f"{svc}-renew"),
                         body={"csr": request(names[other])})
        check(f"{svc} renewal login gets no certificate for the name of {other}", st == 400, str(st))
    token = renew_token("permesi", "permesi-renew")
    used = [bao.call("POST", "pki-int/sign/permesi-bootstrap", token=token, body={"csr": request(names["permesi"])})[0]
            for _ in range(2)]
    check("a renewal login signs one certificate", used == [200, 403], str(used))

    role = "auth/cert/certs/permesi-renew"
    allowed = bao.call("GET", role)[1]["data"]["token_bound_cidrs"]
    bao.call("POST", role, body={"token_bound_cidrs": ["192.0.2.1/32"]})
    before = pair()
    r = script_run("renew-now")
    check("a copied key cannot be renewed from another address", r.returncode == 1 and pair() == before
          and not renew_token("permesi", "permesi-renew"))
    bao.call("POST", role, body={"token_bound_cidrs": allowed})

    # Short Agent logins, so that it logs in again with each certificate. Put back below.
    agent_role = "auth/cert/certs/permesi-agent"
    limits = {k: bao.call("GET", agent_role)[1]["data"][k] for k in ("token_ttl", "token_max_ttl")}
    bao.call("POST", agent_role, body={"token_ttl": 5, "token_max_ttl": 12})
    created = lambda: AgentSocket.call(sock, "GET", "auth/token/lookup-self")[1].get("data", {}).get("creation_time")

    def wait_for_login(previous=None, seconds=40):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if (now := created()) and now != previous:
                return now
            time.sleep(.5)
        return None

    with log.open("a") as out, process(["bao", "agent", f"-config={shared}"], out):
        check("fixture Agent with a client certificate for every request starts", bool(wait_for_login()))
        reached = AgentSocket.call(sock, "POST", "auth/cert/login", {"name": "permesi-renew"})[0]
        before = pair()
        r = script_run("renew-now")
        check("the script refuses while the service could renew through its Agent",
              reached == 200 and r.returncode == 1 and "remove client_cert" in r.stderr and pair() == before,
              f"{reached} {r.stderr[-200:]}")
    sock.unlink(missing_ok=True)

    with log.open("a") as out, process(agent, out):
        last = wait_for_login()
        check("the shipped Agent example logs in with the bootstrap certificate", bool(last))
        denied = [AgentSocket.call(sock, "POST", path, body)[0] for path, body in (
            ("pki-int/sign/permesi-bootstrap", {"csr": request(names["permesi"])}),
            ("pki-int/issue/permesi-bootstrap", {"common_name": names["permesi"]}))]
        logins = [AgentSocket.call(sock, "POST", "auth/cert/login", {"name": f"permesi-{x}"})[0] for x in ("renew", "agent")]
        check("the service cannot get a bootstrap certificate or a certificate login through the socket",
              denied == [403, 403] and not {0, 200} & set(logins), f"{denied} {logins}")
        time.sleep(7)
        check("the Agent renews its token without a client certificate for other requests", created() is not None)
        generations = {pair()[0]}
        idle = 0
        while time.time() < first_end + 15:
            for svc in names:
                r = script_run("renew", svc)
                if r.returncode:
                    check(f"{svc} renewal run", False, r.stderr[-300:])
                idle += "nothing to do" in r.stdout
            generations.add(pair()[0])
            time.sleep(4)
        check("the certificate renewed itself at least five times in a row, and only when it was due",
              len(generations) > 5 and idle > 3, f"{len(generations)} {idle}")
        now = wait_for_login(last)
        again = wait_for_login(now)
        check("the running Agent still logs in again after its first certificate ended",
              bool(again) and again > first_end, str(again))
        check("every generation has another key and files only their owner can read",
              pair()[1] not in before and all((dirs["permesi"] / f).stat().st_mode & 0o777 == 0o600
                                              for f in ("cert_file.pem", "key_file.pem")))
    sock.unlink(missing_ok=True)
    with log.open("a") as out, process(agent, out):
        check("a restarted Agent logs in with the renewed certificate", bool(wait_for_login(again)))
        r = script_run("renew-now")
        later = wait_for_login(created())
        check("renewal goes on after the restart", r.returncode == 0 and bool(later), r.stderr[-200:])

    # A stop between the two renames leaves the new key beside the old certificate.
    permesi = dirs["permesi"]
    old = (permesi / "cert_file.pem").read_text()
    script_run("renew-now")
    (permesi / "cert_file.pem").rename(permesi / "cert_file.pem.new")
    (permesi / "cert_file.pem").write_text(old)
    r = script_run("renew")
    check("the next run completes an interrupted replacement", r.returncode == 0 and "nothing to do" in r.stdout
          and pair()[0] != old and bool(renew_token("permesi", "permesi-renew")), r.stderr[-200:])

    r = script_run("check")
    ended = subprocess.run([str(script), "check", "permesi", "1"], text=True, capture_output=True,
                           env=dict(os.environ, BOOTSTRAP_DIR=str(permesi)))
    check("the check passes for a fresh certificate and warns below the given number of days",
          r.returncode == 0 and ended.returncode == 1 and "ends on" in ended.stderr, ended.stderr[-200:])

    # The guide for the end of the intermediate CA, with the Agent's pair from before.
    readme = (MODULE / "README.md").read_text()
    section = readme[readme.index("#### Replace the intermediate CA"):readme.index("### 5. Provision the mail")]
    blocks = [textwrap.dedent(b.split("```")[0]) for b in section.split("```bash\n")[1:]]
    operator = dict({k: v for k, v in os.environ.items() if not k.startswith(("VAULT_", "BAO_"))},
                    BAO_ADDR=bao.addr, BAO_CACERT=str(ca), BAO_TOKEN=ROOT)
    shell = lambda text: subprocess.run(["bash", "-euo", "pipefail", "-c", text], text=True, capture_output=True, env=operator)
    end_of_ca, apply, choose = blocks
    before_end, old_pair = shell(end_of_ca).stdout, pair()
    r = tofu(*apply.split()[1:], "-auto-approve", "-input=false")
    check("the module signs the intermediate CA again", r.returncode == 0 and "6 added, 0 changed, 6 destroyed" in r.stdout, r.stdout[-300:])
    check("the old bootstrap certificate still logs in", bool(renew_token("permesi", "permesi-renew")) and pair() == old_pair)
    listing, default = choose.split("bao write")
    r = shell(listing)
    last = r.stdout.split()[-1]
    check("the guide lists the two certificates with a key", r.returncode == 0 and len(r.stdout.splitlines()) == 2, r.stdout + r.stderr[-200:])
    r = shell("bao write" + default.replace("<the last ID>", last))
    check("OpenBao signs with the new one", r.returncode == 0 and before_end.startswith("notAfter") and shell(end_of_ca).stdout != before_end, r.stderr[-200:])
    r = script_run("renew-now")
    check("the next renewal works and the new pair logs in", r.returncode == 0 and bool(renew_token("permesi", "permesi-renew")), r.stderr[-200:])
    chain = bao.call("POST", "pki-int/issue/permesi-runtime", body={"common_name": names["permesi"]})[1]["data"]
    (work_root / "leaf.pem").write_text("\n".join([chain["certificate"], *chain["ca_chain"]]))
    (work_root / "root.pem").write_text(bao.call("GET", "pki-root/cert/ca")[1]["data"]["certificate"])
    r = subprocess.run(["openssl", "verify", "-CAfile", str(work_root / "root.pem"), "-untrusted", str(work_root / "leaf.pem"),
                        str(work_root / "leaf.pem")], text=True, capture_output=True)
    check("a client that trusts the root CA accepts the next runtime certificate", r.returncode == 0, r.stderr[-200:])
    r = tofu("plan", "-detailed-exitcode", "-input=false")
    check("the plan is empty afterwards", r.returncode == 0, r.stdout[-300:])

    # The guide for a stolen key: it may have renewed itself, so every certificate of the name ends.
    guide = (REPO / "openbao/README.md").read_text()
    loop = guide[guide.index("   name=auth.example.com\n"):]
    loop = textwrap.dedent(loop[:loop.index("   ```")]).replace("auth.example.com", names["permesi"])
    stolen = work_root / "stolen"
    shutil.copytree(permesi, stolen, ignore=shutil.ignore_patterns("*.sock"))
    script_run("renew-now", directory=stolen)
    r = subprocess.run(["bash", "-euo", "pipefail", "-c", loop], text=True, capture_output=True, cwd=stolen, env=dict(
        {k: v for k, v in os.environ.items() if not k.startswith(("VAULT_", "BAO_"))},
        BAO_ADDR=bao.addr, BAO_CACERT=str(ca), BAO_TOKEN=ROOT))
    thief, own = script_run("renew-now", directory=stolen), script_run("renew-now")
    check("the guide ends a stolen certificate with all its renewals, and the old one of the server",
          r.returncode == 0 and thief.returncode == own.returncode == 1, r.stderr[-300:])
    check("the other service keeps its certificate", script_run("renew-now", "genesis").returncode == 0)
    st, issued = bao.call("POST", "pki-int/issue/permesi-bootstrap", body={"common_name": names["permesi"], "ttl": "90s"})
    (permesi / "cert_file.pem").write_text(issued["data"]["certificate"])
    (permesi / "key_file.pem").write_text(issued["data"]["private_key"])
    r = script_run("renew-now")
    check("a new certificate works after that and renews itself", r.returncode == 0, r.stderr[-200:])
    bao.call("DELETE", "auth/cert/crls/pki-int")

    bao.call("POST", agent_role, body=limits)
    for svc in names:
        del env[f"TF_VAR_{svc}_bootstrap_renewal_cidrs"]
    r = tofu("apply", "-auto-approve", "-input=false")
    check("turning renewal off removes its six resources", r.returncode == 0
          and "0 added, 0 changed, 6 destroyed" in r.stdout, f"rc={r.returncode}")
    r = script_run("renew-now")
    check("nothing renews a certificate after that", r.returncode == 1 and not renew_token("permesi", "permesi-renew"))


# Stands in for the cluster's TokenReview API: it vouches only for the tokens it was given,
# so a login proves that OpenBao asked, and a token with a made-up signature is refused.
REVIEWER = r"""
cr=$(printf '\r'); length=0
while IFS= read -r line; do
  line=${line%"$cr"}
  [ -n "$line" ] || break
  case "$line" in [Cc]ontent-[Ll]ength:*) length=${line#*: } ;; esac
done
body=$(head -c "$length")
status='{"authenticated":false}'
while IFS=' ' read -r jwt known; do
  case "$body" in *"\"$jwt\""*) status=$known ;; esac
done <<KNOWN
$KNOWN_TOKENS
KNOWN
reply='{"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","status":'$status'}'
printf 'HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' "${#reply}" "$reply"
"""


def service_account_jwt(namespace, name, audience):
    """A synthetic projected token. Only the reviewer decides whether its signature counts."""
    now = int(time.time())
    parts = ({"alg": "RS256", "kid": "fixture"},
             {"iss": "https://kubernetes.default.svc", "aud": [audience], "iat": now, "nbf": now, "exp": now + 3600,
              "sub": f"system:serviceaccount:{namespace}:{name}",
              "kubernetes.io": {"namespace": namespace, "serviceaccount": {"name": name, "uid": f"uid-{namespace}-{name}"}}})
    encoded = [base64.urlsafe_b64encode(json.dumps(p).encode()) for p in parts] + [
        base64.urlsafe_b64encode(secrets.token_bytes(256))]
    return b".".join(e.rstrip(b"=") for e in encoded).decode()


def upgrade_login(bao, tofu, env, login, jwts):
    """Move the tables to their own owner, turn on the upgrade login and change the schema with it."""
    def psql(user, password, *args):
        return subprocess.run(["podman", "exec", "-e", "PGUSER", "-e", "PGPASSWORD", PG, "psql", "-w", "-X", "-h", "127.0.0.1",
                               "-d", "permesi", "-v", "ON_ERROR_STOP=1", *args], text=True, capture_output=True,
                              env=dict(os.environ, PGUSER=user, PGPASSWORD=password))
    r = subprocess.run(["podman", "exec", PG, "sh", "-c", 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -w -X -U postgres '
                        "-d permesi -f /db/sql/separate_owner.sql"], text=True, capture_output=True)
    check("the tables move to an owner of their own", r.returncode == 0, r.stderr[-200:])
    env["TF_VAR_permesi_kubernetes_upgrade"] = json.dumps({"namespace": "identity", "service_account": "permesi-upgrade"})
    r = tofu("apply", "-auto-approve", "-input=false")
    check("the upgrade login adds three resources, updates one and replaces none",
          r.returncode == 0 and "3 added, 1 changed, 0 destroyed" in r.stdout, f"rc={r.returncode} {r.stdout[-120:]}")
    service = login("permesi-agent", jwts["service"])[1]["auth"]["client_token"]
    check("the service cannot read the upgrade login or log in as the Job",
          (bao.call("GET", "database/creds/permesi-upgrade", token=service)[0], login("permesi-upgrade", jwts["service"])[0]) == (403, 403))
    st, granted = login("permesi-upgrade", jwts["upgrade"])
    auth = granted.get("auth", {})
    check("the Job logs in with its one policy for 15 minutes",
          st == 200 and auth["policies"] == ["permesi-upgrade"] and auth["lease_duration"] == 900, str(st))
    if st != 200:
        return
    job = auth["client_token"]
    check("the Job reads nothing else", [bao.call("GET", path, token=job)[0] for path in (
        "database/creds/permesi", "database/creds/genesis", "secret/permesi/data/config")] == [403] * 3)
    st, creds = bao.call("GET", "database/creds/permesi-upgrade", token=job)
    user, password = (creds["data"][k] for k in ("username", "password")) if st == 200 else ("", "")
    check("the Job gets a database login for 15 minutes", st == 200 and creds["lease_duration"] == 900, str(st))
    r = psql(user, password, "-tAc", "CREATE TABLE of_the_upgrade (); SELECT pg_get_userbyid(relowner) FROM pg_class "
             "WHERE relname = 'of_the_upgrade'; DROP TABLE of_the_upgrade")
    check("a new table belongs to the owner of the others", "permesi_schema_owner" in r.stdout.split(), r.stderr[-200:])
    r = psql(user, password, "-f", "/db/sql/upgrade_permesi.sql")
    check("the upgrade runs with this login", r.returncode == 0, r.stderr[-200:])
    st, _ = bao.call("POST", "auth/token/revoke-self", token=job)
    # OpenBao ends the leases of a revoked token in the background.
    for _ in range(40):
        ended = psql_login(user, password, "permesi")
        if ended == "refused":
            break
        time.sleep(.25)
    check("the database login ends with the token of the Job", st == 204 and ended == "refused", f"{st} {ended}")


def cleanup_logins(bao, tofu, env, login, jwts):
    """Give each cleanup Job its login, run both cleanups with it and try what it may not do."""
    def psql(user, password, database, sql):
        return subprocess.run(["podman", "exec", "-e", "PGUSER", "-e", "PGPASSWORD", PG, "psql", "-w", "-X", "-h", "127.0.0.1",
                               "-d", database, "-v", "ON_ERROR_STOP=1", "-tAc", sql], text=True, capture_output=True,
                              env=dict(os.environ, PGUSER=user, PGPASSWORD=password))
    refused = {"permesi": "SELECT public.cleanup_expired_tokens()", "genesis": "SELECT public.genesis_tokens_rollover(7, 2)"}
    tables = {"permesi": "users", "genesis": "tokens"}
    for svc in refused:
        r = subprocess.run(["podman", "exec", PG, "sh", "-c", 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -w -X -U postgres '
                            f"-d {svc} -f /db/sql/cleanup_role.sql"], text=True, capture_output=True)
        check(f"{svc} gets a role for its cleanup", r.returncode == 0, r.stderr[-200:])
        env[f"TF_VAR_{svc}_kubernetes_cleanup"] = json.dumps({"namespace": "identity", "service_account": f"{svc}-cleanup"})
    r = tofu("apply", "-auto-approve", "-input=false")
    check("the cleanup logins add six resources, update two and replace none",
          r.returncode == 0 and "6 added, 2 changed, 0 destroyed" in r.stdout, f"rc={r.returncode} {r.stdout[-120:]}")
    for svc, other in (("permesi", "genesis"), ("genesis", "permesi")):
        service = login(f"{svc}-agent", jwts[svc])[1]["auth"]["client_token"]
        check(f"{svc} cannot read the cleanup login or log in as the Job",
              (bao.call("GET", f"database/creds/{svc}-cleanup", token=service)[0], login(f"{svc}-cleanup", jwts[svc])[0]) == (403, 403))
        check(f"the {other} cleanup Job cannot log in as the {svc} one", login(f"{svc}-cleanup", jwts[other + "-cleanup"])[0] == 403)
        st, granted = login(f"{svc}-cleanup", jwts[svc + "-cleanup"])
        auth = granted.get("auth", {})
        check(f"the {svc} cleanup Job logs in with its one policy for 15 minutes",
              st == 200 and auth["policies"] == [f"{svc}-cleanup"] and auth["lease_duration"] == 900, str(st))
        if st != 200:
            continue
        job = auth["client_token"]
        check(f"the {svc} cleanup Job reads nothing else", [bao.call("GET", path, token=job)[0] for path in (
            f"database/creds/{svc}", f"database/creds/{other}-cleanup", "secret/permesi/data/config")] == [403] * 3)
        st, creds = bao.call("GET", f"database/creds/{svc}-cleanup", token=job)
        user, password = (creds["data"][k] for k in ("username", "password")) if st == 200 else ("", "")
        r = psql(user, password, svc, "SELECT public.daily_cleanup()")
        check(f"the {svc} cleanup runs with this login", r.returncode == 0, r.stderr[-200:])
        r = psql(user, password, svc, refused[svc])
        check(f"the {svc} cleanup login calls nothing else", r.returncode != 0 and "permission denied" in r.stderr, r.stderr[-200:])
        r = psql(user, password, svc, f"SELECT * FROM public.{tables[svc]}")
        check(f"the {svc} cleanup login reads no table", r.returncode != 0 and "permission denied" in r.stderr, r.stderr[-200:])
        check(f"the {svc} cleanup login reaches no other database",
              [psql(user, password, database, "SELECT 1").returncode for database in (other, "postgres")] == [2, 2])
        st, _ = bao.call("POST", "auth/token/revoke-self", token=job)
        for _ in range(40):
            ended = psql_login(user, password, svc)
            if ended == "refused":
                break
            time.sleep(.25)
        check(f"the {svc} cleanup login ends with the token of the Job", st == 204 and ended == "refused", f"{st} {ended}")


def kubernetes_and_dns(bao, image, tofu, env, certs, cert_login, work_root):
    """Turn on the optional roles and custom names; return a DNS name per service."""
    identities = {"permesi": ("identity", "permesi"), "genesis": ("edge", "permesi-genesis")}
    names = {"permesi": ["auth.example.test", "permesi.identity.svc"], "genesis": ["genesis.example.test"]}
    defaults = {"permesi": "auth.permesi.localhost", "genesis": "genesis.permesi.localhost"}
    # The reviewer vouches for the near misses too, so only the role's binding refuses them.
    known = {}
    for svc, (namespace, name) in identities.items():
        for label, identity in {"exact": (namespace, name, "openbao"),
                                "another ServiceAccount": (namespace, name + "-x", "openbao"),
                                "another namespace": (namespace + "-x", name, "openbao"),
                                "another audience": (namespace, name, "https://kubernetes.default.svc")}.items():
            known[svc, label] = service_account_jwt(*identity), identity
    upgrade = ("identity", "permesi-upgrade", "openbao")
    known["upgrade", "exact"] = service_account_jwt(*upgrade), upgrade
    for svc in identities:
        cleanup = ("identity", f"{svc}-cleanup", "openbao")
        known[f"{svc}-cleanup", "exact"] = service_account_jwt(*cleanup), cleanup
    review_env = dict(os.environ, REVIEWER=REVIEWER, KNOWN_TOKENS="\n".join(
        jwt + " " + json.dumps({"authenticated": True, "audiences": [audience], "user": {
            "username": f"system:serviceaccount:{namespace}:{name}", "uid": f"uid-{namespace}-{name}",
            "groups": ["system:serviceaccounts", f"system:serviceaccounts:{namespace}"]}}, separators=(",", ":"))
        for jwt, (namespace, name, audience) in known.values()))
    run(["podman", "run", "-d", "--rm", "--name", REVIEW, "--network", NET, "--pull=never", "-e", "REVIEWER", "-e", "KNOWN_TOKENS",
         "--entrypoint", "sh", image, "-c", 'printf "%s" "$REVIEWER" >/tmp/review.sh; exec nc -lk -p 8400 -e sh /tmp/review.sh'], env=review_env)

    # The operator owns the mount and its cluster settings; the module only adds roles.
    bao.call("POST", "sys/auth/kubernetes", body={"type": "kubernetes"})
    _, ca = bao.call("GET", "pki-int/cert/ca")
    st, _ = bao.call("POST", "auth/kubernetes/config", body={
        "kubernetes_host": f"http://{REVIEW}:8400", "disable_local_ca_jwt": True,
        "kubernetes_ca_cert": ca["data"]["certificate"]})
    check("operator configures the Kubernetes auth mount", st in (200, 204), str(st))
    before = [bao.call("GET", path)[1].get("data") for path in ("auth/kubernetes/config", "sys/auth/kubernetes/tune")]
    st, _ = bao.call("GET", "auth/kubernetes/role?list=true")
    check("default apply created no Kubernetes role", st == 404, str(st))

    for svc, (namespace, name) in identities.items():
        env[f"TF_VAR_{svc}_kubernetes_agent"] = json.dumps({"namespace": namespace, "service_account": name})
        env[f"TF_VAR_{svc}_dns_sans"] = json.dumps(names[svc])
    r = tofu("apply", "-auto-approve", "-input=false")
    # Two roles and a quota; four PKI and two cert auth roles take the names in place.
    check("enabling both options adds three resources, updates six and replaces none",
          r.returncode == 0 and "3 added, 6 changed, 0 destroyed" in r.stdout, f"rc={r.returncode}")
    if r.returncode:
        return defaults
    check("module leaves the Kubernetes mount and its configuration alone", all(before) and before == [
        bao.call("GET", path)[1].get("data") for path in ("auth/kubernetes/config", "sys/auth/kubernetes/tune")])

    login = lambda role, jwt: bao.call("POST", "auth/kubernetes/login", token=None, body={"role": role, "jwt": jwt})
    limits = ("token_ttl", "token_max_ttl", "token_period", "token_explicit_max_ttl", "token_num_uses",
              "token_no_default_policy", "token_policies")
    for svc, other in (("permesi", "genesis"), ("genesis", "permesi")):
        namespace, name = identities[svc]
        role = bao.call("GET", f"auth/kubernetes/role/{svc}-agent")[1].get("data", {})
        approle = bao.call("GET", f"auth/approle/role/{svc}-agent")[1]["data"]
        check(f"{svc} Kubernetes role is bound to one ServiceAccount, namespace and audience",
              (role.get("bound_service_account_names"), role.get("bound_service_account_namespaces"), role.get("audience"))
              == ([name], [namespace], "openbao"))
        differing = [k for k in limits if (sorted(role.get(k)) != sorted(approle[k]) if k == "token_policies"
                                           else role.get(k) != approle[k])]
        check(f"{svc} Kubernetes role has the policies and token limits of its Agent AppRole", not differing, str(differing))
        st, granted = login(f"{svc}-agent", known[svc, "exact"][0])
        auth = granted.get("auth", {})
        check(f"{svc} ServiceAccount logs in with only its service and runtime PKI policies",
              st == 200 and sorted(auth["policies"]) == sorted([svc, f"{svc}-agent"])
              and auth["lease_duration"] == 7200 and auth["renewable"] and auth["token_type"] == "service", str(st))
        if st == 200:
            st, _ = bao.call("POST", f"pki-int/issue/{svc}-runtime", token=auth["client_token"], body={"common_name": names[svc][0]})
            check(f"{svc} Kubernetes login issues the runtime certificate for the custom name", st == 200, str(st))
            check(f"{svc} Kubernetes login gets its own database credentials and not the {other} ones",
                  [bao.call("GET", f"database/creds/{x}", token=auth["client_token"])[0] for x in (svc, other)] == [200, 403])
        refused = {label: jwt for (owner, label), (jwt, _) in known.items() if owner == svc and label != "exact"}
        refused["the other service's token"] = known[other, "exact"][0]
        refused["a forged token with the right claims"] = service_account_jwt(namespace, name, "openbao")
        for label, jwt in refused.items():
            st, _ = login(f"{svc}-agent", jwt)
            check(f"{svc} Kubernetes role refuses {label}", st in (400, 403), str(st))

    quota = "sys/quotas/rate-limit/genesis-kubernetes-agent"
    fields = ("path", "role", "rate", "interval")
    stored, sibling = (bao.call("GET", path)[1].get("data", {}) for path in (quota, "sys/quotas/rate-limit/genesis-approle-agent"))
    check("genesis Kubernetes logins have the same quota as its Agent AppRole",
          stored.get("path") == "auth/kubernetes/" and all(stored.get(k) == sibling.get(k) for k in fields[1:]))
    # At one request per second the limit shows without a load test, and only for Genesis.
    limited = {k: stored.get(k) for k in fields}
    bao.call("POST", quota, body=dict(limited, rate=1))
    codes = {svc: [login(f"{svc}-agent", "invalid")[0] for _ in range(8)] for svc in identities}
    check("genesis quota limits Kubernetes logins of its own role only",
          429 in codes["genesis"] and 429 not in codes["permesi"], str(codes))
    bao.call("POST", quota, body=limited)

    for svc, other in (("permesi", "genesis"), ("genesis", "permesi")):
        for kind in ("runtime", "bootstrap"):
            issue = lambda name: bao.call("POST", f"pki-int/issue/{svc}-{kind}", body={"common_name": name, "ttl": "1h"})
            issued = [issue(name) for name in names[svc]]
            check(f"{svc}-{kind} issues every custom name", all(st == 200 for st, _ in issued))
            first = names[svc][0]
            denied = [issue(name)[0] for name in (defaults[svc], names[other][0], "x." + first, "*." + first)]
            check(f"{svc}-{kind} refuses the former, other service's, subdomain and wildcard names", denied == [400] * 4, str(denied))
        check(f"{svc} cert auth refuses a certificate for the former name", cert_login(f"{svc}-bootstrap", f"{svc}-agent")[0] != 200)
        for index, (st, cert) in enumerate(issued):
            if st == 200:
                key = f"{svc}-custom-{index}"
                certs[key] = work_root / key
                certs[key].mkdir()
                (certs[key] / "cert.pem").write_text(cert["data"]["certificate"])
                (certs[key] / "key.pem").write_text(cert["data"]["private_key"])
                check(f"{svc} cert auth accepts {names[svc][index]} for its own role only",
                      cert_login(key, f"{svc}-agent")[0] == 200 and cert_login(key, f"{other}-agent")[0] != 200)
    upgrade_login(bao, tofu, env, login, {label: known[owner, "exact"][0] for label, owner in
                                          (("upgrade", "upgrade"), ("service", "permesi"))})
    cleanup_logins(bao, tofu, env, login, {owner: known[owner, "exact"][0] for owner in
                                           ("permesi", "genesis", "permesi-cleanup", "genesis-cleanup")})
    r = tofu("plan", "-input=false", "-detailed-exitcode")
    check("plan is empty with all options enabled", r.returncode == 0, f"rc={r.returncode}")
    return {svc: values[0] for svc, values in names.items()}


def planned_changes(tofu):
    """Planned actions by resource or output, without no-ops; None when the plan fails."""
    r = tofu("plan", "-input=false", "-out=switch.tfplan")
    if r.returncode:
        return None
    plan = json.loads(tofu("show", "-json", "switch.tfplan").stdout)
    actions = {x["address"]: x["change"]["actions"] for x in plan.get("resource_changes", [])}
    actions.update({f"output.{name}": x["actions"] for name, x in plan.get("output_changes", {}).items()})
    return {name: action for name, action in actions.items() if action != ["no-op"]}


def approle_upgrade(tofu):
    """An install from before enable_approle has the same resources without an index."""
    counted = ["vault_auth_backend.approle", "vault_policy.agent_secret_id_issuer_renew", *(
        f"vault_approle_auth_backend_role.{role}" for role in ("permesi", "genesis", "permesi_agent", "genesis_agent"))]
    moved = [tofu("state", "mv", f"{address}[0]", address).returncode for address in counted]
    check("fixture restores the resource addresses of an older install", moved == [0] * len(counted), str(moved))
    planned = planned_changes(tofu)
    check("an older install upgrades without any change", planned == {}, str(planned))
    r = tofu("apply", "-auto-approve", "-input=false")
    check("the upgrade apply only records the new addresses",
          r.returncode == 0 and "0 added, 0 changed, 0 destroyed" in r.stdout, f"rc={r.returncode}")


def approle_off(bao, tofu, env):
    """Remove the module's AppRole, then apply next to an approle mount it does not own."""
    env["TF_VAR_enable_approle"] = "false"
    r = tofu("apply", "-auto-approve", "-input=false")
    # The mount, six roles, five issuer policies and two quotas.
    check("turning AppRole off removes its fourteen resources and nothing else",
          r.returncode == 0 and "0 added, 0 changed, 14 destroyed" in r.stdout, f"rc={r.returncode}")
    outputs = json.loads(tofu("output", "-json").stdout)
    check("no role ID output is left", not [name for name in outputs if name.endswith("role_id")], str(sorted(outputs)))
    _, policies = bao.call("GET", "sys/policies/acl?list=true")
    quotas = [bao.call("GET", f"sys/quotas/rate-limit/genesis-{name}")[0]
              for name in ("approle", "approle-agent", "cert", "kubernetes-agent")]
    check("issuer policies and the two AppRole quotas are gone, the other login quotas stay",
          not [name for name in policies["data"]["keys"] if "issuer" in name] and quotas == [404, 404, 200, 200], str(quotas))

    # Another tool's mount at the same path, as on an OpenBao shared with it.
    foreign = {"token_policies": ["foreign"], "token_ttl": 600}
    created = [bao.call("POST", "sys/auth/approle", body={"type": "approle", "description": "another tool"})[0],
               bao.call("POST", "auth/approle/role/foreign", body=foreign)[0]]
    read = lambda: [bao.call("GET", path)[1].get("data") for path in
                    ("sys/auth/approle/tune", "auth/approle/role/foreign", "auth/approle/role/foreign/role-id",
                     "auth/approle/role?list=true")]
    before = read()
    planned = planned_changes(tofu)
    r = tofu("apply", "-auto-approve", "-input=false")
    check("with AppRole off the module neither changes nor adds to another tool's approle mount",
          created == [204, 204] and planned == {} and r.returncode == 0 and all(before) and read() == before
          and before[3]["keys"] == ["foreign"], f"{created} {planned}")

    bao.call("DELETE", "sys/auth/approle")
    env["TF_VAR_enable_approle"] = "true"
    r = tofu("apply", "-auto-approve", "-input=false")
    outputs = json.loads(tofu("output", "-json").stdout)
    check("turning AppRole on again on the free path restores its resources and role IDs",
          r.returncode == 0 and "14 added, 0 changed, 0 destroyed" in r.stdout
          and sum(name.endswith("role_id") for name in outputs) == 4, f"rc={r.returncode}")


def start_postgres(image: str) -> dict[str, str]:
    """Start the canonical bootstrap with isolated SCRAM inputs; return only owner inputs."""
    admin, permesi, genesis = (secrets.token_hex(32) for _ in range(3))
    owners = {"permesi": permesi, "genesis": genesis}
    env = dict(os.environ, POSTGRES_PASSWORD=admin, PERMESI_DB_OWNER_PASSWORD=permesi,
               GENESIS_DB_OWNER_PASSWORD=genesis)
    init = Path(__file__).with_name("live_postgres_init.sh")
    run(["podman", "run", "-d", "--rm", "--name", PG, "--network", NET, "--pull=never",
         "-e", "POSTGRES_PASSWORD", "-e", "PERMESI_DB_OWNER_PASSWORD", "-e", "GENESIS_DB_OWNER_PASSWORD",
         "-e", "POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256",
         "-e", "POSTGRES_HOST_AUTH_METHOD=scram-sha-256", "-e", "PGDATA=/var/lib/postgresql/data/19",
         "-v", f"{REPO}/db/sql:/db/sql:ro",
         "-v", f"{init}:/docker-entrypoint-initdb.d/00-live-postgres.sh:ro", image], env=env)
    deadline = time.monotonic() + 60
    while psql_login("postgres", admin, "postgres") != "accepted":
        if time.monotonic() >= deadline:
            raise SystemExit("postgres bootstrap did not reach authenticated readiness")
        time.sleep(.5)
    for svc, password in owners.items():
        check(f"{svc} bootstrap owner authenticates with its supplied password",
              psql_login(f"openbao_{svc}", password, svc) == "accepted")
        check(f"{svc} bootstrap owner refuses the retired placeholder",
              psql_login(f"openbao_{svc}", RETIRED_PASSWORD, svc) == "refused")
    return owners


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("openbao_image")
    parser.add_argument("postgres_image")
    args = parser.parse_args()
    work_root = Path(tempfile.mkdtemp(prefix="permesi-e2e-"))
    try:
        run(["podman", "network", "create", NET])
        owner_passwords = start_postgres(args.postgres_image)
        if not all(ok for _, ok in RESULTS):
            return
        # The dev server's startup banner contains its synthetic root token.
        run(["podman", "run", "-d", "--rm", "--name", BAO, "--network", NET, "-p", "127.0.0.1::8200",
             "--pull=never", "-e", "BAO_DEV_ROOT_TOKEN_ID", "--entrypoint", "sh", args.openbao_image, "-c",
             "mkdir -p /tmp/tls && exec bao server -dev -dev-tls -dev-tls-cert-dir=/tmp/tls"
             " -dev-listen-address=0.0.0.0:8200 >/dev/null 2>&1"], env=dict(os.environ, BAO_DEV_ROOT_TOKEN_ID=ROOT))
        ca = work_root / "ca.pem"
        for _ in range(40):
            if subprocess.run(["podman", "cp", f"{BAO}:/tmp/tls/vault-ca.pem", str(ca)], capture_output=True).returncode == 0:
                break
            time.sleep(.25)
        else:
            raise SystemExit("OpenBao dev TLS CA was not ready")
        addr = "https://" + run(["podman", "port", BAO, "8200/tcp"]).stdout.strip()
        bao = Bao(addr, str(ca))
        for _ in range(40):
            try:
                if bao.call("GET", "sys/health")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(.25)
        else:
            raise SystemExit("OpenBao did not reach TLS readiness")

        env = {k: v for k, v in os.environ.items() if not k.startswith(("TF_", "VAULT_", "BAO_"))}
        env.update({"VAULT_ADDR": addr, "VAULT_TOKEN": ROOT, "VAULT_CACERT": str(ca),
                    "BAO_ADDR": addr, "BAO_TOKEN": ROOT, "BAO_CACERT": str(ca),
                    "TF_VAR_database_host": PG, "TF_VAR_database_sslmode": "disable"})
        env.update({f"TF_VAR_{svc}_database_password": password for svc, password in owner_passwords.items()})
        # As `just openbao` does: dev mode's secret/ mount shadows secret/permesi.
        bao.call("DELETE", "sys/mounts/secret")
        # As `just openbao-tofu-apply` does: the state key exists before the first init.
        bao.call("POST", "sys/mounts/transit/opentofu", body={"type": "transit"})
        bao.call("POST", "transit/opentofu/keys/permesi-state", body={"type": "aes256-gcm96"})

        work = work_root / "module"
        work.mkdir()
        for f in [*MODULE.glob("*.tf"), MODULE / ".terraform.lock.hcl"]:
            shutil.copy(f, work / f.name)
        shutil.copytree(MODULE / "policies", work / "policies")
        if (MODULE / ".terraform/providers").is_dir():
            (work / ".terraform").mkdir()
            (work / ".terraform/providers").symlink_to(MODULE / ".terraform/providers", target_is_directory=True)
        tofu = lambda *a, **kw: subprocess.run(["tofu", *a, "-no-color"], cwd=work, env=env, text=True,
                                               capture_output=True, **kw)
        r = tofu("init", "-input=false", "-lockfile=readonly")
        check("tofu init with the committed lock file", r.returncode == 0, f"rc={r.returncode}")
        if r.returncode:
            return
        r = tofu("apply", "-auto-approve", "-input=false")
        check("fresh apply from zero", r.returncode == 0, f"rc={r.returncode}")
        if r.returncode:
            return

        raw = (work / "terraform.tfstate").read_text()
        check("state file is encrypted", "encrypted_data" in json.loads(raw) and "opaque_server_seed" not in raw)
        r = tofu("show", "-json")
        connections = []
        if r.returncode == 0:
            resources = json.loads(r.stdout).get("values", {}).get("root_module", {}).get("resources", [])
            connections = [x for x in resources if x["type"] == "vault_database_secret_backend_connection"]
        stored = [c["values"]["postgresql"][0].get(k) for c in connections for k in ("password", "password_wo")]
        ok = (r.returncode == 0 and len(connections) == 2 and not any(stored)
              and all(password not in r.stdout for password in owner_passwords.values()))
        check("decrypted state holds both connections and no root password", ok, f"rc={r.returncode} n={len(connections)}")
        r = tofu("plan", "-input=false", "-out=saved.tfplan")
        plan = (work / "saved.tfplan").read_bytes() if (work / "saved.tfplan").exists() else b""
        shown_plan = tofu("show", "-json", "saved.tfplan") if plan else None
        ok = (r.returncode == 0 and plan and not plan.startswith(b"PK") and b"opaque_server_seed" not in plan
              and shown_plan.returncode == 0
              and all(password not in shown_plan.stdout for password in owner_passwords.values()))
        check("saved plan is encrypted, readable with a token, and omits owner passwords", ok, f"rc={r.returncode}")
        noenv = {k: v for k, v in env.items() if k not in ("BAO_TOKEN", "VAULT_TOKEN")}
        r = subprocess.run(["tofu", "output", "-json"], cwd=work, env=noenv, text=True, capture_output=True)
        check("state cannot be read without an OpenBao token", r.returncode != 0)
        r = tofu("plan", "-input=false", "-detailed-exitcode")
        check("second plan is empty", r.returncode == 0, f"rc={r.returncode}")

        outputs = json.loads(tofu("output", "-json").stdout)
        tokens = {}
        for svc in ("permesi", "genesis"):
            sid = bao.call("POST", f"auth/approle/role/{svc}/secret-id")[1]["data"]["secret_id"]
            st, login = bao.call("POST", "auth/approle/login", token=None,
                                 body={"role_id": outputs[f"{svc}_role_id"]["value"], "secret_id": sid})
            ok = st == 200 and login["auth"]["policies"] == [svc]
            check(f"{svc} AppRole login yields only the {svc} policy", ok, str(st))
            tokens[svc] = login["auth"]["client_token"] if st == 200 else ""
            st, _ = bao.call("POST", "auth/approle/login", token=None,
                             body={"role_id": outputs[f"{svc}_role_id"]["value"], "secret_id": sid})
            check(f"{svc} SecretID is single-use", st in (400, 403), str(st))

        st, cfg = bao.call("GET", "secret/permesi/data/config", token=tokens["permesi"])
        data = cfg.get("data", {}).get("data", {})
        check("permesi reads the OPAQUE seed and MFA pepper (32 bytes each)", st == 200 and all(
            len(base64.b64decode(data.get(k, ""))) == 32 for k in ("opaque_server_seed", "mfa_recovery_pepper")))
        check("genesis cannot read the permesi config", bao.call("GET", "secret/permesi/data/config", token=tokens["genesis"])[0] == 403)

        # The operator supplies these KV records outside state. Exercise the deployed policy
        # with fresh fixture values and keep the contents out of the qualification output.
        for record, fields in {
            "email-outbox": {"active_kid": "fixture", "keys": {"fixture": base64.b64encode(secrets.token_bytes(32)).decode()}},
            "smtp": {"username": "fixture", "password": secrets.token_urlsafe(32)},
            "turnstile": {"secret_key": secrets.token_urlsafe(32)},
            "avatar-s3": {"access_key_id": "fixture", "secret_access_key": secrets.token_urlsafe(32)},
        }.items():
            path = f"secret/permesi/data/{record}"
            written, _ = bao.call("POST", path, body={"data": fields})
            read, value = bao.call("GET", path, token=tokens["permesi"])
            check(f"permesi reads the provisioned {record} record",
                  written == 200 and read == 200 and value.get("data", {}).get("data") == fields)
            check(f"genesis cannot read {record}", bao.call("GET", path, token=tokens["genesis"])[0] == 403)
            check(f"permesi cannot replace {record}",
                  bao.call("POST", path, token=tokens["permesi"], body={"data": fields})[0] == 403)

        leases = {}
        for svc, db in (("permesi", "permesi"), ("genesis", "genesis")):
            st, creds = bao.call("GET", f"database/creds/{svc}", token=tokens[svc])
            ok = st == 200 and psql_login(creds["data"]["username"], creds["data"]["password"], db) == "accepted"
            check(f"{svc} dynamic database credentials log in to {db}", ok, str(st))
            leases[svc] = creds.get("lease_id", "") if st == 200 else ""
        # A stolen service token must not be able to keep another service's database
        # identity alive, nor any other lease: renewal is limited to its own role's leases.
        for svc, other in (("permesi", "genesis"), ("genesis", "permesi")):
            own = bao.call("POST", "sys/leases/renew", token=tokens[svc], body={"lease_id": leases[svc], "increment": 60})[0]
            check(f"{svc} renews its own database lease", own == 200, str(own))
            denied = [bao.call("POST", "sys/leases/renew", token=tokens[svc], body=body)[0] for body in (
                {"lease_id": leases[other]},
                {"lease_id": f"database/creds/{other}/anything"},
                {"lease_id": f"auth/approle/login/{svc}"},
                {"increment": 60},
                {"lease_id": leases[svc], "unexpected": "x"})]
            check(f"{svc} cannot renew the {other} lease, another kind of lease, or pass other parameters",
                  denied == [403] * 5, str(denied))
            path_form = bao.call("POST", f"sys/leases/renew/{leases[other]}", token=tokens[svc])[0]
            check(f"{svc} cannot renew the {other} lease through the path form", path_form == 403, str(path_form))
        check("permesi cannot mint genesis database credentials", bao.call("GET", "database/creds/genesis", token=tokens["permesi"])[0] == 403)
        check("genesis cannot mint permesi database credentials", bao.call("GET", "database/creds/permesi", token=tokens["genesis"])[0] == 403)
        for svc in ("permesi", "genesis"):
            denied = [bao.call("POST", f"transit/opentofu/{op}/permesi-state", token=tokens[svc], body=b)[0]
                      for op, b in (("datakey/plaintext", {}), ("decrypt", {"ciphertext": "vault:v1:AAAA"}))]
            check(f"{svc} cannot use the OpenTofu state key", denied == [403, 403], str(denied))

        msg = base64.b64encode(b"admission").decode()
        st, sig = bao.call("POST", "transit/genesis/sign/genesis-signing", token=tokens["genesis"], body={"input": msg, "key_version": 1})
        check("genesis signs with the Ed25519 admission key", st == 200 and sig["data"]["signature"].startswith("vault:v1:"), str(st))
        check("permesi cannot sign admission tokens", bao.call("POST", "transit/genesis/sign/genesis-signing", token=tokens["permesi"], body={"input": msg, "key_version": 1})[0] == 403)
        st, _ = bao.call("POST", "transit/permesi/sign/oidc-signing", token=tokens["permesi"], body={"input": msg})
        check("permesi signs with the OIDC key", st == 200)
        st, dk = bao.call("POST", "transit/permesi/datakey/plaintext/totp", token=tokens["permesi"])
        st2, _ = bao.call("POST", "transit/permesi/decrypt/totp", token=tokens["permesi"],
                          body={"ciphertext": dk.get("data", {}).get("ciphertext", "")})
        check("permesi TOTP data key round-trips", st == 200 and st2 == 200)
        bound = {"associated_data": msg}
        st, sealed = bao.call("POST", "transit/permesi/encrypt/identity-providers", token=tokens["permesi"],
                              body={"plaintext": msg, **bound})
        sealed = {"ciphertext": sealed.get("data", {}).get("ciphertext", "")}
        st2, opened = bao.call("POST", "transit/permesi/decrypt/identity-providers", token=tokens["permesi"], body={**sealed, **bound})
        check("permesi provider secret round-trips", st == 200 and st2 == 200 and opened["data"]["plaintext"] == msg)
        st, _ = bao.call("POST", "transit/permesi/decrypt/identity-providers", token=tokens["permesi"],
                         body={**sealed, "associated_data": base64.b64encode(b"another registration").decode()})
        check("a provider secret opens only for its own registration", st == 400, str(st))
        denied = [bao.call("POST", f"transit/permesi/keys/identity-providers/{op}", token=tokens["permesi"], body={})[0]
                  for op in ("config", "rotate")]
        check("permesi cannot change the provider secret key", denied == [403, 403], str(denied))
        denied = [bao.call("POST", path, token=tokens["genesis"], body={"input": msg})[0]
                  for path in ("transit/permesi/sign/oidc-signing", "transit/permesi/datakey/plaintext/totp",
                               "transit/permesi/encrypt/identity-providers", "transit/permesi/decrypt/identity-providers")]
        check("genesis cannot use the permesi OIDC, TOTP or provider secret keys", denied == [403] * 4, str(denied))

        names = {"permesi": "auth.permesi.localhost", "genesis": "genesis.permesi.localhost"}
        certs = {}
        for svc, other in (("permesi", "genesis"), ("genesis", "permesi")):
            st, _ = bao.call("POST", f"pki-int/issue/{svc}-runtime", body={"common_name": names[other]})
            check(f"{svc} runtime role refuses the {other} name", st == 400, str(st))
            for kind in ("runtime", "bootstrap"):
                role = f"{svc}-{kind}"
                st, c = bao.call("POST", f"pki-int/issue/{role}", body={"common_name": names[svc], "ttl": "1h"})
                check(f"{role} issues for {names[svc]}", st == 200, str(st))
                if st == 200:
                    d = work_root / role
                    d.mkdir()
                    (d / "cert.pem").write_text(c["data"]["certificate"])
                    (d / "key.pem").write_text(c["data"]["private_key"])
                    certs[role] = d

        def cert_login(role, agent):
            ctx = ssl.create_default_context(cafile=str(ca))
            ctx.load_cert_chain(str(certs[role] / "cert.pem"), str(certs[role] / "key.pem"))
            return bao.call("POST", "auth/cert/login", token=None, body={"name": agent}, ctx=ctx)

        for svc, other in (("permesi", "genesis"), ("genesis", "permesi")):
            if f"{svc}-bootstrap" in certs:
                st, login = cert_login(f"{svc}-bootstrap", f"{svc}-agent")
                ok = st == 200 and sorted(login["auth"]["policies"]) == sorted([svc, f"{svc}-agent"])
                check(f"{svc} bootstrap certificate logs in to cert auth as {svc}-agent", ok, str(st))
                st, _ = cert_login(f"{svc}-bootstrap", f"{other}-agent")
                check(f"{svc} bootstrap certificate is refused as {other}-agent", st != 200, str(st))
            if f"{svc}-runtime" in certs:
                # OpenBao answers 500 for a key-usage mismatch; what matters is the refusal reason.
                st, login = cert_login(f"{svc}-runtime", f"{svc}-agent")
                refused = st != 200 and "incompatible key usage" in str(login)
                check(f"{svc} runtime certificate is refused by cert auth (server-only)", refused, str(st))

        st, q = bao.call("GET", "sys/quotas/rate-limit/genesis-approle")
        check("genesis AppRole quota is in place", st == 200 and q["data"]["role"] == "genesis")

        # An operator withdraws every key version that may have leaked. No later apply brings it back.
        keys = ("permesi/keys/oidc-signing", "permesi/keys/totp", "permesi/keys/identity-providers", "genesis/keys/genesis-signing")
        for key in keys:
            bao.call("POST", f"transit/{key}/rotate")
            latest = bao.call("GET", f"transit/{key}")[1]["data"]["latest_version"]
            bao.call("POST", f"transit/{key}/config", body={"min_decryption_version": latest, "min_encryption_version": latest})
        r = tofu("apply", "-auto-approve", "-input=false")
        kept = [bao.call("GET", f"transit/{key}")[1]["data"] for key in keys]
        check("an apply does not bring withdrawn key versions back",
              r.returncode == 0 and all(data["latest_version"] > 1 and list(data["keys"]) == [str(data["latest_version"])] for data in kept),
              str([list(data["keys"]) for data in kept]))

        for svc in ("permesi", "genesis"):
            st, _ = bao.call("POST", f"database/rotate-root/{svc}")
            check(f"OpenBao rotates the {svc} root password", st in (200, 204), str(st))
        r = tofu("plan", "-input=false", "-detailed-exitcode")
        check("plan stays empty after OpenBao rotates the root passwords", r.returncode == 0, f"rc={r.returncode}")
        r = tofu("apply", "-auto-approve", "-input=false")
        ok = r.returncode == 0 and "0 added, 0 changed, 0 destroyed" in r.stdout
        check("re-apply after rotation changes nothing", ok, f"rc={r.returncode}")
        for svc in ("permesi", "genesis"):
            st, creds = bao.call("GET", f"database/creds/{svc}", token=tokens[svc])
            check(f"{svc} credentials still work after rotation and re-apply",
                  st == 200 and psql_login(creds["data"]["username"], creds["data"]["password"], svc) == "accepted")
            check(f"{svc} rotated owner refuses its initial password",
                  psql_login(f"openbao_{svc}", owner_passwords[svc], svc) == "refused")
        bootstrap_renewal(bao, tofu, env, ca, work_root)
        names = kubernetes_and_dns(bao, args.openbao_image, tofu, env, certs, cert_login, work_root)
        # Before the Agent checks: they shorten a role's token lifetime, which a plan would show.
        approle_upgrade(tofu)
        agent_approle(bao, ca, work_root, outputs, tokens, names)
        approle_off(bao, tofu, env)
    finally:
        subprocess.run(["podman", "rm", "-f", PG, BAO, REVIEW], capture_output=True)
        subprocess.run(["podman", "network", "rm", NET], capture_output=True)
        shutil.rmtree(work_root, ignore_errors=True)
        failed = [n for n, ok in RESULTS if not ok]
        print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
        if failed:
            sys.exit(1)


if __name__ == "__main__":
    main()
