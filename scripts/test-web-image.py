#!/usr/bin/env python3
"""Check the built web image: which addresses it forwards to the API, and what it sends there.

Usage: test-web-image.py <image>

A stand-in for the API, running the same nginx, echoes the headers it received. Every
container runs with a read-only root filesystem, like in the Helm chart. The containers share
one private network, and requests come from two of them: the proxy the web image trusts, and a
visitor that connects directly.
"""

import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

RUN = f"permesi-web-image-{secrets.token_hex(4)}"
ID = "11111111-2222-4333-8444-555555555555"
CONFIG_PATH = "/usr/share/nginx/html/config.js"
CONFIG = "window.PERMESI_CONFIG = " + json.dumps({
    "api_base_url": "https://auth.example.test", "token_base_url": "https://genesis.example.test",
    "client_id": ID, "opaque_server_id": "auth.example.test"}) + ";\n"
PATHS = [f"/{who}{what}" for who in (ID, "alice") for what in (".keys", ".gpg", "/profile.json", "/vcard")]
# Addresses that look similar and still belong to the application.
APP = ["/", "/login", "/alice", "/a/b.keys", "/a/vcard", "/a/profile.json", "/alice/vcard/x", "/alice.keysx", "/console/clients"]
API = """
server {
    listen 8443 ssl;
    ssl_certificate /t/api.pem;
    ssl_certificate_key /t/api.key;
    types {}
    default_type "text/plain; charset=utf-8";
    add_header X-Content-Type-Options "nosniff" always;
    add_header Content-Security-Policy "default-src 'none'; sandbox" always;
    location / {
        add_header Set-Seen "$request_method $request_uri host=$http_host ip=$http_x_real_ip" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Content-Security-Policy "default-src 'none'; sandbox" always;
        add_header Leaked "$http_content_length$http_transfer_encoding$http_cookie$http_authorization$http_x_forwarded_for$http_forwarded$http_cf_connecting_ip$http_x_permesi_client_ip$http_cf_ipcountry$http_x_other" always;
        return 200 "from the api\\n";
    }
    location ~ ^/(missing|private) { return 404 '{"error":{"code":"not_found"}}'; }
}
"""
SPOOFED = {
    "Cookie": "session=secret",
    "Authorization": "Bearer secret",
    "X-Forwarded-For": "6.6.6.6",
    "Forwarded": "for=6.6.6.6",
    "CF-Connecting-IP": "6.6.6.6",
    "X-Permesi-Client-IP": "6.6.6.6",
    "CF-IPCountry": "XX",
    "X-Other": "x",
}


def tool(*args, check=True):
    """Run podman and return the finished process."""
    done = subprocess.run(["podman", *args], capture_output=True, text=True, timeout=120, check=False)
    if check and done.returncode:
        raise RuntimeError(f"{args[0]} failed: {done.stderr.strip()}")
    return done


def start(name, image, *options):
    """Start one container on the private network."""
    tool("run", "-d", "--name", f"{RUN}-{name}", "--network", RUN, "--network-alias", name,
         "--read-only", "--tmpfs", "/tmp:rw,mode=1777", *options, image)


def address(name):
    """Return a container's address on the private network."""
    networks = json.loads(tool("inspect", f"{RUN}-{name}").stdout)[0]["NetworkSettings"]["Networks"]
    return networks[RUN]["IPAddress"]


def request(source, target, path, headers=None, method="GET", body=None):
    """Send one request from a container; return status, headers and body."""
    command = ["exec", f"{RUN}-{source}", "curl", "-sS", "-i", "--max-time", "20", "--path-as-is"]
    command += ["-I"] if method == "HEAD" else ["-X", method]
    command += ["--data", body] if body else []
    for name, value in (headers or {}).items():
        command += ["-H", f"{name}: {value}"]
    # Podman's DNS can be away for a moment while a container joins. That concerns this client only.
    for attempt in range(5):
        done = tool(*command, f"http://{target}:8080{path}", check=False)
        if done.returncode != 6:
            break
        time.sleep(attempt)
    if done.returncode:
        raise RuntimeError(f"{method} {target}{path}: {done.stderr.strip()}")
    head, _, body = done.stdout.replace("\r\n", "\n").partition("\n\n")
    first, *rest = head.split("\n")
    return int(first.split()[1]), [tuple(line.split(": ", 1)) for line in rest if ": " in line], body


def values(headers, name):
    """Return every value of a header."""
    return [value for key, value in headers if key.lower() == name.lower()]


def ready(name):
    """Wait until a web container answers."""
    for _ in range(60):
        if tool("exec", f"{RUN}-{name}", "curl", "-fsS", "http://127.0.0.1:8080/healthz", check=False).returncode == 0:
            return
        time.sleep(0.25)
    raise RuntimeError(f"{name} did not start: {tool('logs', f'{RUN}-{name}', check=False).stderr}")


def certificates(directory):
    """Create a CA and a certificate for the name `api`."""
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=Test CA")
    openssl("req", *ec, "-keyout", "api.key", "-out", "api.csr", "-subj", "/CN=api")
    (directory / "san").write_text("subjectAltName=DNS:api\n")
    openssl("x509", "-req", "-in", "api.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "2",
            "-extfile", "san", "-out", "api.pem")
    (directory / "api.conf").write_text(API)
    for file in directory.iterdir():
        file.chmod(0o644)
    directory.chmod(0o755)


def check_application(source, target, paths):
    """These addresses return the web application, as without the setting."""
    index = request(source, target, "/index.html")[2]
    assert "<html" in index
    for path in paths:
        status, headers, body = request(source, target, path)
        assert (status, body) == (200, index), (path, status)
        assert values(headers, "X-Content-Type-Options") == ["nosniff"], path
        # Nobody can put the sign-in page into a frame. The rest of the policy is in the page itself.
        assert values(headers, "X-Frame-Options") == ["DENY"], (path, headers)
        assert values(headers, "Content-Security-Policy") == ["frame-ancestors 'none'"], (path, headers)


def check_static_hosts():
    """Hosts that read `_headers` send the same security headers as the image."""
    image = re.findall(r'^add_header (\S+) "(.*)" always;$', Path("apps/web/security-headers.conf").read_text(), re.M)
    every_page, *lines = Path("apps/web/public/_headers").read_text().rstrip().split("\n")
    hosts = []
    for line in lines:
        if not line.startswith(" "):
            break
        hosts.append(tuple(line.strip().split(": ", 1)))
    assert every_page == "/*" and image and sorted(hosts) == sorted(image), (hosts, image)


def check_asset_caching(source, target):
    """Files with a hash in the name never change, so browsers keep them; the page itself is asked for again."""
    _, headers, index = request(source, target, "/index.html")
    assert not any("immutable" in value for value in values(headers, "Cache-Control")), headers
    assets = set(re.findall(r"/[\w.-]+-[0-9a-f]{8,}(?:_bg)?\.(?:css|js|wasm)", index))
    assert {asset.rsplit(".", 1)[1] for asset in assets} == {"css", "js", "wasm"}, assets
    for asset in assets:
        status, headers, _ = request(source, target, asset, method="HEAD")
        assert status == 200, (asset, status)
        assert any("immutable" in value for value in values(headers, "Cache-Control")), (asset, headers)


def check_security_headers(headers):
    """Forwarded answers and the proxy's own errors carry each security header once."""
    for name, value in (("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"),
                        ("Content-Security-Policy", "default-src 'none'; sandbox; frame-ancestors 'none'"),
                        ("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")):
        assert values(headers, name) == [value], headers


def check_forwarding(web):
    """The API answers these addresses, and learns the visitor's address and nothing else."""
    proxy, visitor = address("proxy"), address("visitor")
    for path in PATHS:
        for method in ("GET", "HEAD"):
            status, headers, body = request("visitor", web, path, SPOOFED | {"X-Real-IP": "6.6.6.6"}, method)
            assert status == 200 and body == ("from the api\n" if method == "GET" else ""), (path, status, body)
            assert values(headers, "Content-Type") == ["text/plain; charset=utf-8"], headers
            # A visitor cannot choose the address the API sees.
            assert values(headers, "Set-Seen") == [f"{method} {path} host=api:8443 ip={visitor}"], headers
            assert not values(headers, "Leaked"), headers
            check_security_headers(headers)
    seen = lambda headers: values(request("proxy", web, "/alice.keys", headers)[1], "Set-Seen")[0].split("ip=")[1]
    assert seen({"X-Real-IP": "203.0.113.7"}) == "203.0.113.7", "the trusted proxy names the visitor"
    assert seen({"X-Real-IP": "2001:db8::7"}) == "2001:db8::7"
    assert seen({"X-Forwarded-For": "203.0.113.7"}) == proxy
    for path in ("/missing.keys", "/private/profile.json"):
        status, headers, body = request("visitor", web, path)
        check_security_headers(headers)
        assert (status, body) == (404, '{"error":{"code":"not_found"}}'), (path, status, body)
    # Only the plain address is forwarded, whatever nginx makes of another spelling.
    for path in ("/v1/me/../../alice.keys", "/a/x/avatar/%2e%2e/%2e%2e/%2e%2e/alice.keys", "/alice%2ekeys",
                 "//alice.keys", "/a%0d%0ab.keys", "/alice%3Fx.keys"):
        status, headers, _ = request("visitor", web, path)
        assert status == 404 and not values(headers, "Set-Seen"), (path, status, headers)
    status, headers, _ = request("visitor", web, "/alice.keys?s=1")
    assert values(headers, "Set-Seen") == [f"GET /alice.keys host=api:8443 ip={visitor}"], headers
    # A dropped body must not be announced: the API would wait for it.
    status, headers, body = request("visitor", web, "/alice.keys", body="hello")
    assert (status, body) == (200, "from the api\n") and not values(headers, "Leaked"), (status, headers)
    assert request("visitor", web, "/alice.keys", method="POST")[0] == 405
    assert request("visitor", web, "/.keys")[0] == 403


def check_config(image, directory):
    """The image names no instance: without a complete config.js it must not start."""
    template = Path("apps/web/public/config.js").read_text()
    commented = "// api_base_url: \"https://a\",\n" + CONFIG.replace("api_base_url", "other")
    for content, missing in ((None, "client_id"), (template, "api_base_url"), (commented, "api_base_url"),
                             (CONFIG.replace(ID, " "), "client_id")):
        options = []
        if content is not None:
            path = directory / "wrong.js"
            path.write_text(content)
            options = ["-v", f"{path}:{CONFIG_PATH}:ro,z"]
        done = tool("run", "--rm", "--read-only", "--tmpfs", "/tmp:rw,mode=1777", *options, image, "nginx", "-t", check=False)
        assert done.returncode != 0 and missing in done.stderr, done.stderr


def check_refused_settings(image, config):
    """A wrong setting stops the container instead of quietly serving the application."""
    url = {"PERMESI_WEB_API_URL": "https://api:8443"}
    for wrong in (
        {"PERMESI_WEB_API_URL": "http://api"},
        {"PERMESI_WEB_API_URL": "https://a;}"},
        {"PERMESI_WEB_API_URL": "https://api/path"},
        {"PERMESI_WEB_API_URL": "https://user@api"},
        {"PERMESI_WEB_API_URL": "https://api:65536"},
        {"PERMESI_WEB_API_URL": "https://api:0"},
        {"PERMESI_WEB_API_URL": "https://api\nhttps://b;"},
        url | {"PERMESI_WEB_API_CA_FILE": "/missing.pem"},
        url | {"PERMESI_WEB_API_CA_FILE": "/etc/passwd;"},
        url | {"PERMESI_WEB_TRUSTED_PROXIES": "10.0.0.1;"},
        url | {"PERMESI_WEB_TRUSTED_PROXIES": "0.0.0.0/0"},
        url | {"PERMESI_WEB_TRUSTED_PROXIES": ", ,"},
        url | {"PERMESI_WEB_TRUSTED_PROXIES": " "},
        url | {"PERMESI_WEB_TRUSTED_PROXIES": "10.0.0.0/8,\t"},
        url | {"PERMESI_WEB_TRUSTED_PROXIES": "10.0.0.0/8 fd00::/8"},
        url | {"PERMESI_WEB_TRUSTED_PROXIES": "10.0.0.0/8,,fd00::/8"},
        url | {"PERMESI_WEB_TRUSTED_PROXIES": "10.0.0.0/99"},
    ):
        options = [part for name, value in wrong.items() for part in ("-e", f"{name}={value}")]
        done = tool("run", "--rm", "--network", RUN, "--read-only", "--tmpfs", "/tmp:rw,mode=1777", *options,
                    *config, image, "nginx", "-t", check=False)
        assert "config-check" not in done.stderr, done.stderr
        assert done.returncode != 0, wrong
    # A setting that could not be written down must not be ignored either.
    done = tool("run", "--rm", "--network", RUN, "--read-only", "--read-only-tmpfs=false", "-e",
                "PERMESI_WEB_API_URL=https://api:8443", *config, image, "nginx", "-t", check=False)
    assert done.returncode != 0 and "Read-only" in done.stderr, done.stderr


def main():
    """Run every check and remove what was started."""
    image = sys.argv[1]
    check_static_hosts()
    base = next(line.split()[1] for line in Path("apps/web/Dockerfile").read_text().splitlines()
                if line.startswith("FROM "))
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        certificates(directory)
        mount = ["-v", f"{directory}:/t:ro,z"]
        (directory / "config.js").write_text(CONFIG)
        config = ["-v", f"{directory}/config.js:{CONFIG_PATH}:ro,z"]
        settings = [*config, "-e", "PERMESI_WEB_API_URL=https://api:8443", "-e", "PERMESI_WEB_API_CA_FILE=/t/ca.pem"]
        try:
            tool("network", "create", RUN)
            for name in ("proxy", "visitor"):
                start(name, base, *mount)
            start("plain", image, *config)
            start("web", image, *mount, *settings, "-e", f"PERMESI_WEB_TRUSTED_PROXIES={address('proxy')}/32, fd00::/8")
            for name in ("plain", "web"):
                ready(name)

            check_application("visitor", "plain", APP + PATHS)
            check_asset_caching("visitor", "plain")
            check_application("visitor", "web", APP)
            # The API is not there yet: these addresses fail, and the application works.
            status, headers, _ = request("visitor", "web", "/alice.keys")
            assert status == 502, status
            check_security_headers(headers)
            # Both names from the start: reconnecting it can stop an older Podman's DNS from answering.
            start("api", base, *mount, "--network-alias", "other", "-v", f"{directory}/api.conf:/etc/nginx/conf.d/default.conf:ro,z")
            for _ in range(80):
                if request("visitor", "web", "/alice.keys")[0] == 200:
                    break
                time.sleep(0.5)
            check_forwarding("web")
            check_application("visitor", "web", APP)

            start("public-cas", image, *settings[:4])
            start("other-name", image, *mount, "-e", "PERMESI_WEB_API_URL=https://other:8443", *config, *settings[4:])
            for name in ("public-cas", "other-name"):
                ready(name)
                assert request("visitor", name, "/alice.keys")[0] == 502, f"{name}: the certificate must be refused"
                assert "SSL" in tool("logs", f"{RUN}-{name}").stderr, name
            check_refused_settings(image, config)
            check_config(image, directory)
        finally:
            for name in ("proxy", "visitor", "plain", "web", "api", "public-cas", "other-name"):
                tool("rm", "-f", "-v", f"{RUN}-{name}", check=False)
            tool("network", "rm", RUN, check=False)
    print("Web image passed: forwarding, visitor address, certificate, wrong settings and the application itself.")


if __name__ == "__main__":
    main()
