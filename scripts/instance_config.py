"""Closed, public configuration and chart values for a named instance."""

import json
import os
import re
import subprocess
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ("permesi", "genesis")
INITIAL_SIGNING_VERSION = 1
RESERVED = set("pg default permesi genesis openbao root sys audit auth cubbyhole identity secret transit database".split())
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DNS = rf"(?:{LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?"
IDENTIFIER = r"[a-z][a-z0-9_]{0,62}"
TOKEN = re.compile(r"(?:^hvs?\.|^s\.[A-Za-z0-9]{16}|^hv[bsar]t\.|^eyJ|^sk_(?:live|test)_|"
                   r"^AKIA[A-Z0-9]{16}|-----BEGIN|[a-fA-F0-9]{32,}|[A-Za-z0-9+/=_-]{40,})")
SECRET_LITERAL = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:^|[\s=\"'])hvs?\.[A-Za-z0-9_-]{16,}"
    r"|(?im:^[ \t]*#[ \t]*(?:password|token|secret[_-]?id|api[_-]?key)\s*=)"
)
RATES = {"requests_per_second": "PUBLIC_REQUESTS_PER_SECOND", "burst": "PUBLIC_BURST",
         "max_in_flight": "PUBLIC_MAX_IN_FLIGHT", "pool_connections": "DB_MAX_CONNECTIONS"}


class InstanceError(Exception):
    """An operator-facing message that contains no raw inputs or child output."""


def table(data, name, fields, optional=()):
    allowed = set(fields) | set(optional)
    if not isinstance(data, dict) or data.keys() - allowed:
        raise InstanceError(f"{name} contains an unknown setting")
    for field in fields:
        if field not in data:
            raise InstanceError(f"{name}.{field} is required")
    return data


def string(data, field, pattern, maximum=253):
    value = data[field]
    if (not isinstance(value, str) or len(value) > maximum or TOKEN.search(value)
            or not re.fullmatch(pattern, value, re.ASCII)):
        raise InstanceError(f"{field} has an invalid or secret-like value")
    return value


def integer(data, field, minimum, maximum):
    value = data[field]
    if type(value) is not int or not minimum <= value <= maximum:
        raise InstanceError(f"{field} must be an integer from {minimum} to {maximum}")
    return value


def origin(value, field):
    # A public origin has no user info, path, query, fragment or implicit port.
    pattern = rf"https://(?:{DNS}|localhost|127\.0\.0\.1)(?::[0-9]{{1,5}})?"
    string({field: value}, field, pattern, 270)
    try:
        port = urlsplit(value).port
    except ValueError:
        port = 0
    if port == 0:
        raise InstanceError(f"{field} has an invalid port")
    return value


def enabled(data, field):
    if type(data[field]) is not bool:
        raise InstanceError(f"{field} must be a boolean")


def load(path):
    try:
        source = path.read_text(encoding="utf-8")
        if SECRET_LITERAL.search(source):
            raise InstanceError("instance file contains a secret-like entry")
        config = tomllib.loads(source)
    except (OSError, UnicodeError, ValueError):
        raise InstanceError("cannot read instance TOML") from None
    table(config, "instance file", ("name", "database", "openbao", "permesi", "genesis", "web", "smtp", "kubernetes"),
          ("signup", "turnstile", "avatar_s3"))
    name = string(config, "name", r"[a-z][a-z0-9]{0,15}")
    if name in RESERVED:
        raise InstanceError("instance name is reserved")
    db = table(config["database"], "database", ("host", "admin"), ("port", "cleanup"))
    string(db, "host", rf"(?:{DNS}|localhost|127\.0\.0\.1)")
    string(db, "admin", IDENTIFIER)
    db.setdefault("port", 5432)
    integer(db, "port", 1, 65535)
    # Who runs the daily cleanup: pg_cron, or something outside PostgreSQL that the operator sets up.
    db.setdefault("cleanup", "pg_cron")
    string(db, "cleanup", "pg_cron|external")
    bao = table(config["openbao"], "openbao", ("origin",), ("ca_config_map",))
    origin(bao["origin"], "openbao.origin")
    if "ca_config_map" in bao:
        string(bao, "ca_config_map", rf"{LABEL}(?:\.{LABEL})*")
    kube = table(config["kubernetes"], "kubernetes", ("namespace",), ())
    string(kube, "namespace", LABEL, 63)
    for service, limit in zip(SERVICES, (48, 32)):
        spec = table(config[service], service, ("host",), ("replicas", "database_connections", *RATES))
        string(spec, "host", DNS)
        for key, default in {
            "replicas": 2, "database_connections": limit, "pool_connections": 8,
            "requests_per_second": 128 if service == "permesi" else 16,
            "burst": 128 if service == "permesi" else 64, "max_in_flight": 8,
        }.items():
            spec.setdefault(key, default)
            minimum, maximum = (2, 200) if key == "pool_connections" else (1, 65535)
            integer(spec, key, minimum, maximum)
        if spec["pool_connections"] * spec["replicas"] >= spec["database_connections"]:
            raise InstanceError(f"{service} database connection limit must leave room for bootstrap and maintenance")
    web = table(config["web"], "web", ("host", "client_id"), ("replicas",))
    string(web, "host", DNS)
    uuid = string(web, "client_id", r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
    result = subprocess.run([ROOT / "scripts/frontend-client-id", "INSTANCE_WEB_CLIENT"],
                            env={"PATH": os.environ.get("PATH", os.defpath), "INSTANCE_WEB_CLIENT": uuid},
                            capture_output=True, check=False)
    if result.returncode:
        raise InstanceError("web.client_id must be a nonzero UUID")
    web.setdefault("replicas", 2)
    integer(web, "replicas", 1, 32767)
    if len({config["web"]["host"], *(config[svc]["host"] for svc in SERVICES)}) != 3:
        raise InstanceError("web, Permesi and Genesis must have distinct hosts")
    smtp = table(config["smtp"], "smtp", ("host", "from"), ("port", "tls", "credential_source"))
    string(smtp, "host", DNS)
    string(smtp, "from", rf"[a-zA-Z0-9][a-zA-Z0-9._+-]{{0,63}}@{DNS}")
    smtp.setdefault("port", 587)
    smtp.setdefault("tls", "starttls")
    smtp.setdefault("credential_source", "openbao")
    integer(smtp, "port", 1, 65535)
    string(smtp, "tls", r"starttls|implicit")
    string(smtp, "credential_source", r"openbao|none")
    signup = table(config.setdefault("signup", {}), "signup", (), ("mode", "allowed_domains"))
    signup.setdefault("mode", "public")
    string(signup, "mode", "public|restricted|closed")
    domains = signup.get("allowed_domains", [])
    if not isinstance(domains, list) or len(domains) > 100:
        raise InstanceError("signup.allowed_domains must be a list of DNS names")
    for domain in domains:
        string({"signup domain": domain}, "signup domain", DNS)
    if (signup["mode"] == "restricted") != bool(domains):
        raise InstanceError("signup.allowed_domains is required only for restricted sign-up")
    for record in ("turnstile", "avatar_s3"):
        config.setdefault(record, False)
        enabled(config, record)
    return config


def values(config):
    name, db = config["name"], config["database"]
    auth = "https://" + config["permesi"]["host"]
    edge = "https://" + config["genesis"]["host"]
    web = "https://" + config["web"]["host"]
    output = {}
    for service in SERVICES:
        spec = config[service]
        env = [{"name": f"{service.upper()}_{suffix}", "value": str(spec[key])}
               for key, suffix in RATES.items()]
        agent = {
            "enabled": True, "address": config["openbao"]["origin"],
            "auth": {"method": "approle", "approle": {
                "roleId": {"existingSecret": f"{name}-{service}-agent-role"},
                "issuer": {"roleId": {"existingSecret": f"{name}-{service}-issuer-role"}},
            }},
            "pki": {"role": service + "-runtime", "commonName": spec["host"], "dnsNames": [spec["host"]]},
        }
        if "ca_config_map" in config["openbao"]:
            agent["ca"] = {"existingConfigMap": config["openbao"]["ca_config_map"]}
        output[service] = {
            "replicaCount": spec["replicas"],
            "serviceAccount": {"name": f"{name}-{service}", "automount": False},
            "database": {"dsn": {"value": f"postgres://{db['host']}:{db['port']}/{name}_{service}?sslmode=verify-full"}},
            "openbao": {"namespace": name, "agent": agent},
            "admission": {"issuer": edge, "audience": name},
            "extraEnv": env,
        }
    output["permesi"]["auth"] = {"oidcIssuer": auth, "frontendBaseUrl": web, "corsAllowedOrigins": web,
                                  "opaqueServerId": config["permesi"]["host"]}
    output["permesi"]["smtp"] = {key: config["smtp"][key] for key in ("host", "from", "port", "tls")}
    output["permesi"]["smtp"]["credentialSource"] = config["smtp"]["credential_source"]
    env = output["permesi"]["extraEnv"]
    env.append({"name": "PERMESI_SIGNUP_MODE", "value": config["signup"]["mode"]})
    if config["signup"].get("allowed_domains"):
        env.append({"name": "PERMESI_SIGNUP_ALLOWED_DOMAINS", "value": ",".join(config["signup"]["allowed_domains"])})
    output["genesis"]["admissionSigningVersion"] = INITIAL_SIGNING_VERSION
    output["web"] = {"replicaCount": config["web"]["replicas"], "runtimeConfig": {
        "apiBaseUrl": auth, "tokenBaseUrl": edge, "clientId": config["web"]["client_id"],
        "opaqueServerId": config["permesi"]["host"],
    }}
    return output


def web_config(chart):
    """Render the standalone web runtime file using the chart's public settings."""
    runtime = chart["runtimeConfig"]
    settings = {
        "api_base_url": runtime["apiBaseUrl"],
        "token_base_url": runtime["tokenBaseUrl"],
        "client_id": runtime["clientId"],
        "opaque_server_id": runtime["opaqueServerId"],
    }
    return "window.PERMESI_CONFIG = " + json.dumps(settings, indent=2) + ";\n"
