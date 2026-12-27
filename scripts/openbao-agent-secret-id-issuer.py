"""Keep a wrapped SecretID available for one OpenBao Agent on a private tmpfs.

Run as the delivery component with a service-specific issuer token. The Agent
keeps the file after unwrapping so a delivery outage fails before AppRole login.
"""

import argparse
import fcntl
import http.client
import json
import os
from pathlib import Path
import random
import ssl
import sys
import tempfile
import time
from urllib.parse import urlsplit


WRAP_TTL = 600
REFRESH_AFTER = 480
POLL_INTERVAL = 5
RESPONSE_LIMIT = 16_384


class DeliveryError(Exception):
    """Report delivery failure without including a credential or response body."""


class TemporaryDeliveryError(DeliveryError):
    """Retry a transport or server failure while preserving the last wrapper."""


def openbao_request(address, tls, token, method, path, wrap=False, namespace=None):
    """Send a request to the verified OpenBao origin without following redirects."""
    conn = http.client.HTTPSConnection(address.hostname, address.port, timeout=10, context=tls)
    try:
        headers = {"X-Vault-Token": token}
        if namespace:
            headers["X-Vault-Namespace"] = namespace
        if wrap:
            headers.update({"Content-Type": "application/json", "X-Vault-Wrap-TTL": f"{WRAP_TTL}s"})
        conn.request(method, "/v1/" + path, b"{}" if wrap else None, headers)
        response = conn.getresponse()
        if response.status == 429 or response.status >= 500:
            raise TemporaryDeliveryError(f"OpenBao is unavailable (HTTP {response.status})")
        return response.status, response.read(RESPONSE_LIMIT + 1) if wrap and response.status == 200 else b""
    except ssl.SSLCertVerificationError:
        raise DeliveryError("OpenBao TLS certificate verification failed") from None
    except (OSError, http.client.HTTPException):
        raise TemporaryDeliveryError("OpenBao connection or response failed") from None
    finally:
        conn.close()


def mint_wrapped_secret_id(address, tls, token_file, path, namespace=None):
    """Request an empty, wrapped issuance from the exact role."""
    token = token_file.read_text(encoding="ascii").strip()
    if not token or not token.isprintable() or any(char.isspace() for char in token):
        raise DeliveryError("issuer token file is empty or invalid")
    status, payload = openbao_request(address, tls, token, "POST", path, wrap=True, namespace=namespace)
    if status != 200:
        raise DeliveryError(f"OpenBao refused issuance or is unavailable (HTTP {status})")
    if len(payload) > RESPONSE_LIMIT:
        raise DeliveryError("OpenBao issuance response exceeded the size limit")
    try:
        wrap = json.loads(payload)["wrap_info"]
        wrapper = wrap["token"]
        if (
            wrap["creation_path"] == path
            and wrap["ttl"] == WRAP_TTL
            and isinstance(wrapper, str)
            and wrapper
            and wrapper.isascii()
            and wrapper.isprintable()
            and not any(char.isspace() for char in wrapper)
        ):
            return wrapper
    except (KeyError, TypeError, ValueError):
        pass
    raise DeliveryError("OpenBao did not return the expected wrapped SecretID")


def wrapper_is_live(address, tls, wrapper, namespace=None):
    """Check consumption using the wrapper's identity without unwrapping its SecretID."""
    status, _ = openbao_request(address, tls, wrapper, "GET", "sys/wrapping/lookup", namespace=namespace)
    if status in (400, 403):
        return False
    if status != 200:
        raise DeliveryError(f"OpenBao could not check the wrapper (HTTP {status})")
    return True


def publish(wrapper, destination):
    """Atomically deliver the wrapper with read access for the Agent's group."""
    with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=destination.parent,
                                     prefix=".wrapped-", delete=False) as staged:
        staging = Path(staged.name)
        try:
            staged.write(wrapper + "\n")
            staged.flush()
            os.fchmod(staged.fileno(), 0o640)
            staging.replace(destination)
        finally:
            staging.unlink(missing_ok=True)


def deliver(args):
    """Replenish a consumed file and refresh an unread one before its wrapper expires."""
    address = urlsplit(args.openbao_url)
    if (address.scheme != "https" or not address.hostname or address.username is not None
            or address.path not in ("", "/") or address.query or address.fragment):
        raise DeliveryError("OpenBao URL must be an HTTPS origin")
    tls = ssl.create_default_context(cafile=args.ca_file)
    path = f"auth/approle/role/{args.service}-agent/secret-id"
    destination = args.directory / "wrapped"
    # Hold the lock for the lifetime of the issuer so replicas cannot share one writer directory.
    lock_fd = os.open(args.directory / ".issuer.lock", os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "r") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeliveryError("this Agent directory already has an issuer") from None

        wrapper = ""
        refresh_at = 0
        delay = POLL_INTERVAL
        while True:
            now = time.monotonic()
            try:
                if now >= refresh_at or not destination.exists() or not wrapper_is_live(address, tls, wrapper, args.namespace):
                    wrapper = mint_wrapped_secret_id(address, tls, args.token_file, path, args.namespace)
                    publish(wrapper, destination)
                    refresh_at = now + REFRESH_AFTER
            except TemporaryDeliveryError as error:
                print(f"SecretID delivery will retry: {error}", file=sys.stderr, flush=True)
                time.sleep(random.uniform(delay / 2, delay))
                delay = min(delay * 2, 60)
                continue
            delay = POLL_INTERVAL
            time.sleep(POLL_INTERVAL)


def main():
    """Read deployment settings and report errors without echoing OpenBao responses."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", required=True, choices=("permesi", "genesis"))
    parser.add_argument("--openbao-url", required=True)
    parser.add_argument("--namespace", help="OpenBao namespace of a second instance")
    parser.add_argument("--ca-file", type=Path)
    parser.add_argument("--token-file", required=True, type=Path)
    parser.add_argument("--directory", required=True, type=Path)
    args = parser.parse_args()
    try:
        deliver(args)
    except DeliveryError as error:
        print(f"SecretID delivery failed: {error}", file=sys.stderr)
    except (OSError, ValueError):
        print("SecretID delivery failed: check the issuer files, OpenBao endpoint and TLS trust", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
