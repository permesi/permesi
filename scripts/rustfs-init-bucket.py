#!/usr/bin/env python3
"""Idempotently creates a private S3 bucket on a local RustFS dev endpoint using AWS SigV4."""

import datetime
import hashlib
import hmac
import os
import sys
import urllib.error
import urllib.parse
import urllib.request


def sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def main() -> int:
    if len(sys.argv) != 5:
        print(
            "usage: rustfs-init-bucket.py <endpoint> <bucket> <access_key> <secret_key>",
            file=sys.stderr,
        )
        return 2

    endpoint, bucket, access_key, secret_key = sys.argv[1:5]
    region = os.environ.get("PERMESI_AVATAR_S3_REGION", "us-east-1")
    parsed = urllib.parse.urlparse(endpoint.rstrip("/"))
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print(f"invalid endpoint: {endpoint}", file=sys.stderr)
        return 2

    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_uri = f"/{bucket}"
    canonical_headers = (
        f"host:{parsed.netloc}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = (
        f"PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n"
        + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    )
    k_date = sign(f"AWS4{secret_key}".encode("utf-8"), date_stamp)
    k_region = sign(k_date, region)
    k_service = sign(k_region, "s3")
    k_signing = sign(k_service, "aws4_request")
    signature = hmac.new(
        k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    url = f"{endpoint.rstrip('/')}{canonical_uri}"
    req = urllib.request.Request(
        url,
        data=b"",
        method="PUT",
        headers={
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": authorization,
        },
    )

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            if 200 <= resp.status < 300:
                return 0
            print(f"unexpected status creating bucket {bucket}: {resp.status}", file=sys.stderr)
            return 1
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        if err.code == 409 and (
            "BucketAlreadyOwnedByYou" in body or "BucketAlreadyExists" in body
        ):
            return 0
        print(f"failed creating bucket {bucket} ({err.code}): {body}", file=sys.stderr)
        return 1
    except Exception as err:
        print(f"failed connecting to {endpoint}: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
