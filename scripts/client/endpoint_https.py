#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check publication or withdrawal against an independently verified endpoint."""
import argparse
from hashlib import sha256
import http.client
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import ssl
import subprocess
import sys
import time
from urllib.parse import quote, urlsplit

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("local_endpoint", Path(__file__).with_name("endpoint.py"))
endpoint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(endpoint)
c, e = endpoint.c, endpoint.e
recovery = endpoint.module("https_recovery_endpoint", Path(__file__).with_name("endpoint_v2.py"))
MAX_SECONDS = 30 * 60


def origin(value):
    c.need(value.isascii() and not any(ch.isspace() or ord(ch) < 33 for ch in value),
           "canonical HTTPS base URL required")
    url = urlsplit(value)
    host = url.hostname
    c.need(url.scheme == "https" and host and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", host)
           and not url.username and url.password is None
           and url.netloc == (host if url.port is None else f"{host}:{url.port}")
           and (url.port is None or 0 < url.port <= 65535)
           and value == "https://" + url.netloc + url.path
           and re.fullmatch(r"(?:/[A-Za-z0-9._~-]+)*", url.path)
           and all(part not in (".", "..") for part in url.path.split("/")),
           "canonical HTTPS base URL required")
    return url


def verified_objects(generation, digest, public_keyring, signer):
    generation = e.canonical(generation)
    inventory = generation / "export.json"
    raw = c.read_path(inventory, c.MAX_JSON)
    c.need(c.digest(raw) == digest, "generation differs from independently supplied identity")
    plan = c.decode(raw)
    files, symlinks = plan.get("files"), plan.get("symlinks")
    c.need(isinstance(files, dict) and isinstance(symlinks, dict), "missing endpoint inventory maps")
    # A partial recovery marker belongs to the recovery verifier too, so it is
    # refused there instead of trying ordinary endpoint verification.
    if {recovery.PLAN, recovery.SIGNATURE} & (files.keys() | symlinks.keys()):
        try:
            result = recovery.verify(generation, digest, public_keyring, signer)
        except (recovery.c.Error, recovery.e.r.Error, recovery.v2.R.Error, recovery.v2.C.r.Error) as error:
            raise c.Error(str(error)) from error
    else:
        result = endpoint.verify(generation, digest, public_keyring, signer)
    c.need(c.read_path(inventory, c.MAX_JSON) == raw, "verified inventory changed")
    if result["repository_relative_path"] is None:
        files = dict(files, **{"export.json": digest})
        names = {name: name for name in files}
    else:
        names = {name: name for name in files if name.startswith("release/repo/")}
        names.update({name: (PurePosixPath(name).parent / target).as_posix()
                      for name, target in symlinks.items() if name.startswith("release/repo/")})
        c.need(result["repository_relative_path"] in names, "verified repository route is absent")
    objects = {name: (files[target], e.regular(generation / target).st_size) for name, target in names.items()}
    return result, objects


def check_object(base, context, digest, name, expected, deadline, retired=False):
    path = f"{base.path}/generations/{digest}/{quote(name, safe='/')}"
    remaining = deadline - time.monotonic()
    c.need(remaining > 0, "HTTPS preflight deadline exhausted")
    connection = http.client.HTTPSConnection(base.hostname, base.port, context=context, timeout=min(10, remaining))
    try:
        connection.request("GET", path, headers={"Accept-Encoding": "identity", "Cache-Control": "no-cache"})
        with connection.getresponse() as response:
            if retired:
                c.need(response.status in (404, 410), f"withdrawn URL returned HTTP {response.status}: {path}")
                return {"path": path, "http_status": response.status}
            c.need(response.status == 200, f"HTTP {response.status}: {path}")
            c.need(all(value.lower() == "identity" for key, value in response.getheaders()
                       if key.lower() == "content-encoding"), f"unexpected content encoding: {path}")
            wanted_hash, wanted_size = expected
            hasher, size = sha256(), 0
            while True:
                c.need(time.monotonic() < deadline, "HTTPS preflight deadline exhausted")
                block = response.read1(min(65536, wanted_size - size + 1))
                if not block:
                    break
                size += len(block)
                c.need(size <= wanted_size, f"served object exceeds verified length: {path}")
                hasher.update(block)
            c.need(size == wanted_size and hasher.hexdigest() == wanted_hash,
                   f"served object differs from verified bytes: {path}")
            return {"path": path, "http_status": 200, "bytes": size, "sha256": wanted_hash}
    finally:
        connection.close()


def verify(base_url, generation, expected_generation, public_keyring, signer, *,
           ca_file=None, withdrawal=None, expected_withdrawal=None):
    base = origin(base_url)
    c.need((withdrawal is None) == (expected_withdrawal is None), "supply the withdrawal directory and digest together")
    receipt, objects = verified_objects(generation, expected_generation, public_keyring, signer)
    retired = []
    deadline = time.monotonic() + MAX_SECONDS
    context = ssl.create_default_context(cafile=ca_file)
    if withdrawal is not None:
        incident, current = verified_objects(withdrawal, expected_withdrawal, public_keyring, signer)
        c.need(incident["selected_release"] is None and receipt["selected_release"] in incident["withdrawn_releases"],
               "withdrawal generation does not withdraw the selected release")
        retired = [check_object(base, context, expected_generation, name, None, deadline, retired=True)
                   for name in sorted(objects)]
        receipt, objects = incident, current

    served = [check_object(base, context, receipt["generation"], name, objects[name], deadline)
              for name in sorted(objects)]
    return dict(receipt, status="verified-https-endpoint", network_used=True, served=served, retired=retired)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base-url", "generation", "expected-generation", "public-keyring", "signer"):
        parser.add_argument("--" + name, required=True)
    for name in ("ca-file", "withdrawal", "expected-withdrawal"):
        parser.add_argument("--" + name)
    args = parser.parse_args()
    try:
        result = verify(**vars(args))
    except (c.Error, e.r.Error, OSError, ValueError, TypeError, KeyError, RecursionError,
            http.client.HTTPException, subprocess.TimeoutExpired) as error:
        print(f"endpoint HTTPS preflight error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
