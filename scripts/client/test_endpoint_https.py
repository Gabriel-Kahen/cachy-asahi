#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Loopback HTTPS and real TEST signatures. Active fixtures model stable gates only."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import threading
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


p = module("endpoint_https", HERE / "endpoint_https.py")
fixture = module("endpoint_fixture", HERE / "test_endpoint.py")
recovery_fixture = module("recovery_endpoint_fixture", HERE / "test_endpoint_v2.py")


@contextmanager
def serve(cert, key, routes):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            seen.append(self.path)
            status, body = routes.get(self.path, (404, b""))
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/never-follow")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as listener:
        listener.socket = context.wrap_socket(listener.socket, server_side=True)
        thread = threading.Thread(target=listener.serve_forever, kwargs={"poll_interval": .03})
        thread.start()
        try:
            yield (f"https://127.0.0.1:{listener.server_port}/mirror", seen)
        finally:
            listener.shutdown()
            thread.join()


def make_tls_cert(cert, key):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-noenc", "-days", "1", "-subj", "/CN=TEST ONLY Loopback",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert],
                   check=True, capture_output=True, timeout=15)


def served_paths(generation, ident, repo):
    directory = generation / "release/repo" if repo else generation
    return {f"/mirror/generations/{ident}/{path.relative_to(generation).as_posix()}": (200, path.read_bytes())
            for path in directory.rglob("*") if path.is_file()}


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL needed for localhost TLS")
class PreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.EndpointTests.setUpClass.__func__(cls)
        cls.certificate, cls.tls_key = cls.home / "localhost.pem", cls.home / "localhost.key"
        make_tls_cert(cls.certificate, cls.tls_key)

    @classmethod
    def tearDownClass(cls):
        fixture.EndpointTests.tearDownClass.__func__(cls)

    def setUp(self):
        fixture.EndpointTests.setUp(self)

    put, ref = fixture.EndpointTests.put, fixture.EndpointTests.ref
    save_spec, stage = fixture.EndpointTests.save_spec, fixture.EndpointTests.stage
    promote, export = fixture.EndpointTests.promote, fixture.EndpointTests.export
    generation, withdraw = fixture.EndpointTests.generation, fixture.EndpointTests.withdraw

    def check(self, base_url, *, modeled=False, **changes):
        args = dict(base_url=base_url, generation=self.gen, expected_generation=self.ident,
                    public_keyring=self.keyring, signer=self.key, ca_file=self.certificate)
        args.update(changes)
        if modeled:
            with mock.patch.object(p.e.r, "gates_check", side_effect=lambda *a: p.e.r.load(a[-1])):
                return p.verify(**args)
        return p.verify(**args)

    def test_active_exact_immutable_routes_then_signed_withdrawal(self):
        old = self.generation()
        old_digest = self.ident
        routes = served_paths(old, old_digest, repo=True)
        with serve(self.certificate, self.tls_key, routes) as (url, seen):
            result = self.check(url, modeled=True)
            self.assertEqual(set(seen), routes.keys())
            self.assertEqual(len(result["served"]), 10)
            self.assertTrue(result["network_used"])
            self.assertFalse(result["installation_authorized"])
            self.assertFalse(result["freshness_established"])
            self.assertIn(f"/mirror/generations/{old_digest}/release/repo/fixture.db.sig", seen)
            self.withdraw()
            new_digest = self.ident
            new_objects = served_paths(self.gen, new_digest, repo=False)
            routes.update(new_objects)
            changes = dict(generation=old, expected_generation=old_digest, withdrawal=self.gen,
                           expected_withdrawal=new_digest)
            with self.assertRaisesRegex(p.c.Error, "withdrawn URL returned HTTP 200"):
                self.check(url, modeled=True, **changes)
            for index, path in enumerate(sorted(set(routes) - new_objects.keys())):
                routes[path] = (410 if index % 2 else 404, b"")
            result = self.check(url, modeled=True, **changes)
            self.assertEqual({row["http_status"] for row in result["retired"]}, {404, 410})
            self.assertEqual(len(result["retired"]), 10)
            self.assertEqual(len(result["served"]), 3)
            self.assertEqual(result["generation"], new_digest)
            self.assertIsNone(result["repository_relative_path"])
            self.assertIsNone(result["selected_release"])

    def test_real_gate_refuses_active_fixture_before_fetch(self):
        self.generation()
        with serve(self.certificate, self.tls_key, {}) as (url, seen):
            with self.assertRaisesRegex(p.e.r.Error, "gate identity mismatch"):
                self.check(url)
            self.assertEqual(seen, [])

    def test_withdrawal_only_uses_real_cli_and_authenticated_tls(self):
        self.generation()
        self.withdraw()
        routes = served_paths(self.gen, self.ident, repo=False)
        with serve(self.certificate, self.tls_key, routes) as (url, seen):
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.check(url, ca_file=None)
            with self.assertRaises(p.c.Error):
                self.check(url, signer="1" * 40)
            self.assertEqual(seen, [])
            command = [sys.executable, "-I", "-B", str(HERE / "endpoint_https.py")]
            for name, value in dict(base_url=url, generation=self.gen, expected_generation=self.ident,
                                    public_keyring=self.keyring, signer=self.key, ca_file=self.certificate).items():
                command += ["--" + name.replace("_", "-"), str(value)]
            result = subprocess.run(command, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(p.c.decode(result.stdout)["withdrawn_releases"], ["fixture-1"])
            self.assertEqual(set(seen), routes.keys())

    def test_redirect_and_corrupt_remote_bytes_refused(self):
        self.generation()
        self.withdraw()
        routes = served_paths(self.gen, self.ident, repo=False)
        first = min(routes)
        good = routes[first][1]
        with serve(self.certificate, self.tls_key, routes) as (url, seen):
            routes[first] = (302, b"")
            with self.assertRaisesRegex(p.c.Error, "HTTP 302"):
                self.check(url)
            self.assertEqual(seen, [first])
            routes[first] = (200, b"!" + good[1:])
            with self.assertRaisesRegex(p.c.Error, "differs from verified bytes"):
                self.check(url)
            routes[first] = (200, good + b"!")
            with self.assertRaisesRegex(p.c.Error, "exceeds verified length"):
                self.check(url)

    def test_noncanonical_origin_refused(self):
        for url in ("http://localhost", "https://user@localhost", "https://LOCALHOST", "https://localhost?",
                    "https://localhost/#fragment", "https://localhost/../path", "https://localhost/%2f",
                    "https://localhost:0", "https://localhost/"):
            with self.subTest(url=url), self.assertRaises(p.c.Error):
                p.origin(url)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL needed for localhost TLS")
class RecoveryPreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        recovery_fixture.RecoveryEndpointTests.setUpClass.__func__(cls)
        cls.certificate = cls.producer.inputs / "localhost.pem"
        cls.tls_key = cls.producer.inputs / "localhost.key"
        make_tls_cert(cls.certificate, cls.tls_key)

    setUp = recovery_fixture.RecoveryEndpointTests.setUp
    replace = recovery_fixture.RecoveryEndpointTests.replace
    rehash = recovery_fixture.RecoveryEndpointTests.rehash

    def check(self, url):
        return p.verify(url, self.generation, self.ident, self.keyring, self.producer.key,
                        ca_file=self.certificate)

    def test_recovery_verifies_signed_lineage_and_exact_public_routes(self):
        routes = served_paths(self.generation, self.ident, repo=True)
        with serve(self.certificate, self.tls_key, routes) as (url, seen):
            with self.assertRaisesRegex(p.c.Error, "synthetic fixtures cannot enter stable"):
                self.check(url)
            self.assertEqual(seen, [])
            # Only native and M2 gate admission is modeled for this fixture.
            with mock.patch.object(p.recovery.v2.R, "gates_check", side_effect=lambda *a: p.recovery.v2.R.load(a[-1])):
                result = self.check(url)
            for field in ("generation", "selected_release", "previous_selection", "authorization_sha256"):
                self.assertEqual(result[field], self.produced[field])
            self.assertEqual(result["withdrawn_releases"], ["successor"])
            self.assertEqual(set(seen), routes.keys())
            self.assertFalse(result["installation_authorized"])
            self.assertFalse(result["production_accepted"])

    def test_recovery_malformed_signature_and_unknown_marker_refused_before_fetch(self):
        self.replace(self.signature, b"invalid detached signature\n")
        self.rehash()
        with serve(self.certificate, self.tls_key, {}) as (url, seen):
            with self.assertRaisesRegex(p.c.Error, "GPG rejected detached signature"):
                self.check(url)
            self.signature.unlink()
            self.rehash()
            with self.assertRaisesRegex(p.c.Error, "complete signed plan"):
                self.check(url)
            self.plan.rename(self.generation / "unknown-recovery-plan.json")
            self.rehash()
            with self.assertRaisesRegex(p.c.Error, "unrecognized endpoint member"):
                self.check(url)
            self.assertEqual(seen, [])


if __name__ == "__main__":
    unittest.main()
