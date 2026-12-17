# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unit and integration tests for bear-audit-guard."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import http.server
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bear_audit.cli import main
from bear_audit.fetch_guard import (
    ResponseCache,
    ResponseTooLargeError,
    SafeFetcher,
    UnsafeUrlError,
    is_blocked_ip,
    validate_url,
)
from bear_audit.graph_audit import (
    audit_bom,
    classify_provenance,
    classify_semver_lag,
    parse_cyclonedx,
    parse_lockfile,
)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


class _MockBehaviorHandler(http.server.BaseHTTPRequestHandler):
    """Configurable local HTTP server handler for transport tests."""

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        state = self.server.state  # type: ignore[attr-defined]
        state["requests"].append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})

        if self.path == "/redirect-downgrade":
            self.send_response(302)
            self.send_header("Location", "http://example.com/plain")
            self.end_headers()
            return

        if self.path == "/redirect-cross":
            target = state["cross_origin_target"]
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return

        if self.path == "/too-big":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"x" * 256)
            return

        if self.path == "/flaky":
            state["flaky_calls"] += 1
            if state["flaky_calls"] == 1:
                self.send_response(503)
                self.send_header("Retry-After", "0")
                self.end_headers()
                self.wfile.write(b'{"error":"overloaded"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"recovered":true}')
            return

        if self.path == "/always-429":
            self.send_response(429)
            self.send_header("Retry-After", "1")
            self.end_headers()
            self.wfile.write(b"rate limited")
            return

        if self.path == "/ok":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"healthy"}')
            return

        self.send_response(404)
        self.end_headers()


class _StatefulServer(http.server.ThreadingHTTPServer):
    def __init__(self, server_address: tuple[str, int]) -> None:
        self.state: dict = {"requests": [], "flaky_calls": 0, "cross_origin_target": ""}
        super().__init__(server_address, _MockBehaviorHandler)


class TestFetchGuard(unittest.TestCase):
    def test_blocked_ips_and_url_ssrf_validation(self) -> None:
        for ip_addr in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "0.0.0.0"):
            self.assertTrue(is_blocked_ip(ip_addr), f"Expected blocked IP: {ip_addr}")
        self.assertFalse(is_blocked_ip("151.101.1.140"))

        with self.assertRaises(UnsafeUrlError):
            validate_url("file:///etc/passwd")
        with self.assertRaises(UnsafeUrlError):
            validate_url("http://api.deps.dev/v3/systems/npm")
        with self.assertRaises(UnsafeUrlError):
            validate_url("https://user:pass@api.deps.dev/v3")
        with self.assertRaises(UnsafeUrlError):
            validate_url("https://evil.example/v3", resolver=lambda _h, _p: ["169.254.169.254"])

        parsed, ips = validate_url("https://api.deps.dev/v3", resolver=lambda _h, _p: ["142.250.190.46"])
        self.assertEqual(parsed.hostname, "api.deps.dev")
        self.assertEqual(ips, ["142.250.190.46"])

    def test_redirect_cross_origin_strips_auth_and_cookie(self) -> None:
        src = _StatefulServer(("127.0.0.1", 0))
        dst = _StatefulServer(("127.0.0.1", 0))
        src_thread = threading.Thread(target=src.serve_forever, daemon=True)
        dst_thread = threading.Thread(target=dst.serve_forever, daemon=True)
        src_thread.start()
        dst_thread.start()
        try:
            src.state["cross_origin_target"] = f"http://127.0.0.1:{dst.server_port}/ok"
            fetcher = SafeFetcher(
                allow_http=True,
                allow_private_for_test=True,
                resolver=lambda _h, _p: ["127.0.0.1"],
            )
            res = fetcher.fetch(
                f"http://127.0.0.1:{src.server_port}/redirect-cross",
                headers={"Authorization": "Bearer topsecret", "Cookie": "sid=abc", "X-Custom": "keep"},
            )
            self.assertEqual(res.status, "ok")
            self.assertEqual(res.json(), {"status": "healthy"})

            src_headers = src.state["requests"][0]["headers"]
            dst_headers = dst.state["requests"][0]["headers"]
            self.assertEqual(src_headers.get("authorization"), "Bearer topsecret")
            self.assertNotIn("authorization", dst_headers)
            self.assertNotIn("cookie", dst_headers)
            self.assertEqual(dst_headers.get("x-custom"), "keep")
        finally:
            src.shutdown()
            dst.shutdown()
            src.server_close()
            dst.server_close()

    def test_response_too_large_and_transient_retry_cache_isolation(self) -> None:
        srv = _StatefulServer(("127.0.0.1", 0))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        sleeps: list[float] = []
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                cache = ResponseCache(tmpdir, ttl_seconds=60, allow_cached_errors=False)
                fetcher = SafeFetcher(
                    allow_http=True,
                    allow_private_for_test=True,
                    max_bytes=128,
                    max_retries=1,
                    cache=cache,
                    resolver=lambda _h, _p: ["127.0.0.1"],
                    sleep_fn=sleeps.append,
                )
                with self.assertRaises(ResponseTooLargeError):
                    fetcher.fetch(f"http://127.0.0.1:{srv.server_port}/too-big")
                self.assertEqual(list(Path(tmpdir).glob("*.json")), [])

                # Persistent 429 never poisons cache (Issue #71)
                fail_res = fetcher.fetch(f"http://127.0.0.1:{srv.server_port}/always-429")
                self.assertEqual(fail_res.status, "transient_error")
                self.assertEqual(fail_res.http_status, 429)
                self.assertEqual(list(Path(tmpdir).glob("*.json")), [])
                self.assertEqual(sleeps, [1.0])

                # Flaky 503 recovers on retry and caches only 200 OK
                rec_res = fetcher.fetch(f"http://127.0.0.1:{srv.server_port}/flaky")
                self.assertEqual(rec_res.status, "ok")
                self.assertEqual(rec_res.json(), {"recovered": True})
                self.assertEqual(len(list(Path(tmpdir).glob("*.json"))), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cache_ttl_fresh_vs_stale_issue_94(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cache = ResponseCache(tmpdir, ttl_seconds=3600)
            sample = cache.get("GET", "https://api.deps.dev/v3/test")
            self.assertIsNone(sample)

            fetcher = SafeFetcher(
                allow_http=True,
                allow_private_for_test=True,
                cache=cache,
            )
            srv = _StatefulServer(("127.0.0.1", 0))
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                url = f"http://127.0.0.1:{srv.server_port}/ok"
                fetcher.resolver = lambda _h, _p: ["127.0.0.1"]
                res = fetcher.fetch(url)
                self.assertEqual(res.status, "ok")

                fresh = cache.get("GET", url, now_ts=datetime.now(timezone.utc).timestamp() + 100)
                self.assertIsNotNone(fresh)
                assert fresh is not None
                self.assertEqual(fresh.cache_state, "fresh")

                stale = cache.get("GET", url, now_ts=datetime.now(timezone.utc).timestamp() + 7200)
                self.assertIsNotNone(stale)
                assert stale is not None
                self.assertEqual(stale.cache_state, "stale")
                self.assertEqual(stale.collected_at, fresh.collected_at)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_https_redirect_downgrade_and_max_redirects_blocked(self) -> None:
        with self.assertRaises(UnsafeUrlError):
            validate_url("http://example.com/a", allow_http=False)

        fake_302 = urllib.error.HTTPError(
            "https://api.deps.dev/v3/start",
            302,
            "Found",
            {"Location": "http://api.deps.dev/plain"},  # type: ignore[arg-type]
            None,
        )
        fake_opener = mock.Mock()
        fake_opener.open.side_effect = fake_302
        fetcher = SafeFetcher(resolver=lambda _h, _p: ["142.250.190.46"])
        with mock.patch("bear_audit.fetch_guard._make_pinned_opener", return_value=fake_opener):
            with self.assertRaises(UnsafeUrlError):
                fetcher.fetch("https://api.deps.dev/v3/start")

        same_302 = urllib.error.HTTPError(
            "https://api.deps.dev/v3/loop",
            302,
            "Found",
            {"Location": "https://api.deps.dev/v3/loop"},  # type: ignore[arg-type]
            None,
        )
        loop_opener = mock.Mock()
        loop_opener.open.side_effect = same_302
        fetcher_loop = SafeFetcher(max_redirects=1, resolver=lambda _h, _p: ["142.250.190.46"])
        with mock.patch("bear_audit.fetch_guard._make_pinned_opener", return_value=loop_opener):
            with self.assertRaises(UnsafeUrlError):
                fetcher_loop.fetch("https://api.deps.dev/v3/loop")


class TestGraphAudit(unittest.TestCase):
    def test_semver_lag_rejects_calver_and_epochs(self) -> None:
        ok_lag = classify_semver_lag("4.18.2", "5.0.1")
        self.assertEqual(ok_lag["status"], "ok")
        self.assertEqual(ok_lag["major_behind"], 1)
        self.assertTrue(ok_lag["outdated"])

        calver = classify_semver_lag("0.9.0", "2026.12.0")
        self.assertEqual(calver["status"], "unknown")
        self.assertEqual(calver["reason"], "calver_year_major")

        epoch = classify_semver_lag("1!2.0.0", "2.1.0")
        self.assertEqual(epoch["status"], "unknown")
        self.assertEqual(epoch["reason"], "epoch_version")

    def test_provenance_reconciliation_issue_105(self) -> None:
        self.assertEqual(
            classify_provenance(signed_releases_score=-1, attestations=["slsa-v1"]),
            "verified_provenance",
        )
        self.assertEqual(
            classify_provenance(signed_releases_score=-1, attestations=[]),
            "unverified_or_repo_only",
        )
        self.assertEqual(
            classify_provenance(signed_releases_score=8, attestations=[]),
            "verified_provenance",
        )
        self.assertEqual(
            classify_provenance(signed_releases_score=-1, attestations=[], lookup_status="not_found"),
            "unknown",
        )

    def test_cyclonedx_order_independence_and_disconnected_quarantine_issue_116(self) -> None:
        cdx = json.loads((FIXTURES_DIR / "sample_app.cdx.json").read_text(encoding="utf-8"))
        reversed_cdx = {
            **cdx,
            "components": list(reversed(cdx["components"])),
            "dependencies": list(reversed(cdx["dependencies"])),
        }
        g1 = parse_cyclonedx(cdx)
        g2 = parse_cyclonedx(reversed_cdx)
        self.assertEqual([c.purl for c in g1["reachable"]], [c.purl for c in g2["reachable"]])
        self.assertEqual(
            {c.purl for c in g1["disconnected"]},
            {"pkg:npm/orphan-legacy@0.2.0", "pkg:npm/orphan-leaf@0.1.0"},
        )

    def test_multi_lockfile_parsers(self) -> None:
        lock_npm = parse_lockfile(FIXTURES_DIR / "sample_package_lock.json")
        runtime_names = {p.name for p in lock_npm if not p.is_dev}
        dev_names = {p.name for p in lock_npm if p.is_dev}
        self.assertIn("silent-drop-pkg", runtime_names)
        self.assertIn("vitest", dev_names)

        with tempfile.TemporaryDirectory() as tmpdir:
            req_path = Path(tmpdir) / "requirements.txt"
            req_path.write_text("# comment\nRequests[security]==2.32.3\n-r base.txt\nnumpy>=1.26\n", encoding="utf-8")
            req_pkgs = parse_lockfile(req_path)
            self.assertEqual([(p.ecosystem, p.name, p.version) for p in req_pkgs], [("pypi", "Requests", "2.32.3"), ("pypi", "numpy", None)])

            cargo_path = Path(tmpdir) / "Cargo.lock"
            cargo_path.write_text('version = 3\n[[package]]\nname = "serde"\nversion = "1.0.215"\n', encoding="utf-8")
            cargo_pkgs = parse_lockfile(cargo_path)
            self.assertEqual([(p.ecosystem, p.name, p.version) for p in cargo_pkgs], [("cargo", "serde", "1.0.215")])

    def test_end_to_end_audit_and_cli_on_fixtures(self) -> None:
        cdx = json.loads((FIXTURES_DIR / "sample_app.cdx.json").read_text(encoding="utf-8"))
        lock_pkgs = parse_lockfile(FIXTURES_DIR / "sample_package_lock.json")
        meta = json.loads((FIXTURES_DIR / "sample_metadata.json").read_text(encoding="utf-8"))

        report = audit_bom(
            cdx,
            lockfile_packages=lock_pkgs,
            metadata_by_purl=meta,
            now_dt=datetime(2026, 12, 18, tzinfo=timezone.utc),
        )
        comp = report["completeness"]
        self.assertEqual(comp["lockfile_runtime_declared"], 6)
        self.assertEqual(comp["sbom_reachable_runtime"], 5)
        self.assertEqual(comp["sbom_reachable_dev_excluded"], 1)
        self.assertEqual(comp["missing_from_sbom_count"], 1)
        self.assertEqual(comp["missing_from_sbom"][0]["name"], "silent-drop-pkg")
        self.assertEqual(comp["disconnected_quarantined_count"], 2)
        self.assertEqual(comp["unmapped_or_404_count"], 1)

        overall = report["summary"]["overall"]
        self.assertEqual(overall["observed_weak"], 1)  # lodash 4.1
        self.assertEqual(overall["unknown_or_stale_scorecard"], 2)  # express stale (139d) + internal-helper 404
        self.assertEqual(overall["archived_repos"], 1)  # body-parser
        self.assertEqual(overall["attested_despite_low_signed_releases"], 1)  # @sigstore/verify
        self.assertEqual(overall["weak_share_bounds"]["lower"], 0.2)  # 1/5
        self.assertEqual(overall["weak_share_bounds"]["upper"], 0.6)  # 3/5

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(
                [
                    "--cdx",
                    str(FIXTURES_DIR / "sample_app.cdx.json"),
                    "--lockfile",
                    str(FIXTURES_DIR / "sample_package_lock.json"),
                    "--metadata",
                    str(FIXTURES_DIR / "sample_metadata.json"),
                    "--now",
                    "2026-12-18T00:00:00Z",
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        cli_json = json.loads(buf.getvalue())
        self.assertEqual(cli_json["summary"]["overall"]["weak_share_bounds"]["upper_count"], 3)


if __name__ == "__main__":
    unittest.main()
