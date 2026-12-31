"""Deterministic tests for claustra against a local fixture server."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from claustra import cli, report, scanner
from claustra.scanner import Finding, TargetResult

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("claustra_lab_server", ROOT / "examples" / "lab_server.py")
lab_server = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(lab_server)


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class LabServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = lab_server.make_server("127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def checks(self, path: str, **kwargs) -> dict[str, Finding]:
        result = scanner.analyze_target(self.url(path), timeout=3, **kwargs)
        self.assertTrue(result.reachable, result.error)
        return {finding.check: finding for finding in result.findings}


class ScannerTests(LabServerTestCase):
    def test_reflect_credentials_is_high_and_subsumes_other_origins(self) -> None:
        result = scanner.analyze_target(self.url("/reflect-cred"), timeout=3)
        checks = {f.check: f for f in result.findings}
        self.assertIn("reflect_credentials", checks)
        self.assertEqual(checks["reflect_credentials"].severity, "high")
        self.assertEqual(checks["reflect_credentials"].origin, "https://evil.example")
        self.assertNotIn("reflect_any", checks)
        self.assertNotIn("lookalike_origin", checks)
        self.assertNotIn("any_subdomain", checks)
        self.assertNotIn("vary_origin_missing", checks)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.probes, 3)  # two arbitrary GETs + one preflight OPTIONS

    def test_reflect_without_credentials_is_medium(self) -> None:
        checks = self.checks("/reflect")
        self.assertIn("reflect_any", checks)
        self.assertEqual(checks["reflect_any"].severity, "medium")
        self.assertNotIn("reflect_credentials", checks)

    def test_wildcard_public_is_info_only(self) -> None:
        checks = self.checks("/wildcard")
        self.assertEqual(set(checks), {"wildcard_public"})
        self.assertEqual(checks["wildcard_public"].severity, "info")

    def test_wildcard_with_credentials_is_medium(self) -> None:
        checks = self.checks("/wildcard-cred")
        self.assertIn("wildcard_credentials", checks)
        self.assertEqual(checks["wildcard_credentials"].severity, "medium")
        self.assertNotIn("wildcard_public", checks)

    def test_null_origin_with_credentials_is_high(self) -> None:
        checks = self.checks("/null")
        self.assertIn("null_origin", checks)
        self.assertEqual(checks["null_origin"].severity, "high")
        self.assertIn("credentials", checks["null_origin"].title)

    def test_lookalike_origin_with_credentials_is_high(self) -> None:
        checks = self.checks("/lookalike")
        self.assertIn("lookalike_origin", checks)
        self.assertEqual(checks["lookalike_origin"].severity, "high")
        self.assertEqual(len(checks["lookalike_origin"].evidence["origins"]), 2)

    def test_insecure_http_subdomain_with_credentials_is_medium(self) -> None:
        checks = self.checks("/subdomain-http")
        self.assertIn("insecure_subdomain", checks)
        self.assertEqual(checks["insecure_subdomain"].severity, "medium")
        self.assertIn("credentials", checks["insecure_subdomain"].title)

    def test_any_subdomain_without_credentials_is_low(self) -> None:
        checks = self.checks("/subdomain")
        self.assertIn("any_subdomain", checks)
        self.assertEqual(checks["any_subdomain"].severity, "low")

    def test_missing_vary_origin_is_reported(self) -> None:
        checks = self.checks("/no-vary")
        self.assertIn("reflect_credentials", checks)
        self.assertIn("vary_origin_missing", checks)
        self.assertEqual(checks["vary_origin_missing"].severity, "low")

    def test_secure_endpoint_has_no_findings(self) -> None:
        result = scanner.analyze_target(self.url("/secure"), timeout=3)
        self.assertTrue(result.reachable)
        self.assertEqual(result.findings, [])

    def test_preflight_reflection_is_high(self) -> None:
        checks = self.checks("/preflight-echo")
        self.assertEqual(set(checks), {"preflight_reflection"})
        finding = checks["preflight_reflection"]
        self.assertEqual(finding.severity, "high")
        self.assertIn("PUT", finding.detail)
        headers = finding.evidence["response_headers"]
        self.assertEqual(headers["access-control-allow-methods"], ["PUT"])
        self.assertEqual(headers["access-control-allow-headers"], ["authorization, x-claustra-test"])

    def test_no_preflight_skips_options(self) -> None:
        result = scanner.analyze_target(self.url("/preflight-echo"), timeout=3, preflight=False)
        self.assertTrue(result.reachable)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.probes, 7)

    def test_custom_origin_reflection_is_info(self) -> None:
        checks = self.checks("/secure", extra_origins=["https://app.trusted.example"])
        self.assertEqual(set(checks), {"custom_origin_reflected"})
        self.assertEqual(checks["custom_origin_reflected"].severity, "info")

    def test_unreachable_target_reports_error(self) -> None:
        result = scanner.analyze_target(f"http://127.0.0.1:{_closed_port()}/", timeout=0.5)
        self.assertFalse(result.reachable)
        self.assertIsNotNone(result.error)
        self.assertEqual(result.findings, [])

    def test_build_origins_for_https_target(self) -> None:
        origins = scanner.build_origins(
            "https://api.example.com/v1/users", extra_origins=["https://frontend.example.com/"]
        )
        kinds = {kind for kind, _ in origins}
        by_kind = {kind: origin for kind, origin in origins}
        self.assertIn("scheme_downgrade", kinds)
        self.assertEqual(by_kind["scheme_downgrade"], "http://api.example.com")
        self.assertEqual(by_kind["lookalike_prefix"], "https://api.example.com.evil.example")
        self.assertEqual(by_kind["lookalike_suffix"], "https://evilapi.example.com")
        self.assertEqual(by_kind["subdomain_https"], "https://sub.api.example.com")
        self.assertEqual(by_kind["subdomain_http"], "http://sub.api.example.com")
        self.assertEqual(by_kind["custom"], "https://frontend.example.com")
        self.assertEqual(len({origin for _, origin in origins}), len(origins))

    def test_normalize_url(self) -> None:
        self.assertEqual(scanner.normalize_url("api.example.com/v1"), "https://api.example.com/v1")
        self.assertEqual(scanner.normalize_url("http://localhost:8080"), "http://localhost:8080")
        with self.assertRaises(ValueError):
            scanner.normalize_url("ftp://example.com")
        with self.assertRaises(ValueError):
            scanner.normalize_url("   ")


class ReportTests(LabServerTestCase):
    def test_json_report_shape(self) -> None:
        results = scanner.scan([self.url("/reflect-cred"), self.url("/secure")], timeout=3)
        payload = json.loads(report.render_json(results, "2026-12-29 00:00 UTC"))
        self.assertEqual(payload["tool"], "claustra")
        self.assertEqual(payload["summary"]["high"], 1)
        self.assertEqual(payload["summary"]["targets"], 2)
        self.assertEqual(payload["summary"]["reachable"], 2)
        self.assertEqual(len(payload["targets"]), 2)
        first = payload["targets"][0]["findings"][0]
        for key in ("check", "title", "severity", "target", "origin", "detail", "fix", "evidence", "references"):
            self.assertIn(key, first)

    def test_text_report_lists_findings_and_summary(self) -> None:
        results = scanner.scan([self.url("/reflect-cred"), self.url("/secure")], timeout=3)
        text = report.render_text(results, "2026-12-29 00:00 UTC")
        self.assertIn("Claustra 0.2.0", text)
        self.assertIn("reflect_credentials", text)
        self.assertIn("Arbitrary origin reflected with credentials", text)
        self.assertIn("no CORS issues found", text)
        self.assertIn("Summary: 1 high, 0 medium, 0 low, 0 info", text)

    def test_html_report_escapes_dynamic_content_and_is_self_contained(self) -> None:
        finding = Finding(
            check="reflect_credentials",
            title="<script>alert('x')</script>",
            severity="high",
            target="https://api.example.com/<img src=x onerror=alert(1)>",
            origin="https://evil.example",
            detail="<b>unsafe</b>",
            fix="use an allowlist",
            evidence={
                "request": {"method": "GET", "origin": "https://evil.example"},
                "status": 200,
                "response_headers": {"access-control-allow-origin": ["https://evil.example"]},
            },
            references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS"],
        )
        result = TargetResult(url=finding.target, reachable=True, status=200, probes=3, findings=[finding])
        output = report.render_html([result], "2026-12-29 00:00 UTC", note="Sample <note>")
        self.assertNotIn("<script>alert('x')</script>", output)
        self.assertNotIn("<img src=x onerror=alert(1)>", output)
        self.assertIn("&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;", output)
        self.assertIn("Sample &lt;note&gt;", output)
        self.assertIn("Claustra report", output)
        self.assertNotIn("<link rel=", output)
        self.assertNotIn("cdn.", output)
        self.assertIn("data-filter=\"high\"", output)

    def test_html_report_renders_empty_and_error_targets(self) -> None:
        results = [
            TargetResult(url="https://clean.example", reachable=True, status=204, probes=5, findings=[]),
            TargetResult(url="https://down.example", reachable=False, error="ConnectionRefusedError: boom"),
        ]
        output = report.render_html(results, "2026-12-29 00:00 UTC")
        self.assertIn("No CORS issues found in the probes.", output)
        self.assertIn("ConnectionRefusedError: boom", output)


class CliTests(LabServerTestCase):
    def run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(argv)
            except SystemExit as exc:  # argparse exits for --version / bad args
                code = int(exc.code) if isinstance(exc.code, int) else 2
        return code, out.getvalue(), err.getvalue()

    def test_cli_json_default_exit_zero(self) -> None:
        code, out, _ = self.run_cli([self.url("/reflect-cred"), "--json", "--timeout", "3"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["high"], 1)

    def test_cli_fail_on_thresholds(self) -> None:
        code, _, _ = self.run_cli([self.url("/reflect-cred"), "--fail-on", "high", "--timeout", "3"])
        self.assertEqual(code, 1)
        code, _, _ = self.run_cli([self.url("/reflect"), "--fail-on", "high", "--timeout", "3"])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli([self.url("/reflect"), "--fail-on", "medium", "--timeout", "3"])
        self.assertEqual(code, 1)
        code, _, _ = self.run_cli([self.url("/wildcard"), "--fail-on", "low", "--timeout", "3"])
        self.assertEqual(code, 0)
        code, _, _ = self.run_cli([self.url("/secure"), "--fail-on", "info", "--timeout", "3"])
        self.assertEqual(code, 0)

    def test_cli_writes_html_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            code, out, _ = self.run_cli(
                [
                    self.url("/reflect-cred"),
                    "--html",
                    str(path),
                    "--note",
                    "Sample report from the local lab server",
                    "--timeout",
                    "3",
                ]
            )
            self.assertEqual(code, 0)
            self.assertIn("HTML report:", out)
            html = path.read_text(encoding="utf-8")
            self.assertIn("Claustra report", html)
            self.assertIn("Sample report from the local lab server", html)
            self.assertIn("reflect_credentials", html)

    def test_cli_unreachable_target_exits_2(self) -> None:
        code, out, _ = self.run_cli(
            [f"http://127.0.0.1:{_closed_port()}/", "--json", "--timeout", "0.5"]
        )
        self.assertEqual(code, 2)
        payload = json.loads(out)
        self.assertEqual(payload["summary"]["errors"], 1)

    def test_cli_bad_header_exits_2(self) -> None:
        code, _, err = self.run_cli([self.url("/secure"), "--header", "broken", "--timeout", "3"])
        self.assertEqual(code, 2)
        self.assertIn("--header", err)

    def test_cli_version(self) -> None:
        code, out, _ = self.run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("claustra 0.2.0", out)


if __name__ == "__main__":
    unittest.main()
