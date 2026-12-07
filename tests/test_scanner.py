"""Scanner orchestration, scope hints, headers, and the local vault fixture."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from genbounty.models import ScanContext
from genbounty.orchestrator import scan
from genbounty.plugins.headers import HeadersPlugin
from genbounty.plugins.patterns import PatternPlugin
from genbounty.plugins.registry import create, plugin_ids
from genbounty.report.render import to_markdown, to_pdf
from genbounty.scope.immunefi import annotate, load_scope
from genbounty.web.http import HttpResponse


ROOT = Path(__file__).resolve().parents[1]
VAULT = ROOT / "examples" / "vulnerable.sol"


class RegistryTest(unittest.TestCase):
    def test_plugins_register(self):
        ids = plugin_ids()
        for required in ("slither", "patterns", "nuclei", "aderyn", "mythril", "headers", "token"):
            self.assertIn(required, ids)
        self.assertFalse(create("slither").get_metadata()["judges"])


class PatternScanTest(unittest.TestCase):
    def test_vault_fixture_finds_reentrancy_and_tx_origin(self):
        document = scan(
            str(VAULT),
            plugins=["patterns"],
            scope=load_scope(str(ROOT / "examples" / "scope.immunefi.json")),
            detectors="high",
        )
        detectors = {item["detector_id"] for item in document["findings"]}
        self.assertIn("reentrancy-call-before-write", detectors)
        self.assertIn("tx-origin-auth", detectors)
        self.assertTrue(all(item["candidate_only"] for item in document["findings"]))
        self.assertEqual(document["findings"][0]["adjudication"], "pending_genlayer")
        self.assertIn("title", document["submission"])
        self.assertIn("poc", document["submission"])
        markdown = to_markdown(document)
        self.assertIn("GenLayer", markdown)
        pdf = to_pdf(document)
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        in_scope = [item for item in document["findings"] if item["scope_hint"] == "candidate_in_scope"]
        self.assertTrue(in_scope)


class HeaderTest(unittest.TestCase):
    def test_missing_headers_are_candidates(self):
        class Fake:
            def get(self, url):
                return HttpResponse(url, 200, {"content-type": "text/html", "access-control-allow-origin": "*"}, "<html></html>")

        plugin = HeadersPlugin(client=Fake())
        ctx = ScanContext(target="https://app.example.com", kind="url", http=Fake())
        result = plugin.execute(ctx)
        self.assertEqual(result.status, "ok")
        titles = " ".join(item.title for item in result.findings)
        self.assertIn("HSTS", titles)
        self.assertIn("CORS", titles)


class ScopeTest(unittest.TestCase):
    def test_out_of_scope_phrase(self):
        scope = load_scope(str(ROOT / "examples" / "scope.immunefi.json"))
        from genbounty.models import Finding

        finding = Finding(
            title="Phishing page on the marketing site",
            description="This is a phishing kit, which the program lists as out of scope.",
            severity_claimed="high",
            affected_assets=["https://app.example.com"],
        )
        annotate([finding], scope)
        self.assertEqual(finding.scope_hint, "candidate_out_of_scope")


class PartialTest(unittest.TestCase):
    def test_one_plugin_failing_keeps_the_other(self):
        document = scan(str(VAULT), plugins=["patterns", "slither"], detectors="high", timeout=20)
        by_id = {tool["id"]: tool for tool in document["tools"]}
        self.assertIn(by_id["patterns"]["status"], ("ok", "partial"))
        self.assertIn(by_id["slither"]["status"], ("ok", "partial", "failed", "skipped"))
        self.assertGreaterEqual(by_id["patterns"]["finding_count"], 1)
        self.assertTrue(document["findings"])


if __name__ == "__main__":
    unittest.main()
