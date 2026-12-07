"""Slither plugin: normalization, missing binary, partial detector failure."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from genbounty.models import ScanContext
from genbounty.plugins.slither import SlitherPlugin


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = {
    "success": True,
    "results": {
        "detectors": [
            {
                "check": "reentrancy-eth",
                "impact": "High",
                "confidence": "Medium",
                "description": "Reentrancy in GenBountyVault.withdraw: external call before state update.",
                "elements": [
                    {
                        "type": "function",
                        "name": "withdraw",
                        "source_mapping": {
                            "filename_relative": "examples/vulnerable.sol",
                            "lines": [18],
                        },
                        "type_specific_fields": {"parent": {"name": "GenBountyVault"}},
                    }
                ],
            },
            {
                "check": "tx-origin",
                "impact": "Medium",
                "confidence": "High",
                "description": "GenBountyVault.adminSweep uses tx.origin for authorization.",
                "elements": [
                    {
                        "type": "function",
                        "name": "adminSweep",
                        "source_mapping": {"filename_relative": "examples/vulnerable.sol", "lines": [24]},
                        "type_specific_fields": {"parent": {"name": "GenBountyVault"}},
                    }
                ],
            },
        ]
    },
}


class SlitherNormalizeTest(unittest.TestCase):
    def setUp(self):
        self.plugin = SlitherPlugin(detectors="high")
        self.ctx = ScanContext(target=str(ROOT / "examples" / "vulnerable.sol"), kind="file", detectors="high")

    def test_metadata_and_interface(self):
        meta = self.plugin.get_metadata()
        self.assertEqual(meta["id"], "slither")
        self.assertFalse(meta["judges"])
        for name in ("run", "parse_results", "normalize_to_report", "get_metadata"):
            self.assertTrue(callable(getattr(self.plugin, name)))

    def test_json_maps_into_candidate_findings(self):
        raw = {"stdout": json.dumps(FIXTURE), "stderr": "", "exit_code": 255, "command": ["slither", "--json", "-"]}
        parsed = self.plugin.parse_results(raw)
        findings = self.plugin.normalize_to_report(parsed, self.ctx)
        self.assertEqual(len(findings), 2)
        by_id = {item.detector_id: item for item in findings}
        self.assertEqual(by_id["reentrancy-eth"].severity_claimed, "critical")
        self.assertEqual(by_id["reentrancy-eth"].location["function"], "withdraw")
        self.assertEqual(by_id["reentrancy-eth"].location["line"], 18)
        self.assertEqual(by_id["tx-origin"].severity_claimed, "medium")
        self.assertTrue(all(item.candidate_only for item in findings))
        self.assertEqual(findings[0].adjudication, "pending_genlayer")

    def test_nonzero_exit_with_json_is_success(self):
        raw = {"stdout": json.dumps(FIXTURE), "stderr": "compiled", "exit_code": 255, "detectors_failed": []}
        parsed = self.plugin.parse_results(raw)
        findings = self.plugin.normalize_to_report(parsed, self.ctx)
        self.assertEqual(self.plugin._status(raw, findings, []), "ok")

    def test_detector_error_keeps_partial_results(self):
        raw = {
            "stdout": json.dumps(FIXTURE),
            "stderr": "Error in arbitrary-send-eth\n",
            "exit_code": 1,
            "detectors_failed": [],
            "command": ["slither"],
        }
        raw["detectors_failed"] = []
        parsed = self.plugin.parse_results(raw)
        self.assertIn("arbitrary-send-eth", raw["detectors_failed"])
        findings = self.plugin.normalize_to_report(parsed, self.ctx)
        status = self.plugin._status(raw, findings, raw["detectors_failed"])
        self.assertEqual(status, "partial")
        self.assertGreaterEqual(len(findings), 1)

    def test_crash_without_json_fails_closed(self):
        plugin = SlitherPlugin()
        raw = {"stdout": "Compiler run failed", "stderr": "solc not found", "exit_code": 1}
        with self.assertRaises(Exception):
            plugin.parse_results(raw)

    def test_missing_binary_does_not_raise_from_execute(self):
        plugin = SlitherPlugin(use_api=False)
        plugin.use_api = False

        def missing(_name):
            return None

        import genbounty.plugins.slither as module

        original = module.tool_path
        original_api = module._api_importable
        module.tool_path = missing
        module._api_importable = lambda: False
        try:
            result = plugin.execute(self.ctx)
        finally:
            module.tool_path = original
            module._api_importable = original_api
        self.assertEqual(result.status, "skipped")
        self.assertIn("not installed", result.detail.lower())
        self.assertEqual(result.findings, [])

    def test_post_process_hook_filters(self):
        plugin = SlitherPlugin(post_process=lambda findings: [item for item in findings if item.detector_id == "tx-origin"])
        raw = {"stdout": json.dumps(FIXTURE), "stderr": "", "exit_code": 0, "command": ["slither"]}

        def fake_run(_ctx):
            return raw

        plugin.run = fake_run
        result = plugin.execute(self.ctx)
        self.assertEqual(result.status, "ok")
        self.assertEqual([item.detector_id for item in result.findings], ["tx-origin"])

    def test_custom_detector_list_and_sanitized_args(self):
        argv = module_argv()
        self.assertIn("--detect", argv)
        self.assertIn("reentrancy-eth,tx-origin", argv)
        self.assertNotIn("out.json", argv)
        self.assertFalse(any("\n" in part for part in argv))
        self.assertEqual(argv[-2:], ["--json", "-"])


def module_argv():
    from genbounty.plugins.slither import _cli_argv, _sanitize_args

    extra = _sanitize_args(["--solc-remaps", "@openzeppelin/=lib/", "--json", "out.json", "bad\narg"])
    return _cli_argv("slither", "examples/vulnerable.sol", ["reentrancy-eth", "tx-origin"], extra)


if __name__ == "__main__":
    unittest.main()
