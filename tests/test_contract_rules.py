"""State machine and equivalence rules, extracted from the Intelligent Contract."""

from __future__ import annotations

import json
import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "contracts" / "genbounty.py").read_text(encoding="utf-8")


def load_rules():
    start = SOURCE.index("# RULES_START\n") + len("# RULES_START\n")
    end = SOURCE.index("\n# RULES_END")
    namespace = {}
    exec(SOURCE[start:end], namespace)
    return namespace


R = load_rules()


SPONSOR = "0x" + "11" * 20
HUNTER = "0x" + "22" * 20
NOW = 1_700_000_000


def program(escrow="1000000000000000000"):
    prices = R["price_map"](escrow, "500000000000000000", "200000000000000000", "50000000000000000")
    return R["build_program"](
        "0",
        SPONSOR,
        "Vault program",
        "https://docs.example.com/scope",
        "GenBountyVault",
        "In scope: theft of funds from GenBountyVault. Out of scope: phishing and testnet issues.",
        "phishing, centralization risk",
        "admin can pause withdrawals",
        prices,
        escrow,
        "3600",
        "2",
        NOW,
    )


def report(prog=None, **overrides):
    prog = prog or program()
    base = R["build_report"](
        "0",
        prog,
        HUNTER,
        "Reentrancy in withdraw",
        "The vault sends ETH before it clears the balance, so a callee can re-enter.",
        "high",
        "1. Deposit. 2. Call withdraw from a contract that calls back.",
        "An attacker can drain the vault.",
        "balances are written only after the external call in withdraw().",
        "GenBountyVault",
        ["https://github.com/example/vault/blob/main/Vault.sol"],
        "3600",
        NOW,
    )
    base.update(overrides)
    return base


def reached(**overrides):
    decision = {
        "status": "CONSENSUS_REACHED",
        "valid": "1",
        "severity": "high",
        "in_scope": "1",
        "duplicate": "0",
        "failure_reason": "",
        "confidence": "80",
        "reasoning": "The call happens before the write.",
        "scope_fetch": "1",
        "evidence_fetches": "2/2",
    }
    decision.update(overrides)
    return decision


class SourceShapeTest(unittest.TestCase):
    def test_contract_uses_genlayer_primitives(self):
        self.assertIn('# { "Depends": "py-genlayer:', SOURCE)
        self.assertIn("from genlayer import *", SOURCE)
        self.assertIn("gl.nondet.web.get", SOURCE)
        self.assertIn("gl.nondet.exec_prompt", SOURCE)
        self.assertIn("gl.vm.run_nondet_unsafe", SOURCE)
        self.assertIn("decisions_equivalent", SOURCE)
        self.assertNotIn("time.time()", SOURCE)
        for state in ("PENDING", "CONSENSUS_REACHED", "CONSENSUS_FAILED", "APPEAL_AVAILABLE", "FINALIZED"):
            self.assertIn(state, SOURCE)


class EquivalenceTest(unittest.TestCase):
    def test_reasoning_can_differ(self):
        leader = reached(reasoning="one")
        other = reached(reasoning="two")
        self.assertTrue(R["decisions_equivalent"](leader, other))

    def test_severity_mismatch_rejects(self):
        self.assertFalse(R["decisions_equivalent"](reached(), reached(severity="critical")))

    def test_failure_is_not_a_reach(self):
        failed = R["failed_decision"]("insufficient_evidence", "thin proof")
        self.assertFalse(R["decisions_equivalent"](reached(), failed))
        self.assertTrue(R["decisions_equivalent"](failed, R["failed_decision"]("insufficient_evidence")))

    def test_bad_json_becomes_a_stored_failure_shape(self):
        decision = R["gate_decision"](R["canonicalize_llm"]("not json"), 1, 80)
        self.assertEqual(decision["status"], "CONSENSUS_FAILED")
        self.assertEqual(decision["failure_reason"], "llm_unparseable")
        self.assertTrue(R["valid_decision"](decision))

    def test_short_poc_without_fetches_cannot_be_valid(self):
        decision = R["gate_decision"](reached(), 0, 10)
        self.assertEqual(decision["status"], "CONSENSUS_FAILED")
        self.assertEqual(decision["failure_reason"], "insufficient_evidence")

    def test_braces_in_the_proof_do_not_break_the_prompt(self):
        prompt = R["build_prompt"](
            {"title": "x", "poc": "call{value: amount}()", "name": "Vault", "rules": "rules"},
            [{"url": "https://docs.example.com/a", "role": "scope", "status": "200", "ok": True, "excerpt": "scope"}],
        )
        self.assertIn("call{value: amount}()", prompt)
        self.assertIn("CONSENSUS_FAILED", prompt)


class MoneyTest(unittest.TestCase):
    def test_failure_holds_the_reservation_and_pays_nothing(self):
        prog = program()
        rec = report(prog)
        prog, rec = R["apply_submit"](prog, rec)
        reserved = rec["reserved_wei"]
        self.assertGreater(int(reserved), 0)
        failed = R["gate_decision"](R["failed_decision"]("conflicting_evidence"), 2, 80)
        policy = R["apply_policy"](failed, prog["prices"], False)
        prog, rec = R["apply_adjudication"](prog, rec, failed, policy, NOW + 10)
        self.assertEqual(rec["status"], "CONSENSUS_FAILED")
        self.assertEqual(rec["payout_eligible"], "0")
        self.assertEqual(rec["payout_status"], "HELD")
        self.assertEqual(rec["reserved_wei"], reserved)
        self.assertEqual(rec["failure_reason"], "conflicting_evidence")
        view = R["failure_view"](rec, NOW + 10)
        self.assertFalse(view["escrow_released"])
        self.assertTrue(view["funds_held"])
        self.assertIn("appeal", view["next_actions"])
        self.assertNotIn("paid", view["next_actions"])

    def test_eligible_is_not_paid_until_finalize(self):
        prog = program()
        rec = report(prog)
        prog, rec = R["apply_submit"](prog, rec)
        decision = R["gate_decision"](reached(), 2, 80)
        policy = R["apply_policy"](decision, prog["prices"], False)
        prog, rec = R["apply_adjudication"](prog, rec, decision, policy, NOW + 10)
        self.assertEqual(rec["status"], "CONSENSUS_REACHED")
        self.assertEqual(rec["payout_status"], "ELIGIBLE")
        self.assertFalse(R["failure_view"](rec, NOW + 10)["escrow_released"])
        self.assertFalse(R["can_finalize"](rec, NOW + 10))
        prog, rec, pay = R["apply_finalize"](prog, rec, NOW + 4000)
        self.assertGreater(pay, 0)
        self.assertEqual(rec["status"], "FINALIZED")
        self.assertEqual(rec["payout_status"], "PAID")
        self.assertTrue(R["failure_view"](rec, NOW + 4000)["escrow_released"])
        self.assertEqual(int(prog["escrow_wei"]) + pay, 10**18)

    def test_invalid_decision_returns_the_reservation_on_finalize(self):
        prog = program()
        rec = report(prog)
        prog, rec = R["apply_submit"](prog, rec)
        before = int(prog["escrow_wei"])
        decision = R["gate_decision"](reached(valid="0", severity="none", in_scope="0"), 2, 80)
        policy = R["apply_policy"](decision, prog["prices"], False)
        prog, rec = R["apply_adjudication"](prog, rec, decision, policy, NOW + 10)
        self.assertEqual(rec["payout_eligible"], "0")
        prog, rec, pay = R["apply_finalize"](prog, rec, NOW + 4000)
        self.assertEqual(pay, 0)
        self.assertEqual(rec["payout_status"], "RELEASED_BACK")
        self.assertEqual(int(prog["escrow_wei"]), before)
        self.assertEqual(int(prog["reserved_wei"]), 0)
        self.assertFalse(R["failure_view"](rec, NOW + 4000)["escrow_released"])

    def test_known_duplicate_is_not_payable(self):
        prog = program()
        rec = report(prog)
        prog, rec = R["apply_submit"](prog, rec)
        decision = R["gate_decision"](reached(), 2, 80)
        policy = R["apply_policy"](decision, prog["prices"], True)
        self.assertEqual(policy["payout_eligible"], "0")
        self.assertEqual(policy["duplicate"], "1")

    def test_timeout_is_a_failure_and_holds_funds(self):
        prog = program()
        rec = report(prog)
        prog, rec = R["apply_submit"](prog, rec)
        reserved = rec["reserved_wei"]
        self.assertFalse(R["can_expire"](rec, NOW + 10))
        rec = R["apply_expire"](rec, NOW + 3600)
        self.assertEqual(rec["status"], "CONSENSUS_FAILED")
        self.assertEqual(rec["failure_reason"], "adjudication_timeout")
        self.assertEqual(rec["reserved_wei"], reserved)
        self.assertIn("appeal", R["next_actions"](rec, NOW + 3600))

    def test_appeal_keeps_the_original_and_caps_rounds(self):
        prog = program()
        rec = report(prog)
        prog, rec = R["apply_submit"](prog, rec)
        failed = R["gate_decision"](R["failed_decision"]("inconclusive"), 2, 80)
        policy = R["apply_policy"](failed, prog["prices"], False)
        prog, rec = R["apply_adjudication"](prog, rec, failed, policy, NOW + 10)
        original = rec["title"]
        rec = R["apply_appeal"](rec, NOW + 20, "The trace was incomplete, adding the test.", "https://github.com/example/vault/issues/9")
        self.assertEqual(rec["status"], "APPEAL_AVAILABLE")
        self.assertEqual(rec["title"], original)
        self.assertEqual(rec["appeal_round"], "1")
        self.assertIn("https://github.com/example/vault/issues/9", rec["evidence_urls"])
        decision = R["gate_decision"](reached(severity="medium"), 2, 80)
        policy = R["apply_policy"](decision, prog["prices"], False)
        prog, rec = R["apply_adjudication"](prog, rec, decision, policy, NOW + 30)
        self.assertEqual(rec["status"], "CONSENSUS_REACHED")
        self.assertEqual(rec["history"][0]["failure_reason"], "inconclusive")
        rec = R["apply_appeal"](rec, NOW + 40, "Severity should be high.", "")
        self.assertEqual(rec["appeal_round"], "2")
        self.assertFalse(R["can_appeal"](rec, NOW + 50))

    def test_retry_preserves_the_failure_reason(self):
        prog = program()
        rec = report(prog)
        prog, rec = R["apply_submit"](prog, rec)
        failed = R["gate_decision"](R["failed_decision"]("conflicting_evidence"), 2, 80)
        policy = R["apply_policy"](failed, prog["prices"], False)
        prog, rec = R["apply_adjudication"](prog, rec, failed, policy, NOW + 10)
        rec = R["apply_retry"](rec, NOW + 20)
        self.assertEqual(rec["status"], "PENDING")
        self.assertEqual(rec["last_failure_reason"], "conflicting_evidence")
        self.assertEqual(rec["title"], "Reentrancy in withdraw")
        self.assertGreater(int(rec["reserved_wei"]), 0)

    def test_private_urls_and_bad_prices_are_rejected(self):
        with self.assertRaises(ValueError):
            R["parse_https_url"]("https://127.0.0.1/secret")
        with self.assertRaises(ValueError):
            R["parse_https_url"]("http://docs.example.com/scope")
        with self.assertRaises(ValueError):
            R["build_program"](
                "0", SPONSOR, "X", "https://docs.example.com/s", "asset",
                "rules that are long enough here", "", "",
                R["price_map"]("1", "0", "0", "0"), "100", "3600", "1", NOW,
            )


class ClockTest(unittest.TestCase):
    def test_message_datetime(self):
        self.assertEqual(R["message_unix"]("2026-01-02T03:04:05Z"), R["message_unix"]("2026-01-02 03:04:05Z"))
        with self.assertRaises(ValueError):
            R["message_unix"]("not-a-time")


if __name__ == "__main__":
    unittest.main()
