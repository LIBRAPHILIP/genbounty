import assert from "node:assert/strict";
import test from "node:test";
import {
  executionError,
  formatGen,
  payoutLabel,
  payoutReleased,
  protocolFailure,
  receiptLooksFailed,
} from "../src/genlayer/receipt.js";

test("a payout requires FINALIZED and PAID", () => {
  assert.equal(
    payoutReleased({
      status: "FINALIZED",
      payout_status: "PAID",
      escrow_released: true,
      paid_wei: "1",
    }),
    true
  );
  assert.equal(
    payoutReleased({
      status: "FINALIZED",
      payout_status: "PAID",
      escrow_released: false,
      paid_wei: "1",
    }),
    true
  );
  assert.equal(
    payoutReleased({
      status: "CONSENSUS_FAILED",
      payout_status: "HELD",
      paid_wei: "500000000000000000",
      escrow_released: false,
    }),
    false
  );
  assert.equal(
    payoutReleased({
      status: "CONSENSUS_REACHED",
      payout_status: "ELIGIBLE",
      paid_wei: "500000000000000000",
      escrow_released: true,
    }),
    false
  );
  assert.equal(
    payoutReleased({
      status: "FINALIZED",
      payout_status: "RELEASED_BACK",
      paid_wei: "1",
    }),
    false
  );
  assert.equal(payoutReleased({ error: "report_not_found" }), false);
});

test("labels never call a held escrow a payment", () => {
  assert.equal(
    payoutLabel({ status: "CONSENSUS_FAILED", payout_status: "HELD" }),
    "Escrow held. Not a payout."
  );
  assert.equal(
    payoutLabel({ status: "CONSENSUS_REACHED", payout_status: "ELIGIBLE" }),
    "Eligible only. Funds are still escrowed."
  );
  assert.equal(
    payoutLabel({ status: "FINALIZED", payout_status: "RELEASED_BACK", paid_wei: "0" }),
    "Closed. The hunter was not paid."
  );
  assert.equal(
    payoutLabel({ status: "FINALIZED", payout_status: "PAID", escrow_released: true, paid_wei: "1" }),
    "Paid to the hunter"
  );
});

test("formatGen keeps the whole wei amount", () => {
  assert.equal(formatGen("500000000000000000"), "0.5000 GEN");
  assert.equal(formatGen("0"), "0.0000 GEN");
  assert.equal(formatGen("not-wei"), "not-wei");
});

test("validator cancellation after quorum is not an execution error", () => {
  const receipt = {
    statusName: "ACCEPTED",
    consensus_data: {
      leader_receipt: [
        {
          execution_result: "SUCCESS",
          vote: "agree",
          genvm_result: { stderr: "Validator execution cancelled after quorum" },
        },
      ],
      votes: { "0xabc": "agree" },
    },
  };
  assert.equal(executionError(receipt), "");
  assert.equal(receiptLooksFailed(receipt), false);
  assert.equal(protocolFailure(receipt, null).failed, false);
});

test("a rejected receipt is a protocol failure and not a stored decision", () => {
  const receipt = {
    statusName: "REJECTED",
    consensus_data: {
      leader_receipt: [
        {
          execution_result: "ERROR",
          vote: "agree",
          genvm_result: { stderr: "validator_disagreement\n" },
        },
      ],
      votes: { "0xabc": "agree", "0xdef": "disagree" },
    },
  };
  const failure = protocolFailure(receipt, null);
  assert.equal(failure.failed, true);
  assert.match(failure.reason, /validator_disagreement/);
  assert.match(failure.note, /did not commit/);
  assert.equal(failure.votes.length, 2);
});

test("a thrown wait is still not a payout", () => {
  const failure = protocolFailure(null, new Error("timeout waiting for receipt"));
  assert.equal(failure.failed, true);
  assert.match(failure.reason, /timeout/);
  assert.match(failure.note, /not a payout/);
});
