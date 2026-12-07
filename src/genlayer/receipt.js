/**
 * Receipt and payout display rules.
 * A payout is shown only when the contract says FINALIZED and PAID.
 * A reverted or undetermined transaction is a protocol failure: state is unchanged.
 */

export function parseMaybeJson(value) {
  if (value == null) return value;
  if (typeof value === "object") return value;
  if (typeof value === "string") {
    try {
      return JSON.parse(value);
    } catch {
      return value;
    }
  }
  return value;
}

export function executionRows(receipt) {
  const rows = [];
  const data = receipt?.consensus_data;
  const leaders = data?.leader_receipt || [];
  for (const row of Array.isArray(leaders) ? leaders : [leaders]) {
    if (row) rows.push(row);
  }
  for (const row of data?.validators || []) rows.push(row);
  if (receipt?.genvm_result) {
    rows.push({
      execution_result: receipt.genvm_result.execution_result,
      vote: "agree",
      genvm_result: receipt.genvm_result,
    });
  }
  return rows;
}

export function executionError(receipt) {
  const rows = executionRows(receipt);
  let success = false;
  let stderr = "";
  for (const row of rows) {
    if (String(row?.execution_result || "").toUpperCase() === "SUCCESS") success = true;
    const text = String(row?.genvm_result?.stderr || "").trim();
    if (!text || /cancelled after quorum/i.test(text)) continue;
    if (String(row?.vote || "") === "idle") continue;
    if (!stderr) stderr = text;
  }
  if (!stderr || success) return "";
  return stderr
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .slice(-4)
    .join(" ");
}

export function validatorVotes(receipt) {
  const votes = receipt?.consensus_data?.votes;
  if (!votes || typeof votes !== "object") return [];
  return Object.entries(votes).map(([address, vote]) => ({
    address: String(address),
    vote: String(vote),
  }));
}

export function receiptLooksFailed(receipt) {
  if (!receipt) return false;
  if (executionError(receipt)) return true;
  const status = String(receipt.statusName || receipt.status || "").toUpperCase();
  const result = String(
    receipt.result_name || receipt.resultName || receipt.txExecutionResultName || ""
  ).toUpperCase();
  if (status.includes("REJECT") || status.includes("ERROR") || status.includes("UNDETERMINED")) return true;
  if (result.includes("ERROR") || result.includes("REVERT") || result.includes("REJECT") || result.includes("UNDETERMINED")) {
    return true;
  }
  return false;
}

export function protocolFailure(receipt, error) {
  const failed = Boolean(error) || receiptLooksFailed(receipt);
  if (!failed) {
    return { failed: false, reason: "", votes: validatorVotes(receipt), note: "" };
  }
  const reason =
    executionError(receipt) ||
    (error && (error.message || String(error))) ||
    String(receipt?.statusName || receipt?.result_name || "consensus rejected");
  return {
    failed: true,
    reason: String(reason).slice(0, 800),
    votes: validatorVotes(receipt),
    note:
      "This transaction did not commit. The report and its escrow reservation are unchanged. " +
      "A protocol disagreement is not a payout and it is not a stored CONSENSUS_FAILED until a later transaction writes one.",
  };
}

export function payoutReleased(report) {
  if (!report || report.error) return false;
  if (report.status !== "FINALIZED" || report.payout_status !== "PAID") return false;
  if (report.escrow_released === true) return true;
  const paid = report.paid_wei;
  return paid != null && String(paid) !== "" && String(paid) !== "0";
}

export function formatGen(wei) {
  try {
    const value = BigInt(wei || "0");
    const whole = value / 10n ** 18n;
    const frac = (value % 10n ** 18n).toString().padStart(18, "0").slice(0, 4);
    return `${whole}.${frac} GEN`;
  } catch {
    return String(wei ?? "");
  }
}

export function payoutLabel(report) {
  if (!report || report.error) return "No on-chain report";
  if (payoutReleased(report)) return "Paid to the hunter";
  if (report.status === "FINALIZED") return "Closed. The hunter was not paid.";
  if (report.payout_status === "ELIGIBLE") return "Eligible only. Funds are still escrowed.";
  if (report.payout_status === "HELD" || report.payout_status === "RESERVED") return "Escrow held. Not a payout.";
  return "No payout.";
}

export const ACTION_COPY = {
  adjudicate: "Run adjudication",
  add_evidence: "Add evidence",
  escalate: "Escalate",
  expire: "Expire the window",
  appeal: "Appeal",
  retry_adjudication: "Retry adjudication",
  finalize: "Finalize",
  leave_unresolved: "Leave unresolved",
  paid: "Paid",
  closed_unpaid: "Closed without payment",
};
