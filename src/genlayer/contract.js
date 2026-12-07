/**
 * Reads and writes for the GenBounty Intelligent Contract.
 * A write that does not commit is returned as a protocol failure.
 * The caller re-reads get_status. This module does not invent a payout.
 */
import deployed from "../deployed.json";
import {
  getActiveNetworkKey,
  getReadClient,
  getWriteClient,
  initializeConsensus,
} from "./client.js";
import { explorerTxUrl, getNetwork } from "./networks.js";
import { parseMaybeJson, protocolFailure, validatorVotes } from "./receipt.js";

const OVERRIDE_KEY = "genbounty.address";

export function deployedRecord() {
  return deployed;
}

export function contractAddress() {
  const override = readOverride();
  if (override) return override;
  return String(deployed.address || "");
}

export function setContractAddress(address) {
  const value = String(address || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(value)) {
    throw new Error("Contract address must be a 0x address.");
  }
  localStorage.setItem(OVERRIDE_KEY, value);
  return value;
}

export function clearContractAddress() {
  localStorage.removeItem(OVERRIDE_KEY);
}

function readOverride() {
  try {
    const saved = localStorage.getItem(OVERRIDE_KEY) || "";
    return /^0x[0-9a-fA-F]{40}$/.test(saved) ? saved : "";
  } catch {
    return "";
  }
}

function requireAddress(address) {
  const value = String(address || contractAddress() || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(value)) {
    throw new Error("Deploy GenBounty or paste its address. No contract is selected.");
  }
  return value;
}

function feeOptions(fees) {
  if (!fees?.feeValue && !fees?.distribution) return {};
  return {
    fees: {
      distribution: fees.distribution,
      feeValue: fees.feeValue,
      ...(fees.messageAllocations ? { messageAllocations: fees.messageAllocations } : {}),
    },
  };
}

async function quoteWrite(client, tx) {
  if (typeof client.estimateTransactionFeesForWrite === "function") {
    try {
      return feeOptions(await client.estimateTransactionFeesForWrite(tx));
    } catch (error) {
      console.warn("estimateTransactionFeesForWrite failed", error);
    }
  }
  if (typeof client.estimateTransactionFees !== "function") return {};
  return feeOptions(await client.estimateTransactionFees({}));
}

export function parseContractJson(raw) {
  let value = parseMaybeJson(raw);
  if (typeof value === "string") value = parseMaybeJson(value);
  return value;
}

function asList(raw) {
  const value = parseContractJson(raw);
  if (value == null || value === "") return [];
  const rows = Array.isArray(value) ? value : [value];
  return rows.map(parseContractJson).filter((row) => row != null && row !== "");
}

async function read(functionName, args) {
  const address = requireAddress();
  const raw = await getReadClient().readContract({ address, functionName, args });
  return parseContractJson(raw);
}

export function readMeta() {
  return read("get_meta", []);
}

export function readProgram(programId) {
  return read("get_program", [String(programId)]);
}

export function readReport(reportId) {
  return read("get_report", [String(reportId)]);
}

export function readStatus(reportId) {
  return read("get_status", [String(reportId)]);
}

export function readFailure(reportId) {
  return read("get_failure", [String(reportId)]);
}

export async function listPrograms() {
  return asList(await read("list_programs", [0n, 20n]));
}

export async function listReports() {
  return asList(await read("list_reports", [0n, 20n]));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function fetchConsensusSnapshot(txHash) {
  const client = getReadClient();
  const snapshot = {
    txHash,
    network: getActiveNetworkKey(),
    at: new Date().toISOString(),
    transaction: null,
    lastRound: null,
    votes: [],
    rawErrors: [],
  };
  try {
    if (typeof client.getTransaction === "function") {
      snapshot.transaction = await client.getTransaction({ hash: txHash });
      snapshot.votes = validatorVotes(snapshot.transaction);
    }
  } catch (error) {
    snapshot.rawErrors.push(`getTransaction: ${error.message}`);
  }
  try {
    if (typeof client.getLastRoundData === "function") {
      snapshot.lastRound = await client.getLastRoundData({ txId: txHash });
    }
  } catch (error) {
    snapshot.rawErrors.push(`getLastRoundData: ${error.message}`);
  }
  return snapshot;
}

export async function waitDecided(txHash, { onRound } = {}) {
  const client = getReadClient();
  let stopped = false;
  const poll = (async () => {
    let ticks = 0;
    while (!stopped && ticks < 240) {
      ticks += 1;
      try {
        onRound?.(await fetchConsensusSnapshot(txHash));
      } catch {
        /* Round data appears after the transaction is known. */
      }
      await sleep(2500);
    }
  })();
  try {
    const receipt = await client.waitForTransactionReceipt({
      hash: txHash,
      waitUntil: "decided",
      retries: 360,
      interval: 5000,
      fullTransaction: true,
    });
    let merged = receipt;
    try {
      const tx = await client.getTransaction({ hash: txHash });
      if (tx && typeof tx === "object") {
        merged = { ...receipt, ...tx, statusName: tx.statusName || receipt.statusName };
      }
    } catch {
      /* The receipt still carries the decided status. */
    }
    try {
      onRound?.({ ...(await fetchConsensusSnapshot(txHash)), terminal: true });
    } catch {
      /* The snapshot is optional once the receipt exists. */
    }
    return merged;
  } finally {
    stopped = true;
    await poll.catch(() => {});
  }
}

export async function writeMethod(functionName, args, { value = 0n, onProgress, label } = {}) {
  const client = getWriteClient();
  await initializeConsensus();
  const address = requireAddress();
  const name = label || functionName;
  onProgress?.({ phase: "submitting", message: `Submitting ${name}…` });
  const tx = { address, functionName, args };
  if (value && value !== 0n) tx.value = value;
  let txHash = "";
  try {
    txHash = await client.writeContract({ ...tx, ...(await quoteWrite(client, tx)) });
  } catch (error) {
    return {
      ok: false,
      submitted: false,
      txHash: "",
      receipt: null,
      snapshot: null,
      explorer: "",
      failure: {
        failed: true,
        reason: error?.message || String(error),
        votes: [],
        note: "The transaction was not submitted. On-chain state is unchanged. Nothing was paid.",
      },
    };
  }
  const explorer = explorerTxUrl(getNetwork(getActiveNetworkKey()), txHash);
  onProgress?.({
    phase: "consensus",
    message: "Validators are working. A split vote does not change the report and does not pay.",
    txHash,
    explorer,
  });
  try {
    const receipt = await waitDecided(txHash, {
      onRound: (snapshot) => onProgress?.({ phase: "consensus", txHash, explorer, snapshot }),
    });
    const failure = protocolFailure(receipt, null);
    return {
      ok: !failure.failed,
      submitted: true,
      txHash,
      receipt,
      snapshot: { transaction: receipt, votes: failure.votes },
      explorer,
      failure,
    };
  } catch (error) {
    const snapshot = await fetchConsensusSnapshot(txHash).catch(() => null);
    return {
      ok: false,
      submitted: true,
      waiting: true,
      txHash,
      receipt: null,
      snapshot,
      explorer,
      failure: {
        failed: true,
        reason: error?.message || "Timed out waiting for a decided receipt.",
        votes: snapshot?.votes || [],
        note:
          "Refresh the report. The on-chain status is unchanged until a transaction commits. " +
          "Do not treat this wait as a payout or as a stored CONSENSUS_FAILED.",
      },
    };
  }
}

export function createProgram(fields, opts) {
  return writeMethod(
    "create_program",
    [
      fields.name,
      fields.scopeUrl,
      fields.assets,
      fields.rules,
      fields.outOfScope || "",
      fields.knownIssues || "",
      fields.criticalWei,
      fields.highWei,
      fields.mediumWei,
      fields.lowWei,
      fields.appealWindowSecs,
      fields.maxAppeals,
    ],
    { ...opts, value: BigInt(fields.escrowWei), label: "create_program" }
  );
}

export function fundProgram(programId, valueWei, opts) {
  return writeMethod("fund_program", [String(programId)], {
    ...opts,
    value: BigInt(valueWei),
    label: "fund_program",
  });
}

export function setActive(programId, active, opts) {
  return writeMethod("set_active", [String(programId), active ? "1" : "0"], { ...opts, label: "set_active" });
}

export function withdraw(programId, amountWei, opts) {
  return writeMethod("withdraw", [String(programId), String(amountWei)], { ...opts, label: "withdraw" });
}

export function submitReport(fields, opts) {
  return writeMethod(
    "submit_report",
    [
      String(fields.programId),
      fields.title,
      fields.description,
      fields.claimedSeverity,
      fields.steps,
      fields.impact,
      fields.poc,
      fields.affectedAssets,
      fields.evidenceUrls || "",
      fields.deadlineSecs,
    ],
    { ...opts, label: "submit_report" }
  );
}

export function addEvidence(reportId, url, opts) {
  return writeMethod("add_evidence", [String(reportId), url], { ...opts, label: "add_evidence" });
}

export function escalate(reportId, reason, opts) {
  return writeMethod("escalate", [String(reportId), reason || ""], { ...opts, label: "escalate" });
}

export function adjudicate(reportId, opts) {
  return writeMethod("adjudicate", [String(reportId)], { ...opts, label: "adjudicate" });
}

export function appeal(reportId, reason, extraUrl, opts) {
  return writeMethod("appeal", [String(reportId), reason || "", extraUrl || ""], {
    ...opts,
    label: "appeal",
  });
}

export function retryAdjudication(reportId, opts) {
  return writeMethod("retry_adjudication", [String(reportId)], { ...opts, label: "retry_adjudication" });
}

export function expire(reportId, opts) {
  return writeMethod("expire", [String(reportId)], { ...opts, label: "expire" });
}

export function finalize(reportId, opts) {
  return writeMethod("finalize", [String(reportId)], { ...opts, label: "finalize" });
}
