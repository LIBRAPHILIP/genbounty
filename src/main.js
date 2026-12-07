import {
  addEvidence,
  adjudicate,
  appeal,
  clearContractAddress,
  contractAddress,
  createProgram,
  deployedRecord,
  escalate,
  expire,
  finalize,
  fundProgram,
  listPrograms,
  listReports,
  readFailure,
  readMeta,
  readStatus,
  retryAdjudication,
  setActive,
  setContractAddress,
  submitReport,
  withdraw,
} from "./genlayer/contract.js";
import {
  connectInjectedWallet,
  fundStudioAccount,
  getActiveAccount,
  getActiveNetworkKey,
  getWalletMode,
  readBalance,
  setNetwork,
  useEphemeralAccount,
} from "./genlayer/client.js";
import { explorerAddressUrl, getNetwork } from "./genlayer/networks.js";
import { ACTION_COPY, formatGen, payoutLabel, payoutReleased } from "./genlayer/receipt.js";

const SCAN_API = "http://127.0.0.1:8787";
const $ = (id) => document.getElementById(id);

let deskSource = "none";
let chainFailure = null;

function log(line) {
  const node = $("log");
  node.textContent = `${new Date().toISOString()}  ${line}\n${node.textContent}`.slice(0, 4000);
}

function setPip(state) {
  const pip = $("healthPip");
  pip.className = "pip" + (state ? ` ${state}` : "");
}

function field(id) {
  return $(id).value.trim();
}

function fill(id, value) {
  $(id).value = value == null ? "" : String(value);
}

function onProgress(info) {
  const hash = info.txHash ? ` ${info.txHash}` : "";
  log(`${info.phase || "update"}: ${info.message || ""}${hash}`);
  if (info.snapshot?.votes?.length) showVotes(info.snapshot.votes);
}

async function bootAccount(session) {
  const network = getNetwork(getActiveNetworkKey());
  let balance = "";
  try {
    if (network.key === "studionet" || network.key === "localnet") {
      await fundStudioAccount(session.address);
    }
    const wei = await readBalance(session.address);
    balance = ` · ${formatGen(wei)}`;
  } catch (error) {
    balance = ` · balance unread (${error.message})`;
  }
  $("accountLine").textContent = `${session.mode} ${session.address}${balance}`;
  log(`Account ${session.address} (${session.mode}) on ${network.label}.`);
}

async function refreshHealth() {
  const address = contractAddress();
  const record = deployedRecord();
  fill("contractInput", address);
  const network = getNetwork(getActiveNetworkKey());
  if (!address) {
    setPip("wait");
    $("healthText").textContent = `${network.label} · contract not deployed yet`;
    return;
  }
  try {
    const meta = await readMeta();
    const version = meta?.version || "";
    const ok = version === "1.0.0-genbounty";
    setPip(ok ? "ok" : "bad");
    $("healthText").textContent = ok
      ? `${network.label} · ${version} · ${meta.report_count || "0"} reports`
      : `${network.label} · unexpected version ${version || "missing"}`;
    const link = explorerAddressUrl(network, address);
    if (link) log(`Contract ${address} ${link}`);
  } catch (error) {
    setPip("bad");
    $("healthText").textContent = `${network.label} · read failed`;
    log(`get_meta failed: ${error.message}`);
  }
  if (record.address && record.address !== address) {
    log(`src/deployed.json has ${record.address}. The desk is using the override.`);
  }
}

function applySubmission(submission, note) {
  if (!submission) return;
  fill("title", submission.title);
  fill("description", submission.description);
  fill("claimedSeverity", submission.claimed_severity || "high");
  fill("steps", submission.steps);
  fill("impact", submission.impact);
  fill("poc", submission.poc);
  fill("affectedAssets", submission.affected_assets);
  fill("evidenceUrls", submission.evidence_urls || "");
  $("candidateNote").textContent = note;
}

function renderTools(tools) {
  const root = $("scanTools");
  root.replaceChildren();
  if (!tools?.length) return;
  const list = document.createElement("div");
  list.className = "list";
  for (const tool of tools) {
    const card = document.createElement("div");
    card.className = "card";
    const title = document.createElement("strong");
    title.textContent = `${tool.id} · ${tool.status}`;
    const detail = document.createElement("span");
    detail.textContent = tool.detail || `${tool.finding_count || 0} findings`;
    card.append(title, detail);
    list.append(card);
  }
  root.append(list);
}

function renderFindings(documentReport) {
  const root = $("scanFindings");
  root.replaceChildren();
  const findings = documentReport?.findings || [];
  if (!findings.length) return;
  const list = document.createElement("div");
  list.className = "list";
  findings.forEach((finding, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "card";
    const title = document.createElement("strong");
    title.textContent = finding.title || "Untitled candidate";
    const meta = document.createElement("span");
    meta.textContent = `${finding.severity_claimed || "none"} · ${finding.plugin_id || ""} · ${finding.scope_hint || "unreviewed"} · candidate`;
    button.append(title, meta);
    button.addEventListener("click", () => {
      const submission = documentReport.submissions?.[index] || documentReport.submission;
      applySubmission(submission, "Loaded a candidate. GenLayer has not judged it.");
    });
    list.append(button);
  });
  root.append(list);
}

async function loadReportFile(url, label) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${label} returned ${response.status}`);
  const documentReport = await response.json();
  renderTools(documentReport.tools);
  renderFindings(documentReport);
  applySubmission(
    documentReport.submission,
    `${documentReport.banner || "Candidate report."} Source: ${label}.`
  );
  log(`Loaded ${label}. ${documentReport.findings?.length || 0} candidates.`);
}

function renderChoiceList(node, rows, onPick, labelOf) {
  node.replaceChildren();
  if (!rows.length) {
    const empty = document.createElement("p");
    empty.className = "note";
    empty.textContent = "None on this contract yet.";
    node.append(empty);
    return;
  }
  const list = document.createElement("div");
  list.className = "list";
  for (const row of rows) {
    if (row?.error) continue;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "card";
    const title = document.createElement("strong");
    const meta = document.createElement("span");
    const text = labelOf(row);
    title.textContent = text.title;
    meta.textContent = text.meta;
    button.append(title, meta);
    button.addEventListener("click", () => onPick(row));
    list.append(button);
  }
  node.append(list);
}

function showVotes(votes) {
  const list = $("votes");
  list.replaceChildren();
  for (const vote of votes || []) {
    const item = document.createElement("li");
    item.textContent = `${vote.address} · ${vote.vote}`;
    list.append(item);
  }
}

function renderDesk({ source, status, failure }) {
  deskSource = source;
  chainFailure = source === "chain" ? failure : null;
  const view = failure || status || {};
  const banner = $("sourceBanner");
  if (source === "fixture") {
    banner.hidden = false;
    banner.textContent = "Local fixture of a stored CONSENSUS_FAILED record. Not an on-chain result. Actions are disabled.";
  } else if (source === "chain") {
    banner.hidden = false;
    banner.textContent = "This status was read from the contract. A scanner severity is not this decision.";
  } else {
    banner.hidden = false;
    banner.textContent = status?.error ? String(status.error) : "No report loaded.";
  }

  const chip = $("statusChip");
  const state = view.status || "NONE";
  chip.textContent = state;
  chip.className = "status status-" + String(state).toLowerCase();

  const facts = $("decisionFacts");
  facts.replaceChildren();
  const pairs = [
    ["Valid", view.valid === "1" ? "yes" : "no"],
    ["Severity", view.severity || "none"],
    ["In scope", view.in_scope === "1" ? "yes" : "no"],
    ["Duplicate", view.duplicate === "1" ? "yes" : "no"],
    ["Payout status", view.payout_status || "NONE"],
    ["Eligible", view.payout_eligible === "1" ? "yes" : "no"],
    ["Reserved", formatGen(view.reserved_wei)],
    ["Priced", formatGen(view.payout_wei)],
    ["Paid", formatGen(view.paid_wei)],
  ];
  if (view.claimed_severity) pairs.splice(1, 0, ["Claimed", view.claimed_severity]);
  for (const [name, value] of pairs) {
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = name;
    dd.textContent = value;
    facts.append(dt, dd);
  }

  const payout = $("payoutLine");
  payout.textContent = payoutLabel(view);
  payout.className = "payout" + (payoutReleased(view) ? " paid" : view.funds_held || view.payout_status === "HELD" || view.payout_status === "RESERVED" || view.payout_status === "ELIGIBLE" ? " held" : "");

  const reason = view.failure_reason || view.last_failure_reason || "";
  $("failureBox").hidden = !reason && state !== "CONSENSUS_FAILED";
  $("failureReason").textContent = reason || "The contract stored CONSENSUS_FAILED without a reason string.";
  $("failureNote").textContent = view.hold_note || view.protocol_note || "";

  const bar = $("actionBar");
  bar.replaceChildren();
  const actions = view.next_actions || [];
  if (!actions.length) {
    const empty = document.createElement("p");
    empty.className = "note";
    empty.textContent = "No next action until the contract returns one.";
    bar.append(empty);
  }
  for (const action of actions) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "ghost";
    button.dataset.action = action;
    button.textContent = ACTION_COPY[action] || action;
    if (source !== "chain" || action === "paid" || action === "closed_unpaid") button.disabled = true;
    bar.append(button);
  }
}

function showProtocol(result) {
  const box = $("protocolBox");
  if (!result) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  $("protocolReason").textContent = result.failure?.reason || (result.ok ? "Transaction committed." : "Transaction did not commit.");
  $("protocolNote").textContent = result.ok
    ? "Committed. The status below is a fresh contract read. A committed CONSENSUS_FAILED still holds escrow."
    : result.failure?.note || "";
  const link = $("protocolLink");
  link.replaceChildren();
  if (result.explorer) {
    const anchor = document.createElement("a");
    anchor.href = result.explorer;
    anchor.target = "_blank";
    anchor.rel = "noreferrer";
    anchor.textContent = result.txHash || result.explorer;
    link.append(anchor);
  }
  showVotes(result.failure?.votes || result.snapshot?.votes || []);
}

async function refreshReport(reportId) {
  const id = String(reportId || field("reportId") || "0");
  fill("reportId", id);
  const status = await readStatus(id);
  const failure = await readFailure(id);
  renderDesk({ source: "chain", status, failure });
  log(`Report ${id} status ${status?.status || status?.error || "unknown"} payout ${status?.payout_status || "unknown"}.`);
  return { status, failure };
}

async function afterWrite(result, reportId) {
  showProtocol(result);
  if (result.txHash) log(`${result.ok ? "committed" : "not a payout"} ${result.txHash}`);
  if (!result.submitted) return;
  try {
    await refreshReport(reportId);
  } catch (error) {
    log(`Refresh after the transaction failed: ${error.message}`);
  }
}

function moneyConfirm(message) {
  return window.confirm(message);
}

async function runAction(action) {
  if (deskSource !== "chain") {
    log("That action needs an on-chain report. The fixture cannot move escrow.");
    return;
  }
  const reportId = field("reportId");
  const reason = field("actionReason");
  const url = field("actionUrl");
  if (action === "leave_unresolved") {
    $("localNote").textContent = "Marked unresolved in this desk only. The contract status is unchanged and nothing was paid.";
    log(`Report ${reportId} left unresolved locally.`);
    return;
  }
  if ((action === "paid" || action === "closed_unpaid") && !payoutReleased(chainFailure)) {
    log("That label is not a transaction.");
    return;
  }
  let result;
  if (action === "adjudicate") result = await adjudicate(reportId, { onProgress });
  else if (action === "add_evidence") {
    if (!url.startsWith("https://")) throw new Error("Add an https evidence URL first.");
    result = await addEvidence(reportId, url, { onProgress });
  } else if (action === "escalate") result = await escalate(reportId, reason, { onProgress });
  else if (action === "expire") result = await expire(reportId, { onProgress });
  else if (action === "appeal") result = await appeal(reportId, reason, url, { onProgress });
  else if (action === "retry_adjudication") result = await retryAdjudication(reportId, { onProgress });
  else if (action === "finalize") {
    if (!moneyConfirm("Finalize uses the on-chain decision. The hunter is paid only if the contract returns FINALIZED and PAID.")) return;
    result = await finalize(reportId, { onProgress });
  } else {
    log(`No desk handler for ${action}.`);
    return;
  }
  await afterWrite(result, reportId);
  if (result?.ok && action === "finalize") {
    const status = await readStatus(reportId);
    log(payoutReleased(status) ? "On-chain payout recorded." : "Finalize committed. The hunter was not paid.");
  }
}

function programFields() {
  return {
    name: field("programName"),
    scopeUrl: field("scopeUrl"),
    assets: field("assets"),
    rules: field("rules"),
    outOfScope: field("outOfScope"),
    knownIssues: field("knownIssues"),
    criticalWei: field("priceCritical"),
    highWei: field("priceHigh"),
    mediumWei: field("priceMedium"),
    lowWei: field("priceLow"),
    appealWindowSecs: field("appealWindow"),
    maxAppeals: field("maxAppeals"),
    escrowWei: field("escrowWei"),
  };
}

function reportFields() {
  return {
    programId: field("reportProgramId"),
    title: field("title"),
    description: field("description"),
    claimedSeverity: field("claimedSeverity"),
    steps: field("steps"),
    impact: field("impact"),
    poc: field("poc"),
    affectedAssets: field("affectedAssets"),
    evidenceUrls: field("evidenceUrls"),
    deadlineSecs: field("deadlineSecs"),
  };
}

async function refreshPrograms() {
  const rows = await listPrograms();
  renderChoiceList(
    $("programList"),
    rows.filter((row) => row && !row.error),
    (row) => {
      fill("reportProgramId", row.program_id);
      fill("sponsorProgram", row.program_id);
      log(`Selected program ${row.program_id}. Escrow ${formatGen(row.escrow_wei)}.`);
    },
    (row) => ({
      title: `${row.program_id} · ${row.name || "program"}`,
      meta: `escrow ${formatGen(row.escrow_wei)} · reserved ${formatGen(row.reserved_wei)} · active ${row.active}`,
    })
  );
}

async function refreshReports() {
  const rows = await listReports();
  renderChoiceList(
    $("reportList"),
    rows.filter((row) => row && !row.error),
    (row) => {
      fill("reportId", row.report_id);
      refreshReport(row.report_id).catch((error) => log(error.message));
    },
    (row) => ({
      title: `${row.report_id} · ${row.title || "report"}`,
      meta: `${row.status} · ${row.payout_status} · ${payoutLabel(row)}`,
    })
  );
}

$("networkSelect").addEventListener("change", () => {
  setNetwork($("networkSelect").value);
  $("accountLine").textContent = "Network changed. Connect an account again.";
  refreshHealth();
});

$("btnEphemeral").addEventListener("click", async () => {
  try {
    const session = useEphemeralAccount();
    await bootAccount(session);
  } catch (error) {
    log(error.message);
  }
});

$("btnWallet").addEventListener("click", async () => {
  try {
    const session = await connectInjectedWallet();
    await bootAccount(session);
  } catch (error) {
    log(error.message);
  }
});

$("addressForm").addEventListener("submit", (event) => {
  event.preventDefault();
  try {
    setContractAddress(field("contractInput"));
    log(`Using contract ${contractAddress()}.`);
    refreshHealth();
  } catch (error) {
    log(error.message);
  }
});

$("btnClearAddress").addEventListener("click", () => {
  clearContractAddress();
  log("Cleared the address override.");
  refreshHealth();
});

$("scanForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("scanStatus").textContent = "Scanning. Detectors that are not installed are skipped.";
  try {
    const response = await fetch(`${SCAN_API}/api/scan`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        target: field("scanTarget"),
        plugins: field("scanPlugins"),
        detectors: field("scanDetectors"),
      }),
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.detail || body.error || "scan failed");
    renderTools(body.tools);
    renderFindings(body);
    applySubmission(body.submission, body.banner || "Scan finished. These findings are candidates.");
    $("scanStatus").textContent = `${body.findings?.length || 0} candidates. GenLayer has not judged them.`;
  } catch (error) {
    $("scanStatus").textContent = `Scan unavailable: ${error.message}`;
    log(error.message);
  }
});

$("btnLoadVault").addEventListener("click", () => {
  loadReportFile("/examples/out/report.json", "examples/out/report.json").catch((error) => log(error.message));
});
$("btnLoadToken").addEventListener("click", () => {
  loadReportFile("/examples/out-token/report.json", "examples/out-token/report.json").catch((error) => log(error.message));
});

async function guard(work) {
  try {
    await work();
  } catch (error) {
    showProtocol({
      ok: false,
      submitted: false,
      failure: {
        failed: true,
        reason: error.message || String(error),
        votes: [],
        note: "The action stopped in the desk. On-chain state was not updated by this click. Nothing was paid.",
      },
    });
    log(error.message || String(error));
  }
}

$("programForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const fields = programFields();
  if (!moneyConfirm(`Create the program and escrow ${formatGen(fields.escrowWei)}?`)) return;
  guard(async () => {
    const result = await createProgram(fields, { onProgress });
    showProtocol(result);
    if (result.ok) {
      log("Program created. Refreshing the list. The id is assigned by the contract.");
      await refreshPrograms();
    }
  });
});

$("btnRefreshPrograms").addEventListener("click", () => {
  refreshPrograms().catch((error) => log(error.message));
});

$("btnFund").addEventListener("click", () => {
  const amount = field("fundWei");
  if (!moneyConfirm(`Add ${formatGen(amount)} to program ${field("sponsorProgram")}?`)) return;
  guard(async () => {
    showProtocol(await fundProgram(field("sponsorProgram"), amount, { onProgress }));
  });
});

$("btnWithdraw").addEventListener("click", () => {
  const amount = field("withdrawWei");
  if (!moneyConfirm(`Withdraw ${formatGen(amount)} of unreserved escrow? Reserved report funds stay locked.`)) return;
  guard(async () => {
    showProtocol(await withdraw(field("sponsorProgram"), amount, { onProgress }));
  });
});

$("btnPause").addEventListener("click", () => {
  guard(async () => {
    showProtocol(await setActive(field("sponsorProgram"), false, { onProgress }));
  });
});
$("btnResume").addEventListener("click", () => {
  guard(async () => {
    showProtocol(await setActive(field("sponsorProgram"), true, { onProgress }));
  });
});

$("reportForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const fields = reportFields();
  if (fields.title.length < 8 || fields.description.length < 20) {
    log("The contract needs a title of at least 8 characters and a description of at least 20.");
    return;
  }
  guard(async () => {
    const result = await submitReport(fields, { onProgress });
    showProtocol(result);
    if (result.ok) {
      log("Report submitted as PENDING. Refresh the list and read the new id before adjudicating.");
      await refreshReports();
    }
  });
});

$("lookupForm").addEventListener("submit", (event) => {
  event.preventDefault();
  refreshReport(field("reportId")).catch((error) => {
    renderDesk({ source: "none", status: { error: error.message }, failure: null });
    log(error.message);
  });
});

$("btnFixture").addEventListener("click", async () => {
  try {
    const response = await fetch("/examples/fixtures/consensus_failed.json");
    if (!response.ok) throw new Error("fixture missing");
    const body = await response.json();
    renderDesk({ source: "fixture", status: body.report, failure: body.failure });
    $("localNote").textContent = body.note || "Local fixture. Not an on-chain result.";
    log("Loaded the CONSENSUS_FAILED fixture. Escrow in that file is not released.");
  } catch (error) {
    log(error.message);
  }
});

$("actionBar").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button || button.disabled) return;
  runAction(button.dataset.action).catch((error) => {
    showProtocol({
      ok: false,
      submitted: false,
      failure: {
        failed: true,
        reason: error.message,
        votes: [],
        note: "The action stopped in the desk. On-chain state was not updated by this click. Nothing was paid.",
      },
    });
    log(error.message);
  });
});

$("btnRefreshReports").addEventListener("click", () => {
  refreshReports().catch((error) => log(error.message));
});

fetch(`${SCAN_API}/api/health`)
  .then((response) => response.json())
  .then((body) => {
    if (body.ok) $("scanStatus").textContent = "Scan API is up. Results stay candidates until GenLayer adjudicates them.";
  })
  .catch(() => {
    $("scanStatus").textContent = "Scan API is offline. Start python -m genbounty serve, or load a saved report.";
  });

if (getWalletMode() !== "none" && getActiveAccount()) {
  $("accountLine").textContent = `${getWalletMode()} ${getActiveAccount().address || getActiveAccount()}`;
}
refreshHealth();
loadReportFile("/examples/out/report.json", "examples/out/report.json").catch(() => {
  $("candidateNote").textContent = "The saved vault report is not available from this server.";
});
