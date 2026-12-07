import { createClient, createAccount } from "genlayer-js";
import { getNetwork } from "./networks.js";

let readClient = null;
let writeClient = null;
let activeNetworkKey = "studionet";
let activeAccount = null;
let walletMode = "none";

export function getActiveNetworkKey() {
  return activeNetworkKey;
}

export function getActiveAccount() {
  return activeAccount;
}

export function getWalletMode() {
  return walletMode;
}

export function getReadClient() {
  if (!readClient) readClient = createClient({ chain: getNetwork(activeNetworkKey).chain });
  return readClient;
}

export function getWriteClient() {
  if (!writeClient) throw new Error("Connect a wallet or create an ephemeral account first.");
  return writeClient;
}

export function setNetwork(key) {
  activeNetworkKey = key;
  readClient = createClient({ chain: getNetwork(key).chain });
  writeClient = null;
  if (activeAccount) rebuildWriteClient();
  return getNetwork(key);
}

function rebuildWriteClient() {
  const net = getNetwork(activeNetworkKey);
  if (walletMode === "injected" && typeof window !== "undefined" && window.ethereum) {
    writeClient = createClient({ chain: net.chain, account: activeAccount, provider: window.ethereum });
  } else if (activeAccount) {
    writeClient = createClient({ chain: net.chain, account: activeAccount });
  }
}

export function useEphemeralAccount() {
  const account = createAccount();
  activeAccount = account;
  walletMode = "ephemeral";
  rebuildWriteClient();
  return { address: account.address, mode: walletMode };
}

export async function connectInjectedWallet() {
  if (typeof window === "undefined" || !window.ethereum) {
    throw new Error("No injected wallet. Use an ephemeral account on Studionet.");
  }
  const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
  if (!accounts?.length) throw new Error("Wallet returned no accounts.");
  activeAccount = accounts[0];
  walletMode = "injected";
  const net = getNetwork(activeNetworkKey);
  writeClient = createClient({ chain: net.chain, account: accounts[0], provider: window.ethereum });
  return { address: accounts[0], mode: walletMode };
}

export async function initializeConsensus() {
  const client = writeClient || readClient || getReadClient();
  if (typeof client.initializeConsensusSmartContract === "function") {
    await client.initializeConsensusSmartContract();
  }
}

export async function fundStudioAccount(address) {
  const net = getNetwork(activeNetworkKey);
  if (net.key !== "studionet" && net.key !== "localnet") return null;
  const res = await fetch(net.rpc, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "sim_fundAccount",
      params: [address, 100 * 10 ** 18],
    }),
  });
  const body = await res.json();
  if (body.error) throw new Error(body.error.message || "sim_fundAccount failed");
  return body.result || null;
}

export async function readBalance(address) {
  const net = getNetwork(activeNetworkKey);
  const res = await fetch(net.rpc, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_getBalance",
      params: [address, "latest"],
    }),
  });
  const body = await res.json();
  if (body.error) throw new Error(body.error.message || "eth_getBalance failed");
  return BigInt(body.result || "0x0");
}
