/**
 * Deploy GenBounty.
 *
 *   node scripts/deploy.mjs studionet
 *
 * The deployer key is written only to deploy/deployer.local.json.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { createAccount, createClient } from "genlayer-js";
import { localnet, studionet, testnetBradbury } from "genlayer-js/chains";
import { generatePrivateKey } from "viem/accounts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");
const NETWORKS = { studionet, bradbury: testnetBradbury, localnet };

function pickAddress(receipt) {
  return (
    receipt?.data?.contract_address ||
    receipt?.to_address ||
    receipt?.recipient ||
    receipt?.txDataDecoded?.contractAddress ||
    receipt?.contractAddress ||
    receipt?.data?.contractAddress ||
    null
  );
}

function loadDeployerKey() {
  const fromEnv = process.env.PRIVATE_KEY || process.env.GENLAYER_PRIVATE_KEY;
  if (fromEnv) return fromEnv.startsWith("0x") ? fromEnv : `0x${fromEnv}`;
  const file = path.join(root, "deploy", "deployer.local.json");
  if (existsSync(file)) {
    const saved = JSON.parse(readFileSync(file, "utf8"));
    if (saved?.privateKey) {
      const key = String(saved.privateKey);
      return key.startsWith("0x") ? key : `0x${key}`;
    }
  }
  return generatePrivateKey();
}

async function quoteFees(client) {
  if (typeof client.estimateTransactionFees !== "function") return {};
  const fees = await client.estimateTransactionFees({});
  console.log("Quoted feeValue:", String(fees.feeValue), "wei");
  return { fees: { distribution: fees.distribution, feeValue: fees.feeValue } };
}

async function waitDecided(client, hash) {
  return client.waitForTransactionReceipt({
    hash,
    waitUntil: "decided",
    retries: 400,
    interval: 4000,
    fullTransaction: true,
  });
}

async function main() {
  const netName = (process.argv[2] || "studionet").toLowerCase();
  const chain = NETWORKS[netName];
  if (!chain) {
    console.error("Use: studionet | bradbury | localnet");
    process.exit(1);
  }

  const privateKey = loadDeployerKey();
  const account = createAccount(privateKey);
  console.log("Account:", account.address);

  mkdirSync(path.join(root, "deploy"), { recursive: true });
  writeFileSync(
    path.join(root, "deploy", "deployer.local.json"),
    JSON.stringify({ address: account.address, privateKey, network: netName }, null, 2)
  );

  const client = createClient({ chain, account });
  await client.initializeConsensusSmartContract();

  const rpc =
    chain.rpcUrls?.default?.http?.[0] ||
    (netName === "studionet" ? "https://studio.genlayer.com/api" : "");

  if ((netName === "studionet" || netName === "localnet") && rpc) {
    console.log("Funding", account.address);
    const fundRes = await fetch(rpc, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "sim_fundAccount",
        params: [account.address, 100 * 10 ** 18],
      }),
    });
    const fundJson = await fundRes.json();
    if (fundJson.error) throw new Error("sim_fundAccount failed: " + JSON.stringify(fundJson.error));
    console.log("Fund tx:", fundJson.result);
  }

  const feeOpts = await quoteFees(client);
  const code = new Uint8Array(readFileSync(path.join(root, "contracts", "genbounty.py")));
  console.log("Deploying GenBounty…");
  const txHash = await client.deployContract({ code, args: [], ...feeOpts });
  console.log("  tx:", txHash);
  const receipt = await waitDecided(client, txHash);
  const address = pickAddress(receipt);
  console.log("  status:", receipt.statusName || receipt.status);
  if (!address) {
    console.error(JSON.stringify(receipt, (_, value) => (typeof value === "bigint" ? value.toString() : value), 2));
    throw new Error("no contract address");
  }
  console.log("  address:", address);

  const meta = await client.readContract({ address, functionName: "get_meta", args: [] });
  console.log("get_meta:", meta);
  if (String(meta?.version) !== "1.0.0-genbounty") {
    throw new Error("Deployed version is not 1.0.0-genbounty: " + JSON.stringify(meta));
  }
  if (String(meta?.tag) !== "bug-bounty") throw new Error("tag is not bug-bounty");
  if (String(meta?.source_of_truth) !== "genlayer") throw new Error("source_of_truth is not genlayer");
  if (String(meta?.payout_rule) !== "FINALIZED_and_PAID_only") throw new Error("payout_rule mismatch");

  const explorerHost =
    netName === "bradbury"
      ? "https://explorer-bradbury.genlayer.com"
      : netName === "studionet"
        ? "https://explorer-studio.genlayer.com"
        : "";
  const payload = {
    primitive: "GenBounty",
    version: "1.0.0-genbounty",
    address,
    chainId: chain.id,
    network: netName,
    deployTx: txHash,
    explorer: explorerHost ? `${explorerHost}/address/${address}` : "",
    deployedAt: new Date().toISOString(),
    deployer: account.address,
  };
  const json = JSON.stringify(payload, null, 2);
  mkdirSync(path.join(root, "deployments"), { recursive: true });
  writeFileSync(path.join(root, "deployments", `genbounty-${chain.id}.json`), json);
  writeFileSync(path.join(root, "src", "deployed.json"), json);
  writeFileSync(path.join(root, "deployed.json"), json);
  console.log("Wrote deployments and src/deployed.json");
}

main().catch((error) => {
  console.error("Deploy failed:", error);
  process.exit(1);
});
