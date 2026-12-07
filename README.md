# GenBounty

Source: https://github.com/LIBRAPHILIP/genbounty

Live desk: https://genbounty.vercel.app

GenBounty is a bug bounty desk where GenLayer is the source of truth. The scanner proposes candidate findings. The Intelligent Contract decides whether a finding is real, how severe it is, whether it is in scope, whether it is a duplicate, and whether escrow may be paid.

A payout exists only when the on-chain status is `FINALIZED` and `payout_status` is `PAID`. `ELIGIBLE` is not a payment. `CONSENSUS_FAILED` holds the reservation. A validator disagreement does not commit, so the report and the reservation stay as they were.

## Two layers

Detection runs off chain. Web and Solidity tools are wrapped, not rewritten. They emit `genbounty.report.v1` JSON, Markdown, and PDF. Every finding is marked `candidate_only`.

Adjudication runs in `contracts/genbounty.py`. Validators re-fetch the scope page and the evidence URLs with `gl.nondet.web.get`, then judge with `gl.nondet.exec_prompt`. The Equivalence Principle compares `status`, `valid`, `severity`, `in_scope`, `duplicate`, and `failure_reason`. Reasoning text is stored and not compared. Payout math runs after that agreement, in deterministic code.

```text
scan → report.json → submit_report → PENDING
        adjudicate → CONSENSUS_REACHED or CONSENSUS_FAILED
        appeal / retry / expire → still the same report
        finalize → PAID or RELEASED_BACK
```

## Run the scanner

From this directory:

```powershell
python -m unittest tests.test_contract_rules tests.test_slither_plugin tests.test_scanner
python -m genbounty scan --target examples/vulnerable.sol --plugins patterns,slither,token --scope examples/scope.immunefi.json --out examples/out --detectors high
python -m genbounty serve
```

The local API is `http://127.0.0.1:8787`. `GET /api/health`, `GET /api/plugins`, `POST /api/scan`. Local file targets must stay inside this repository. HTTPS targets are fetched by the scanner. Private and loopback hosts are refused.

On this machine Slither is not installed. The vault scan records `slither=skipped` and still returns the pattern-plugin candidates. The Slither unit test feeds a fixture JSON through `parse_results` and `normalize_to_report`.

## Run the desk

```powershell
npm install
npm test
npm run dev
```

The desk is `http://127.0.0.1:5191`. It reads `get_meta`, `get_status`, `get_failure`, and the list methods. Writes use `estimateTransactionFeesForWrite` when the client provides it, then `waitForTransactionReceipt` with `waitUntil: "decided"`.

Connect an ephemeral account on Studionet, or an injected wallet. Create a program with escrow, submit a candidate, then use only the actions `get_failure` returns. The failure fixture button loads `examples/fixtures/consensus_failed.json` and labels it as not an on-chain result. Its actions stay disabled.

## Deploy

```powershell
node scripts/deploy.mjs studionet
```

The script funds a Studionet account, deploys `contracts/genbounty.py`, checks `get_meta` for version `1.0.0-genbounty`, and writes `src/deployed.json`. The deployer key is created in `deploy/deployer.local.json` and is gitignored. Do not copy a key from another project.

Studionet (chain 61999) currently has version `1.0.0-genbounty` at `0xFE3F30Fc79E379E49988F10b32CCD4b515c12E5E`. The deploy transaction is `0x9da83d0f252520ec1896b3826b453e0c4a89eb3a56271554d585729e4bbac23b`. Explorer: https://explorer-studio.genlayer.com/address/0xFE3F30Fc79E379E49988F10b32CCD4b515c12E5E. `get_meta` on that receipt reported `source_of_truth=genlayer`, `payout_rule=FINALIZED_and_PAID_only`, and zero programs.

## Example flow

1. `examples/vulnerable.sol` is a vault that sends ETH before it clears the balance, and an admin path that uses `tx.origin`.
2. `examples/out/report.json` is the scan. Primary candidate: `reentrancy-call-before-write in GenBountyVault.withdraw`, claimed severity high, scope hint `candidate_in_scope`. Tools: `patterns=ok`, `slither=skipped`, `token=ok`.
3. `examples/out-token/` is the token fixture: open mint, honeypot indicators, and a pattern hit.
4. `examples/fixtures/consensus_failed.json` is the stored failure path from the contract's pure rules: status `CONSENSUS_FAILED`, reason `conflicting_evidence`, `escrow_released` false, next actions `appeal`, `retry_adjudication`, `add_evidence`, `leave_unresolved`. It is a local record, not a live transaction.

## Docs

- [Architecture](docs/ARCHITECTURE.md)
- [Consensus and escrow](docs/CONSENSUS.md)
- [Failure handling](docs/FAILURES.md)
- [Plugin system](docs/PLUGINS.md)
- [Slither plugin](docs/SLITHER.md)

## What this does not do

The scanner does not pay. The model does not authorize a transfer. A reverted adjudication is not a stored `CONSENSUS_FAILED`. The desk address comes from `src/deployed.json`. A pasted override in the page is stored in the browser and is cleared with Reset.
