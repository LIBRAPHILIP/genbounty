# Architecture

GenBounty has two layers. Detection proposes evidence. GenLayer adjudicates it.

## Adjudication

`contracts/genbounty.py` is an Intelligent Contract.

- Header: `# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }`
- `from genlayer import *`
- Storage is JSON text in `TreeMap`s, one program and one report per key.
- The clock is `gl.message_raw["datetime"]` via `message_unix`. The contract does not call `time.time()`.
- Web fetch uses `gl.nondet.web.get` with a browser User-Agent and Accept header. The response status is `status`, with `status_code` as a fallback.
- The LLM call is `gl.nondet.exec_prompt(..., response_format="json")`.
- Leader and validators both call `_judge` inside `gl.vm.run_nondet_unsafe`. Validators return false unless the leader result is `gl.vm.Return` and the decision fields match.
- Nested non-deterministic blocks are not used.
- Storage writes happen after consensus returns. A bad payload raises `invalid_consensus_payload` before any write.
- Payable methods are `create_program` and `fund_program`. Transfers go through an EVM contract interface `emit_transfer` in `_pay`.

Public reads: `get_meta`, `describe_states`, `get_program`, `get_report`, `get_status`, `get_failure`, `list_programs`, `list_reports`, `list_program_reports`, `preview_policy`.

Public writes: `create_program`, `fund_program`, `set_active`, `withdraw`, `submit_report`, `add_evidence`, `escalate`, `adjudicate`, `appeal`, `retry_adjudication`, `expire`, `finalize`.

`preview_policy` is deterministic and is not an adjudication.

## Detection

`genbounty/` is a stdlib Python package.

| Path | Role |
| --- | --- |
| `plugins/base.py` | `BaseDetectorPlugin.run`, `parse_results`, `normalize_to_report`, `get_metadata`, and `execute` |
| `plugins/registry.py` | `@register` and import-based discovery |
| `plugins/slither.py` | Reference plugin. Subprocess `slither <path> --json -` |
| `plugins/patterns.py` | In-process Solidity patterns, so a scan still returns candidates when Slither is absent |
| `plugins/nuclei.py`, `semgrep.py`, `zap.py` | Web tool wrappers |
| `plugins/aderyn.py`, `mythril.py`, `fuzz.py` | More Solidity wrappers. Echidna and Foundry stay opt-in |
| `plugins/headers.py`, `sensitive.py`, `recon.py` | Headers, sensitive paths, tech and listing checks |
| `plugins/token.py` | Mint authority, honeypot indicators, proxy shape, ownership |
| `web/http.py`, `web/crawler.py` | HTTPS client and async same-host crawl |
| `crypto/sources.py` | Sourcify, then Etherscan when `ETHERSCAN_API_KEY` is set |
| `scope/immunefi.py` | Immunefi-style scope file. Hints only |
| `report/render.py` | JSON, Markdown, and the `submission` object for `submit_report` |
| `orchestrator.py` | Classifies the target, runs plugins, annotates scope, builds the document |
| `cli.py`, `serve.py` | CLI and the local scan API |

A plugin that throws becomes a `PluginRun` with status `skipped`, `failed`, or `partial`. Other plugins still run.

## Application

`src/main.js` is the desk. `src/genlayer/contract.js` is the only module that sends contract transactions. `src/genlayer/receipt.js` classifies receipts and decides when the word "paid" is allowed. `scripts/deploy.mjs` deploys and checks `get_meta`.

The desk shows the contract status first. Next actions are the `next_actions` array from `get_failure`. The desk does not keep a second state machine.

## Report shape

`submission` fields match `submit_report`: `title`, `description`, `claimed_severity`, `steps`, `impact`, `poc`, `affected_assets`, `evidence_urls`. Extra fields (`candidate_only`, `detector_id`, `plugin_id`, `scope_hint`) stay off chain. The contract does not trust them.

Scope files look like Immunefi program exports: `assets[]` with `target`, `type`, and `in_scope`, plus `impacts`, `out_of_scope`, and `known_issues`. Sherlock, Cantina, HackenProof, HackerOne, and Bugcrowd programs can be reduced to that JSON by hand. The awesome-web3-security list and AI-assisted auditors are references for which detectors to wrap. They are not called as judges.
