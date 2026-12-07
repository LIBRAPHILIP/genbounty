# Plugin system

A detector is a subclass of `BaseDetectorPlugin` in `genbounty/plugins/base.py`.

Required methods:

- `run(ctx)` returns raw tool output or raises `ToolMissing`, `ToolTimeout`, or `ToolFailed`.
- `parse_results(raw)` turns that output into tool-specific records.
- `normalize_to_report(parsed, ctx)` returns `Finding` objects. Each finding has `candidate_only=True` and `adjudication="pending_genlayer"`.
- `get_metadata()` describes the plugin, including whether it judges (it must not) and whether its binary is installed.

`execute` is the template. It logs the start, catches a missing tool as `skipped`, a timeout or crash as `failed`, and still returns a `PluginRun`. If some detectors inside one tool fail and others produce findings, the status is `partial`. A `post_process` hook on the plugin or the scan context filters findings before they enter the report.

## Registry

`genbounty/plugins/registry.py` keeps a dict. `@register` reads `plugin_id`. `discover()` imports `aderyn`, `fuzz`, `headers`, `mythril`, `nuclei`, `patterns`, `recon`, `semgrep`, `sensitive`, `slither`, `token`, and `zap`. Discovery is idempotent. `create_many(None)` builds every registered plugin.

Dropping in a detector means a new module with a registered class, plus one import line in `discover()`.

## What the orchestrator runs

`scan()` classifies the target as an https URL, a `0x` address, a directory, or a file. Each plugin runs when `supports(ctx)` is true for that kind, unless the user named it anyway. Echidna and Foundry have `supports()` false so a default scan does not start a fuzzer. Naming `echidna` or `foundry` opts in.

The token plugin is meaningful for source that looks like a token. Naming it on a vault still returns `ok` with zero findings rather than aborting the scan.

Subprocess plugins use `subprocess.run` with an argument list and no shell. Timeouts kill the process. A non-zero exit that still produced JSON findings is a success for Slither, because Slither exits non-zero when it finds issues.

## Scope hints

`scope/immunefi.py` compares the finding text with the scope file. An out-of-scope phrase is checked before an asset match. The result is `candidate_in_scope`, `candidate_out_of_scope`, or `unlisted`. The report says GenLayer still decides.

## Reports

`report/render.py` writes schema `genbounty.report.v1`. The banner says the findings are candidates. `to_pdf` is a small stdlib PDF so a scan does not need a third-party renderer.
