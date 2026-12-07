# Slither plugin

`genbounty/plugins/slither.py` is the reference detector. It does not decide a bounty.

## Inputs

`SlitherPlugin` accepts:

- a file path, a directory, or a source string on the scan context (a string is written to a temporary file)
- `detectors`: `all`, `high`, or a comma-separated detector list
- `extra_args`: extra CLI flags such as solc remaps
- `timeout`: the subprocess is killed and the rest of the scan continues
- `use_api`: try the Slither Python API when set
- `post_process`: a callable that receives findings and returns findings, before the GenLayer report is built

`high` mode passes `HIGH_DETECTORS` to `--detect`. That list includes the reentrancy family, arbitrary sends, delegatecall, `tx-origin`, suicidal, unprotected upgrade, and the unchecked-call detectors.

## Invocation

The command is `slither <path> [sanitized extra args] --json -`. A user-supplied `--json` is removed so the plugin still writes JSON to stdout. Arguments that contain a newline or the characters `;`, `&`, `|`, `` ` ``, or `$` are dropped. The binary is resolved with `shutil.which`. There is no shell.

If the CLI is missing, the plugin raises `ToolMissing` unless the Python API imports. `execute` turns that into `skipped` and the message says other detectors still run. A crash with no JSON raises `ToolFailed`. A non-zero exit that includes a JSON success or detector-results payload is parsed.

Stdout is the JSON. Stderr is kept as the human-readable log. Lines matching `error in <detector>` are added to `detectors_failed`, including when the JSON payload listed no failures. Those names are returned even if other findings exist, which makes the run `partial`.

## Normalization

Each detector result becomes a `Finding`:

| Platform field | Slither source |
| --- | --- |
| `detector_id` | check name |
| `severity_claimed` | impact, then the critical override |
| description, impact, recommendation | the detector's text |
| location | file, line, contract, function from the first element |
| confidence, impact score | Slither's confidence and impact |
| evidence snippet | the source line range when present |

Slither has no Critical impact. These checks are mapped to a critical candidate when their impact is high, critical, or empty: `arbitrary-send-eth`, `controlled-delegatecall`, `reentrancy-eth`, `suicidal`, `unprotected-upgrade`. Every other High impact stays high. The contract re-grades the claim.

## Tests

`tests/test_slither_plugin.py` loads a fixture with `reentrancy-eth` and `tx-origin`. It checks the critical mapping, a partial run when stderr names a failed detector, a crash without JSON, a missing binary, a post-process filter, and that custom arguments cannot smuggle a second JSON path or a newline. The live vault scan in `examples/out` shows `slither=skipped` because the binary is not on this machine. That is the intended fallback, and the pattern plugin still produced the reentrancy and `tx.origin` candidates.
