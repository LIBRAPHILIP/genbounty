# Consensus and escrow

## What validators compare

`DECISION_FIELDS` are `status`, `valid`, `severity`, `in_scope`, `duplicate`, and `failure_reason`.

`CONSENSUS_REACHED` is never equivalent to `CONSENSUS_FAILED`. A severity mismatch rejects the leader. Reasoning and confidence may differ.

Both the leader and each validator run `_judge`:

1. Copy the program and report strings into a snapshot before the closure.
2. Fetch the scope URL and up to four evidence URLs.
3. Build the prompt with `str.replace`. Proofs contain braces, so the prompt is not built with `str.format`.
4. Ask the model for JSON.
5. Canonicalize the payload. An unusable payload becomes a failed decision with a specific reason (`llm_unparseable`, `unexpected_payload`, `llm_error`) when that failure is itself agreed.
6. If no fetch succeeded and the proof of concept is shorter than 40 characters, force `CONSENSUS_FAILED` / `insufficient_evidence`.
7. If the model says the issue is valid at severity `none` or `informational`, force `valid` to 0.

Report text and fetched pages are untrusted data inside the prompt.

## After agreement

`apply_policy` is deterministic. It prices the agreed severity from the program table. A known fingerprint (title plus assets) forces `duplicate` and a zero payout even if the model said otherwise. The model's duplicate bit is kept as `llm_duplicate`.

If the priced amount is above the reserved amount, the contract pulls spare unreserved escrow up to the gap. If the pool is still short, `payout_note` is `payout_capped_at_reserve` and the payout is capped at the reservation. Surplus stays reserved until finalize so an appeal can raise the severity.

`apply_finalize` pays the hunter only when `payout_eligible == "1"` and the status is `CONSENSUS_REACHED`. The status then becomes `FINALIZED` and `payout_status` becomes `PAID`. Any other finalize sets `RELEASED_BACK` and does not transfer to the hunter. `failure_view.escrow_released` is true only when `payout_status` is `PAID`.

## States

`PENDING`, `CONSENSUS_REACHED`, `CONSENSUS_FAILED`, `APPEAL_AVAILABLE`, `FINALIZED`.

Payout statuses: `NONE`, `RESERVED`, `HELD`, `ELIGIBLE`, `PAID`, `RELEASED_BACK`.

| From | Action | To |
| --- | --- | --- |
| PENDING | submit reserves the claimed price | PENDING |
| PENDING or APPEAL_AVAILABLE | agreed adjudication | CONSENSUS_REACHED or CONSENSUS_FAILED |
| CONSENSUS_REACHED or CONSENSUS_FAILED | appeal, inside the window and under the round cap | APPEAL_AVAILABLE |
| CONSENSUS_FAILED | retry, under the retry cap | PENDING, `last_failure_reason` kept |
| PENDING past the deadline | expire | CONSENSUS_FAILED / `adjudication_timeout`, escrow held |
| window closed, or rounds exhausted | finalize | FINALIZED |

`escalate` on PENDING bumps `escalation_level` for the next prompt. `escalate` on `CONSENSUS_FAILED` opens an appeal. The contract cannot resize the protocol validator set. A higher level is a fresh round with a stronger prompt, not a larger committee.

Appeal window default is 86400 seconds, minimum 120, maximum 30 days. Adjudication window default is 86400 seconds, maximum 14 days. Default max appeals is 2, cap 3. Max retries is 2.

Successful adjudication prints one line: `genbounty <id> <status> <failure_reason> <payout_status>`. Expire prints the timeout reason.

## Client

Writes quote fees, submit, and wait until `decided`. The desk then calls `getTransaction` and `getLastRoundData` and shows `consensus_data.votes`. Idle votes and the stderr line "Validator execution cancelled after quorum" are ignored. A receipt whose status or result contains REJECT, ERROR, REVERT, or UNDETERMINED is a protocol failure. The desk re-reads the report after that. The previous status remains the status.
