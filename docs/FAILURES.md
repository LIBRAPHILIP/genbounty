# Failure handling

There are two different failures. Mixing them up would either pay the wrong person or erase a report.

## Stored semantic failure

Validators agree that they cannot accept the finding. The transaction commits. The report becomes `CONSENSUS_FAILED`. `failure_reason` is one of:

`inconclusive`, `insufficient_evidence`, `conflicting_evidence`, `possible_duplicate_unconfirmed`, `evidence_unreachable`, `scope_unreachable`, `llm_unparseable`, `llm_error`, `unexpected_payload`, `adjudication_timeout`, `validator_disagreement`, `nondet_exception`, `max_rounds`.

Escrow is not released. `payout_status` becomes `HELD`. `get_failure` returns `escrow_released: false`, `funds_held: true`, the reason, and `next_actions`.

The original report text stays. `appeal` keeps it and can append one https URL. `retry_adjudication` returns the report to `PENDING` and stores the old reason in `last_failure_reason`. `add_evidence` is allowed. `finalize` after the appeal window returns the reservation to the program pool (`RELEASED_BACK`). It does not pay the hunter.

`leave_unresolved` is a desk-only note. It does not send a transaction.

## Protocol failure

Validators disagree, the non-deterministic block throws before a comparable payload, or the receipt is rejected or undetermined. The transaction does not commit. The contract does not catch `run_nondet_unsafe` and then write `CONSENSUS_FAILED`. Doing that would turn a disagreement into a stored failure and could hide a split.

The report stays in its previous status, usually `PENDING`. The reservation stays locked. The receipt, including validator votes, is the record of the protocol failure. The desk shows that receipt in the transaction panel and tells the operator to refresh. Refresh shows the unchanged contract status.

A timeout while the desk is waiting is the same kind of uncertainty: refresh before calling it a decision. It is not a payout and it is not a stored `CONSENSUS_FAILED` until a later transaction writes one.

## Desk rules

- Render `get_status` and `get_failure` above any local guess.
- Show the failure reason when the contract has one.
- Enable only `next_actions` from that read.
- Show "Paid to the hunter" only when status is `FINALIZED`, payout status is `PAID`, and either `escrow_released` is true or `paid_wei` is non-zero.
- A non-zero `paid_wei` on any other status is not a payment.
- The fixture at `examples/fixtures/consensus_failed.json` is labeled "Not an on-chain result." Its buttons stay disabled.

## Recoverable path

1. Submit the report. Status `PENDING`, reservation locked.
2. Adjudicate. Either an agreed `CONSENSUS_FAILED`, or a rejected transaction that leaves `PENDING` in place.
3. On a stored failure, appeal with more evidence or retry. The report id does not change.
4. Rounds stop at `max_appeals` and `max_retries`. After the window, finalize. Funds return to the program unless the agreed decision was eligible and still `CONSENSUS_REACHED`.

## Fixture

`examples/fixtures/consensus_failed.json` was produced by the pure rules in the contract (the section between `RULES_START` and `RULES_END`): submit, an agreed `conflicting_evidence` decision, `apply_policy`, `apply_adjudication`. Status `CONSENSUS_FAILED`, `escrow_released` false, next actions `appeal`, `retry_adjudication`, `add_evidence`, `leave_unresolved`. Python tests cover the same transitions, including "eligible is not paid until finalize" and "a known duplicate is not payable."
