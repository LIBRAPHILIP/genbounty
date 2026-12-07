# GenBounty scan — examples\vulnerable.sol

> These are candidate findings. GenLayer is the source of truth for validity, severity, in-scope status, duplicates, and payout eligibility.

- Generated: 2026-12-07T02:59:10+00:00
- Kind: file

## Tools

| Detector | Status | Findings | Detail |
| --- | --- | --- | --- |
| patterns | ok | 2 | 2 candidate finding(s) |
| slither | skipped | 0 | Slither is not installed. Install slither-analyzer, or add the slither CLI to PATH. Other detectors still run. |
| token | ok | 0 | 0 candidate finding(s) |

## Candidates

### 1. reentrancy-call-before-write in GenBountyVault.withdraw

- Claimed severity: `high`
- Detector: `patterns` / `reentrancy-call-before-write`
- Confidence: medium; impact score: high
- Scope hint: candidate_in_scope — The matched asset is listed in scope. GenLayer still decides.
- Location: Target.sol:17

External call happens before the balance write. A withdraw-style function sends value and only then updates storage. An external callee can re-enter.

**Impact.** A withdraw-style function sends value and only then updates storage. An external callee can re-enter.

**Recommendation.** Update the balance before the external call, or use a reentrancy guard, then ask GenLayer to grade the impact.

**Evidence.**

```
{
        uint256 amount = balances[msg.sender];
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] = 0;
    }
```

### 2. tx-origin-auth in GenBountyVault.adminSweep

- Claimed severity: `high`
- Detector: `patterns` / `tx-origin-auth`
- Confidence: medium; impact score: high
- Scope hint: candidate_in_scope — The matched asset is listed in scope. GenLayer still decides.
- Location: Target.sol:24

Authorization uses tx.origin. tx.origin is the original signer, so a malicious contract in the call chain can pass the check.

**Impact.** tx.origin is the original signer, so a malicious contract in the call chain can pass the check.

**Recommendation.** Authorize with msg.sender.

**Evidence.**

```
{
        require(tx.origin == owner, "not owner");
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok, "sweep failed");
    }
```

## Primary submission payload

This object matches the Intelligent Contract `submit_report` fields. Submitting it does not make it valid.

```json
{
  "title": "reentrancy-call-before-write in GenBountyVault.withdraw",
  "description": "External call happens before the balance write. A withdraw-style function sends value and only then updates storage. An external callee can re-enter.",
  "claimed_severity": "high",
  "steps": "1. Open Target.sol:17 function withdraw.\n2. Read the highlighted control flow.\n3. Submit the candidate to GenLayer with this snippet as the proof of concept.",
  "impact": "A withdraw-style function sends value and only then updates storage. An external callee can re-enter.",
  "poc": "{\n        uint256 amount = balances[msg.sender];\n        (bool ok,) = msg.sender.call{value: amount}(\"\");\n        require(ok, \"send failed\");\n        balances[msg.sender] = 0;\n    }",
  "affected_assets": "Target.sol",
  "evidence_urls": ""
}
```
