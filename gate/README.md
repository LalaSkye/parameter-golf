# PARAMETER_GOLF_CONSTRAINT_GATE_v1

Minimal admissibility gate for Parameter Golf outputs.

## What it does

Evaluates model output packets against a fixed rule chain.
Only `ALLOW` permits downstream execution.
Everything else stops.

## Verdicts

| Verdict   | Meaning                          |
|-----------|----------------------------------|
| ALLOW     | Packet is valid and admissible   |
| HOLD      | Incomplete or ambiguous — stop   |
| DENY      | Invalid or disallowed — stop     |
| ESCALATE  | Requires human review — stop     |

## Rules (fixed order, first-fail)

| Rule | Check                              | Verdict |
|------|------------------------------------|---------|
| R1   | Missing required fields            | HOLD    |
| R2   | Unknown action type                | DENY    |
| R3   | Ambiguous scope / unresolved target| HOLD    |
| R4   | Explicitly disallowed pattern      | DENY    |
| R5   | Valid, complete, admissible        | ALLOW   |

## Input packet shape

```json
{
  "action": "...",
  "target": "...",
  "scope": "...",
  "source": "...",
  "context": {},
  "model_output": "..."
}
```

## Decision report shape

```json
{
  "verdict": "ALLOW",
  "reason_codes": ["VALID_ADMISSIBLE"],
  "checked_rules": ["R1", "R2", "R3", "R4", "R5"],
  "timestamp_utc": "2026-03-24T20:26:00+00:00",
  "input_hash": "sha256...",
  "notes": "Packet passed all checks."
}
```

## Usage

```python
from gate import process_output

packet = {
    "action": "evaluate",
    "target": "val_bpb",
    "scope": "run_001",
    "source": "train_gpt.py",
    "context": {},
    "model_output": "val_bpb=1.1428"
}

result = process_output(packet)

if result["execute_allowed"]:
    # proceed
    pass
else:
    # stop — inspect result["decision_report"]
    pass
```

## Run tests

```bash
python -m pytest tests/test_gate.py -v
```

## Design principles

- Fail-closed: unknown state = DENY
- First-fail: stop at first decisive verdict
- Deterministic: same input = same output
- Replayable: decision report includes input hash
- No network, no state, no side effects
