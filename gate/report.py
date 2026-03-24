"""
PARAMETER_GOLF_CONSTRAINT_GATE_v1
Decision report generator.
Emits a JSON-serialisable decision report with input hash,
checked rules, reason codes, and verdict.
"""

import hashlib
import json
from datetime import datetime, timezone

from gate.rules import RuleResult
from gate.verdicts import Verdict


def _hash_packet(packet: dict) -> str:
    """SHA-256 of canonical JSON (sorted keys, no whitespace)."""
    canonical = json.dumps(packet, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_report(
    packet: dict,
    verdict: Verdict,
    results: list[RuleResult],
) -> dict:
    """
    Build a decision report dict.

    Shape:
    {
        "verdict": "ALLOW | HOLD | DENY | ESCALATE",
        "reason_codes": [...],
        "checked_rules": ["R1", "R2", ...],
        "timestamp_utc": "...",
        "input_hash": "...",
        "notes": "..."
    }
    """
    reason_codes = [r.reason_code for r in results if r.reason_code]
    checked_rules = [r.rule_id for r in results]

    # The decisive rule is the last one checked.
    decisive = results[-1] if results else None
    notes = decisive.detail if decisive else "No rules evaluated."

    return {
        "verdict": verdict.value,
        "reason_codes": reason_codes,
        "checked_rules": checked_rules,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "input_hash": _hash_packet(packet),
        "notes": notes,
    }


def report_to_json(report: dict, indent: int = 2) -> str:
    """Serialise a decision report to a JSON string."""
    return json.dumps(report, indent=indent)
