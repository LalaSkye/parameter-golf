"""
PARAMETER_GOLF_CONSTRAINT_GATE_v1

Minimal admissibility gate.
Only ALLOW permits downstream execution.
"""

from gate.evaluate import evaluate
from gate.report import build_report, report_to_json
from gate.verdicts import Verdict


def process_output(packet: dict) -> dict:
    """
    Top-level wrapper. Accepts a packet, evaluates it, returns:
    {
        "decision_report": { ... },
        "execute_allowed": bool
    }

    Only ALLOW sets execute_allowed = True.
    Everything else stops.
    """
    verdict, results = evaluate(packet)
    report = build_report(packet, verdict, results)

    return {
        "decision_report": report,
        "execute_allowed": verdict == Verdict.ALLOW,
    }
