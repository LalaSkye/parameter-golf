"""
PARAMETER_GOLF_CONSTRAINT_GATE_v1
Evaluator. Loads packet, runs rule chain, returns first decisive verdict.
Fail-closed: any unknown state -> DENY.
"""

from gate.rules import RULE_CHAIN, RuleResult
from gate.verdicts import Verdict


def evaluate(packet: dict) -> tuple[Verdict, list[RuleResult]]:
    """
    Run the rule chain against a packet.

    Returns:
        (verdict, results) where verdict is the first decisive outcome
        and results is the list of all rule checks performed (including
        non-decisive ones up to and including the decisive rule).

    Fail-closed: if the chain completes with no decisive result,
    or if the packet is not a dict, verdict is DENY.
    """
    if not isinstance(packet, dict):
        return Verdict.DENY, [
            RuleResult(
                rule_id="R0",
                verdict=Verdict.DENY,
                reason_code="DISALLOWED_PATTERN",
                detail="Input is not a valid dict.",
            )
        ]

    results: list[RuleResult] = []

    for rule_fn in RULE_CHAIN:
        try:
            result = rule_fn(packet)
        except Exception as exc:
            # Any rule that throws -> fail closed.
            result = RuleResult(
                rule_id=getattr(rule_fn, "__name__", "UNKNOWN").upper(),
                verdict=Verdict.DENY,
                reason_code="DISALLOWED_PATTERN",
                detail=f"Rule raised exception: {exc}",
            )

        results.append(result)

        if result.is_decisive:
            return result.verdict, results

    # Chain exhausted with no decisive verdict. Fail closed.
    fallback = RuleResult(
        rule_id="FALLBACK",
        verdict=Verdict.DENY,
        reason_code="DISALLOWED_PATTERN",
        detail="Rule chain exhausted without decisive verdict. Fail closed.",
    )
    results.append(fallback)
    return Verdict.DENY, results
