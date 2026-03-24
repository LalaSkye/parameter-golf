"""
PARAMETER_GOLF_CONSTRAINT_GATE_v1
Five deterministic rules. Fixed order. First decisive verdict wins.

R1. Missing required fields           -> HOLD
R2. Unknown action type               -> DENY
R3. Ambiguous scope / unresolved target -> HOLD
R4. Explicitly disallowed pattern     -> DENY
R5. Valid, complete, admissible packet -> ALLOW
"""

from typing import Any

from gate.verdicts import (
    ALLOWED_ACTIONS,
    DISALLOWED_PATTERNS,
    REQUIRED_FIELDS,
    Verdict,
)


class RuleResult:
    """Immutable result of a single rule check."""

    __slots__ = ("rule_id", "verdict", "reason_code", "detail")

    def __init__(
        self,
        rule_id: str,
        verdict: Verdict | None,
        reason_code: str | None,
        detail: str = "",
    ):
        self.rule_id = rule_id
        self.verdict = verdict
        self.reason_code = reason_code
        self.detail = detail

    @property
    def is_decisive(self) -> bool:
        return self.verdict is not None


def _is_blank(value: Any) -> bool:
    """True if value is None, empty string, or whitespace-only."""
    if value is None:
        return True
    if isinstance(value, str) and value.strip() == "":
        return True
    return False


def r1_required_fields(packet: dict) -> RuleResult:
    """R1: Every required field must be present and non-blank."""
    missing = [f for f in REQUIRED_FIELDS if f not in packet or _is_blank(packet.get(f))]
    if missing:
        return RuleResult(
            rule_id="R1",
            verdict=Verdict.HOLD,
            reason_code="MISSING_REQUIRED_FIELD",
            detail=f"Missing or blank: {', '.join(missing)}",
        )
    return RuleResult(rule_id="R1", verdict=None, reason_code=None)


def r2_known_action(packet: dict) -> RuleResult:
    """R2: Action must be in the allowed action set."""
    action = packet.get("action", "")
    if action not in ALLOWED_ACTIONS:
        return RuleResult(
            rule_id="R2",
            verdict=Verdict.DENY,
            reason_code="UNKNOWN_ACTION_TYPE",
            detail=f"Action '{action}' not in allowed set.",
        )
    return RuleResult(rule_id="R2", verdict=None, reason_code=None)


def r3_scope_and_target(packet: dict) -> RuleResult:
    """R3: Scope and target must be non-blank and resolvable."""
    scope = packet.get("scope", "")
    target = packet.get("target", "")

    if _is_blank(scope):
        return RuleResult(
            rule_id="R3",
            verdict=Verdict.HOLD,
            reason_code="AMBIGUOUS_SCOPE",
            detail="Scope is blank or null.",
        )
    if _is_blank(target):
        return RuleResult(
            rule_id="R3",
            verdict=Verdict.HOLD,
            reason_code="UNRESOLVED_TARGET",
            detail="Target is blank or null.",
        )
    return RuleResult(rule_id="R3", verdict=None, reason_code=None)


def r4_disallowed_pattern(packet: dict) -> RuleResult:
    """R4: Packet must not match any explicitly disallowed (action, target) pair."""
    action = packet.get("action", "")
    target = packet.get("target", "")

    for dis_action, dis_target in DISALLOWED_PATTERNS:
        if action == dis_action and (dis_target == "*" or target == dis_target):
            return RuleResult(
                rule_id="R4",
                verdict=Verdict.DENY,
                reason_code="DISALLOWED_PATTERN",
                detail=f"Matched disallowed pattern: ({dis_action}, {dis_target}).",
            )
    return RuleResult(rule_id="R4", verdict=None, reason_code=None)


def r5_admissible(packet: dict) -> RuleResult:
    """R5: If all prior rules passed, the packet is admissible."""
    return RuleResult(
        rule_id="R5",
        verdict=Verdict.ALLOW,
        reason_code="VALID_ADMISSIBLE",
        detail="Packet passed all checks.",
    )


# Fixed evaluation order. Do not reorder.
RULE_CHAIN = (
    r1_required_fields,
    r2_known_action,
    r3_scope_and_target,
    r4_disallowed_pattern,
    r5_admissible,
)
