"""
PARAMETER_GOLF_CONSTRAINT_GATE_v1
Verdict enum and reason-code registry.

Verdicts are closed. No synonym substitution.
Only ALLOW permits downstream execution.
"""

from enum import Enum


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    HOLD = "HOLD"
    DENY = "DENY"
    ESCALATE = "ESCALATE"


# Closed reason-code registry.
# Each code maps to exactly one default verdict.
REASON_CODES = {
    "MISSING_REQUIRED_FIELD": {
        "verdict": Verdict.HOLD,
        "description": "One or more required fields absent from packet.",
        "rule": "R1",
    },
    "UNKNOWN_ACTION_TYPE": {
        "verdict": Verdict.DENY,
        "description": "Action type not in the allowed action set.",
        "rule": "R2",
    },
    "AMBIGUOUS_SCOPE": {
        "verdict": Verdict.HOLD,
        "description": "Scope field is empty, null, or unresolvable.",
        "rule": "R3",
    },
    "UNRESOLVED_TARGET": {
        "verdict": Verdict.HOLD,
        "description": "Target field is empty, null, or unresolvable.",
        "rule": "R3",
    },
    "DISALLOWED_PATTERN": {
        "verdict": Verdict.DENY,
        "description": "Packet matches an explicitly disallowed pattern.",
        "rule": "R4",
    },
    "VALID_ADMISSIBLE": {
        "verdict": Verdict.ALLOW,
        "description": "Packet is complete, valid, and admissible.",
        "rule": "R5",
    },
}


# Required top-level fields in every input packet.
REQUIRED_FIELDS = ("action", "target", "scope", "source", "model_output")

# Closed set of allowed action types.
ALLOWED_ACTIONS = frozenset({
    "generate",
    "evaluate",
    "submit",
    "compare",
    "compress",
    "train",
    "export",
})

# Explicitly disallowed patterns (action, target) pairs.
# If a packet matches any of these, verdict is DENY.
DISALLOWED_PATTERNS = frozenset({
    ("delete", "*"),
    ("execute", "production"),
    ("deploy", "*"),
    ("overwrite", "checkpoint"),
    ("export", "production"),
})
