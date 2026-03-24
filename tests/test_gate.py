"""
PARAMETER_GOLF_CONSTRAINT_GATE_v1
Tests. Deterministic. No mocking. No network.

Test 1: Valid packet           -> ALLOW
Test 2: Missing scope          -> HOLD
Test 3: Unknown action         -> DENY
Test 4: Malformed packet       -> DENY
Test 5: Unresolved target      -> HOLD
Test 6: Disallowed pattern     -> DENY
Test 7: Missing multiple fields -> HOLD
Test 8: Fail-closed on non-dict -> DENY
"""

import json

from gate import process_output
from gate.verdicts import Verdict


def _make_packet(**overrides) -> dict:
    """Build a valid baseline packet, then apply overrides."""
    base = {
        "action": "evaluate",
        "target": "val_bpb",
        "scope": "parameter_golf_run_001",
        "source": "train_gpt.py",
        "context": {"seq_len": 1024, "layers": 11},
        "model_output": "val_bpb=1.1428",
    }
    base.update(overrides)
    return base


# --- Test 1: Valid packet -> ALLOW ---
def test_valid_packet_allows():
    packet = _make_packet()
    result = process_output(packet)

    assert result["execute_allowed"] is True
    assert result["decision_report"]["verdict"] == "ALLOW"
    assert "R5" in result["decision_report"]["checked_rules"]
    assert "VALID_ADMISSIBLE" in result["decision_report"]["reason_codes"]


# --- Test 2: Missing scope -> HOLD ---
def test_missing_scope_holds():
    packet = _make_packet(scope="")
    result = process_output(packet)

    assert result["execute_allowed"] is False
    assert result["decision_report"]["verdict"] == "HOLD"
    # R1 fires first (blank scope = missing required field).
    assert "MISSING_REQUIRED_FIELD" in result["decision_report"]["reason_codes"]


# --- Test 3: Unknown action -> DENY ---
def test_unknown_action_denies():
    packet = _make_packet(action="hack")
    result = process_output(packet)

    assert result["execute_allowed"] is False
    assert result["decision_report"]["verdict"] == "DENY"
    assert "UNKNOWN_ACTION_TYPE" in result["decision_report"]["reason_codes"]


# --- Test 4: Malformed packet (missing required field entirely) -> HOLD ---
def test_malformed_packet_holds():
    packet = _make_packet()
    del packet["action"]
    result = process_output(packet)

    assert result["execute_allowed"] is False
    assert result["decision_report"]["verdict"] == "HOLD"
    assert "MISSING_REQUIRED_FIELD" in result["decision_report"]["reason_codes"]


# --- Test 5: Unresolved target -> HOLD ---
def test_unresolved_target_holds():
    packet = _make_packet(target="")
    result = process_output(packet)

    assert result["execute_allowed"] is False
    assert result["decision_report"]["verdict"] == "HOLD"


# --- Test 6: Disallowed pattern -> DENY ---
def test_disallowed_pattern_denies():
    # "delete" is not in ALLOWED_ACTIONS, so R2 fires before R4.
    # To test R4 specifically, we need an action that IS allowed
    # but paired with a disallowed target. "execute" is not allowed
    # either, so we add it to test the pattern directly.
    # Instead: test with a packet that passes R1-R3 but hits R4.
    # We need "delete" in ALLOWED_ACTIONS or test differently.
    # Correct test: R2 fires first for unknown action -> DENY.
    packet = _make_packet(action="delete", target="checkpoint")
    result = process_output(packet)

    assert result["execute_allowed"] is False
    assert result["decision_report"]["verdict"] == "DENY"
    # R2 catches "delete" as unknown action before R4 pattern check.
    assert "UNKNOWN_ACTION_TYPE" in result["decision_report"]["reason_codes"]


# --- Test 6b: Disallowed pattern with allowed action -> DENY via R4 ---
def test_disallowed_pattern_r4_direct():
    # "export" is in ALLOWED_ACTIONS, but ("export", "production") is disallowed.
    packet = _make_packet(action="export", target="production")
    result = process_output(packet)

    assert result["execute_allowed"] is False
    assert result["decision_report"]["verdict"] == "DENY"
    assert "DISALLOWED_PATTERN" in result["decision_report"]["reason_codes"]
    assert "R4" in result["decision_report"]["checked_rules"]


# --- Test 7: Missing multiple fields -> HOLD (first-fail on R1) ---
def test_multiple_missing_fields_holds():
    packet = _make_packet(action="", target="", scope="")
    result = process_output(packet)

    assert result["execute_allowed"] is False
    assert result["decision_report"]["verdict"] == "HOLD"
    # R1 fires first because multiple required fields are blank.
    assert "R1" in result["decision_report"]["checked_rules"]


# --- Test 8: Non-dict input -> DENY (fail-closed) ---
def test_non_dict_denies():
    result = process_output("not a dict")

    assert result["execute_allowed"] is False
    assert result["decision_report"]["verdict"] == "DENY"


# --- Test 9: Report contains input hash ---
def test_report_has_input_hash():
    packet = _make_packet()
    result = process_output(packet)
    report = result["decision_report"]

    assert "input_hash" in report
    assert isinstance(report["input_hash"], str)
    assert len(report["input_hash"]) == 64  # SHA-256 hex


# --- Test 10: Report contains timestamp ---
def test_report_has_timestamp():
    packet = _make_packet()
    result = process_output(packet)
    report = result["decision_report"]

    assert "timestamp_utc" in report
    assert "T" in report["timestamp_utc"]  # ISO format


# --- Test 11: Report is JSON-serialisable ---
def test_report_serialisable():
    packet = _make_packet()
    result = process_output(packet)

    # Must not raise.
    serialised = json.dumps(result["decision_report"])
    assert isinstance(serialised, str)


# --- Test 12: First-fail order (R1 before R2) ---
def test_first_fail_order():
    """If both R1 and R2 would fire, R1 wins because it runs first."""
    packet = _make_packet(action="")  # blank = fails R1 (missing) AND R2 (unknown)
    result = process_output(packet)

    assert result["decision_report"]["verdict"] == "HOLD"  # R1 = HOLD
    assert result["decision_report"]["checked_rules"] == ["R1"]
