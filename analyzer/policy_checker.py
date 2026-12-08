"""Configurable classroom password policy (not an official NIST or enterprise standard)."""

from dataclasses import dataclass

from analyzer.breach_checker import STATUS_FOUND, STATUS_NOT_FOUND
from analyzer.pattern_detector import is_common_password, predictable_findings

PASS = "Pass"
FAIL = "Fail"
UNAVAILABLE = "Unavailable"


@dataclass
class PolicyConfig:
    min_length: int = 12
    require_uppercase: bool = True
    require_lowercase: bool = True
    require_digit: bool = True
    require_special: bool = True
    check_common: bool = True
    check_patterns: bool = True
    check_breach: bool = True


def _status(condition):
    return PASS if condition else FAIL


def evaluate_policy(profile, findings, breach_result, config=None):
    """
    Evaluate policy using the character profile (not the password), pattern findings,
    and breach result. Returns rows, compliance percentage, and overall result.
    """
    config = config or PolicyConfig()
    rows = [{
        "Security requirement": "Minimum length",
        "Requirement description": f"At least {config.min_length} characters",
        "Status": _status(profile["length"] >= config.min_length),
    }]
    composition = [
        (config.require_uppercase, "Uppercase letters", "At least one uppercase letter (A-Z)", "has_upper"),
        (config.require_lowercase, "Lowercase letters", "At least one lowercase letter (a-z)", "has_lower"),
        (config.require_digit, "Numeric characters", "At least one digit (0-9)", "has_digit"),
        (config.require_special, "Special characters", "At least one symbol or non-alphanumeric character",
         "has_special"),
    ]
    for enabled, name, description, key in composition:
        if enabled:
            rows.append({"Security requirement": name, "Requirement description": description,
                         "Status": _status(profile[key])})
    if config.check_common:
        rows.append({"Security requirement": "Not a common password",
                     "Requirement description": "Must not appear in common-password lists",
                     "Status": _status(not is_common_password(findings))})
    if config.check_patterns:
        rows.append({"Security requirement": "No predictable patterns",
                     "Requirement description": "No sequences, repeats, keyboard walks, dates, or similar patterns",
                     "Status": _status(not predictable_findings(findings))})
    if config.check_breach:
        status = breach_result.get("status") if breach_result else None
        if status == STATUS_FOUND:
            breach_status = FAIL
        elif status == STATUS_NOT_FOUND:
            breach_status = PASS
        else:
            breach_status = UNAVAILABLE
        rows.append({"Security requirement": "Not in known breaches",
                     "Requirement description": "Must not appear in Have I Been Pwned breach records",
                     "Status": breach_status})

    passed = sum(1 for row in rows if row["Status"] == PASS)
    unavailable = sum(1 for row in rows if row["Status"] == UNAVAILABLE)
    percentage = round(passed / len(rows) * 100, 1)
    overall = PASS if passed == len(rows) else FAIL
    if overall == FAIL and unavailable and passed + unavailable == len(rows):
        note = "Not fully compliant: the required breach check could not be completed."
    elif overall == PASS:
        note = "Meets every enabled requirement of the classroom policy."
    else:
        note = "One or more requirements failed."
    return {"rows": rows, "compliance_percentage": percentage, "overall": overall, "note": note,
            "min_length": config.min_length}
