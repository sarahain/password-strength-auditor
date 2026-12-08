from analyzer.breach_checker import simulated_breach_result
from analyzer.pattern_detector import detect_patterns
from analyzer.policy_checker import PolicyConfig, evaluate_policy
from analyzer.strength_analyzer import character_profile

NOT_FOUND = {"status": "not_found"}
UNAVAILABLE = {"status": "unavailable"}


def audit(password, breach=None, config=None):
    config = config or PolicyConfig()
    return evaluate_policy(character_profile(password), detect_patterns(password, config.min_length),
                           breach or NOT_FOUND, config)


def statuses(result):
    return {row["Security requirement"]: row["Status"] for row in result["rows"]}


def test_strong_password_passes_default_policy():
    result = audit("vT9#qL2!xR7$mK4@zW")
    assert result["overall"] == "Pass"
    assert result["compliance_percentage"] == 100.0


def test_weak_password_fails_default_policy():
    result = audit("password")
    table = statuses(result)
    assert result["overall"] == "Fail"
    assert table["Minimum length"] == "Fail"
    assert table["Not a common password"] == "Fail"


def test_breached_password_fails():
    result = audit("vT9#qL2!xR7$mK4@zW", breach=simulated_breach_result(True, 10))
    assert statuses(result)["Not in known breaches"] == "Fail"
    assert result["overall"] == "Fail"


def test_unavailable_breach_check_blocks_full_compliance():
    result = audit("vT9#qL2!xR7$mK4@zW", breach=UNAVAILABLE)
    assert statuses(result)["Not in known breaches"] == "Unavailable"
    assert result["overall"] == "Fail"
    assert "could not be completed" in result["note"]


def test_custom_policy_disables_requirements():
    config = PolicyConfig(min_length=8, require_uppercase=False, require_special=False, check_breach=False)
    result = audit("lowercase7q", config=config)
    table = statuses(result)
    assert "Uppercase letters" not in table
    assert "Special characters" not in table
    assert "Not in known breaches" not in table
    assert table["Minimum length"] == "Pass"


def test_custom_minimum_length():
    result = audit("vT9#qL2!xR7$mK4@zW", config=PolicyConfig(min_length=24))
    assert statuses(result)["Minimum length"] == "Fail"
