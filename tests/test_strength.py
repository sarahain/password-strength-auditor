import pytest

from analyzer.strength_analyzer import analyze_strength, apply_context, classify_score


def test_empty_password_rejected():
    with pytest.raises(ValueError):
        analyze_strength("")


def test_overlong_password_rejected():
    with pytest.raises(ValueError):
        analyze_strength("a" * 500)


def test_extremely_short_password_is_weak():
    result = analyze_strength("a1")
    assert result["zxcvbn_score"] <= 1
    assert result["classification"] in ("Very Weak", "Weak")


def test_common_dictionary_password_scores_low():
    result = analyze_strength("password")
    assert result["zxcvbn_score"] == 0
    assert result["security_score"] <= 25


def test_strong_synthetic_password_scores_high():
    result = analyze_strength("vT9#qL2!xR7$mK4@zW")
    assert result["zxcvbn_score"] == 4
    assert result["classification"] == "Very Strong"


def test_long_password_handled():
    result = analyze_strength("lantern-orbit-cactus-violin-" * 4)
    assert result["length"] == 112
    assert 0 <= result["security_score"] <= 100


def test_unicode_password_handled():
    result = analyze_strength("Contraseña-ñandú-日本語-42")
    assert result["profile"]["has_unicode"]
    assert result["length"] == len("Contraseña-ñandú-日本語-42")


def test_result_contains_crack_times_and_no_password():
    result = analyze_strength("Maple!Rocket77")
    assert len(result["crack_times"]) == 4
    assert "Maple!Rocket77" not in str(result)


def test_breached_password_never_classified_secure():
    strong = analyze_strength("vT9#qL2!xR7$mK4@zW")
    adjusted = apply_context(strong, pattern_count=0, breach_found=True)
    assert adjusted["classification"] == "Very Weak"
    assert adjusted["security_score"] <= 15


@pytest.mark.parametrize("score,label", [(0, "Very Weak"), (25, "Weak"), (50, "Moderate"), (70, "Strong"),
                                         (100, "Very Strong")])
def test_classification_boundaries(score, label):
    assert classify_score(score) == label
