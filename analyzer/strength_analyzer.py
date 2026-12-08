"""Password strength analysis built on zxcvbn plus a documented 0-100 security score."""

import math
import string

from zxcvbn import zxcvbn

from analyzer import validate_password_input

CLASSIFICATIONS = [
    (20, "Very Weak"),
    (40, "Weak"),
    (60, "Moderate"),
    (80, "Strong"),
    (101, "Very Strong"),
]
BREACHED_SCORE_CAP = 15
PATTERN_PENALTY = 5
MAX_PATTERN_PENALTY = 25
ZXCVBN_MAX_LENGTH = 72  # zxcvbn refuses longer inputs
ZXCVBN_SCORE_CAPS = [25, 45, 65, 85, 100]  # keeps the 0-100 score consistent with zxcvbn's 0-4 score


def character_profile(password):
    """Describe the character composition without keeping the password itself."""
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)
    has_unicode = any(ord(c) > 127 for c in password)

    charset_size = 0
    charset_size += 26 if has_lower else 0
    charset_size += 26 if has_upper else 0
    charset_size += 10 if has_digit else 0
    charset_size += len(string.punctuation) + 1 if has_special else 0
    charset_size += 100 if has_unicode else 0
    entropy_bits = len(password) * math.log2(charset_size) if charset_size else 0.0

    return {
        "length": len(password),
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_special": has_special,
        "has_unicode": has_unicode,
        "character_classes": sum([has_lower, has_upper, has_digit, has_special]),
        "charset_size": charset_size,
        "entropy_bits": round(entropy_bits, 1),
    }


def classify_score(security_score):
    for upper_bound, label in CLASSIFICATIONS:
        if security_score < upper_bound:
            return label
    return "Very Strong"


def base_security_score(guesses_log10, length, character_classes):
    """
    0-100 score:
      60 points  guess resistance  (log10(guesses) / 14, capped at 1)
      25 points  length            (length / 16, capped at 1)
      15 points  character variety (classes used / 4)
    The total is then capped by the zxcvbn score (see ZXCVBN_SCORE_CAPS).
    """
    guess_points = min(guesses_log10 / 14, 1.0) * 60
    length_points = min(length / 16, 1.0) * 25
    variety_points = (character_classes / 4) * 15
    return guess_points + length_points + variety_points


def final_security_score(base_score, pattern_count=0, breach_found=False):
    """Apply pattern penalties and the breached-password cap."""
    score = base_score - min(pattern_count * PATTERN_PENALTY, MAX_PATTERN_PENALTY)
    if breach_found:
        score = min(score, BREACHED_SCORE_CAP)
    return int(round(max(0, min(100, score))))


def analyze_strength(password):
    """Run zxcvbn and return a sanitized result dictionary (no password stored)."""
    error = validate_password_input(password)
    if error:
        raise ValueError(error)

    result = zxcvbn(password[:ZXCVBN_MAX_LENGTH], max_length=ZXCVBN_MAX_LENGTH)
    profile = character_profile(password)
    guesses = float(result["guesses"])
    guesses_log10 = round(math.log10(max(guesses, 1)), 2)
    feedback = result.get("feedback", {})
    warnings = [feedback["warning"]] if feedback.get("warning") else []
    if len(password) > ZXCVBN_MAX_LENGTH:
        warnings.append(f"Only the first {ZXCVBN_MAX_LENGTH} characters were evaluated by zxcvbn; "
                        "guess estimates are a lower bound.")

    base_score = min(base_security_score(guesses_log10, profile["length"], profile["character_classes"]),
                     ZXCVBN_SCORE_CAPS[int(result["score"])])
    return {
        "zxcvbn_score": int(result["score"]),
        "base_score": round(base_score, 1),
        "security_score": final_security_score(base_score),
        "classification": classify_score(final_security_score(base_score)),
        "length": profile["length"],
        "guesses": guesses,
        "guesses_log10": guesses_log10,
        "crack_times": {
            "Online (throttled, 100 guesses/hour)":
                result["crack_times_display"]["online_throttling_100_per_hour"],
            "Online (unthrottled, 10 guesses/second)":
                result["crack_times_display"]["online_no_throttling_10_per_second"],
            "Offline (slow hash, 10,000 guesses/second)":
                result["crack_times_display"]["offline_slow_hashing_1e4_per_second"],
            "Offline (fast hash, 10 billion guesses/second)":
                result["crack_times_display"]["offline_fast_hashing_1e10_per_second"],
        },
        "profile": profile,
        "warnings": warnings,
        "suggestions": list(feedback.get("suggestions", [])),
    }


def apply_context(strength, pattern_count, breach_found):
    """Return a copy of the strength result adjusted for patterns and breach status."""
    adjusted = dict(strength)
    adjusted["security_score"] = final_security_score(strength["base_score"], pattern_count, breach_found)
    adjusted["classification"] = classify_score(adjusted["security_score"])
    if breach_found:
        adjusted["classification"] = "Very Weak"
        adjusted["warnings"] = ["This password appears in known data breaches and must not be used."] + list(
            strength["warnings"])
    return adjusted
