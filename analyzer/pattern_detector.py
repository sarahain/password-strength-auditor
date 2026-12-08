"""Regex- and dictionary-based detection of weak and predictable password patterns."""

import re

from zxcvbn.frequency_lists import FREQUENCY_LISTS

COMMON_PASSWORDS = frozenset(FREQUENCY_LISTS["passwords"][:10000])
DICTIONARY_WORDS = frozenset(
    word for word in FREQUENCY_LISTS["english_wikipedia"][:20000] if len(word) >= 4 and word.isalpha()
)
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "qazwsxedc", "!@#$%^&*()"]
LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
YEAR_REGEX = re.compile(r"(19[5-9]\d|20[0-4]\d)")
DATE_REGEX = re.compile(r"(0?[1-9]|1[0-2])[/\-.](0?[1-9]|[12]\d|3[01])[/\-.](\d{2}|\d{4})")
REPEATED_CHAR_REGEX = re.compile(r"(.)\1{2,}")
REPEATED_GROUP_REGEX = re.compile(r"(.{2,})\1+")
WORD_NUMBER_REGEX = re.compile(r"^([A-Za-z]{3,})([0-9]{1,6})([^A-Za-z0-9]{0,3})$|^([0-9]{1,6})([A-Za-z]{3,})$")
SEQUENCE_MIN = 4

PATTERN_INFO = {
    "insufficient_length": (
        "Insufficient length",
        "Short passwords have a small search space and can be exhausted quickly.",
        "Use at least {min_length} characters; a passphrase of several unrelated words is easy to remember.",
    ),
    "common_password": (
        "Common password",
        "It appears in public lists of frequently used passwords, which attackers try first.",
        "Choose a unique password that does not appear in common-password lists.",
    ),
    "sequential_numbers": (
        "Sequential numbers",
        "Number runs such as 1234 are among the first guesses in any attack.",
        "Remove ascending or descending number runs.",
    ),
    "sequential_letters": (
        "Sequential letters",
        "Alphabet runs such as abcd are highly predictable.",
        "Remove alphabetical sequences.",
    ),
    "repeated_characters": (
        "Repeated characters",
        "Repeating one character adds length without adding meaningful unpredictability.",
        "Avoid repeating the same character three or more times.",
    ),
    "repeated_groups": (
        "Repeated character groups",
        "Repeating a word or group (e.g. abcabc) is barely harder to guess than the group alone.",
        "Do not repeat words or groups; add unrelated words instead.",
    ),
    "keyboard_pattern": (
        "Keyboard pattern",
        "Adjacent keyboard keys (qwerty, asdf) are well known to password crackers.",
        "Avoid walking along keyboard rows or columns.",
    ),
    "year_or_date": (
        "Year or date",
        "Years and dates (often birthdays or anniversaries) come from a small, guessable range.",
        "Do not include years, birthdays, or other dates.",
    ),
    "leet_substitution": (
        "Predictable substitutions",
        "Swapping letters for look-alike symbols (a->@, o->0) is automatically tried by cracking tools.",
        "Do not rely on symbol substitutions; use randomness or extra words instead.",
    ),
    "dictionary_word": (
        "Dictionary word",
        "Dictionary words are tested early in wordlist attacks.",
        "Combine several unrelated words or use a password manager to generate a random password.",
    ),
    "word_number_combo": (
        "Word + number combination",
        "A word followed by a few digits (e.g. Name2024!) is one of the most common password structures.",
        "Avoid the word-then-digits structure; mix several unrelated words and characters.",
    ),
}


def _has_sequence(text, alphabet):
    lowered = text.lower()
    for direction in (alphabet, alphabet[::-1]):
        for start in range(len(direction) - SEQUENCE_MIN + 1):
            if direction[start:start + SEQUENCE_MIN] in lowered:
                return True
    return False


def _find_words(text, min_len=4, max_len=15):
    """Alphabetic substrings that are dictionary words or common passwords."""
    matches = set()
    for size in range(min(max_len, len(text)), min_len - 1, -1):
        for start in range(len(text) - size + 1):
            candidate = text[start:start + size]
            if candidate.isalpha() and (candidate in DICTIONARY_WORDS or candidate in COMMON_PASSWORDS):
                matches.add(candidate)
    return matches


def _keyboard_pattern(text):
    lowered = text.lower()
    for row in KEYBOARD_ROWS:
        if row == "1234567890":
            continue  # handled as sequential numbers
        for candidate in (row, row[::-1]):
            for start in range(len(candidate) - SEQUENCE_MIN + 1):
                if candidate[start:start + SEQUENCE_MIN] in lowered:
                    return True
    return False


def _make_finding(pattern_type, severity, min_length):
    label, explanation, recommendation = PATTERN_INFO[pattern_type]
    return {
        "type": pattern_type,
        "label": label,
        "severity": severity,
        "explanation": explanation,
        "recommendation": recommendation.format(min_length=min_length),
    }


def detect_patterns(password, min_length=12):
    """Return a list of findings. Findings never contain the password or matched substrings."""
    if not password:
        return []
    found = []
    lowered = password.lower()
    deleeted = lowered.translate(LEET_MAP)

    if len(password) < min_length:
        found.append(("insufficient_length", "high"))
    if lowered in COMMON_PASSWORDS or deleeted in COMMON_PASSWORDS:
        found.append(("common_password", "high"))
    if _has_sequence(password, "0123456789"):
        found.append(("sequential_numbers", "high"))
    if _has_sequence(password, "abcdefghijklmnopqrstuvwxyz"):
        found.append(("sequential_letters", "high"))
    if REPEATED_CHAR_REGEX.search(password):
        found.append(("repeated_characters", "medium"))
    if REPEATED_GROUP_REGEX.search(password):
        found.append(("repeated_groups", "medium"))
    if _keyboard_pattern(password):
        found.append(("keyboard_pattern", "high"))
    if YEAR_REGEX.search(password) or DATE_REGEX.search(password):
        found.append(("year_or_date", "medium"))

    plain_words = _find_words(lowered)
    if deleeted != lowered and _find_words(deleeted) - plain_words:
        found.append(("leet_substitution", "medium"))
    if plain_words:
        # Long multi-word passphrases intentionally use words, so they are only informational.
        found.append(("dictionary_word", "low" if len(password) >= 16 else "medium"))
    if WORD_NUMBER_REGEX.match(password):
        found.append(("word_number_combo", "medium"))

    return [_make_finding(pattern_type, severity, min_length) for pattern_type, severity in found]


def is_common_password(findings):
    return any(item["type"] == "common_password" for item in findings)


def predictable_findings(findings):
    """Findings that count against the 'no predictable patterns' policy rule."""
    excluded = {"insufficient_length", "common_password"}
    return [item for item in findings if item["type"] not in excluded and item["severity"] != "low"]
