from analyzer.pattern_detector import detect_patterns


def types_for(password, min_length=12):
    return {finding["type"] for finding in detect_patterns(password, min_length)}


def test_empty_password_has_no_findings():
    assert detect_patterns("") == []


def test_short_password_flagged():
    assert "insufficient_length" in types_for("Ab1!")


def test_sequential_numbers():
    assert "sequential_numbers" in types_for("xx123456xx")


def test_sequential_letters():
    assert "sequential_letters" in types_for("Zabcdef!9")


def test_repeated_characters():
    assert "repeated_characters" in types_for("aaaaaaaaaaaa")


def test_repeated_groups():
    assert "repeated_groups" in types_for("blueblueblue")


def test_keyboard_pattern():
    assert "keyboard_pattern" in types_for("qwerty!Zx9")


def test_year_and_date():
    assert "year_or_date" in types_for("Summer1998")
    assert "year_or_date" in types_for("xx12/25/2020")


def test_common_password_and_dictionary_word():
    found = types_for("sunshine")
    assert "common_password" in found
    assert "dictionary_word" in found


def test_leet_substitution():
    assert "leet_substitution" in types_for("P@ssw0rd2024")


def test_word_number_combination():
    assert "word_number_combo" in types_for("dragon2021")


def test_strong_random_password_has_no_findings():
    assert detect_patterns("vT9#qL2!xR7$mK4@zW") == []


def test_findings_do_not_expose_password():
    password = "dragon2021"
    assert all(password not in str(finding) and "dragon" not in str(finding)
               for finding in detect_patterns(password))


def test_unicode_password_does_not_crash():
    assert isinstance(detect_patterns("ñandú-日本語-Ω-2468"), list)
