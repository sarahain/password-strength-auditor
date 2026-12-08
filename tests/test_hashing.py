import hashlib

from analyzer.hash_testing import (detect_cracking_tools, load_synthetic_samples, pbkdf2_hash,
                                   run_external_tool_demo, run_hash_comparison, salted_sha256_hash, sha256_hash,
                                   theoretical_gpu_estimates)

SAMPLES = load_synthetic_samples()


def test_synthetic_fixtures_present():
    assert len(SAMPLES["demo_examples"]) >= 8
    assert {s["strength_level"] for s in SAMPLES["hash_lab"]} == {"Weak", "Moderate", "Strong"}


def test_sha256_matches_hashlib():
    password = SAMPLES["hash_lab"][0]["password"]
    assert sha256_hash(password) == hashlib.sha256(password.encode()).hexdigest()


def test_salt_changes_hash():
    password = SAMPLES["hash_lab"][1]["password"]
    assert salted_sha256_hash(password, b"salt-a") != salted_sha256_hash(password, b"salt-b")


def test_pbkdf2_deterministic_with_same_salt():
    password = SAMPLES["hash_lab"][2]["password"]
    assert pbkdf2_hash(password, b"s", 1000) == pbkdf2_hash(password, b"s", 1000)
    assert pbkdf2_hash(password, b"s", 1000) != pbkdf2_hash(password, b"s", 2000)


def test_comparison_measures_all_methods_and_truncates_hashes():
    rows = run_hash_comparison(SAMPLES, pbkdf2_iterations=1000)
    assert len(rows) == 9
    assert all(row["Measured ms per hash"] > 0 for row in rows)
    assert all(row["Hash (truncated)"].endswith("...") and len(row["Hash (truncated)"]) == 19 for row in rows)


def test_theoretical_estimates_increase_with_strength():
    rows = theoretical_gpu_estimates(SAMPLES)
    values = [row["log10(estimated guesses)"] for row in rows]
    assert values == sorted(values)


def test_external_tool_demo_skips_when_not_installed(monkeypatch):
    monkeypatch.setattr("analyzer.hash_testing.shutil.which", lambda name: None)
    assert detect_cracking_tools() == {"hashcat": None, "john": None}
    result = run_external_tool_demo("john", SAMPLES)
    assert result["executed"] is False
