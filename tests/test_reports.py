import hashlib
import json
from datetime import datetime

from analyzer.breach_checker import simulated_breach_result
from analyzer.pattern_detector import detect_patterns
from analyzer.policy_checker import evaluate_policy
from analyzer.report_generator import build_report, is_report_sanitized, report_to_json, report_to_text
from analyzer.strength_analyzer import analyze_strength, apply_context

PASSWORD = "dragon2021"


def make_report():
    findings = detect_patterns(PASSWORD)
    breach = simulated_breach_result(True, 500)
    strength = apply_context(analyze_strength(PASSWORD), len(findings), True)
    policy = evaluate_policy(strength["profile"], findings, breach)
    return build_report(strength, findings, breach, policy, datetime(2026, 12, 1, 10, 30, 0))


def test_report_contains_required_sections():
    report = make_report()
    for key in ("strength_classification", "security_score", "breach_status", "policy_compliance",
                "pattern_detection", "estimated_cracking_times_theoretical", "recommended_improvements",
                "analysis_date_time"):
        assert key in report
    assert report["analysis_date_time"] == "2026-12-01 10:30:00"
    assert report["strength_classification"] == "Very Weak"


def test_json_and_text_exports():
    report = make_report()
    assert json.loads(report_to_json(report))["security_score"] == report["security_score"]
    assert "Policy compliance" in report_to_text(report)


def test_reports_do_not_contain_password_or_hash():
    report = make_report()
    for output in (report_to_text(report), report_to_json(report)):
        assert PASSWORD not in output
        assert "dragon" not in output.lower()
        assert hashlib.sha1(PASSWORD.encode()).hexdigest().upper() not in output
        assert hashlib.sha256(PASSWORD.encode()).hexdigest() not in output
        assert is_report_sanitized(output, PASSWORD)


def test_sanitizer_detects_leak():
    assert not is_report_sanitized(f"leaked: {PASSWORD}", PASSWORD)
    assert not is_report_sanitized(hashlib.sha256(PASSWORD.encode()).hexdigest(), PASSWORD)
