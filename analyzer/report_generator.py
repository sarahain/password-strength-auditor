"""Builds sanitized security reports that never contain the password or its full hash."""

import json
from datetime import datetime

REPORT_DISCLAIMER = (
    "Cracking times are theoretical estimates, not guaranteed results. The policy shown is a configurable "
    "classroom policy and is not a certification of NIST or enterprise compliance."
)


def build_report(strength, findings, breach, policy, analyzed_at=None, demo_label=None):
    analyzed_at = analyzed_at or datetime.now()
    recommendations = []
    for item in findings:
        if item["recommendation"] not in recommendations:
            recommendations.append(item["recommendation"])
    for suggestion in strength.get("suggestions", []):
        if suggestion not in recommendations:
            recommendations.append(suggestion)
    if breach:
        recommendations.extend(r for r in breach["recommendations"] if r not in recommendations)

    return {
        "title": "Password Security Report",
        "analysis_date_time": analyzed_at.strftime("%Y-%m-%d %H:%M:%S"),
        "input_source": f"Synthetic demonstration example: {demo_label}" if demo_label else "User-entered password",
        "strength_classification": strength["classification"],
        "security_score": strength["security_score"],
        "zxcvbn_score": strength["zxcvbn_score"],
        "password_length": strength["length"],
        "estimated_guesses_log10": strength["guesses_log10"],
        "estimated_cracking_times_theoretical": strength["crack_times"],
        "breach_status": {
            "result": breach["message"] if breach else "Not checked",
            "occurrences": breach.get("count") if breach else None,
            "risk": breach["risk"] if breach else "Unknown",
            "source": breach.get("source") if breach else None,
            "note": breach.get("detail", "") if breach else "",
        },
        "policy_compliance": {
            "overall": policy["overall"],
            "compliance_percentage": policy["compliance_percentage"],
            "note": policy["note"],
            "requirements": [{"requirement": r["Security requirement"], "status": r["Status"]}
                             for r in policy["rows"]],
        },
        "pattern_detection": [{"vulnerability": f["label"], "severity": f["severity"],
                               "why_it_matters": f["explanation"]} for f in findings],
        "warnings": strength.get("warnings", []),
        "recommended_improvements": recommendations,
        "disclaimer": REPORT_DISCLAIMER,
    }


def report_to_json(report):
    return json.dumps(report, indent=2, ensure_ascii=False)


def report_to_text(report):
    lines = [report["title"], "=" * len(report["title"]),
             f"Date and time of analysis: {report['analysis_date_time']}",
             f"Input source: {report['input_source']}", "",
             f"Strength classification: {report['strength_classification']}",
             f"Security score: {report['security_score']}/100 (zxcvbn score {report['zxcvbn_score']}/4)",
             f"Password length: {report['password_length']} characters", "",
             "Breach status:",
             f"  Result: {report['breach_status']['result']}",
             f"  Occurrences: {report['breach_status']['occurrences']}",
             f"  Risk: {report['breach_status']['risk']}"]
    if report["breach_status"]["note"]:
        lines.append(f"  Note: {report['breach_status']['note']}")
    policy = report["policy_compliance"]
    lines += ["", f"Policy compliance: {policy['overall']} ({policy['compliance_percentage']}%)",
              f"  {policy['note']}"]
    lines += [f"  - {r['requirement']}: {r['status']}" for r in policy["requirements"]]
    lines += ["", "Pattern detection results:"]
    lines += [f"  - {p['vulnerability']} ({p['severity']}): {p['why_it_matters']}"
              for p in report["pattern_detection"]] or ["  No predictable patterns detected."]
    lines += ["", "Estimated cracking times (theoretical estimates):"]
    lines += [f"  - {k}: {v}" for k, v in report["estimated_cracking_times_theoretical"].items()]
    if report["warnings"]:
        lines += ["", "Warnings:"] + [f"  - {w}" for w in report["warnings"]]
    lines += ["", "Recommended security improvements:"]
    lines += [f"  - {r}" for r in report["recommended_improvements"]] or ["  None."]
    lines += ["", report["disclaimer"]]
    return "\n".join(lines)


def is_report_sanitized(report_text, password):
    """True when neither the password nor any of its common hex hashes appear in the report."""
    import hashlib
    if not password:
        return True
    encoded = password.encode("utf-8")
    secrets = [password]
    for algorithm in ("sha1", "sha256", "md5"):
        digest = hashlib.new(algorithm, encoded).hexdigest()
        secrets += [digest, digest.upper()]
    if len(password) < 4:
        secrets = secrets[1:]  # very short strings can appear by coincidence; still check hashes
    return not any(secret in report_text for secret in secrets)
