"""Have I Been Pwned Pwned Passwords lookup using k-anonymity (only a 5-char SHA-1 prefix is sent)."""

import hashlib

import requests

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
REQUEST_TIMEOUT_SECONDS = 5
USER_AGENT = "Password-Strength-Analyzer-Policy-Auditor-Student-Project"

STATUS_FOUND = "found"
STATUS_NOT_FOUND = "not_found"
STATUS_UNAVAILABLE = "unavailable"


def sha1_prefix_suffix(password):
    """Hash locally and split into the 5-char prefix (sent) and suffix (kept local)."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def parse_range_response(response_text, suffix):
    """Return the breach count for the suffix in an API range response (0 if absent)."""
    suffix = suffix.upper()
    for line in response_text.splitlines():
        parts = line.strip().split(":")
        if len(parts) != 2:
            continue
        if parts[0].upper() == suffix:
            try:
                return int(parts[1])
            except ValueError:
                return 0
    return 0


def classify_breach_risk(count):
    if count >= 1000:
        return "Critical"
    if count >= 10:
        return "High"
    if count >= 1:
        return "Elevated"
    return "No known exposure"


def _result(status, count=None, source="live", detail=""):
    if status == STATUS_FOUND:
        message = "Found in known data breach records."
        risk = classify_breach_risk(count or 0)
        actions = [
            "Do not use this password anywhere.",
            "Change it immediately on every account where it is used.",
            "Enable multi-factor authentication on affected accounts.",
        ]
    elif status == STATUS_NOT_FOUND:
        message = "Not found in known breach records."
        risk = "No known exposure"
        actions = ["Not being found does not guarantee security; keep the password unique to one account."]
    else:
        message = "Breach status unavailable."
        risk = "Unknown"
        actions = ["Retry the breach check when an internet connection is available."]
    return {
        "status": status,
        "count": count,
        "risk": risk,
        "message": message,
        "detail": detail,
        "recommendations": actions,
        "source": source,
    }


def check_breach(password, session=None, timeout=REQUEST_TIMEOUT_SECONDS):
    """Query the Pwned Passwords range API. Never raises; failures return 'unavailable'."""
    if not password:
        return _result(STATUS_UNAVAILABLE, detail="No password supplied.")
    prefix, suffix = sha1_prefix_suffix(password)
    http = session or requests
    try:
        response = http.get(
            API_URL.format(prefix=prefix),
            headers={"Add-Padding": "true", "User-Agent": USER_AGENT},
            timeout=timeout,
        )
        response.raise_for_status()
        count = parse_range_response(response.text, suffix)
    except requests.Timeout:
        return _result(STATUS_UNAVAILABLE, detail="The breach API request timed out.")
    except requests.RequestException:
        return _result(STATUS_UNAVAILABLE, detail="The breach API could not be reached.")
    if count > 0:
        return _result(STATUS_FOUND, count=count)
    return _result(STATUS_NOT_FOUND, count=0)


def simulated_breach_result(found, count=None):
    """Clearly labeled simulated result for offline classroom demonstrations."""
    status = STATUS_FOUND if found else STATUS_NOT_FOUND
    result = _result(status, count=count if found else 0, source="simulated",
                     detail="SIMULATED response for demonstration - not a live API result.")
    return result
