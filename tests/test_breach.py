from unittest.mock import MagicMock

import requests

from analyzer.breach_checker import (check_breach, parse_range_response, sha1_prefix_suffix,
                                     simulated_breach_result)

PASSWORD = "synthetic-test-password"
PREFIX, SUFFIX = sha1_prefix_suffix(PASSWORD)


def mock_session(text="", status_code=200, error=None):
    session = MagicMock()
    if error:
        session.get.side_effect = error
        return session
    response = MagicMock(status_code=status_code, text=text)
    response.raise_for_status.side_effect = (
        requests.HTTPError("server error") if status_code >= 400 else None)
    session.get.return_value = response
    return session


def test_known_sha1_prefix():
    assert sha1_prefix_suffix("password") == ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")


def test_parse_range_response_found_and_missing():
    body = f"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{SUFFIX}:42\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0"
    assert parse_range_response(body, SUFFIX) == 42
    assert parse_range_response(body, "A" * 35) == 0


def test_only_prefix_sent_to_api():
    session = mock_session(text=f"{SUFFIX}:7")
    check_breach(PASSWORD, session=session)
    url = session.get.call_args[0][0]
    assert url.endswith("/range/" + PREFIX)
    assert PASSWORD not in str(session.get.call_args)
    assert SUFFIX not in str(session.get.call_args)


def test_found_result():
    result = check_breach(PASSWORD, session=mock_session(text=f"{SUFFIX}:12345"))
    assert result["status"] == "found"
    assert result["count"] == 12345
    assert result["risk"] == "Critical"


def test_not_found_result_wording():
    result = check_breach(PASSWORD, session=mock_session(text="0018A45C4D1DEF81644B54AB7F969B88D65:3"))
    assert result["status"] == "not_found"
    assert result["message"] == "Not found in known breach records."


def test_padding_entry_with_zero_count_is_not_found():
    result = check_breach(PASSWORD, session=mock_session(text=f"{SUFFIX}:0"))
    assert result["status"] == "not_found"


def test_timeout_reports_unavailable():
    result = check_breach(PASSWORD, session=mock_session(error=requests.Timeout()))
    assert result["status"] == "unavailable"
    assert result["message"] == "Breach status unavailable."


def test_connection_error_and_http_error_report_unavailable():
    assert check_breach(PASSWORD, session=mock_session(error=requests.ConnectionError()))["status"] == "unavailable"
    assert check_breach(PASSWORD, session=mock_session(status_code=503))["status"] == "unavailable"


def test_simulated_result_is_labeled():
    result = simulated_breach_result(True, 500)
    assert result["source"] == "simulated"
    assert "SIMULATED" in result["detail"]
