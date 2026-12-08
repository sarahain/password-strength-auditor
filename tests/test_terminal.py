import json
import threading
import urllib.request

import pytest

from analyzer.breach_checker import simulated_breach_result
from server import create_server
from terminal.engine import TerminalSession
from terminal.markup import strip, to_html

SECRET = "Orchid#Basalt93x"


def offline_breach(password):
    return {"status": "unavailable", "count": None, "risk": "Unknown", "message": "Breach status unavailable.",
            "detail": "", "recommendations": [], "source": "live"}


@pytest.fixture
def session():
    return TerminalSession(breach_checker=offline_breach)


def test_help_and_unknown_command(session):
    assert "analyze" in session.execute("help")["output"]
    assert "Unknown command" in session.execute("rm -rf /")["output"]


def test_shell_command_gets_terminal_hint(session):
    output = session.execute("cd password-strength-auditor")["output"]
    assert "Unknown command" in output and "Terminal app" in output
    assert "Terminal app" not in session.execute("what")["output"]


def test_analyze_requests_masked_password(session):
    assert session.execute("analyze")["needs_password"] is True


def test_analyze_does_not_keep_password(session):
    output = strip(session.analyze(SECRET))
    assert "Breach status unavailable" in output
    assert SECRET not in output
    assert SECRET not in repr(session.__dict__)


def test_empty_password_rejected(session):
    assert "Please enter a password" in session.analyze("")


def test_demo_simulated_is_labeled(session):
    output = strip(session.execute("demo 4 --simulated")["output"])
    assert "SIMULATED" in output and "BREACHED" in output
    assert "invalid" not in output.lower()
    assert "Choose an example" in session.execute("demo 99")["output"]


def test_policy_set_changes_audit(session):
    session.execute("demo 9")
    output = strip(session.execute("policy set min_length 30")["output"])
    assert "At least 30 characters" in output
    assert "Choose" not in output
    assert "must be a number" in session.execute("policy set min_length abc")["output"]


def test_export_report_is_sanitized(session):
    session.analyze(SECRET)
    result = session.execute("export json")
    report = json.loads(result["download"]["content"])
    assert SECRET not in result["download"]["content"]
    assert report["breach_status"]["result"] == "Breach status unavailable."


def test_markup_escapes_html():
    assert to_html("<script>[red]x[/]") == '&lt;script&gt;<span class="t-red">x</span>'


def test_web_server_command_and_password_flow():
    server = create_server(port=0, breach_checker=lambda password: simulated_breach_result(False))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def post(payload):
        request = urllib.request.Request(base + "/api/command", data=json.dumps(payload).encode(),
                                         headers={"Content-Type": "application/json"})
        return json.loads(urllib.request.urlopen(request, timeout=10).read())

    try:
        assert b"terminal.js" in urllib.request.urlopen(base + "/", timeout=10).read()
        first = post({"command": "analyze"})
        assert first["needs_password"] is True
        analyzed = post({"session_id": first["session_id"], "mode": "password", "password": SECRET})
        assert SECRET not in analyzed["output"]
        assert "Not found in known breach records" in analyzed["output"]
        report = post({"session_id": first["session_id"], "command": "report"})
        assert "Security score" in report["output"] and SECRET not in report["output"]
    finally:
        server.shutdown()
        server.server_close()
