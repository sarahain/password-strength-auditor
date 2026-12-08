"""Localhost web terminal: python server.py  then open http://127.0.0.1:8000"""

import argparse
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from terminal.engine import TerminalSession
from terminal.markup import to_html

WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC_FILES = {"/": ("index.html", "text/html"), "/terminal.css": ("terminal.css", "text/css"),
                "/terminal.js": ("terminal.js", "application/javascript")}
MAX_BODY_BYTES = 4096
MAX_SESSIONS = 50

sessions = {}
sessions_lock = threading.Lock()


def get_session(session_id, breach_checker=None):
    with sessions_lock:
        if session_id not in sessions:
            if len(sessions) >= MAX_SESSIONS:
                sessions.pop(next(iter(sessions)))
            sessions[session_id] = TerminalSession(breach_checker) if breach_checker else TerminalSession()
        return sessions[session_id]


class TerminalHandler(BaseHTTPRequestHandler):
    breach_checker = None

    def log_message(self, format, *args):
        pass  # request bodies may contain passwords; do not log anything

    def send_json(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path not in STATIC_FILES:
            self.send_error(404)
            return
        filename, content_type = STATIC_FILES[self.path]
        body = (WEB_DIR / filename).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/api/command":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY_BYTES:
            self.send_json({"output": to_html("[red]Request too large.[/]")}, 413)
            return
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json({"output": to_html("[red]Invalid request.[/]")}, 400)
            return
        session_id = data.get("session_id")
        if not isinstance(session_id, str) or not 16 <= len(session_id) <= 64:
            session_id = secrets.token_hex(16)
        session = get_session(session_id, self.breach_checker)

        if data.get("mode") == "password":
            password = data.get("password")
            output = session.analyze(password if isinstance(password, str) else "")
            del password, data
            result = {"output": output}
        else:
            result = session.execute(str(data.get("command", "")))
        result["output"] = to_html(result["output"])
        result["session_id"] = session_id
        self.send_json(result)


def create_server(port=8000, breach_checker=None):
    TerminalHandler.breach_checker = staticmethod(breach_checker) if breach_checker else None
    return ThreadingHTTPServer(("127.0.0.1", port), TerminalHandler)


def main():
    parser = argparse.ArgumentParser(description="Localhost web terminal")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    server = create_server(args.port)
    print(f"Web terminal running at http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
