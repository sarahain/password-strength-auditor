"""Command-line interface: python cli.py  (interactive)  or  python cli.py demo 3  (single command)."""

import getpass
import os
import sys
from pathlib import Path

from terminal.engine import HELP_TEXT, TerminalSession
from terminal.markup import to_ansi

REPORTS_DIR = Path(__file__).resolve().parent / "reports"
USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
BANNER = """[blue]+------------------------------------------------------------+
|  Password Strength Analyzer and Policy Auditor  (terminal)  |
+------------------------------------------------------------+[/]
Type [cyan]help[/] for commands, [cyan]about[/] for safe-use rules, [cyan]exit[/] to quit."""


def show(text):
    if text:
        print(to_ansi(text, USE_COLOR))


def handle(session, line):
    """Run one command line. Returns False when the user wants to exit."""
    result = session.execute(line)
    if result.get("needs_password"):
        try:
            password = getpass.getpass("Password (hidden): ")
        except (EOFError, KeyboardInterrupt):
            print()
            return True
        show(session.analyze(password))
        del password
        return True
    if result.get("clear"):
        print("\033[2J\033[H", end="")
    show(result["output"])
    if result.get("download"):
        REPORTS_DIR.mkdir(exist_ok=True)
        path = REPORTS_DIR / result["download"]["filename"]
        path.write_text(result["download"]["content"], encoding="utf-8")
        show(f"Saved to [cyan]{path}[/]")
    return not result.get("exit")


def main(argv):
    session = TerminalSession()
    if argv:
        handle(session, " ".join(argv))
        return
    show(BANNER)
    while True:
        try:
            line = input(to_ansi("[blue]psa>[/] ", USE_COLOR))
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not handle(session, line):
            break


if __name__ == "__main__":
    main(sys.argv[1:])
