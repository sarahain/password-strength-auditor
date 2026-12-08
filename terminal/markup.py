"""Tiny color markup used by the engine: [green]text[/]. Rendered as ANSI (CLI) or HTML (web)."""

import html
import re

TAG_REGEX = re.compile(r"\[(red|orange|yellow|green|blue|cyan|dim|bold)\](.*?)\[/\]", re.DOTALL)
ANSI_CODES = {"red": "31", "orange": "38;5;208", "yellow": "33", "green": "32", "blue": "34", "cyan": "36",
              "dim": "2", "bold": "1"}


def escape(text):
    """Neutralize user-influenced text so it cannot inject markup."""
    return str(text).replace("[", "(").replace("]", ")")


def to_ansi(text, use_color=True):
    if not use_color:
        return TAG_REGEX.sub(lambda m: m.group(2), text)
    return TAG_REGEX.sub(lambda m: f"\033[{ANSI_CODES[m.group(1)]}m{m.group(2)}\033[0m", text)


def to_html(text):
    escaped = html.escape(text)
    return TAG_REGEX.sub(lambda m: f'<span class="t-{m.group(1)}">{m.group(2)}</span>', escaped)


def strip(text):
    return TAG_REGEX.sub(lambda m: m.group(2), text)
