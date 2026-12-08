# Testing Guide

Every way to test the project, from automated tests to a full manual walkthrough.
Use only the synthetic demo passwords or made-up passwords. Do not type anyone's real password.

## 1. Setup (Mac Terminal app)

```bash
cd password-strength-auditor
python3 -m venv .venv            # if this fails on a very new Python, use: python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 2. Automated tests (Mac Terminal app)

```bash
python -m pytest -v                          # full suite, expect "64 passed"
python -m pytest tests/test_breach.py -v     # one module
python -m pytest -k policy -v                # tests whose name contains "policy"
```

| File | What it checks |
|---|---|
| `test_strength.py` | Empty, short, long (over 72 and over 128 characters), and Unicode input; scores; breach cap |
| `test_patterns.py` | Sequences, repeats, keyboard patterns, dates, substitutions, dictionary and common passwords |
| `test_breach.py` | k-anonymity prefix, response parsing, found/not found, timeouts and API errors (mocked) |
| `test_policy.py` | Default and custom policies, unavailable breach status blocks full compliance |
| `test_hashing.py` | SHA-256, salted SHA-256, PBKDF2, synthetic-only hash lab |
| `test_reports.py` | TXT/JSON reports never contain the password, matched text, or hash |
| `test_terminal.py` | Every command, the web server API, and that the password never appears in output |

The breach API is mocked in tests, so no internet connection is needed.

## 3. Start the app

| Version | Command (Mac Terminal app) | Then |
|---|---|---|
| Website | `python server.py` | Open http://127.0.0.1:8000 and leave Terminal open |
| Terminal | `python cli.py` | Type commands at `psa>`; `exit` quits |
| One command | `python cli.py demo 9` | Runs one command and exits |

Commands like `cd`, `python`, and `pip` go in the Mac Terminal app. The `psa>` prompt on the website only runs
the app commands below. The **Command Key** on the right side of the website lists them; click any entry to run it.

## 4. Manual test checklist (type at `psa>`)

| # | Type | Expected result |
|---|---|---|
| 1 | `help` | List of all commands |
| 2 | `about` | Team names, workflow, and safe-use rules |
| 3 | `demo` | Nine labeled synthetic examples |
| 4 | `demo 1` through `demo 9` | Example 1 is Very Weak; example 9 is Very Strong (100/100) |
| 5 | `demo 4 --simulated` | "BREACHED PASSWORD (SIMULATED)", score capped at Very Weak |
| 6 | `demo 9 --simulated` | Not found in known breach records (SIMULATED) |
| 7 | `analyze`, then type `password123` | Hidden input; Very Weak; common-password and word+number findings; live breach result |
| 8 | `analyze`, then type `qwerty2024!` | Keyboard pattern and year findings |
| 9 | `analyze`, then type `P@55w0rd` | Leet substitution and short-length findings |
| 10 | `analyze`, then type `aaaaaa111` | Repeated characters finding |
| 11 | `analyze`, then type `correct-horse-battery-staple-river` | Long passphrase, high score |
| 12 | `analyze`, then press Enter with nothing | Empty password is rejected |
| 13 | `analyze`, then press `Esc` (website) | Password prompt is cancelled |
| 14 | `results` | Last result shown again, without the password |
| 15 | `policy` | Pass/fail table, compliance %, overall result |
| 16 | `policy set min_length 20`, then `policy` | Length rule now fails for shorter passwords |
| 17 | `policy set special off`, then `policy` | Special-character rule is removed from the table |
| 18 | `policy reset` | Default classroom policy (minimum length 12) |
| 19 | `hashlab` | Explanation of hashing, salt, SHA-256, PBKDF2 |
| 20 | `hashlab run` | Measured SHA-256 vs salted vs PBKDF2 times and theoretical estimates |
| 21 | `hashlab tool hashcat` | Runs Hashcat on synthetic hashes, or says it is not installed |
| 22 | `report` / `report json` | Sanitized report with no password or hash |
| 23 | `export txt` / `export json` | Website downloads the file; terminal saves it to `reports/` |
| 24 | `clear`, then `results` | Results erased |
| 25 | `cls` or `Ctrl+L` | Screen cleared |
| 26 | `cd folder` | "Unknown command" plus a hint to use the Mac Terminal app |

Website extras: `Tab` completes commands, `Up`/`Down` scroll through history, and the sidebar and Command Key
buttons run commands with one click.

## 5. Privacy checks

1. After `analyze`, look through the screen, `results`, and `report json`: the password never appears.
2. Downloaded reports in `reports/` or your Downloads folder contain no password and no hash.
3. The Terminal running `python server.py` prints nothing when you submit a password (request logging is off).
4. Turn off Wi-Fi and run `analyze`: breach status shows "Breach status unavailable", never "safe".
5. From another device on the same Wi-Fi, http://YOUR-MAC-IP:8000 does not load (server listens on 127.0.0.1 only).
