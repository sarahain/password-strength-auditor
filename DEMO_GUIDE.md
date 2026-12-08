# Five-Minute Demonstration Guide

Use only the built-in synthetic examples. Do not type anyone's real password.

1. **Start (before class):** in the Mac Terminal app run `source .venv/bin/activate && python server.py`, then open
   http://127.0.0.1:8000. (Or use the terminal version, `python cli.py`. The commands are the same.)
   The **Command Key** on the right lists every command; click one to run it.
2. **Dashboard (0:00-0:45):** Click *Dashboard* (`about`). Explain the workflow and the safe-use rules.
3. **Password Analyzer (0:45-2:15):** Run `demo` to list the examples.
   - `demo 4`: Dictionary password. Low score, common-password findings, and a breach warning.
   - `demo 5`: Predictable substitutions. Leet substitutions and a year are detected.
   - `demo 9`: Strong random password. High score and "Not found in known breach records."
   - With no Wi-Fi, add `--simulated` (for example `demo 4 --simulated`). Point out the SIMULATED label.
   - Optional: click *Password Analyzer* (`analyze`) to show the masked prompt.
4. **Policy Auditor (2:15-3:00):** `policy` shows the table and compliance bar. Run `policy set min_length 20`
   so the strong example fails, then `policy set special off`, then `policy reset`.
5. **Hash Testing Lab (3:00-4:15):** `hashlab` explains the concepts. Then run `hashlab run` to compare the
   measured SHA-256 and PBKDF2 times and the theoretical estimates. If Hashcat is installed, run
   `hashlab tool hashcat`.
6. **Security Report (4:15-5:00):** `report` shows the report, and `export json` downloads it. Point out
   that it contains no password or hash. Finish with `clear`.
