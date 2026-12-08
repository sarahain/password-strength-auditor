# Password Strength Analyzer and Policy Auditor

We built a cybersecurity tool that evaluates password strength, detects weak and predictable patterns,
checks Have I Been Pwned breach records without sending the password, audits compliance with a configurable
classroom policy, demonstrates password hashing with synthetic data, and produces a sanitized security report.
It runs as a terminal app and as a localhost website with our own web terminal.

![Web terminal](assets/web_terminal.png)

## Run the localhost site

GitHub stores the code but does not host the site. The site runs on your own computer, so you download the
project and start it locally:

1. Download the project: click the green **Code** button above, then **Download ZIP** (unzip it), or run
   `git clone https://github.com/sarahain/password-strength-auditor.git`.
2. Open the Terminal app and run:

   ```bash
   cd password-strength-auditor
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   python server.py
   ```

3. Open **http://127.0.0.1:8000** in your browser. Keep the Terminal window open while you use the site,
   and press `Ctrl+C` in it to stop the server.

Next time, only run `cd password-strength-auditor && source .venv/bin/activate && python server.py`.
A downloaded ZIP unzips to `password-strength-auditor-main`, so `cd` into that folder instead.

New here? Follow [START_HERE.md](START_HERE.md) (Mac and Windows steps).

Type `help` at the `psa>` prompt or click any entry in the **Command Key** on the right. See
[TESTING.md](TESTING.md) for every way to test the project and [DEMO_GUIDE.md](DEMO_GUIDE.md) for a
five-minute presentation. For the terminal version, run `python cli.py` instead of `python server.py`.

## Team members

Jandry Estrada, Lorena Ramirez, Franz Gonzales, Sarah Ainani, and Karl Lizaire.

## Project objectives

- Evaluate password strength with zxcvbn and a documented 0-100 security score.
- Identify weak and predictable password patterns and explain why they are weak.
- Check known breach records privately with the k-anonymity range API.
- Audit passwords against a configurable policy and report compliance.
- Show how hashing choices (SHA-256, salting, PBKDF2) affect offline guessing, using synthetic passwords only.
- Generate a downloadable report that never contains the password or its hash.

## System architecture

```mermaid
flowchart LR
    A[Password Input] --> B[Password Analyzer]
    B --> C[Strength Analysis<br/>zxcvbn]
    B --> D[Pattern Detection<br/>regex + wordlists]
    B --> E[Breach Check<br/>HIBP k-anonymity]
    C --> F[Policy Check]
    D --> F
    E --> F
    F --> G[Controlled Hash Testing<br/>synthetic passwords only]
    G --> H[Compliance Report]
```

The Hash Testing Lab is intentionally separate: it only uses the synthetic passwords in
`data/synthetic_samples.json` and never receives user-entered passwords.

## Project structure

```text
password-strength-auditor/
├── cli.py                      Command-line app (interactive terminal)
├── server.py                   Localhost web server for the browser terminal (stdlib only)
├── terminal/
│   ├── engine.py               Shared command engine used by cli.py and server.py
│   └── markup.py               Color markup rendered as ANSI (CLI) or HTML (web)
├── web/                        In-house web terminal (index.html, terminal.css, terminal.js)
├── analyzer/
│   ├── __init__.py             Shared input validation (empty / max 128 characters)
│   ├── strength_analyzer.py    zxcvbn analysis, security score, classification
│   ├── pattern_detector.py     Weak-pattern detection and explanations
│   ├── breach_checker.py       Have I Been Pwned Pwned Passwords client
│   ├── policy_checker.py       Configurable policy compliance
│   ├── hash_testing.py         Synthetic hashing experiments, optional Hashcat/John demo
│   └── report_generator.py     Sanitized TXT/JSON reports
├── data/synthetic_samples.json Synthetic demo examples, hash-lab passwords, wordlist
├── tests/                      Pytest suite (external API mocked)
├── assets/                     Screenshots
├── DEMO_GUIDE.md               Five-minute presentation guide
├── TESTING.md                  Automated and manual test guide
├── requirements.txt
└── README.md
```

## Installation (macOS)

Requires Python 3.9 or newer (`python3 --version`). If needed, install it with `brew install python`.
If `python3 -m venv` fails on a pre-release Python, use an installed stable version such as `python3.13 -m venv .venv`.

```bash
cd password-strength-auditor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running the application

Two front ends share the same command engine and analysis modules.

**Terminal app**

```bash
source .venv/bin/activate
python cli.py              # interactive shell (prompt: psa>)
python cli.py demo 9       # run a single command and exit
```

Passwords are typed at a hidden `getpass` prompt. `export txt|json` saves sanitized reports to `reports/`.

**Localhost website with the built-in web terminal**

```bash
source .venv/bin/activate
python server.py           # http://127.0.0.1:8000  (use --port to change)
```

The site is a terminal designed for this project: a sidebar of section shortcuts (Dashboard, Password
Analyzer, Policy Auditor, Hash Testing Lab, Security Report), a Command Key panel listing what to type
(click an entry to run it, `-` to hide it), command history (Up/Down), Tab completion,
and a masked password prompt. The server binds to 127.0.0.1 only, logs nothing, and keeps only sanitized
results in memory per browser tab.

No GPU, API key, or paid service is required. Without internet access, breach status shows "Breach status
unavailable" and every other feature still works.

**Commands:** `help`, `about`, `analyze`, `demo [n] [--simulated]`, `results`, `policy`,
`policy set <min_length|upper|lower|digit|special|common|patterns|breach> <value>`, `policy reset`,
`hashlab`, `hashlab run`, `hashlab tool <hashcat|john>`, `report [txt|json]`, `export [txt|json]`,
`clear`, `cls`, `exit`.

## Modules

| Module | Responsibility |
|---|---|
| `strength_analyzer.py` | Runs zxcvbn, builds the character profile (classes, charset size, entropy upper bound), computes the security score and classification, and applies pattern and breach adjustments. |
| `pattern_detector.py` | Detects common passwords, number and letter sequences, repeated characters and groups, keyboard patterns, years and dates, leet substitutions, dictionary words, word+number structures, and insufficient length. Findings contain labels and explanations only, never the matched text. |
| `breach_checker.py` | Hashes with SHA-1 locally, sends only the 5-character prefix, compares suffixes locally, and handles timeouts and errors. |
| `policy_checker.py` | Evaluates the configurable policy from the character profile, pattern findings, and breach result. |
| `hash_testing.py` | SHA-256, salted SHA-256, and PBKDF2 on synthetic passwords; measured timings; theoretical estimates; optional Hashcat/John run on synthetic fixtures. |
| `terminal/engine.py` | Parses commands, keeps sanitized per-session results, renders text output with ASCII bars and tables. |
| `cli.py` / `server.py` | Terminal front end (ANSI colors, `getpass`) and localhost HTTP front end (JSON `/api/command`). |
| `report_generator.py` | Builds TXT and JSON reports and includes a sanitization check used by the tests. |

## Password scoring

1. **zxcvbn score (0-4)** and estimated guesses come directly from zxcvbn. zxcvbn evaluates at most 72
   characters; longer inputs (up to 128) are evaluated on the first 72 and flagged as a lower bound.
2. **Base security score (0-100)**:
   - 60 points for guess resistance: `min(log10(guesses) / 14, 1) * 60`
   - 25 points for length: `min(length / 16, 1) * 25`
   - 15 points for character variety: `(character classes used / 4) * 15`
   - Capped by zxcvbn score: 0 -> 25, 1 -> 45, 2 -> 65, 3 -> 85, 4 -> 100.
3. **Adjustments**: minus 5 points per detected pattern (maximum 25). A breached password is capped at 15
   and always classified Very Weak, regardless of complexity.
4. **Classification**: 0-19 Very Weak, 20-39 Weak, 40-59 Moderate, 60-79 Strong, 80-100 Very Strong.

Cracking times are zxcvbn's theoretical estimates for four attack scenarios (throttled online, unthrottled
online, slow offline hash, fast offline hash). They are not guaranteed results.

## Breach API

The app uses the free [Pwned Passwords range API](https://haveibeenpwned.com/API/v3#PwnedPasswords):

1. The password is hashed locally with SHA-1.
2. Only the first 5 hex characters are sent to `https://api.pwnedpasswords.com/range/{prefix}`, with the
   `Add-Padding` header so the response size does not reveal anything.
3. The API returns all suffixes for that prefix; the app compares the remaining 35 characters locally.
4. Timeouts (5 s), connection errors, and HTTP errors return "Breach status unavailable", never "safe".
5. A password that is not found is reported as "Not found in known breach records", not as secure.

Demonstration mode can optionally use simulated breach responses; these are labeled SIMULATED everywhere.

## Security and privacy

- Passwords are never stored, logged, written to disk, or transmitted in plaintext.
- The password prompt is masked and cleared right after submission. Only derived results (scores, character
  profile, findings) are kept in memory, and `clear` removes them.
- The web server listens on 127.0.0.1 only, disables request logging, and sends `Cache-Control: no-store`.
- Reports contain no password, no matched substrings, and no hash.
- Input is validated (empty input rejected, 128-character maximum).
- The app warns users not to enter active personal passwords into untrusted or remotely hosted apps.
- The Hash Testing Lab accepts no uploads, external hashes, or targets, and never uses user input.
- The policy is a configurable classroom policy. It does not certify NIST or enterprise compliance.

## Hash testing methodology

- Three synthetic passwords (weak, moderate, strong) are hashed with SHA-256, salted SHA-256, and
  PBKDF2-HMAC-SHA256 (100,000 iterations).
- Durations are measured with `time.perf_counter()` over repeated runs on the local CPU and shown as
  measured results.
- Theoretical estimates divide zxcvbn's guess estimate by the measured local rate, and separately by an
  assumed 10 billion SHA-256 guesses/second GPU rate. These are labeled theoretical.
- If Hashcat or John the Ripper is installed, the app can run a dictionary attack on SHA-256 hashes of the
  synthetic lab passwords with a synthetic wordlist in a temporary folder and shows the tool's real output.
  If neither tool is installed, the app says so and runs nothing.

## Testing

```bash
source .venv/bin/activate
python -m pytest -v        # 64 tests
```

[TESTING.md](TESTING.md) also has a 26-step manual checklist and privacy checks.

The suite covers empty, short, long, and Unicode passwords, repeated characters, sequences, dictionary and
strong passwords, policy and custom policy checks, terminal commands, the web server API flow, breach response parsing, API failures and timeouts
(mocked; no internet needed), synthetic hashing, report generation, and checks that reports contain no
sensitive data.

## Limitations

- zxcvbn estimates are heuristics. They are not real cracking results, and zxcvbn analyzes at most 72 characters.
- The common-password and dictionary lists come from zxcvbn's bundled English frequency lists.
- Breach checks need internet access, and the API only knows passwords that have appeared in breaches.
- Measured hashing speeds come from Python on one CPU core and are far slower than optimized GPU tools.
- The optional Hashcat/John demo depends on local installation (`brew install hashcat` or `brew install john-jumbo`).

## Future improvements

- Add bcrypt and Argon2 comparisons.
- Support custom organization wordlists for pattern detection.
- Add multilingual dictionaries.
- Add policy presets with clearly cited sources.
