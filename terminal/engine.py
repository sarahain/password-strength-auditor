"""Command engine: parses terminal commands and returns marked-up text output."""

import math
import shlex
from dataclasses import asdict, fields
from datetime import datetime

from analyzer import MAX_PASSWORD_LENGTH, validate_password_input
from analyzer.breach_checker import STATUS_FOUND, check_breach, simulated_breach_result
from analyzer.hash_testing import (PBKDF2_ITERATIONS, detect_cracking_tools, generate_salt, load_synthetic_samples,
                                   pbkdf2_hash, run_external_tool_demo, run_hash_comparison, salted_sha256_hash,
                                   sha256_hash, theoretical_gpu_estimates, truncate_hash)
from analyzer.pattern_detector import detect_patterns
from analyzer.policy_checker import FAIL, PASS, PolicyConfig, evaluate_policy
from analyzer.report_generator import build_report, report_to_json, report_to_text
from analyzer.strength_analyzer import analyze_strength, apply_context
from terminal.markup import escape

SCORE_COLORS = {"Very Weak": "red", "Weak": "orange", "Moderate": "yellow", "Strong": "green",
                "Very Strong": "green"}
STATUS_COLORS = {PASS: "green", FAIL: "red", "Unavailable": "yellow"}
POLICY_OPTIONS = {
    "min_length": "min_length", "upper": "require_uppercase", "lower": "require_lowercase",
    "digit": "require_digit", "special": "require_special", "common": "check_common",
    "patterns": "check_patterns", "breach": "check_breach",
}
BAR_WIDTH = 30

HELP_TEXT = """[bold]Commands[/]
  [cyan]about[/]                     Project overview, workflow, and safe-use rules
  [cyan]analyze[/]                   Analyze a password (masked prompt, nothing is stored)
  [cyan]demo[/]                      List the synthetic demonstration examples
  [cyan]demo <n> [--simulated][/]    Analyze example n (optionally with a SIMULATED breach response)
  [cyan]results[/]                   Show the latest analysis again
  [cyan]policy[/]                    Show the policy configuration and compliance audit
  [cyan]policy set <opt> <val>[/]    opt: min_length | upper | lower | digit | special | common | patterns | breach
  [cyan]policy reset[/]              Restore the default classroom policy
  [cyan]hashlab[/]                   Hashing concepts and plaintext vs hash example (synthetic)
  [cyan]hashlab run[/]               Measure SHA-256, salted SHA-256, and PBKDF2 on synthetic passwords
  [cyan]hashlab tool <name>[/]       Run hashcat or john on synthetic fixtures (if installed)
  [cyan]report [txt|json][/]         Show the sanitized security report
  [cyan]export [txt|json][/]         Save or download the sanitized report
  [cyan]clear[/]                     Clear analysis results
  [cyan]cls[/]                       Clear the screen
  [cyan]help[/]                      Show this help
  [cyan]exit[/]                      Quit (command-line app)"""

ABOUT_TEXT = """[bold]Password Strength Analyzer and Policy Auditor[/]
Team: Jandry Estrada, Lorena Ramirez, Franz Gonzales, Sarah Ainani, Karl Lizaire

[bold]Workflow[/]
  Password Input -> Password Analyzer -> Strength Analysis + Pattern Detection + Breach Check
                 -> Policy Check -> Controlled Hash Testing -> Compliance Report

[bold]Safe use[/]
  [orange]Do not enter active personal passwords into untrusted or remotely hosted applications.[/]
  Use [cyan]demo[/] examples for classroom presentations.
  Passwords are never stored, logged, or written to reports.
  Only the first 5 characters of the SHA-1 hash are sent to the breach API (k-anonymity).
  Cracking times are theoretical estimates, not guaranteed results.
  Run [cyan]clear[/] when you finish."""

HASH_CONCEPTS = """[bold]Hash Testing Lab[/] [dim](synthetic passwords only; never uses analyzed passwords)[/]

  [cyan]Hashing[/]      One-way function turning a password into a fixed-length digest. Systems store
               the digest and compare digests at login.
  [cyan]Plaintext[/]    Readable password. A stolen hash forces attackers to guess and hash each guess.
  [cyan]SHA-256[/]      Fast general-purpose hash. Fast = billions of guesses per second on GPUs.
  [cyan]Salt[/]         Random value per password: identical passwords get different hashes and
               precomputed (rainbow) tables stop working.
  [cyan]PBKDF2[/]       Repeats the hash many times (100,000 here) so every guess is expensive.
               Password-specific algorithms (PBKDF2, bcrypt, scrypt, Argon2) are slow on purpose.
  [cyan]Strength[/]     Offline attack time = guesses needed (strength) x cost per guess (algorithm).
  [cyan]Tools[/]        Hashcat and John the Ripper perform offline guessing; defenders use them to
               audit their own password policies."""


def bar(fraction, color, width=BAR_WIDTH):
    filled = int(round(max(0.0, min(1.0, fraction)) * width))
    return f"[{color}]{'#' * filled}[/][dim]{'.' * (width - filled)}[/]"


def table(headers, rows):
    widths = [max(len(str(h)), *(len(str(r[i])) for r in rows)) for i, h in enumerate(headers)]
    line = "  " + "  ".join(f"[bold]{h:<{widths[i]}}[/]" for i, h in enumerate(headers))
    sep = "  " + "  ".join("-" * w for w in widths)
    body = ["  " + "  ".join(f"{str(c):<{widths[i]}}" for i, c in enumerate(r)) for r in rows]
    return "\n".join([line, sep] + body)


SHELL_COMMANDS = {"cd", "ls", "python", "python3", "pip", "pip3", "source", "sudo", "brew", "git", "rm", "pytest"}


class TerminalSession:
    """Holds sanitized results for one user session. The password itself is never kept."""

    def __init__(self, breach_checker=check_breach):
        self.breach_checker = breach_checker
        self.policy = PolicyConfig()
        self.results = None
        self.hash_rows = None
        self.samples = load_synthetic_samples()

    # ---------- dispatch ----------

    def execute(self, line):
        """Run a command. Returns dict with 'output' plus optional 'needs_password', 'clear', 'download'."""
        line = (line or "").strip()
        if not line:
            return {"output": ""}
        if len(line) > 200:
            return {"output": "[red]Command too long.[/]"}
        try:
            parts = shlex.split(line)
        except ValueError:
            return {"output": "[red]Could not parse command.[/]"}
        command, args = parts[0].lower(), parts[1:]
        handlers = {
            "help": lambda: HELP_TEXT, "about": lambda: ABOUT_TEXT, "demo": lambda: self.cmd_demo(args),
            "results": self.render_results, "policy": lambda: self.cmd_policy(args),
            "hashlab": lambda: self.cmd_hashlab(args), "report": lambda: self.cmd_report(args),
            "clear": self.cmd_clear,
        }
        if command == "analyze":
            return {"output": "", "needs_password": True}
        if command == "cls":
            return {"output": "", "clear": True}
        if command == "export":
            return self.cmd_export(args)
        if command in ("exit", "quit"):
            return {"output": "Goodbye.", "exit": True}
        if command not in handlers:
            message = f"[red]Unknown command:[/] {escape(command)}. Type [cyan]help[/]."
            if command in SHELL_COMMANDS:
                message += ("\n[dim]This prompt only runs app commands. Run setup commands such as "
                            "cd, python, and pip in your computer's Terminal app.[/]")
            return {"output": message}
        return {"output": handlers[command]()}

    # ---------- analysis ----------

    def analyze(self, password, demo_example=None, use_simulated_breach=False):
        error = validate_password_input(password)
        if error:
            return f"[red]{error}[/]"
        strength = analyze_strength(password)
        findings = detect_patterns(password, min_length=self.policy.min_length)
        if demo_example and use_simulated_breach:
            simulated = demo_example["simulated_breach"]
            breach = simulated_breach_result(simulated["found"], simulated.get("count"))
        else:
            breach = self.breach_checker(password)
        self.results = {"strength_raw": strength, "findings": findings, "breach": breach,
                        "analyzed_at": datetime.now(), "demo_label": demo_example["label"] if demo_example else None}
        return self.render_results()

    def current(self):
        if not self.results:
            return None
        profile = self.results["strength_raw"]["profile"]
        findings = [f for f in self.results["findings"] if f["type"] != "insufficient_length"]
        if profile["length"] < self.policy.min_length:
            findings.insert(0, {"type": "insufficient_length", "label": "Insufficient length", "severity": "high",
                                "explanation": "Short passwords have a small search space and can be exhausted "
                                               "quickly.",
                                "recommendation": f"Use at least {self.policy.min_length} characters; a passphrase "
                                                  "of several unrelated words is easy to remember."})
        breach = self.results["breach"]
        strength = apply_context(self.results["strength_raw"], len(findings), breach["status"] == STATUS_FOUND)
        policy = evaluate_policy(profile, findings, breach, self.policy)
        return {"strength": strength, "findings": findings, "breach": breach, "policy": policy,
                "analyzed_at": self.results["analyzed_at"], "demo_label": self.results["demo_label"]}

    def render_results(self):
        data = self.current()
        if not data:
            return "No analysis yet. Run [cyan]analyze[/] or [cyan]demo <n>[/]."
        strength, findings, breach = data["strength"], data["findings"], data["breach"]
        color = SCORE_COLORS[strength["classification"]]
        profile = strength["profile"]
        out = ["[bold]== Password Analysis ==[/]"]
        if data["demo_label"]:
            out.append(f"[dim]Synthetic example: {data['demo_label']}[/]")
        if breach["status"] == STATUS_FOUND:
            simulated = " [SIMULATED]" if breach["source"] == "simulated" else ""
            out.append(f"[red]!! BREACHED PASSWORD{escape(simulated)}: found in known breach records "
                       f"({breach['count']:,} occurrences). Not secure regardless of complexity.[/]")
        out += [
            f"  Security score   {bar(strength['security_score'] / 100, color)} "
            f"[{color}]{strength['security_score']}/100 {strength['classification']}[/]",
            f"  zxcvbn score     {bar(strength['zxcvbn_score'] / 4, color)} {strength['zxcvbn_score']}/4",
            f"  Length           {strength['length']} characters",
            f"  Est. guesses     10^{strength['guesses_log10']}",
            f"  Complexity       {profile['character_classes']}/4 character classes, charset {profile['charset_size']}, "
            f"~{profile['entropy_bits']} bits (brute-force upper bound)",
            "", "[bold]Estimated cracking times[/] [dim](theoretical estimates, not guaranteed)[/]",
        ]
        out += [f"  {name:<48} {value}" for name, value in strength["crack_times"].items()]
        breach_color = {"found": "red", "not_found": "green"}.get(breach["status"], "yellow")
        out += ["", "[bold]Breach status[/]",
                f"  [{breach_color}]{breach['message']}[/] Risk: {breach['risk']}"
                + (f" Occurrences: {breach['count']:,}" if breach["status"] == STATUS_FOUND else "")]
        if breach["detail"]:
            out.append(f"  [dim]{escape(breach['detail'])}[/]")
        out += [f"  - {a}" for a in breach["recommendations"]]
        out += ["", "[bold]Detected vulnerabilities[/]"]
        severity_colors = {"high": "red", "medium": "orange", "low": "yellow"}
        out += [f"  [{severity_colors[f['severity']]}]{f['label']} ({f['severity']})[/]: {f['explanation']}"
                for f in findings] or ["  [green]No predictable patterns detected.[/]"]
        if strength["warnings"]:
            out += ["", "[bold]Warnings[/]"] + [f"  [orange]{escape(w)}[/]" for w in strength["warnings"]]
        recommendations = list(dict.fromkeys([f["recommendation"] for f in findings] + strength["suggestions"]))
        out += ["", "[bold]Recommendations[/]"]
        out += [f"  - {escape(r)}" for r in recommendations] or ["  - No specific improvements needed."]
        out += ["", "[dim]Next: policy | report | export json[/]"]
        return "\n".join(out)

    # ---------- commands ----------

    def cmd_demo(self, args):
        examples = self.samples["demo_examples"]
        if not args:
            rows = [(i + 1, e["label"], e["description"]) for i, e in enumerate(examples)]
            return ("[bold]Synthetic demonstration examples[/] [dim](never real credentials)[/]\n"
                    + table(["#", "Example", "Description"], rows)
                    + "\n\nRun [cyan]demo <n>[/] or [cyan]demo <n> --simulated[/] (offline, SIMULATED breach data).")
        try:
            index = int(args[0]) - 1
            example = examples[index]
            if index < 0:
                raise IndexError
        except (ValueError, IndexError):
            return f"[red]Choose an example number from 1 to {len(examples)}.[/]"
        return self.analyze(example["password"], example, "--simulated" in args)

    def cmd_policy(self, args):
        if args[:1] == ["reset"]:
            self.policy = PolicyConfig()
            return "[green]Policy reset to defaults.[/]\n" + self.render_policy()
        if args[:1] == ["set"]:
            if len(args) != 3 or args[1] not in POLICY_OPTIONS:
                return "[red]Usage: policy set <" + "|".join(POLICY_OPTIONS) + "> <value>[/]"
            field_name, value = POLICY_OPTIONS[args[1]], args[2].lower()
            if field_name == "min_length":
                if not value.isdigit() or not 4 <= int(value) <= MAX_PASSWORD_LENGTH:
                    return f"[red]min_length must be a number from 4 to {MAX_PASSWORD_LENGTH}.[/]"
                setattr(self.policy, field_name, int(value))
            elif value in ("on", "true", "yes", "1"):
                setattr(self.policy, field_name, True)
            elif value in ("off", "false", "no", "0"):
                setattr(self.policy, field_name, False)
            else:
                return "[red]Value must be on or off.[/]"
            return f"[green]Updated {args[1]}.[/]\n" + self.render_policy()
        if args:
            return "[red]Usage: policy | policy set <opt> <val> | policy reset[/]"
        return self.render_policy()

    def render_policy(self):
        config = asdict(self.policy)
        reverse = {v: k for k, v in POLICY_OPTIONS.items()}
        settings = "  ".join(f"{reverse[f.name]}=[cyan]{'on' if config[f.name] is True else 'off' if config[f.name] is False else config[f.name]}[/]"
                             for f in fields(PolicyConfig))
        out = ["[bold]== Policy Auditor ==[/]",
               "[dim]Configurable classroom policy - not an official NIST or enterprise standard.[/]",
               f"  {settings}"]
        data = self.current()
        if not data:
            return "\n".join(out + ["", "No analysis yet. Run [cyan]analyze[/] or [cyan]demo <n>[/]."])
        policy = data["policy"]
        rows = [(r["Security requirement"], r["Requirement description"],
                 f"[{STATUS_COLORS[r['Status']]}]{r['Status']}[/]") for r in policy["rows"]]
        color = STATUS_COLORS[policy["overall"]]
        counts = {status: sum(1 for r in policy["rows"] if r["Status"] == status) for status in STATUS_COLORS}
        total = len(policy["rows"])
        out += ["", table(["Security requirement", "Requirement description", "Status"], rows), "",
                f"  Compliance  {bar(policy['compliance_percentage'] / 100, color)} {policy['compliance_percentage']}%",
                f"  Overall     [{color}]{policy['overall'].upper()}[/] - {policy['note']}", "",
                "[bold]Requirement results[/]"]
        out += [f"  {status:<12}{bar(count / total, STATUS_COLORS[status], 20)} {count}"
                for status, count in counts.items()]
        return "\n".join(out)

    def cmd_hashlab(self, args):
        if not args:
            example = self.samples["hash_lab"][0]["password"]
            salt = generate_salt()
            rows = [("Plaintext (synthetic)", example), ("SHA-256", sha256_hash(example)),
                    ("SHA-256 + random salt", salted_sha256_hash(example, salt)),
                    ("SHA-256 + another salt", salted_sha256_hash(example, generate_salt())),
                    (f"PBKDF2-SHA256 ({PBKDF2_ITERATIONS:,} it.)", truncate_hash(pbkdf2_hash(example, salt), 32))]
            return (HASH_CONCEPTS + "\n\n[bold]Plaintext vs hashed[/]\n" + table(["Representation", "Value"], rows)
                    + "\n\nRun [cyan]hashlab run[/] to measure hashing speed on this computer.")
        if args[0] == "run":
            return self.render_hash_experiment()
        if args[0] == "tool":
            return self.render_tool_demo(args[1].lower() if len(args) > 1 else None)
        return "[red]Usage: hashlab | hashlab run | hashlab tool <hashcat|john>[/]"

    def render_hash_experiment(self):
        self.hash_rows = run_hash_comparison(self.samples)
        rows = [(r["Sample"], r["Method"], f"{r['Measured ms per hash']:.4f}",
                 f"{r['Measured hashes per second (this CPU core)']:,}", r["Hash (truncated)"],
                 r["Theoretical time to reach estimate at measured rate"]) for r in self.hash_rows]
        out = ["[bold]== Controlled hashing experiment ==[/]",
               "[bold]Measured on this computer[/] [dim](actual timings from this run)[/]",
               table(["Sample", "Method", "ms/hash", "hashes/s", "Hash (truncated)",
                      "Theoretical time at measured rate"], rows), "",
               "[bold]Average measured time per method[/] [dim](log scale)[/]"]
        methods = {}
        for r in self.hash_rows:
            methods.setdefault(r["Method"], []).append(r["Measured ms per hash"])
        averages = {m: sum(v) / len(v) for m, v in methods.items()}
        low, high = math.log10(min(averages.values())), math.log10(max(averages.values()))
        for method, avg in averages.items():
            fraction = (math.log10(avg) - low) / (high - low) if high > low else 1
            out.append(f"  {method:<36}{bar(0.05 + 0.95 * fraction, 'blue', 24)} {avg:.4f} ms")
        theory = theoretical_gpu_estimates(self.samples)
        out += ["", "[bold]Theoretical resistance[/] [dim](not measured; assumes 10 billion SHA-256 guesses/s)[/]"]
        top = max(r["log10(estimated guesses)"] for r in theory) or 1
        colors = {"Weak": "orange", "Moderate": "yellow", "Strong": "green"}
        for r in theory:
            out.append(f"  {r['Sample']:<20}{bar(r['log10(estimated guesses)'] / top, colors.get(r['Strength level'], 'blue'), 24)}"
                       f" 10^{r['log10(estimated guesses)']} guesses -> "
                       f"{r['Theoretical time at 10 billion SHA-256 guesses/second']}")
        return "\n".join(out)

    def render_tool_demo(self, tool):
        installed = {name: path for name, path in detect_cracking_tools().items() if path}
        if tool not in ("hashcat", "john"):
            names = ", ".join(installed) or "none installed"
            return f"[red]Usage: hashlab tool <hashcat|john>[/] (installed: {names})"
        result = run_external_tool_demo(tool, self.samples)
        if not result["executed"]:
            return f"[yellow]{result['message']}[/] No external tool output was produced."
        return (f"[green]{result['message']}[/]\nDictionary attack on SHA-256 hashes of the 3 synthetic lab passwords "
                f"with the synthetic wordlist. Actual {tool} output:\n[dim]{escape(result['output']) or '(no output)'}[/]")

    def build_report(self):
        data = self.current()
        if not data:
            return None
        return build_report(data["strength"], data["findings"], data["breach"], data["policy"],
                            data["analyzed_at"], data["demo_label"])

    def cmd_report(self, args):
        report = self.build_report()
        if not report:
            return "No analysis yet. Run [cyan]analyze[/] or [cyan]demo <n>[/]."
        text = report_to_json(report) if args[:1] == ["json"] else report_to_text(report)
        return escape(text) + "\n\n[dim]Sanitized: contains no password or hash. Use export txt|json to save.[/]"

    def cmd_export(self, args):
        report = self.build_report()
        if not report:
            return {"output": "No analysis yet. Run [cyan]analyze[/] or [cyan]demo <n>[/]."}
        fmt = args[0].lower() if args else "json"
        if fmt not in ("txt", "json"):
            return {"output": "[red]Usage: export [txt|json][/]"}
        content = report_to_json(report) if fmt == "json" else report_to_text(report)
        filename = f"password_report_{self.results['analyzed_at'].strftime('%Y%m%d_%H%M%S')}.{fmt}"
        return {"output": f"[green]Sanitized report ready:[/] {filename}",
                "download": {"filename": filename, "content": content}}

    def cmd_clear(self):
        self.results = None
        return "[green]Results cleared.[/]"
