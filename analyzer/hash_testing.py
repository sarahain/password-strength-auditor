"""Controlled hashing experiments that use ONLY project-generated synthetic passwords."""

import hashlib
import json
import math
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from zxcvbn import zxcvbn

SAMPLES_PATH = Path(__file__).resolve().parent.parent / "data" / "synthetic_samples.json"
PBKDF2_ITERATIONS = 100_000
FIXED_DEMO_SALT = b"synthetic-demo-salt"  # fixed only so lab output is reproducible
ASSUMED_GPU_SHA256_RATE = 1e10  # theoretical attacker rate (guesses/second), not measured
SECONDS_PER_YEAR = 365.25 * 24 * 3600


def load_synthetic_samples(path=SAMPLES_PATH):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def sha256_hash(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def salted_sha256_hash(password, salt):
    return hashlib.sha256(salt + password.encode("utf-8")).hexdigest()


def pbkdf2_hash(password, salt, iterations=PBKDF2_ITERATIONS):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def generate_salt(length=16):
    return os.urandom(length)


def truncate_hash(hex_digest, visible=16):
    return hex_digest[:visible] + "..."


def measure_seconds_per_hash(hash_function, repeats):
    start = time.perf_counter()
    for _ in range(repeats):
        hash_function()
    return (time.perf_counter() - start) / repeats


def format_duration(seconds):
    if seconds < 1:
        return "less than a second"
    for unit, size in (("years", SECONDS_PER_YEAR), ("days", 86400), ("hours", 3600), ("minutes", 60)):
        if seconds >= size:
            value = seconds / size
            if unit == "years" and value >= 1e6:
                return f"{value:.1e} years"
            return f"{value:,.1f} {unit}"
    return f"{seconds:,.1f} seconds"


def run_hash_comparison(samples=None, pbkdf2_iterations=PBKDF2_ITERATIONS):
    """Hash each synthetic lab sample with three methods and record measured timings."""
    samples = samples or load_synthetic_samples()
    rows = []
    for sample in samples["hash_lab"]:
        password = sample["password"]
        guesses = float(zxcvbn(password)["guesses"])
        methods = [
            ("SHA-256", lambda: sha256_hash(password), 2000),
            ("Salted SHA-256", lambda: salted_sha256_hash(password, FIXED_DEMO_SALT), 2000),
            (f"PBKDF2-SHA256 ({pbkdf2_iterations:,} iterations)",
             lambda: pbkdf2_hash(password, FIXED_DEMO_SALT, pbkdf2_iterations), 3),
        ]
        for method_name, hash_function, repeats in methods:
            seconds = measure_seconds_per_hash(hash_function, repeats)
            local_rate = 1 / seconds if seconds > 0 else float("inf")
            rows.append({
                "Sample": sample["label"],
                "Strength level": sample["strength_level"],
                "Method": method_name,
                "Hash (truncated)": truncate_hash(hash_function()),
                "Measured ms per hash": round(seconds * 1000, 4),
                "Measured hashes per second (this CPU core)": round(local_rate),
                "zxcvbn estimated guesses": guesses,
                "Theoretical time to reach estimate at measured rate": format_duration(guesses / local_rate),
            })
    return rows


def theoretical_gpu_estimates(samples=None):
    """Theoretical (not measured) fast-hash attack estimates at an assumed GPU rate."""
    samples = samples or load_synthetic_samples()
    rows = []
    for sample in samples["hash_lab"]:
        guesses = float(zxcvbn(sample["password"])["guesses"])
        rows.append({
            "Sample": sample["label"],
            "Strength level": sample["strength_level"],
            "log10(estimated guesses)": round(math.log10(max(guesses, 1)), 2),
            "Theoretical time at 10 billion SHA-256 guesses/second": format_duration(
                guesses / ASSUMED_GPU_SHA256_RATE),
        })
    return rows


def detect_cracking_tools():
    return {"hashcat": shutil.which("hashcat"), "john": shutil.which("john")}


def run_external_tool_demo(tool, samples=None, timeout=60):
    """
    Run hashcat or John the Ripper against SHA-256 hashes of the synthetic lab passwords
    using a synthetic wordlist from the project fixtures. Returns actual tool output.
    """
    samples = samples or load_synthetic_samples()
    tool_path = detect_cracking_tools().get(tool)
    if not tool_path:
        return {"executed": False, "tool": tool, "message": f"{tool} is not installed; demonstration skipped."}

    with tempfile.TemporaryDirectory(prefix="synthetic_hash_lab_") as work_dir:
        hash_file = Path(work_dir) / "synthetic_hashes.txt"
        wordlist_file = Path(work_dir) / "synthetic_wordlist.txt"
        hash_file.write_text("\n".join(sha256_hash(s["password"]) for s in samples["hash_lab"]) + "\n")
        wordlist_file.write_text("\n".join(samples["synthetic_wordlist"]) + "\n")

        if tool == "hashcat":
            potfile = Path(work_dir) / "hashcat.pot"
            commands = [[tool_path, "-m", "1400", "-a", "0", "--potfile-path", str(potfile), "--force",
                         "--quiet", str(hash_file), str(wordlist_file)],
                        [tool_path, "-m", "1400", "--show", "--potfile-path", str(potfile), str(hash_file)]]
        else:
            potfile = Path(work_dir) / "john.pot"
            commands = [[tool_path, "--format=Raw-SHA256", f"--wordlist={wordlist_file}", f"--pot={potfile}",
                         str(hash_file)],
                        [tool_path, "--show", "--format=Raw-SHA256", f"--pot={potfile}", str(hash_file)]]
        outputs = []
        try:
            for command in commands:
                completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout, cwd=work_dir)
                outputs.append((completed.stdout + completed.stderr).strip())
        except (subprocess.TimeoutExpired, OSError) as error:
            return {"executed": False, "tool": tool, "message": f"{tool} could not complete: {type(error).__name__}"}
    return {"executed": True, "tool": tool, "message": "Tool executed on synthetic fixtures only.",
            "output": "\n\n".join(outputs)}
