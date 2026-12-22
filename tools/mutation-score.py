# CODEMAP FILE: tools/mutation-score.py
# Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
# Role: Reads the Stryker.NET JSON report and the floor in tests/SiteCheck.Tests/stryker-config.json, prints the score overall and per file, and fails with a plain message when the run crashed, the report is missing, malformed or empty, the floor is not a valid number, or the score is under the floor.
# Called by: .github/workflows/mutation.yml; by hand after a local run with --local (see docs/building.md, Mutation tests).
# Calls: Python standard library only.
# Invariants: Never passes quietly and never ends in a traceback. Exit 0 only when Stryker's exit code was given and is 0 (or --local was given on purpose), the report exists and is well formed, mutants were tested and the score is at or above the floor.
# Map: docs/CODEMAP.md. Read that file first for the run/load graph.
"""Check a Stryker.NET mutation report against the score floor.

Usage:
  python tools/mutation-score.py REPORT_JSON CONFIG_JSON STRYKER_EXIT_CODE [SUMMARY_MD]
  python tools/mutation-score.py REPORT_JSON CONFIG_JSON --local

--local is for a run on your own PC: you read Stryker's own output, so its exit code is not checked.
"""

import json
import math
import os
import sys
from collections import Counter

DETECTED = ("Killed", "Timeout")
UNDETECTED = ("Survived", "NoCoverage")
NOT_GIVEN = "not given"


def fail(message):
    print(f"::error::{message}")
    print(f"FAILED: {message}")
    sys.exit(1)


def read_floor(config_path):
    try:
        with open(config_path, encoding="utf-8") as f:
            config = json.load(f)
    except (OSError, ValueError) as e:
        fail(f"Could not read the Stryker config {config_path}: {e}")
    try:
        floor = config["stryker-config"]["thresholds"]["break"]
    except (KeyError, TypeError):
        fail(f"The Stryker config {config_path} has no stryker-config.thresholds.break value, so there is no score floor to check.")
    # bool is a subclass of int in Python, so it is refused by name. Text such as "28" is refused too.
    if isinstance(floor, bool) or not isinstance(floor, (int, float)):
        fail(f"The score floor (thresholds.break) in {config_path} is {floor!r}. It must be a plain number, not text or true/false.")
    if not math.isfinite(floor) or floor < 1 or floor > 100:
        fail(f"The score floor (thresholds.break) in {config_path} is {floor!r}. It must be at least 1 and at most 100.")
    return float(floor)


def read_report(report_path, stryker_exit):
    if not os.path.isfile(report_path):
        fail(
            f"Stryker.NET did not write its report at {report_path} (Stryker exit code: {stryker_exit}). "
            "The run crashed or stopped early, so no score was measured. Read the Stryker step log above."
        )
    try:
        with open(report_path, encoding="utf-8") as f:
            report = json.load(f)
    except (OSError, ValueError) as e:
        fail(f"The Stryker.NET report at {report_path} could not be read ({e}), so no score was measured.")
    if not isinstance(report, dict) or not isinstance(report.get("files"), dict):
        fail(f"The Stryker.NET report at {report_path} has no 'files' table, so no score was measured. It is not a Stryker mutation report.")
    files = report["files"]
    for path, data in files.items():
        if not isinstance(data, dict) or not isinstance(data.get("mutants"), list):
            fail(f"The Stryker.NET report at {report_path} has no mutant list for {path}, so no score was measured.")
        for i, m in enumerate(data["mutants"]):
            if not isinstance(m, dict) or not isinstance(m.get("status"), str):
                fail(f"Mutant {i + 1} for {path} in the Stryker.NET report at {report_path} has no status, so no score was measured.")
    return files


def main(argv):
    if len(argv) < 3:
        fail("Usage: mutation-score.py REPORT_JSON CONFIG_JSON STRYKER_EXIT_CODE [SUMMARY_MD], or REPORT_JSON CONFIG_JSON --local")
    report_path, config_path = argv[1], argv[2]
    local = len(argv) > 3 and argv[3] == "--local"
    stryker_exit = NOT_GIVEN if local or len(argv) < 4 else argv[3]
    summary_path = argv[4] if len(argv) > 4 and not local else ""

    floor = read_floor(config_path)
    files = read_report(report_path, stryker_exit)

    total = Counter()
    rows = []
    for path, data in sorted(files.items()):
        counts = Counter(m["status"] for m in data["mutants"])
        total.update(counts)
        detected = sum(counts[s] for s in DETECTED)
        valid = detected + sum(counts[s] for s in UNDETECTED)
        score = 100.0 * detected / valid if valid else None
        rows.append((os.path.basename(path), detected, counts["Survived"], counts["NoCoverage"], score))

    detected = sum(total[s] for s in DETECTED)
    valid = detected + sum(total[s] for s in UNDETECTED)
    if valid == 0:
        fail(
            f"The Stryker.NET report at {report_path} has no tested mutants (statuses seen: {dict(total)}). "
            "A run that tests nothing proves nothing, so this counts as a failure."
        )
    score = 100.0 * detected / valid

    lines = [
        f"Mutation score: {score:.2f}% ({detected} of {valid} mutants caught; floor {floor:g}%)",
        f"Statuses: {dict(sorted(total.items()))}",
        f"Stryker exit code: {stryker_exit}",
        "",
        "| File | Caught | Survived | No test reaches it | Score |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for name, d, s, n, sc in rows:
        lines.append(f"| {name} | {d} | {s} | {n} | {'n/a' if sc is None else f'{sc:.2f}%'} |")
    text = "\n".join(lines)
    print(text)
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as f:
                f.write("## Mutation tests (SiteCheck.Core)\n\n" + text + "\n")
        except OSError as e:
            print(f"::warning::Could not write the run summary to {summary_path} ({e}). The score above is still checked.")

    if score < floor:
        fail(
            f"The mutation score fell to {score:.2f}%, under the floor of {floor:g}%. "
            "A change removed or weakened a test, or added code no test checks. "
            "Open the mutation-report artifact, find the Survived mutants in the files you changed, and add tests that catch them."
        )
    if local:
        print(f"Passed (local mode, Stryker's exit code not checked): {score:.2f}% is at or above the floor of {floor:g}%.")
        return
    if stryker_exit == NOT_GIVEN:
        fail(
            "Stryker.NET's exit code was not given, so this check cannot tell whether the run had an error. "
            "Pass it as the third argument, or pass --local for a run on your own PC."
        )
    if stryker_exit != "0":
        fail(
            f"Stryker.NET exited with code {stryker_exit}. Either the score is under the floor of {floor:g}% "
            "or the run had an error. Read the Stryker step log above."
        )
    print(f"Passed: {score:.2f}% is at or above the floor of {floor:g}%.")


if __name__ == "__main__":
    main(sys.argv)
