# CODEMAP FILE: tools/mutation-score.py
# Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.4
# Role: Reads the Stryker.NET JSON report and the floor in tests/SiteCheck.Tests/stryker-config.json, prints the score overall and per file, and fails with a plain message when the run crashed, the report is missing or empty, or the score is under the floor.
# Called by: .github/workflows/mutation.yml; by hand after a local run (see docs/building.md, Mutation tests).
# Calls: Python standard library only.
# Invariants: Never passes quietly. Exit 0 only when Stryker exited 0, the report exists, mutants were tested and the score is at or above the floor.
# Map: docs/CODEMAP.md. Read that file first for the run/load graph.
"""Check a Stryker.NET mutation report against the score floor.

Usage: python tools/mutation-score.py REPORT_JSON CONFIG_JSON [STRYKER_EXIT_CODE] [SUMMARY_MD]
"""

import json
import math
import os
import sys
from collections import Counter

DETECTED = ("Killed", "Timeout")
UNDETECTED = ("Survived", "NoCoverage")


def fail(message):
    print(f"::error::{message}")
    print(f"FAILED: {message}")
    sys.exit(1)


def main(argv):
    if len(argv) < 3:
        fail("Usage: mutation-score.py REPORT_JSON CONFIG_JSON [STRYKER_EXIT_CODE] [SUMMARY_MD]")
    report_path, config_path = argv[1], argv[2]
    stryker_exit = argv[3] if len(argv) > 3 else "0"
    summary_path = argv[4] if len(argv) > 4 else ""

    try:
        with open(config_path, encoding="utf-8") as f:
            floor = float(json.load(f)["stryker-config"]["thresholds"]["break"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        fail(f"Could not read the score floor (thresholds.break) from {config_path}: {e}")
    if not math.isfinite(floor) or floor <= 0 or floor > 100:
        fail(f"The score floor (thresholds.break) in {config_path} is {floor!r}. It must be a number above 0 and at most 100.")

    if not os.path.isfile(report_path):
        fail(
            f"Stryker.NET did not write its report at {report_path} (Stryker exit code {stryker_exit}). "
            "The run crashed or stopped early, so no score was measured. Read the Stryker step log above."
        )
    try:
        with open(report_path, encoding="utf-8") as f:
            report = json.load(f)
        files = report["files"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        fail(f"The Stryker.NET report at {report_path} could not be read ({e}), so no score was measured.")

    total = Counter()
    rows = []
    for path, data in sorted(files.items()):
        counts = Counter(m.get("status", "Unknown") for m in data.get("mutants", []))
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
        "",
        "| File | Caught | Survived | No test reaches it | Score |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for name, d, s, n, sc in rows:
        lines.append(f"| {name} | {d} | {s} | {n} | {'n/a' if sc is None else f'{sc:.2f}%'} |")
    text = "\n".join(lines)
    print(text)
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write("## Mutation tests (SiteCheck.Core)\n\n" + text + "\n")

    if score < floor:
        fail(
            f"The mutation score fell to {score:.2f}%, under the floor of {floor:g}%. "
            "A change removed or weakened a test, or added code no test checks. "
            "Open the mutation-report artifact, find the Survived mutants in the files you changed, and add tests that catch them."
        )
    if stryker_exit != "0":
        fail(
            f"Stryker.NET exited with code {stryker_exit}. Either the score is under the floor of {floor:g}% "
            "or the run had an error. Read the Stryker step log above."
        )
    print(f"Passed: {score:.2f}% is at or above the floor of {floor:g}%.")


if __name__ == "__main__":
    main(sys.argv)
