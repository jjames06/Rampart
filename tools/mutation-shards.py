# CODEMAP FILE: tools/mutation-shards.py
# Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
# Role: Splits the Stryker.NET mutation run into parts that run side by side, and merges their reports back into one, so .github/workflows/mutation.yml finishes well under its time limit (S17: one full run took about 47 of its 55 minutes). The parts are listed in tools/mutation-shards.json: named parts own the files they list, and the one "rest" part owns every other file in src/SiteCheck.Core.
# Called by: .github/workflows/mutation.yml ("check" in the plan job, "patterns" in each part, "merge" in the score job); tests in tools/test_mutation_shards.py.
# Calls: Python standard library only.
# Invariants: Never passes quietly. A missing part, a part with no report, a part that hit Stryker.NET Safe Mode, a Core file that its owning part did not report, an owned file whose mutants the mutate filter removed, or two Core files with a listed name is a failure with a plain message on stderr. Each file in the merged report comes only from the part that owns it, so no mutant is counted twice and none is lost. The score floor itself is checked by tools/mutation-score.py on the merged report.
# Map: docs/CODEMAP.md
"""Split and merge the Stryker.NET mutation run.

Usage:
  python tools/mutation-shards.py check MANIFEST CORE_DIR           prints the part names as a JSON list
  python tools/mutation-shards.py patterns MANIFEST NAME             prints one Stryker --mutate pattern per line
  python tools/mutation-shards.py merge MANIFEST CORE_DIR PARTS_DIR OUT_DIR
      PARTS_DIR holds one folder per part (mutation-part-NAME) with part-name.txt, exit-code.txt,
      safe-mode-count.txt and reports/mutation-report.json. Writes OUT_DIR/mutation-report.json and
      OUT_DIR/exit-code.txt (0 only when every part's Stryker.NET exit code was 0).
"""

import json
import os
import re
import sys

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
FILE = re.compile(r"^[A-Za-z0-9_.-]+\.cs$")


def fail(message):
    # stderr, so a failure text can never be read as --mutate patterns or as the part list.
    print(f"::error::{message}", file=sys.stderr)
    print(f"FAILED: {message}", file=sys.stderr)
    sys.exit(1)


def core_files(core_dir):
    """Every .cs file under core_dir, as a path relative to it with / separators. Build output (bin, obj) is skipped."""
    if not os.path.isdir(core_dir):
        fail(f"The Core folder {core_dir} does not exist, so the parts cannot be checked against it.")
    found = []
    for dirpath, dirnames, filenames in os.walk(core_dir):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in ("bin", "obj"))
        for name in sorted(filenames):
            if name.endswith(".cs"):
                rel = os.path.relpath(os.path.join(dirpath, name), core_dir).replace(os.sep, "/")
                found.append(rel)
    if not found:
        fail(f"{core_dir} has no .cs files, so a mutation run there would test nothing.")
    return found


def basename(rel):
    return rel.rsplit("/", 1)[-1]


def check_core(listed, core_dir):
    """Each listed name must match exactly one file under core_dir, because its pattern **/NAME matches every folder."""
    files = core_files(core_dir)
    for name, owner in listed.items():
        matches = [rel for rel in files if basename(rel) == name]
        if not matches:
            fail(f"The part '{owner}' lists {name}, but {core_dir} has no such file. A renamed or deleted file must be updated in the part list.")
        if len(matches) > 1:
            fail(
                f"The part '{owner}' lists {name}, but {core_dir} has {len(matches)} files with that name ({', '.join(matches)}). "
                f"Its pattern **/{name} would take all of them, so give the files different names."
            )
    return files


def load_manifest(manifest_path):
    try:
        with open(manifest_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        fail(f"Could not read the mutation part list {manifest_path}: {e}")
    shards = data.get("shards") if isinstance(data, dict) else None
    if not isinstance(shards, list) or not shards:
        fail(f"The mutation part list {manifest_path} has no 'shards' list.")
    names, listed, rest = [], {}, []
    for s in shards:
        if not isinstance(s, dict) or not isinstance(s.get("name"), str) or not NAME.match(s["name"]):
            fail(f"A part in {manifest_path} has no plain name (lower-case letters, digits and hyphens only): {s!r}")
        name = s["name"]
        if name in names:
            fail(f"The part name '{name}' appears twice in {manifest_path}.")
        names.append(name)
        if s.get("rest") is True:
            if "files" in s:
                fail(f"The rest part '{name}' in {manifest_path} must not list files; it owns every file the other parts do not list.")
            rest.append(name)
            continue
        files = s.get("files")
        if not isinstance(files, list) or not files:
            fail(f"The part '{name}' in {manifest_path} lists no files.")
        for f in files:
            if not isinstance(f, str) or not FILE.match(f):
                fail(f"The part '{name}' in {manifest_path} lists '{f}', which is not a plain .cs file name in src/SiteCheck.Core.")
            if f in listed:
                fail(f"{f} is listed by both '{listed[f]}' and '{name}' in {manifest_path}. Each file must belong to one part.")
            listed[f] = name
    if len(rest) != 1:
        fail(f"{manifest_path} must have exactly one part with \"rest\": true (it has {len(rest)}), so every file belongs to a part.")
    return names, listed, rest[0]


def check(manifest_path, core_dir):
    names, listed, _ = load_manifest(manifest_path)
    check_core(listed, core_dir)
    print(json.dumps(names))
    return names


def mutate_patterns(manifest_path, name):
    names, listed, rest = load_manifest(manifest_path)
    if name not in names:
        fail(f"There is no part named '{name}' in {manifest_path}.")
    if name == rest:
        return ["**/*.cs"] + [f"!**/{f}" for f in listed]
    return [f"**/{f}" for f, owner in listed.items() if owner == name]


def read_text(path, what):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


def merge(manifest_path, core_dir, parts_dir, out_dir):
    names, listed, rest = load_manifest(manifest_path)
    # A listed name owns the file with that name in any folder, as its **/NAME pattern does; check_core makes sure
    # there is exactly one such file, so ownership is never ambiguous.
    files_in_core = check_core(listed, core_dir)
    owner_of = lambda rel: listed.get(basename(rel), rest)  # noqa: E731

    reports, codes = {}, {}
    for name in names:
        d = os.path.join(parts_dir, f"mutation-part-{name}")
        if not os.path.isdir(d):
            fail(f"The mutation part '{name}' left no results ({d} is missing). That part did not finish, so no full score was measured.")
        recorded = read_text(os.path.join(d, "part-name.txt"), "part name")
        if recorded != name:
            fail(f"The results in {d} say they are for part '{recorded}', not '{name}'.")
        safe = read_text(os.path.join(d, "safe-mode-count.txt"), "Safe Mode count")
        if safe is None or not safe.isdigit():
            fail(f"The mutation part '{name}' did not record whether Stryker.NET used Safe Mode, so its report cannot be trusted.")
        if int(safe) > 0:
            fail(
                f"Stryker.NET used Safe Mode {safe} time(s) in part '{name}': after a compile error it marked every mutant in a whole method "
                "as a compile error, so those mutants were never tested. Read that part's Stryker log for 'Safe Mode!' and fix the compile error."
            )
        code = read_text(os.path.join(d, "exit-code.txt"), "exit code")
        codes[name] = code if code else "missing"
        path = os.path.join(d, "reports", "mutation-report.json")
        if not os.path.isfile(path):
            fail(f"The mutation part '{name}' wrote no report (Stryker.NET exit code: {codes[name]}). It crashed or stopped early, so no full score was measured.")
        try:
            with open(path, encoding="utf-8") as f:
                rep = json.load(f)
        except (OSError, ValueError) as e:
            fail(f"The report of mutation part '{name}' could not be read ({e}).")
        if not isinstance(rep, dict) or not isinstance(rep.get("files"), dict) or not isinstance(rep.get("projectRoot"), str):
            fail(f"The report of mutation part '{name}' has no 'files' table or 'projectRoot', so it is not a Stryker.NET report.")
        reports[name] = rep

    merged_files, seen_anywhere = {}, {}
    for name, rep in reports.items():
        root = rep["projectRoot"].replace("\\", "/").rstrip("/") + "/"
        for key, data in rep["files"].items():
            norm = key.replace("\\", "/")
            if not norm.startswith(root):
                fail(f"The report of part '{name}' lists {key}, which is outside its project folder {root}.")
            rel = norm[len(root):]
            seen_anywhere.setdefault(rel, name)
            if owner_of(rel) == name:
                if rel in merged_files:
                    fail(f"{rel} appears twice in the report of part '{name}'.")
                if not isinstance(data, dict) or not isinstance(data.get("mutants"), list):
                    fail(f"The report of part '{name}' has no mutant list for {rel}.")
                merged_files[rel] = (key, data)

    # Stryker.NET 5.2.0 lists every project file in every report, and marks the mutants outside a part's --mutate
    # patterns Ignored with the reason "Removed by mutate filter". In the part that owns the file that must never
    # happen: it means the part's patterns did not match the file, so its mutants were never tested.
    for rel, (_, data) in sorted(merged_files.items()):
        filtered = [m for m in data["mutants"] if "mutate filter" in str(m.get("statusReason", "")).lower()]
        if filtered:
            fail(
                f"Part '{owner_of(rel)}' owns {rel}, but its report says {len(filtered)} of its mutants were removed by the mutate filter, "
                "so the part's --mutate patterns did not match the file and those mutants were never tested. Check tools/mutation-shards.json."
            )
    for rel in files_in_core:
        if rel not in merged_files:
            fail(f"{rel} is in {core_dir} but part '{owner_of(rel)}' did not report it, so its mutants were never tested.")
    for rel, first in seen_anywhere.items():
        if rel not in merged_files:
            fail(f"{rel} belongs to part '{owner_of(rel)}', but only part '{first}' reported it. Part '{owner_of(rel)}' left it out, so its mutants were never tested.")

    base = dict(reports[names[0]])
    base["files"] = {key: data for _, (key, data) in sorted(merged_files.items())}
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "mutation-report.json"), "w", encoding="utf-8") as f:
        json.dump(base, f)

    bad = [f"{n}: {c}" for n, c in codes.items() if c != "0"]
    combined = "0" if not bad else "parts with a nonzero or missing Stryker.NET exit code: " + ", ".join(bad)
    with open(os.path.join(out_dir, "exit-code.txt"), "w", encoding="utf-8") as f:
        f.write(combined + "\n")
    for name in names:
        owned = [rel for rel in merged_files if owner_of(rel) == name]
        count = sum(len(merged_files[rel][1]["mutants"]) for rel in owned)
        print(f"Part {name}: {len(owned)} file(s), {count} mutant(s), Stryker.NET exit code {codes[name]}")
    print(f"Merged {len(merged_files)} file(s) from {len(names)} part(s). Combined exit code: {combined}")
    return combined


def main(argv):
    if len(argv) >= 4 and argv[1] == "check":
        check(argv[2], argv[3])
    elif len(argv) >= 4 and argv[1] == "patterns":
        print("\n".join(mutate_patterns(argv[2], argv[3])))
    elif len(argv) >= 6 and argv[1] == "merge":
        merge(argv[2], argv[3], argv[4], argv[5])
    else:
        fail("Usage: mutation-shards.py check MANIFEST CORE_DIR | patterns MANIFEST NAME | merge MANIFEST CORE_DIR PARTS_DIR OUT_DIR")


if __name__ == "__main__":
    main(sys.argv)
