# CODEMAP FILE: tools/test_mutation_shards.py
# Product: Rampart (oli-site-check), read-only public-surface hostname checker, public pin 1.9.6
# Role: Unit tests for tools/mutation-shards.py: the shard list is checked (every listed file exists, none twice, exactly one "rest" part), each part gets the right Stryker.NET mutate patterns, and the merge keeps each file from the one part that owns it and fails, never passes quietly, when a part is missing, crashed, hit Safe Mode or left out a file it owns.
# Called by: .github/workflows/ci.yml and .github/workflows/mutation.yml (python3 -I -m unittest discover -s tools -p "test_*.py").
# Calls: Python standard library only; loads tools/mutation-shards.py by path.
# Invariants: No network. Works only in temporary folders.
# Map: docs/CODEMAP.md
import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("mutation_shards", os.path.join(HERE, "mutation-shards.py"))
ms = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ms)

ROOT = "/runner/src/SiteCheck.Core"
MANIFEST = {
    "shards": [
        {"name": "checker", "files": ["Checker.cs"]},
        {"name": "words", "files": ["Advice.cs", "FixGuides.cs"]},
        {"name": "rest", "rest": True},
    ]
}


def mutants(*statuses):
    return [{"id": str(i), "status": s} for i, s in enumerate(statuses)]


def report(files):
    return {
        "schemaVersion": "2",
        "projectRoot": ROOT,
        "thresholds": {"high": 80, "low": 60},
        "testFiles": {},
        "files": {f"{ROOT}/{name}": {"language": "cs", "source": "", "mutants": m} for name, m in files.items()},
    }


class Workspace:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.core = os.path.join(self.dir, "core")
        os.makedirs(self.core)
        for name in ("Checker.cs", "Advice.cs", "FixGuides.cs", "Hostname.cs", "Models.cs"):
            open(os.path.join(self.core, name), "w").close()
        self.manifest = os.path.join(self.dir, "shards.json")
        self.write_manifest(MANIFEST)
        self.parts = os.path.join(self.dir, "parts")
        os.makedirs(self.parts)

    def write_manifest(self, data):
        with open(self.manifest, "w", encoding="utf-8") as f:
            json.dump(data, f)

    def part(self, name, rep, exit_code="0", safe_mode="0"):
        d = os.path.join(self.parts, f"mutation-part-{name}")
        os.makedirs(os.path.join(d, "reports"))
        with open(os.path.join(d, "part-name.txt"), "w") as f:
            f.write(name + "\n")
        with open(os.path.join(d, "exit-code.txt"), "w") as f:
            f.write(exit_code + "\n")
        with open(os.path.join(d, "safe-mode-count.txt"), "w") as f:
            f.write(safe_mode + "\n")
        if rep is not None:
            with open(os.path.join(d, "reports", "mutation-report.json"), "w", encoding="utf-8") as f:
                json.dump(rep, f)

    def good_parts(self):
        # Each part's report also lists the other files, as Stryker.NET does for files outside its mutate filter.
        self.part("checker", report({"Checker.cs": mutants("Killed", "Survived"), "Advice.cs": mutants("Ignored")}))
        self.part("words", report({"Advice.cs": mutants("Killed"), "FixGuides.cs": mutants("NoCoverage", "Timeout"), "Checker.cs": []}))
        self.part("rest", report({"Hostname.cs": mutants("Killed", "CompileError"), "Models.cs": []}))

    def merge(self):
        out = os.path.join(self.dir, "merged")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = ms.merge(self.manifest, self.core, self.parts, out)
        return out, code

    def add_core_file(self, rel):
        path = os.path.join(self.core, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w").close()

    def part_dir(self, name):
        return os.path.join(self.parts, f"mutation-part-{name}")


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()

    def tearDown(self):
        self.ws.tmp.cleanup()

    def test_a_good_manifest_lists_every_part_in_order(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(["checker", "words", "rest"], ms.check(self.ws.manifest, self.ws.core))

    def test_a_listed_file_that_does_not_exist_is_refused(self):
        self.ws.write_manifest({"shards": [{"name": "a", "files": ["Gone.cs"]}, {"name": "rest", "rest": True}]})
        with self.assertRaises(SystemExit):
            ms.check(self.ws.manifest, self.ws.core)

    def test_a_file_listed_twice_is_refused(self):
        self.ws.write_manifest({"shards": [{"name": "a", "files": ["Checker.cs"]}, {"name": "b", "files": ["Checker.cs"]}, {"name": "rest", "rest": True}]})
        with self.assertRaises(SystemExit):
            ms.check(self.ws.manifest, self.ws.core)

    def test_a_manifest_without_exactly_one_rest_part_is_refused(self):
        for shards in ([{"name": "a", "files": ["Checker.cs"]}],
                       [{"name": "r1", "rest": True}, {"name": "r2", "rest": True}]):
            self.ws.write_manifest({"shards": shards})
            with self.assertRaises(SystemExit):
                ms.check(self.ws.manifest, self.ws.core)

    def test_a_part_name_that_is_not_plain_is_refused(self):
        self.ws.write_manifest({"shards": [{"name": "a b;", "files": ["Checker.cs"]}, {"name": "rest", "rest": True}]})
        with self.assertRaises(SystemExit):
            ms.check(self.ws.manifest, self.ws.core)

    def test_a_listed_part_mutates_only_its_own_files(self):
        self.assertEqual(["**/Advice.cs", "**/FixGuides.cs"], ms.mutate_patterns(self.ws.manifest, "words"))

    def test_the_rest_part_mutates_everything_except_the_listed_files(self):
        self.assertEqual(["**/*.cs", "!**/Checker.cs", "!**/Advice.cs", "!**/FixGuides.cs"], ms.mutate_patterns(self.ws.manifest, "rest"))

    def test_an_unknown_part_name_is_refused(self):
        with self.assertRaises(SystemExit):
            ms.mutate_patterns(self.ws.manifest, "nope")


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()

    def tearDown(self):
        self.ws.tmp.cleanup()

    def test_each_file_comes_from_the_part_that_owns_it(self):
        self.ws.good_parts()
        out, code = self.ws.merge()
        self.assertEqual("0", code)
        with open(os.path.join(out, "mutation-report.json"), encoding="utf-8") as f:
            merged = json.load(f)
        files = {k.rsplit("/", 1)[1]: [m["status"] for m in v["mutants"]] for k, v in merged["files"].items()}
        self.assertEqual({
            "Checker.cs": ["Killed", "Survived"],
            "Advice.cs": ["Killed"],
            "FixGuides.cs": ["NoCoverage", "Timeout"],
            "Hostname.cs": ["Killed", "CompileError"],
            "Models.cs": [],
        }, files)
        self.assertEqual(ROOT, merged["projectRoot"])

    def test_a_missing_part_fails(self):
        self.ws.part("checker", report({"Checker.cs": mutants("Killed")}))
        self.ws.part("rest", report({"Hostname.cs": mutants("Killed"), "Models.cs": []}))
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_a_part_with_no_report_fails(self):
        self.ws.good_parts()
        os.remove(os.path.join(self.ws.parts, "mutation-part-words", "reports", "mutation-report.json"))
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_a_part_that_left_out_a_file_it_owns_fails(self):
        self.ws.part("checker", report({"Checker.cs": mutants("Killed")}))
        self.ws.part("words", report({"Advice.cs": mutants("Killed")}))  # FixGuides.cs missing
        self.ws.part("rest", report({"Hostname.cs": mutants("Killed"), "Models.cs": []}))
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_a_file_only_another_part_reported_fails(self):
        # Hostname.cs belongs to rest; if only the checker part reported it, rest left it out.
        self.ws.part("checker", report({"Checker.cs": mutants("Killed"), "Hostname.cs": mutants("Ignored")}))
        self.ws.part("words", report({"Advice.cs": mutants("Killed"), "FixGuides.cs": mutants("Killed")}))
        self.ws.part("rest", report({"Models.cs": []}))
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_safe_mode_in_any_part_fails(self):
        self.ws.part("checker", report({"Checker.cs": mutants("Killed")}), safe_mode="1")
        self.ws.part("words", report({"Advice.cs": mutants("Killed"), "FixGuides.cs": mutants("Killed")}))
        self.ws.part("rest", report({"Hostname.cs": mutants("Killed"), "Models.cs": []}))
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_a_part_that_stopped_with_an_error_gives_a_nonzero_exit_code(self):
        self.ws.part("checker", report({"Checker.cs": mutants("Killed")}), exit_code="1")
        self.ws.part("words", report({"Advice.cs": mutants("Killed"), "FixGuides.cs": mutants("Killed")}))
        self.ws.part("rest", report({"Hostname.cs": mutants("Killed"), "Models.cs": []}))
        _, code = self.ws.merge()
        self.assertNotEqual("0", code)
        self.assertIn("checker", code)

    def test_a_part_whose_exit_code_was_not_recorded_gives_a_nonzero_exit_code(self):
        self.ws.good_parts()
        os.remove(os.path.join(self.ws.parts, "mutation-part-rest", "exit-code.txt"))
        _, code = self.ws.merge()
        self.assertNotEqual("0", code)

    # Review of PR #53 (December 22): Stryker.NET 5.2.0 lists every project file in every part's report and marks the
    # mutants outside a part's --mutate patterns Ignored with the reason "Removed by mutate filter".
    def test_an_owned_file_whose_mutants_the_mutate_filter_removed_fails(self):
        self.ws.part("checker", report({"Checker.cs": [{"id": "1", "status": "Ignored", "statusReason": "Removed by mutate filter"}]}))
        self.ws.part("words", report({"Advice.cs": mutants("Killed"), "FixGuides.cs": mutants("Killed")}))
        self.ws.part("rest", report({"Hostname.cs": mutants("Killed"), "Models.cs": []}))
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_an_ignored_mutant_for_another_reason_is_kept(self):
        self.ws.part("checker", report({"Checker.cs": [{"id": "1", "status": "Ignored", "statusReason": "Removed by block already covered filter"}]}))
        self.ws.part("words", report({"Advice.cs": mutants("Killed"), "FixGuides.cs": mutants("Killed")}))
        self.ws.part("rest", report({"Hostname.cs": mutants("Killed"), "Models.cs": []}))
        _, code = self.ws.merge()
        self.assertEqual("0", code)

    def test_a_core_file_that_no_report_lists_fails(self):
        self.ws.add_core_file("Extra.cs")
        self.ws.good_parts()
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_build_output_under_core_is_not_expected_in_the_report(self):
        self.ws.add_core_file("obj/Release/net10.0/Generated.cs")
        self.ws.add_core_file("bin/Release/Other.cs")
        self.ws.good_parts()
        _, code = self.ws.merge()
        self.assertEqual("0", code)

    def test_two_core_files_with_a_listed_name_are_refused_by_merge(self):
        # **/Checker.cs would match both, so the owner of Sub/Checker.cs would be unclear.
        self.ws.add_core_file("Sub/Checker.cs")
        self.ws.good_parts()
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_a_part_name_file_that_names_another_part_fails(self):
        self.ws.good_parts()
        with open(os.path.join(self.ws.part_dir("words"), "part-name.txt"), "w") as f:
            f.write("checker\n")
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_a_missing_safe_mode_count_fails(self):
        self.ws.good_parts()
        os.remove(os.path.join(self.ws.part_dir("rest"), "safe-mode-count.txt"))
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_a_safe_mode_count_that_is_not_a_number_fails(self):
        self.ws.good_parts()
        with open(os.path.join(self.ws.part_dir("rest"), "safe-mode-count.txt"), "w") as f:
            f.write("missing\n")
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_a_report_file_outside_the_project_folder_fails(self):
        rep = report({"Checker.cs": mutants("Killed")})
        rep["files"]["/elsewhere/Checker.cs"] = rep["files"].pop(f"{ROOT}/Checker.cs")
        self.ws.part("checker", rep)
        self.ws.part("words", report({"Advice.cs": mutants("Killed"), "FixGuides.cs": mutants("Killed")}))
        self.ws.part("rest", report({"Hostname.cs": mutants("Killed"), "Models.cs": []}))
        with self.assertRaises(SystemExit):
            self.ws.merge()

    def test_an_unreadable_report_fails(self):
        self.ws.good_parts()
        with open(os.path.join(self.ws.part_dir("words"), "reports", "mutation-report.json"), "w") as f:
            f.write("{not json")
        with self.assertRaises(SystemExit):
            self.ws.merge()


class CheckRefusalTests(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace()

    def tearDown(self):
        self.ws.tmp.cleanup()

    def test_two_core_files_with_a_listed_name_are_refused_by_check(self):
        self.ws.add_core_file("Sub/Checker.cs")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            ms.check(self.ws.manifest, self.ws.core)

    def test_a_failure_message_goes_to_stderr_so_it_never_becomes_a_mutate_pattern(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit):
            ms.mutate_patterns(self.ws.manifest, "nope")
        self.assertEqual("", out.getvalue())
        self.assertIn("nope", err.getvalue())


if __name__ == "__main__":
    unittest.main()
