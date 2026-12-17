"""End-to-end tests on real Diaphora output.

The fixture comes from examples/patchdemo: IDA 9.4 and Diaphora 3.5.1 exported
two builds of patchdemo.c, and Diaphora diffed them. The export databases are
trimmed copies: most tables are dropped and the columns that this tool does not
read are cleared. Rebuild the fixture with examples/patchdemo/build.sh.
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import diaphora_changes as dc  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "patchdemo"


class PatchDemoTests(unittest.TestCase):
    def setUp(self) -> None:
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.root = Path(tempdir.name) / "patchdemo"
        shutil.copytree(FIXTURE, self.root)
        self.results = self.root / "results.diaphora"

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = dc.main([str(self.results), *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def matches(self, *args: str) -> dict[str, dict]:
        code, stdout, stderr = self.run_cli("--format", "json", *args)
        self.assertEqual(code, 0, stderr)
        return {m["left_name"] or m["right_name"]: m for m in json.loads(stdout)["matches"]}

    def test_patched_functions_and_their_evidence(self) -> None:
        matches = self.matches()
        self.assertEqual(list(matches), ["_update_entry", "_parse_header", "_read_slot", "_type_name", "_main",
                                         "_dump_packet", "_report_error"])
        self.assertEqual(matches["_type_name"]["evidence"]["added"], ["_type_name.names"])
        lock = matches["_update_entry"]
        self.assertEqual((lock["left_label"], lock["right_label"]), ("1.0", "1.1"))
        self.assertEqual((lock["left_bblocks"], lock["right_bblocks"]), (1, 4))
        self.assertEqual(
            lock["evidence"]["added"], ["_pthread_mutex_lock", "_pthread_mutex_unlock", "_table_lock"]
        )
        bounds = matches["_parse_header"]["evidence"]
        self.assertEqual(bounds["added"], ["_report_error", '"bad payload length"'])
        self.assertEqual(bounds["removed"], [])
        self.assertEqual(bounds["metrics"]["cyclomatic_complexity"], [3, 8])
        self.assertEqual(bounds["checks_added"], ["cmp 0x100", "cmp reg"])
        self.assertEqual(lock["evidence"]["checks_added"], ["cmp 0x3f"])

    def test_signedness_fix_with_the_same_counts(self) -> None:
        match = self.matches()["_read_slot"]
        self.assertEqual((match["left_bblocks"], match["right_bblocks"]), (3, 3))
        self.assertEqual(match["evidence"]["cc_swaps"], ["le->ls (signed->unsigned)"])
        self.assertEqual(match["why"], ["signedness change"])

    def test_lock_and_length_check_fixes_rank_first(self) -> None:
        matches = list(self.matches().values())
        self.assertEqual([m["left_name"] for m in matches[:2]], ["_update_entry", "_parse_header"])
        self.assertGreater(matches[1]["score"], matches[2]["score"])
        self.assertIn("adds locking", matches[0]["why"])
        self.assertEqual(list(self.matches("--sort", "suspicious"))[:2], ["_update_entry", "_parse_header"])

    def test_new_and_removed_functions(self) -> None:
        matches = self.matches("--types", "new,removed")
        self.assertEqual({name: m["match_type"] for name, m in matches.items()},
                         {"_dump_packet": "removed", "_report_error": "new"})
        self.assertIn('"error: %s (%u)\\n"', matches["_report_error"]["evidence"]["added"])

    def test_markdown_has_evidence_and_capped_diffs(self) -> None:
        code, text, _ = self.run_cli("--format", "md", "--max-hunk-lines", "5")
        self.assertEqual(code, 0)
        self.assertIn("| 1 | 6.0 | partial | 1->4 | `_update_entry` | adds locking; adds compare cmp 0x3f |", text)
        self.assertIn("- Evidence: `+_pthread_mutex_lock", text)
        section = text[text.index("## 2. _parse_header"):text.index("## 3.")]
        self.assertIn("```diff", section)
        self.assertIn("+  if ( (unsigned int)vXXX <= 0x100", self.run_cli("--format", "md")[1])
        self.assertIn("more diff lines not shown", section)
        diff = section[section.index("```diff"):section.rindex("```")]
        self.assertEqual(len(diff.splitlines()), 6)

    def test_html_has_diffs_scores_and_review_boxes(self) -> None:
        code, page, _ = self.run_cli("--format", "html")
        self.assertEqual(code, 0)
        self.assertIn("<summary>pseudocode diff</summary>", page)
        self.assertIn('class="reviewed"', page)
        self.assertIn("localStorage", page)
        self.assertIn('<td data-v="6.0">6.0</td>', page)
        self.assertIn("signedness change", page)

    def test_reverse_order_swaps_added_and_removed(self) -> None:
        evidence = self.matches("--order", "secondary-primary")["_update_entry"]["evidence"]
        self.assertEqual(evidence["added"], [])
        self.assertIn("_pthread_mutex_lock", evidence["removed"])

    def test_evidence_filter(self) -> None:
        self.assertEqual(list(self.matches("--evidence", "mutex_lock")), ["_update_entry"])
        self.assertEqual(list(self.matches("--evidence", "payload")), ["_parse_header"])
        self.assertEqual(list(self.matches("--evidence", "^_memcpy$")), [])

    def test_table_shows_evidence(self) -> None:
        code, stdout, _ = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("+_pthread_mutex_lock", stdout)
        self.assertIn('+"bad payload length"', stdout)

    def test_empty_wal_file_does_not_make_sqlite_write(self) -> None:
        export = self.root / "1.1" / "patchdemo.sqlite"
        connection = sqlite3.connect(export)
        connection.execute("PRAGMA journal_mode = WAL")
        connection.close()
        Path(f"{export}-wal").write_bytes(b"")
        self.run_cli("--format", "json")
        self.assertFalse(Path(f"{export}-shm").exists())

    def test_reads_without_creating_files(self) -> None:
        before = sorted(path.name for path in self.root.rglob("*"))
        self.run_cli("--format", "html")
        self.assertEqual(sorted(path.name for path in self.root.rglob("*")), before)

    def test_addresses_are_not_reported_as_constants(self) -> None:
        database = dc.Export(self.root / "1.1" / "patchdemo.sqlite")
        self.addCleanup(database.close)
        terms = database.facts("1000006fc").terms
        self.assertIn('"%s %u %d\\n"', terms)
        self.assertFalse([term for term in terms if term.startswith("0x")])
        self.assertIsNone(database.facts("deadbeef"))

    def test_missing_exports(self) -> None:
        shutil.rmtree(self.root / "1.1")
        code, stdout, stderr = self.run_cli("--format", "json")
        self.assertEqual(code, 0)
        self.assertIn("--secondary-export", stderr)
        self.assertIsNone(json.loads(stdout)["matches"][0]["evidence"])

        code, _, stderr = self.run_cli("--no-evidence")
        self.assertEqual(code, 0)
        self.assertNotIn("note:", stderr)

        code, _, stderr = self.run_cli("--evidence", "lock")
        self.assertEqual(code, 2)
        self.assertIn("export databases", stderr)

    def test_exports_from_another_diff(self) -> None:
        primary = str(self.root / "1.0" / "patchdemo.sqlite")
        code, stdout, stderr = self.run_cli("--format", "json", "--secondary-export", primary)
        self.assertEqual(code, 0)
        self.assertIn("5 of 7 matches have no row", stderr)
        matches = {m["left_name"]: m for m in json.loads(stdout)["matches"]}
        self.assertIsNone(matches["_parse_header"]["evidence"])

    def test_export_override(self) -> None:
        moved = self.root / "elsewhere.sqlite"
        (self.root / "1.1" / "patchdemo.sqlite").rename(moved)
        matches = self.matches("--secondary-export", str(moved))
        self.assertIn("_report_error", matches["_parse_header"]["evidence"]["added"])

        code, _, stderr = self.run_cli("--secondary-export", str(self.root / "nope.sqlite"))
        self.assertEqual(code, 2)
        self.assertIn("does not exist", stderr)


def make_export(path: Path, functions, columns=("address", "rva", "names", "constants", "edges")):
    connection = sqlite3.connect(path)
    connection.execute(f"CREATE TABLE functions ({', '.join(columns)})")
    for address, rva, names, constants in functions:
        values = {"address": str(address), "rva": str(rva), "names": json.dumps(names),
                  "constants": json.dumps(constants), "edges": 4}
        connection.execute(f"INSERT INTO functions VALUES ({', '.join('?' * len(columns))})",
                           [values[column] for column in columns])
    connection.commit()
    connection.close()
    return dc.Export(path)


class ExportTests(unittest.TestCase):
    def facts(self, address, rva, names=(), constants=(), *, columns=None, others=()):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        rows = [(address, rva, list(names), list(constants)), *others]
        export = make_export(Path(tempdir.name) / "e.sqlite", rows, *([columns] if columns else []))
        self.addCleanup(export.close)
        return export.facts(hex(address))

    def test_low_image_base_keeps_every_number(self) -> None:
        facts = self.facts(0x401000, 0x1000, constants=[0x222004, 0x12345, 0x403000, 0xFFFFC0CC])
        self.assertEqual(facts.terms, frozenset({"0x222004", "0x12345", "(-16180)"}))

    def test_high_image_base_drops_its_own_addresses(self) -> None:
        base = 0xFFFFFE0007004000
        facts = self.facts(base + 0x10000, 0x10000, constants=[base + 0x1F0000, 0x4000],
                           others=[(base + 0x900000, 0x900000, [], [])])
        self.assertEqual(facts.terms, frozenset({"0x4000"}))

    def test_strings_keep_their_type_and_hide_their_labels(self) -> None:
        names = ["_lock", "aBadPayloadLeng", "aEntries", "sub_1234", "aD_0"]
        facts = self.facts(0x1000, 0x1000, names, ["bad payload length", "%d", "8", "4'", "65536", 0x12345])
        self.assertEqual(
            facts.terms, frozenset({"_lock", "aEntries", '"bad payload length"', '"%d"', '"65536"', "0x12345"})
        )

    def test_compiler_counters_are_ignored(self) -> None:
        names = ["f.kalloc_type_view_356", "f._os_log_fmt.18", "_OUTLINED_FUNCTION_0_0", "_real_7"]
        self.assertEqual(
            self.facts(0x1000, 0x1000, names).terms,
            frozenset({"f.kalloc_type_view_N", "f._os_log_fmt.N", "_real_7"}),
        )

    def test_older_exports(self) -> None:
        facts = self.facts(0x1000, 0, ["_f"], columns=("address", "names", "edges"))
        self.assertEqual((facts.terms, facts.metrics), (frozenset({"_f"}), {"edges": 4}))
        with tempfile.TemporaryDirectory() as tmp:
            sqlite3.connect(Path(tmp) / "o.sqlite").close()
            with self.assertRaises(ValueError):
                dc.Export(Path(tmp) / "o.sqlite")

    def test_find_export_prefers_the_results_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp) / "diff" / "results.diaphora"
            (results.parent / "1.0").mkdir(parents=True)
            (results.parent / "1.0" / "a.sqlite").write_bytes(b"")
            self.assertEqual(dc.find_export("1.0/a.sqlite", results), results.parent / "1.0" / "a.sqlite")
            self.assertIsNone(dc.find_export("1.0/missing.sqlite", results))


if __name__ == "__main__":
    unittest.main()
