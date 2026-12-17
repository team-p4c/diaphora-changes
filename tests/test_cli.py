from __future__ import annotations

import contextlib
import csv
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import diaphora_changes as dc  # noqa: E402

ROWS = [
    ("best", "1000", "func_a", "2000", "func_a", 1.0, 5, 8, ""),
    ("partial", "1010", "func_b", "2010", "func_b_renamed", 0.7, 10, 4, "changed loop"),
    ("partial", "1020", "func_same", "2020", "func_same", 0.5, 3, 3, ""),
    ("unreliable", "1030", "func_c", "2030", "func_c", 0.2, 2, 6, "cleanup added"),
    ("multimatch", "1040", "func_d", "2040", "func_e", 0.9, 7, 5, ""),
    ("best", "1050", "queue_add", "2050", "queue_add", 0.95, 4, 5, ""),
    ("best", "1060", "func_f", "2060", "func_f", 1.0, 9, 7, ""),
]


def make_results(path: Path, rows=ROWS, primary="/x/1.0/old.sqlite", secondary="/x/1.1/new.sqlite"):
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE config (main_db, diff_db, version, date)")
    connection.execute(
        "CREATE TABLE results (type, line, address, name, address2, name2, ratio, nodes1, nodes2,"
        " description)"
    )
    connection.execute("INSERT INTO config VALUES (?, ?, '3.4', 'today')", (primary, secondary))
    connection.executemany("INSERT INTO results VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    connection.commit()
    connection.close()


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.root = Path(tempdir.name)
        self.db = self.root / "diff.diaphora"
        make_results(self.db)

    def run_cli(self, *args: str, db: Path | None = None) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = dc.main([str(db or self.db), "--no-evidence", *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def matches(self, *args: str, db: Path | None = None) -> list[dict]:
        code, stdout, stderr = self.run_cli("--format", "json", "--exclude-auto", *args, db=db)
        self.assertEqual(code, 0, stderr)
        return json.loads(stdout)["matches"]

    def names(self, *args: str) -> list[str]:
        return [match["left_name"] for match in self.matches(*args)]

    def test_lists_changed_matches_by_abs_delta(self) -> None:
        first, *rest = self.matches("--name", "^func")
        # func_same keeps its BB count. Without exports nothing shows whether it changed, so it stays.
        self.assertEqual([m["left_name"] for m in rest], ["func_c", "func_a", "func_d", "func_f", "func_same"])
        self.assertEqual(first["match_type"], "partial")
        self.assertEqual((first["left_bblocks"], first["right_bblocks"], first["delta_bblocks"]), (10, 4, -6))
        self.assertEqual((first["delta_pct"], first["left_address"]), (60.0, "0x1010"))
        self.assertEqual((first["left_label"], first["right_label"]), ("1.0", "1.1"))

    def test_multimatch_rows_are_problematic(self) -> None:
        self.assertEqual(self.names("--types", "multimatch"), ["func_d"])
        self.assertEqual(self.matches("--types", "problematic")[0]["match_type"], "problematic")

    def test_order(self) -> None:
        match = self.matches("--order", "secondary-primary", "--name", "func_f")[0]
        self.assertEqual((match["left_label"], match["left_bblocks"], match["delta_bblocks"]), ("1.1", 7, 2))
        swapped = self.root / "swapped.diaphora"
        make_results(swapped, primary="/x/2.10/a.sqlite", secondary="/x/2.9/b.sqlite")
        self.assertEqual(self.matches(db=swapped)[0]["left_label"], "2.9")

    def test_presets_and_explicit_overrides(self) -> None:
        self.assertEqual(self.names("--preset", "tiny"), ["func_a", "func_d", "func_f", "queue_add"])
        self.assertEqual(self.names("--preset", "tiny", "--max-delta", "1"), ["queue_add"])
        self.assertEqual(self.names("--preset", "structural"), ["func_b", "func_c", "func_a"])
        self.assertEqual(self.names("--preset", "major"), ["func_b", "func_c", "func_a", "func_d"])

    def test_filters(self) -> None:
        self.assertEqual(self.names("--types", "partial", "--min-ratio", "0.3", "--max-ratio", "0.9"),
                         ["func_b", "func_same"])
        self.assertEqual(self.names("--delta-sign", "down"), ["func_b", "func_d", "func_f"])
        self.assertEqual(self.names("--name", "QUEUE|cleanup"), ["func_c", "queue_add"])
        self.assertEqual(self.names("--name", "^func_b_renamed$"), ["func_b"])
        self.assertEqual(self.names("--same-name-only", "--sort", "name"),
                         ["func_a", "func_c", "func_f", "func_same", "queue_add"])
        self.assertEqual(self.names("--sort", "ratio")[:3], ["func_c", "func_same", "func_b"])
        self.assertEqual(self.names("--sort", "relative")[:2], ["func_c", "func_b"])

    def test_summary_goes_to_stderr(self) -> None:
        code, stdout, stderr = self.run_cli("--summary", "--preset", "structural", "--exclude-auto")
        self.assertEqual(code, 0)
        self.assertIn("3 matches (2 up, 1 down, 0 with the same BB count)\ntypes: best=1, partial=1, unreliable=1", stderr)
        self.assertIn("largest delta: func_b 10->4 (-6, ratio 0.700)", stderr)
        self.assertIn("func_b -> func_b_renamed", stdout)

    def test_html_and_csv_escape_names_from_the_binary(self) -> None:
        hostile = self.root / "hostile.diaphora"
        make_results(hostile, [("best", "1070", "=cmd|' /c calc'!A0", "2070", "<script>", 1.0, 1, 2, "")])
        code, page, _ = self.run_cli("--format", "html", db=hostile)
        self.assertIn("<td>&lt;script&gt;<br>", page)
        self.assertEqual(page.count("<script>"), 1)
        code, text, _ = self.run_cli("--format", "csv", db=hostile)
        row = next(r for r in csv.DictReader(io.StringIO(text)) if r["left_address"] == "0x1070")
        self.assertEqual(row["left_name"], "'=cmd|' /c calc'!A0")

    def test_writes_output_file(self) -> None:
        output = self.root / "out" / "report.html"
        self.assertEqual(self.run_cli("--format", "html", "--output", str(output))[:2], (0, ""))
        self.assertIn("<!doctype html>", output.read_text(encoding="utf-8"))

    def test_empty_result(self) -> None:
        self.assertEqual(self.matches("--name", "does-not-exist"), [])
        self.assertIn("No changed matches", self.run_cli("--name", "does-not-exist")[1])

    def test_invalid_input_exits_with_2(self) -> None:
        for args in (
            ("--min-ratio", "0.8", "--max-ratio", "0.2"), ("--min-ratio", "2"), ("--min-delta", "-1"),
            ("--min-delta", "4", "--max-delta", "2"), ("--min-delta-pct", "101"), ("--name", "("),
            ("--types", "sideways"), ("--sort", "sideways"),
        ):
            code, _, stderr = self.run_cli(*args)
            self.assertEqual(code, 2, args)
            self.assertTrue(stderr.startswith("error: "), args)

    def test_bad_databases(self) -> None:
        self.assertIn("does not exist", self.run_cli(db=self.root / "missing.diaphora")[2])
        sqlite3.connect(self.root / "other.sqlite").close()
        self.assertIn("invalid Diaphora database", self.run_cli(db=self.root / "other.sqlite")[2])

    def test_hook_path(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(dc.main(["--hook-path"]), 0)
        path = Path(stdout.getvalue().strip())
        self.assertEqual(path.name, "symbol_aware_hooks.py")
        self.assertTrue(path.is_file())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(dc.main([]), 2)

    def test_plugin_metadata_has_the_same_version(self) -> None:
        metadata = json.loads((Path(__file__).resolve().parents[1] / "ida-plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(metadata["plugin"]["version"], dc.__version__)

    def test_path_with_uri_characters(self) -> None:
        odd = self.root / "dir #1 50%" / "r#2.diaphora"
        odd.parent.mkdir()
        odd.write_bytes(self.db.read_bytes())
        self.assertEqual(len(self.matches(db=odd)), 7)


class UnitTests(unittest.TestCase):
    def test_labels(self) -> None:
        self.assertEqual(dc.database_labels(r"C:\w\15.1\k.i64", "/w/15.2/k.i64"), ("15.1", "15.2"))
        self.assertEqual(dc.database_labels("/d/foo-1.10.i64", "/d/foo-1.2.i64"), ("foo-1.10", "foo-1.2"))
        self.assertEqual(dc.resolve_order("auto", "/d/foo-1.10.i64", "/d/foo-1.2.i64"), "secondary-primary")
        self.assertEqual(dc.database_labels(":memory:", None), ("primary", "secondary"))
        for older, newer in (("24A335", "24B83"), ("1.2.12", "1.2.13"), ("25G83", "26A434"), ("26.2", "26.10"),
                             ("26.2", "26.2.1"), ("beta2", "beta10")):
            self.assertEqual(dc.resolve_order("auto", f"/{older}/a", f"/{newer}/b"), "primary-secondary")
            self.assertEqual(dc.resolve_order("auto", f"/{newer}/a", f"/{older}/b"), "secondary-primary")

    def test_auto_names(self) -> None:
        for name in ("sub_1000", "loc_401000", "j_sub_1000", "FUN_123abc", "xmmword_4010A0", "def_401200",
                     "_OUTLINED_FUNCTION_24", "_OUTLINED_FUNCTION_0_0"):
            self.assertTrue(dc.is_auto_name(name), name)
        for name in ("func_a", "my_sub_1000", "sub_", "aEntries"):
            self.assertFalse(dc.is_auto_name(name), name)

    def test_evidence_is_oriented_and_filterable(self) -> None:
        old = dc.Facts(frozenset({"_memcpy", "_old"}), {"edges": 4, "loops": 0})
        new = dc.Facts(frozenset({"_memcpy", "_lock", '"bad length"', "0x4000"}), {"edges": 9, "loops": 0})
        items = [("best", [1, "1000", "f", "2000", "f", "0.9", "5", "8", ""])]
        lookup = lambda a, b: ({"1000": old}[a], {"2000": new}[b])  # noqa: E731

        def select(*argv, order="primary-secondary"):
            return dc.select(items, order, dc.parse_options(list(argv), cli=False), lookup)

        evidence = select()[0].evidence
        self.assertEqual(evidence.summary(), '+_lock +"bad length" +0x4000 -_old edges 4->9')
        self.assertEqual(select(order="secondary-primary")[0].evidence.added, ("_old",))
        self.assertEqual(len(select("--evidence", "^bad length$")), 1)
        self.assertEqual(select("--evidence", "^_memcpy$"), [])
        with self.assertRaises(ValueError):
            dc.select(items, "primary-secondary", dc.parse_options(["--evidence", "x"], cli=False))

    def test_same_bb_count_needs_a_visible_change(self) -> None:
        same = dc.Facts(frozenset({"_f"}), {"edges": 4, "instructions": 10})
        moved = dc.Facts(frozenset({"_f"}), {"edges": 4, "instructions": 11})
        items = [("partial", [1, "1000", "f", "2000", "f", "0.95", "5", "5", ""]),
                 ("partial", [1, "1001", "g", "2001", "g", "0.95", "5", "5", ""]),
                 ("best", [1, "1002", "h", "2002", "h", "1.0", "5", "5", ""])]
        facts = {"1000": (same, moved), "1001": (same, same), "1002": (same, moved)}
        options = dc.parse_options([], cli=False)
        changes = dc.select(items, "primary-secondary", options, lambda a, b: facts[a])
        # g has no assembly in its export, so nothing rules out a change: it stays, tagged and last.
        self.assertEqual([(c.left_name, c.tag) for c in changes], [("f", ""), ("g", "asm-only")])
        self.assertEqual([c.left_name for c in dc.select(items, "primary-secondary", options)], ["f", "g"])
        self.assertEqual(dc.select(items, "primary-secondary", dc.parse_options(["--min-delta", "1"], cli=False),
                                   lambda a, b: facts[a]), [])

    def test_same_bb_count_with_the_same_assembly_is_dropped(self) -> None:
        asm = dc.normalize_asm("CMP W0, #3\nB.HI loc_1000\nloc_1000:\nRET")
        moved = dc.normalize_asm("CMP W0, #3\nB.HI loc_2000\nloc_2000:\nRET")
        items = [("partial", [1, "1", "g", "2", "g", "0.95", "5", "5", ""])]
        lookup = lambda a, b: (dc.Facts(frozenset({"_f"}), asm=asm), dc.Facts(frozenset({"_f"}), asm=moved))  # noqa: E731
        self.assertEqual(dc.select(items, "primary-secondary", dc.parse_options([], cli=False), lookup), [])

    def test_lone_name_in_many_matches_is_naming_noise(self) -> None:
        old = dc.Facts(frozenset({"_f"}), {"edges": 4})
        renamed = dc.Facts(frozenset({"_f", "_vnode_close_ptr"}), {"edges": 4})
        grown = dc.Facts(frozenset({"_f", "_vnode_close_ptr", "_lock"}), {"edges": 6})
        items = [("partial", [1, f"{i}", f"f{i}", f"{i}", f"f{i}", "0.99", "5", "5", ""]) for i in range(4)]
        facts = {"0": (old, renamed), "1": (old, renamed), "2": (old, renamed), "3": (old, grown)}
        changes = dc.select(items, "primary-secondary", dc.parse_options([], cli=False), lambda a, b: facts[a])
        self.assertEqual([c.left_name for c in changes], ["f3"])
        self.assertEqual(changes[0].evidence.added, ("_lock",))

    def test_auto_order_ignores_words_with_digits(self) -> None:
        for first, second in (("unpatched-x86_64", "patched-x86_64"), ("vuln-arm64", "fixed-arm64"),
                              ("pre_cve2024", "post_cve2024")):
            self.assertEqual(dc.resolve_order("auto", f"/{first}/a", f"/{second}/b"), "primary-secondary")

    def test_naming_noise_counts_after_identical_pair_noise(self) -> None:
        old = dc.Facts(frozenset({"_f"}), {"edges": 4})
        renamed = dc.Facts(frozenset({"_f", "_X_ptr", "_Y_ptr"}), {"edges": 4})
        same_old, same_new = dc.Facts(frozenset({"_g"})), dc.Facts(frozenset({"_g", "_Y_ptr"}))
        items = [("best", [1, "9", "g", "9", "g", "1.0", "5", "5", ""])]
        items += [("partial", [1, f"{i}", f"f{i}", f"{i}", f"f{i}", "0.99", "5", "5", ""]) for i in range(3)]
        lookup = lambda a, b: (same_old, same_new) if a == "9" else (old, renamed)  # noqa: E731
        self.assertEqual(dc.select(items, "primary-secondary", dc.parse_options([], cli=False), lookup), [])

    def test_duplicate_pairs_keep_the_row_the_options_choose(self) -> None:
        moved = dc.Facts(frozenset({"_f", "_lock"}), {"edges": 5})
        items = [("best", [1, "1", "f", "2", "f", "1.0", "5", "5", ""]),
                 ("best", [1, "1", "f", "2", "f", "0.9", "5", "6", ""]),
                 ("partial", [1, "1", "f", "2", "f", "0.9", "5", "6", ""])]
        lookup = lambda a, b: (dc.Facts(frozenset({"_f"}), {"edges": 4}), moved)  # noqa: E731
        changes = dc.select(items, "primary-secondary", dc.parse_options(["--types", "partial"], cli=False), lookup)
        self.assertEqual([c.match_type for c in changes], ["partial"])
        self.assertEqual(len(dc.select(items, "primary-secondary", dc.parse_options([], cli=False), lookup)), 1)

    def test_outliner_fragments_are_not_listed(self) -> None:
        items = [("best", [1, "1", "_OUTLINED_FUNCTION_24", "2", "_OUTLINED_FUNCTION_24", "1.0", "1", "4", ""]),
                 ("best", [1, "3", "_f", "4", "_f", "0.9", "3", "4", ""])]
        changes = dc.select(items, "primary-secondary", dc.parse_options([], cli=False))
        self.assertEqual([c.left_name for c in changes], ["_f"])

    def test_naming_noise_does_not_depend_on_filters(self) -> None:
        old = dc.Facts(frozenset({"_f"}), {"edges": 4})
        renamed = dc.Facts(frozenset({"_f", "_X_ptr"}), {"edges": 4})
        items = [(t, [1, f"{i}", f"f{i}", f"{i}", f"f{i}", "0.99", "5", "5", ""])
                 for i, t in enumerate(("partial", "partial", "best"))]
        lookup = lambda a, b: (old, renamed)  # noqa: E731
        for argv in ([], ["--name", "^f1$"], ["--types", "partial"]):
            self.assertEqual(dc.select(items, "primary-secondary", dc.parse_options(argv, cli=False), lookup), [], argv)

    def test_terms_that_differ_in_identical_pairs_are_noise(self) -> None:
        old = dc.Facts(frozenset({"_f", "_vfs_statfs_ptr"}), {"edges": 4})
        renamed = dc.Facts(frozenset({"_f", "_vnode_close_ptr"}), {"edges": 4})
        grown = dc.Facts(frozenset({"_f", "_vnode_close_ptr", "_lock"}), {"edges": 6})
        items = [("best", [1, "0", "same", "0", "same", "1.0", "5", "5", ""]),
                 ("partial", [1, "1", "f", "1", "f", "0.9", "5", "6", ""])]
        facts = {"0": (old, renamed), "1": (old, grown)}
        changes = dc.select(items, "primary-secondary", dc.parse_options([], cli=False), lambda a, b: facts[a])
        self.assertEqual([c.left_name for c in changes], ["f"])
        self.assertEqual((changes[0].evidence.added, changes[0].evidence.removed), (("_lock",), ()))

    def test_shared_evidence_is_grouped(self) -> None:
        shared = dc.Evidence(added=("(-16212)",), removed=("(-16180)",))
        changes = [
            dc.Change("partial", 0.9, "1", name, 5, "2", name, 6, "", evidence=evidence)
            for name, evidence in (("a", shared), ("b", dc.Evidence(added=("_lock",))), ("c", shared))
        ]
        report = dc.Report({}, changes, "old", "new")
        self.assertEqual(dc.first_with_same_evidence(changes), [0, 1, 0])
        self.assertEqual([r["same_evidence_as"] for r in dc.report_rows(report)], [None, None, 1])
        table = dc.render_table(report)
        self.assertIn("a (+1 with the same evidence)", table)
        self.assertNotIn("\n3 ", table)


if __name__ == "__main__":
    unittest.main()
