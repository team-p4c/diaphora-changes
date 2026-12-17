"""Synthetic tests for evidence from assembly, constants, ordering, grouping and unmatched functions."""

from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import diaphora_changes as dc  # noqa: E402

COLUMNS = ("address", "rva", "name", "nodes", "names", "constants", "edges", "instructions", "assembly")


def write_export(path: Path, functions) -> None:
    """*functions* holds dicts with address, name, nodes and optional names, constants, asm."""
    connection = sqlite3.connect(path)
    connection.execute(f"CREATE TABLE functions ({', '.join(COLUMNS)})")
    for f in functions:
        connection.execute(
            f"INSERT INTO functions VALUES ({', '.join('?' * len(COLUMNS))})",
            (str(f["address"]), str(f["address"] - 0x1000), f["name"], f.get("nodes", 1),
             json.dumps(f.get("names", [])), json.dumps(f.get("constants", [])), f.get("edges", 0),
             f.get("instructions", 1), f.get("asm")),
        )
    connection.commit()
    connection.close()


def write_results(path: Path, rows, unmatched=(), primary="1.0/a.sqlite", secondary="1.1/a.sqlite"):
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE config (main_db, diff_db, version, date)")
    connection.execute(
        "CREATE TABLE results (type, line, address, name, address2, name2, ratio, nodes1, nodes2, description)"
    )
    connection.execute("CREATE TABLE unmatched (type, line, address, name)")
    connection.execute("INSERT INTO config VALUES (?, ?, '3.4', 'today')", (primary, secondary))
    connection.executemany("INSERT INTO results VALUES (?, '00000', ?, ?, ?, ?, ?, ?, ?, '')", rows)
    connection.executemany("INSERT INTO unmatched VALUES (?, '00000', ?, ?)", unmatched)
    connection.commit()
    connection.close()


class Diff:
    """A results file and two exports in a temporary folder."""

    def __init__(self, test, pairs, unmatched=(), exports=True):
        tempdir = tempfile.TemporaryDirectory()
        test.addCleanup(tempdir.cleanup)
        self.root = Path(tempdir.name)
        old, new, rows, lost = [], [], [], []
        for index, (name, ratio, left, right) in enumerate(pairs):
            a, b = 0x10000 + index * 0x100, 0x20000 + index * 0x100
            old.append({"address": a, "name": name, **left})
            new.append({"address": b, "name": name, **right})
            rows.append(("partial", f"{a:x}", name, f"{b:x}", name, ratio,
                         left.get("nodes", 1), right.get("nodes", 1)))
        for index, (side, name, facts) in enumerate(unmatched):
            address = 0x30000 + index * 0x100
            (old if side == "primary" else new).append({"address": address, "name": name, **facts})
            lost.append((side, f"{address:x}", name))
        if exports:
            for folder, functions in (("1.0", old), ("1.1", new)):
                (self.root / folder).mkdir()
                write_export(self.root / folder / "a.sqlite", functions)
        self.results = self.root / "results.diaphora"
        write_results(self.results, rows, lost)

    def run(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = dc.main([str(self.results), *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def json(self, *args):
        code, stdout, stderr = self.run("--format", "json", *args)
        assert code == 0, stderr
        return json.loads(stdout)


ARM_SIGNED = "CMP             W0, #0x3F ; '?'\nB.GT            loc_10010\nloc_1000c:\nMOV W0, #1\nRET\nloc_10010:\nRET"
ARM_UNSIGNED = "CMP             W0, #0x3F ; '?'\nB.HI            loc_20010\nloc_2000c:\nMOV W0, #1\nRET\nloc_20010:\nRET"


class AssemblyEvidenceTests(unittest.TestCase):
    def test_condition_code_swap_with_equal_counts_is_listed(self) -> None:
        facts = {"nodes": 3, "edges": 2, "instructions": 5}
        diff = Diff(self, [("_clamp", 0.95, {**facts, "asm": ARM_SIGNED}, {**facts, "asm": ARM_UNSIGNED})])
        matches = diff.json()["matches"]
        self.assertEqual([m["left_name"] for m in matches], ["_clamp"])
        self.assertEqual(matches[0]["evidence"]["cc_swaps"], ["gt->hi (signed->unsigned)"])
        self.assertIn("cc gt->hi (signed->unsigned)", diff.run()[1])

    def test_branch_inversion_is_not_a_swap(self) -> None:
        inverted = ARM_SIGNED.replace("B.GT", "B.LE")
        facts = {"nodes": 3, "edges": 2, "instructions": 5}
        diff = Diff(self, [("_f", 0.95, {**facts, "asm": ARM_SIGNED}, {**facts, "asm": inverted})])
        evidence = diff.json()["matches"][0]["evidence"]
        self.assertEqual(evidence["cc_swaps"], [])

    def test_x86_condition_codes_and_compares(self) -> None:
        old = "cmp     eax, 3Fh\njg      short loc_1000\nxor eax, eax\nretn"
        new = "cmp     eax, 3Fh\nja      short loc_2000\ntest    ecx, ecx\njz      short loc_2010\nxor eax, eax\nretn"
        diff = Diff(self, [("f", 0.9, {"nodes": 2, "asm": old}, {"nodes": 2, "asm": new})])
        evidence = diff.json()["matches"][0]["evidence"]
        self.assertEqual(evidence["cc_swaps"], ["gt->hi (signed->unsigned)"])
        self.assertEqual(evidence["checks_added"], ["test reg"])

    def test_added_compares_recover_small_constants(self) -> None:
        old = "MOV W0, #1\nRET"
        new = "CMP W1, #0x10\nB.HI loc_20010\nTBNZ W2, #3, loc_20010\nCBZ X3, loc_20010\nMOV W0, #1\nRET"
        diff = Diff(self, [("f", 0.5, {"nodes": 1, "asm": old}, {"nodes": 3, "asm": new})])
        evidence = diff.json()["matches"][0]["evidence"]
        self.assertEqual(evidence["checks_added"], ["cbz", "cmp 0x10", "tbnz bit 3"])
        self.assertEqual(evidence["checks_removed"], [])
        self.assertEqual(diff.json("--evidence", "^cmp 0x10$")["count"], 1)

    def test_same_count_rows_with_only_other_assembly_are_asm_only_and_last(self) -> None:
        same = {"nodes": 3, "edges": 2, "instructions": 2}
        diff = Diff(self, [
            ("_moved", 0.97, {**same, "asm": "ADD X0, X0, #1\nRET"}, {**same, "asm": "ADD X0, X0, #2\nRET"}),
            ("_relocated", 0.97, {**same, "asm": "BL sub_10040\nRET"}, {**same, "asm": "BL sub_20040\nRET"}),
            ("_grown", 0.9, {"nodes": 3, "asm": "RET"}, {"nodes": 4, "asm": "NOP\nRET"}),
        ])
        matches = diff.json()["matches"]
        self.assertEqual([m["left_name"] for m in matches], ["_grown", "_moved"])
        self.assertEqual(matches[1]["tag"], "asm-only")
        self.assertIn("asm only: 2 lines differ", diff.run()[1])

    def test_rows_without_exports_are_kept_with_a_reason(self) -> None:
        same = {"nodes": 3}
        diff = Diff(self, [("_same", 0.9, same, same), ("_grown", 0.9, same, {"nodes": 4})], exports=False)
        code, stdout, stderr = diff.run("--format", "json")
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual([m["left_name"] for m in payload["matches"]], ["_grown", "_same"])
        self.assertIn("not found", payload["config"]["evidence_note"])
        self.assertIn("not found", diff.run()[1])
        self.assertIn("--no-evidence", diff.run("--no-evidence")[1])


    def test_mnemonics_stand_in_for_missing_assembly(self) -> None:
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        facts = []
        for name, mnemonics in (("old", ["CMP", "B.GT", "RET"]), ("new", ["CMP", "B.HI", "RET"])):
            path = Path(tempdir.name) / f"{name}.sqlite"
            connection = sqlite3.connect(path)
            connection.execute("CREATE TABLE functions (address, names, mnemonics)")
            connection.execute("INSERT INTO functions VALUES ('4096', '[]', ?)", (json.dumps(mnemonics),))
            connection.commit()
            connection.close()
            export = dc.Export(path)
            self.addCleanup(export.close)
            facts.append(export.facts("1000"))
        self.assertEqual(dc.Evidence.between(*facts).cc_swaps, ("gt->hi (signed->unsigned)",))


class ConstantTests(unittest.TestCase):
    def test_sign_extended_values_fold_to_32_bits(self) -> None:
        self.assertEqual(dc._number(0xFFFFFFFFE00002C2), "0xe00002c2")
        self.assertEqual(dc._number(0xE00002C2), "0xe00002c2")
        self.assertEqual(dc._number(0xFFFFFFFFFFFFFFEA), "(-22)")
        self.assertEqual(dc._number(0xFFFFFFEA), "(-22)")
        self.assertEqual(dc._number(0xFFFF0000), "0xffff0000")
        self.assertEqual(dc._number(0xFFFFFFFFFF000000), "0xff000000")

    def test_ioreturn_values_are_labelled_and_match_filters(self) -> None:
        diff = Diff(self, [
            ("_a", 0.9, {"nodes": 1}, {"nodes": 2, "constants": [0xFFFFFFFFE00002C2]}),
            ("_b", 0.9, {"nodes": 1}, {"nodes": 2, "constants": [0xE00002C2]}),
        ])
        payload = diff.json("--evidence", "BadArgument")
        self.assertEqual(payload["count"], 2)
        self.assertEqual({m["evidence"]["added"][0] for m in payload["matches"]}, {"0xe00002c2"})
        self.assertIn("+0xe00002c2 (kIOReturnBadArgument)", diff.run()[1])


class OrderTests(unittest.TestCase):
    def test_letters_outside_apple_builds_do_not_swap(self) -> None:
        for first, second in (("e5a1c3", "c3d2f0"), ("x_d", "x_a"), ("b2", "a9"), ("5e1a2b", "3c9d4f")):
            for a, b in ((first, second), (second, first)):
                self.assertEqual(dc.resolve_order("auto", f"/{a}/k", f"/{b}/k"), "primary-secondary", (a, b))

    def test_order_and_reason_are_reported(self) -> None:
        diff = Diff(self, [("_f", 0.9, {"nodes": 1}, {"nodes": 2})], exports=False)
        code, stdout, stderr = diff.run("--no-evidence")
        self.assertIn("order: primary-secondary", stderr)
        self.assertIn("1.0", stderr)
        config = diff.json("--no-evidence")["config"]
        self.assertEqual(config["order"], "primary-secondary")
        self.assertTrue(config["order_reason"])
        order, reason = dc.explain_order("auto", "/x/26.2/k", "/x/26.1/k")
        self.assertEqual(order, "secondary-primary")
        self.assertIn("26.1", reason)


def change(name, delta=1, evidence=dc.Evidence(added=("_lock",))):
    return dc.Change("partial", 0.9, "1", name, 5, "2", name, 5 + delta, "", evidence=evidence)


class GroupingTests(unittest.TestCase):
    def test_member_with_a_larger_change_keeps_its_row(self) -> None:
        shared = dc.Evidence(added=("_lock",), metrics=(("instructions", 10, 12),))
        bigger = dc.Evidence(added=("_lock",), metrics=(("instructions", 10, 40),))
        changes = [change("a", 3, shared), change("b", 1, bigger), change("c", 2, shared)]
        self.assertEqual(dc.first_with_same_evidence(changes), [0, 1, 0])
        table = dc.render_table(dc.Report({}, changes, "old", "new"))
        self.assertIn("\n2 ", table)

    def test_expansion_shows_member_deltas(self) -> None:
        changes = [change("a", 3), change("b", 1)]
        page = dc.render_html(dc.Report({}, changes, "old", "new"))
        self.assertIn("b 5&rarr;6 (+1)", page)

    def test_rendering_grows_linearly_with_rows(self) -> None:
        # Wall-clock limits are flaky on shared CI runners, so compare 2,000 rows with
        # 8,000: linear work takes about 4 times as long, the old quadratic grouping 16.
        def seconds(count: int) -> float:
            changes = [change(f"f{i}", i % 7 + 1, dc.Evidence(added=(f"_g{i // 2}",))) for i in range(count)]
            report = dc.Report({}, changes, "old", "new")
            best = float("inf")
            for _ in range(3):
                start = time.perf_counter()
                dc.render_table(report)
                dc.render_html(report)
                dc.render_json(report)
                best = min(best, time.perf_counter() - start)
            return best

        self.assertLess(seconds(8000) / seconds(2000), 9)


class UnmatchedTests(unittest.TestCase):
    def diff(self):
        return Diff(self, [("_f", 0.9, {"nodes": 1}, {"nodes": 2})], unmatched=[
            ("secondary", "_check_len", {"nodes": 3, "names": ["_report"], "constants": ["length too large"]}),
            ("primary", "_legacy", {"nodes": 2, "constants": ["legacy path"]}),
        ])

    def test_new_and_removed_functions_are_listed_last(self) -> None:
        matches = self.diff().json()["matches"]
        self.assertEqual([(m["match_type"], m["left_name"] or m["right_name"]) for m in matches],
                         [("partial", "_f"), ("new", "_check_len"), ("removed", "_legacy")])
        new = matches[1]
        self.assertEqual(new["evidence"]["added"], ["_report", '"length too large"'])
        self.assertEqual((new["left_bblocks"], new["right_bblocks"]), (0, 3))
        self.assertEqual(matches[2]["evidence"]["removed"], ['"legacy path"'])

    def test_types_filter_and_formats(self) -> None:
        diff = self.diff()
        self.assertEqual([m["match_type"] for m in diff.json("--types", "new,removed")["matches"]],
                         ["new", "removed"])
        self.assertEqual(diff.json("--types", "partial")["count"], 1)
        for fmt in ("table", "csv", "html", "md"):
            self.assertIn("_check_len", diff.run("--format", fmt)[1], fmt)

    def test_orientation_swaps_new_and_removed(self) -> None:
        matches = self.diff().json("--order", "secondary-primary")["matches"]
        self.assertEqual({m["match_type"] for m in matches[1:]}, {"new", "removed"})
        self.assertEqual(next(m for m in matches if m["match_type"] == "new")["left_name"], "")
        self.assertEqual(next(m for m in matches if m["match_type"] == "new")["right_name"], "_legacy")


if __name__ == "__main__":
    unittest.main()
