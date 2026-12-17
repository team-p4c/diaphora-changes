"""Tests for the IDA plugin with fake ida_* and diaphora_ida modules."""

from __future__ import annotations

import importlib.util
import sqlite3
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import diaphora_changes as dc  # noqa: E402


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, name):
        def record(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            return f"<{name}>"
        return record


def fake_modules(tmp: str, log: Recorder) -> dict:
    ida_diskio = types.ModuleType("ida_diskio")
    ida_diskio.get_user_idadir = lambda: tmp
    ida_idaapi = types.ModuleType("ida_idaapi")
    ida_idaapi.plugin_t = object
    ida_idaapi.PLUGIN_KEEP = 2
    ida_kernwin = types.ModuleType("ida_kernwin")
    ida_kernwin.action_handler_t = object
    ida_kernwin.warning = log("warning")
    ida_kernwin.AST_ENABLE_ALWAYS = 0

    diaphora_ida = types.ModuleType("diaphora_ida")

    class Choose:
        CH_MULTI = 1
        NOTHING_CHANGED = 0

        def __init__(self, title, columns, flags):
            self.title = title

    class CDiaphoraChooser(Choose):
        def __init__(self, title, bindiff, show_commands=True):
            self.bindiff = bindiff
            for index, name in enumerate((
                "cmd_diff_asm", "cmd_diff_c", "cmd_diff_c_patch", "cmd_diff_asm_patch",
                "cmd_diff_microcode", "cmd_diff_graph", "cmd_diff_graph_microcode",
                "cmd_diff_external", "cmd_save_results",
            )):
                setattr(self, name, index + 100)

    class CIDAChooser(CDiaphoraChooser):
        def OnCommand(self, n, command):
            log.calls.append(("diaphora OnCommand", (n, command), {}))
            return True

    class CHtmlDiff:
        def make_file(self, left, right, formatter, lexer):
            log.calls.append(("make_file", (left, right), {}))
            return "<html>"

    class CHtmlViewer:
        def Show(self, html, title):
            log.calls.append(("Show", (html, title), {}))

    class CDiffGraphViewer:
        def __init__(self, title, graph, colours):
            self.title, self.graph, self.colours = title, graph, colours

    diaphora_ida.Choose = Choose
    diaphora_ida.CDiaphoraChooser = CDiaphoraChooser
    diaphora_ida.CIDAChooser = CIDAChooser
    diaphora_ida.CHtmlDiff = CHtmlDiff
    diaphora_ida.CHtmlViewer = CHtmlViewer
    diaphora_ida.CDiffGraphViewer = CDiffGraphViewer
    diaphora_ida.HtmlFormatter = lambda **kwargs: types.SimpleNamespace(**kwargs)
    diaphora_ida.get_style = lambda: "default"
    diaphora_ida.CppLexer = diaphora_ida.NasmLexer = diaphora_ida.DiffLexer = lambda: "lexer"

    def highlight(text, lexer, formatter):
        log.calls.append(("highlight", (text,), {}))
        return text

    diaphora_ida.highlight = highlight
    diaphora_ida.config = types.SimpleNamespace(HIGHLIGHT_FUNCTION_PARTIAL=0)
    return {"ida_diskio": ida_diskio, "ida_idaapi": ida_idaapi, "ida_kernwin": ida_kernwin,
            "diaphora_ida": diaphora_ida}


class FakeBinDiff:
    def __init__(self, log: Recorder):
        self.log = log

    def get_sources_diff_data(self, ea1, ea2, field, error_func=None, error_label=None):
        self.log.calls.append(("sources", (ea1, ea2, field), {}))
        return (
            {"prototype": "int f(void)", field: "primary 1\nshared", "name": "f_primary"},
            {"prototype": "int f(void)", field: "secondary 1\nshared", "name": "f_secondary"},
        )

    def prettify_asm(self, text):
        return text

    def get_graph(self, ea, primary=False, asm_type="native"):
        return ({"primary" if primary else "secondary": ea}, {})

    def compare_graphs(self, g1, g2):
        return ("colours primary", "colours secondary")

    def show_graph_pair(self, g1, g2, title1, title2):
        self.log.calls.append(("show_graph_pair", (g1, g2, title1, title2), {}))

    def run_external_diff_tool(self, buf1, buf2, ea1, ea2, ext, cmd_line):
        self.log.calls.append(("external", (buf1, buf2), {}))
        return 0

    def diff_external(self, item):
        return self.run_external_diff_tool("primary", "secondary", item[1], item[3], "asm", "x $1 $2")


class PluginTests(unittest.TestCase):
    def setUp(self) -> None:
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.tmp = Path(tempdir.name)
        self.log = Recorder()
        modules = fake_modules(str(self.tmp), self.log)
        saved = {name: sys.modules.get(name) for name in modules}
        sys.modules.update(modules)

        def restore():
            for name, module in saved.items():
                if module is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = module

        self.addCleanup(restore)
        spec = importlib.util.spec_from_file_location("diaphora_changes_plugin", ROOT / "diaphora_changes_plugin.py")
        self.plugin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.plugin)
        self.plugin.chooser_class.cache_clear()

    def chooser(self, order):
        items = [("partial", [1, "100", "f_primary", "200", "f_secondary", "0.9", "3", "4", ""])]
        changes = dc.select(items, order, dc.parse_options([], cli=False))
        labels = ("new", "old") if order == "primary-secondary" else ("old", "new")
        return self.plugin.chooser_class()(FakeBinDiff(self.log), changes, order, labels)

    def calls(self, name):
        return [args for call, args, _ in self.log.calls if call == name]

    def test_every_diff_command_is_reoriented(self) -> None:
        chooser = self.chooser("secondary-primary")
        for command in ("cmd_diff_asm", "cmd_diff_c", "cmd_diff_microcode"):
            self.log.calls.clear()
            self.assertTrue(chooser.OnCommand(0, getattr(chooser, command)))
            left, right = self.calls("make_file")[0]
            self.assertIn("secondary 1", "\n".join(left), command)
            self.assertIn("primary 1", "\n".join(right), command)
            self.assertEqual(self.calls("diaphora OnCommand"), [], command)
        for command in ("cmd_diff_asm_patch", "cmd_diff_c_patch"):
            self.log.calls.clear()
            chooser.OnCommand(0, getattr(chooser, command))
            (text,) = self.calls("highlight")[0]
            self.assertIn("-secondary 1", text, command)
            self.assertIn("+primary 1", text, command)
        for command in ("cmd_diff_graph", "cmd_diff_graph_microcode"):
            self.log.calls.clear()
            chooser.OnCommand(0, getattr(chooser, command))
            left, right, _, _ = self.calls("show_graph_pair")[0]
            self.assertIn("secondary", left.graph[0], command)
            self.assertEqual(left.colours, "colours secondary")
        self.log.calls.clear()
        chooser.OnCommand(0, chooser.cmd_diff_external)
        self.assertEqual(self.calls("external"), [("secondary", "primary")])

    def test_primary_order_uses_diaphoras_commands(self) -> None:
        chooser = self.chooser("primary-secondary")
        chooser.OnCommand(0, chooser.cmd_diff_asm)
        chooser.OnCommand(0, chooser.cmd_save_results)
        self.assertEqual(len(self.calls("diaphora OnCommand")), 2)

    def test_export_paths_come_from_the_attached_databases(self) -> None:
        folder = self.tmp / "diff"
        folder.mkdir()
        for name in ("a.sqlite", "b.sqlite"):
            sqlite3.connect(folder / name).close()
        connection = sqlite3.connect(folder / "a.sqlite")
        self.addCleanup(connection.close)
        connection.execute(f"ATTACH DATABASE '{folder / 'b.sqlite'}' AS diff")
        bindiff = types.SimpleNamespace(db_name="a.sqlite", last_diff_db="b.sqlite",
                                        db_cursor=connection.cursor)
        files = [path.resolve() for path in self.plugin.export_files(bindiff)]
        self.assertEqual(files, [(folder / "a.sqlite").resolve(), (folder / "b.sqlite").resolve()])

    def test_relative_export_paths_resolve_against_the_results_folder(self) -> None:
        (self.tmp / "1.0").mkdir()
        (self.tmp / "1.0" / "a.sqlite").write_bytes(b"")
        bindiff = types.SimpleNamespace(db_name="1.0/a.sqlite", last_diff_db="1.0/missing.sqlite")
        files = self.plugin.export_files(bindiff, self.tmp / "results.diaphora")
        self.assertEqual(files, [self.tmp / "1.0" / "a.sqlite", None])


if __name__ == "__main__":
    unittest.main()
