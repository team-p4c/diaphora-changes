import importlib.util
import pathlib
import sys
import tempfile
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_hook_module():
    fake = types.ModuleType("diaphora_heuristics")
    fake.HEUR_TYPE_RATIO_MAX_TRUSTED = 3
    fake.HEUR_FLAG_SAME_CPU = 3
    fake.get_query_fields = lambda heuristic: f"{heuristic!r} as description"
    previous = sys.modules.get("diaphora_heuristics")
    sys.modules["diaphora_heuristics"] = fake
    try:
        spec = importlib.util.spec_from_file_location(
            "symbol_aware_hooks", ROOT / "hooks" / "symbol_aware_hooks.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if previous is None:
            del sys.modules["diaphora_heuristics"]
        else:
            sys.modules["diaphora_heuristics"] = previous


class FakeDiaphora:
    def __init__(self):
        self.messages = []
        self.db_name = ":memory:"

    def log(self, message):
        self.messages.append(message)


class TestSymbolAwareHooks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_hook_module()

    def make_hooks(self):
        diaphora = FakeDiaphora()
        return self.mod.SymbolAwareMatchHooks(diaphora), diaphora

    def test_auto_name_detection(self):
        is_auto = self.mod._is_auto_name
        for name in (
            "sub_1234",
            "loc_1000",
            "nullsub_1",
            "off_20",
            "j_sub_1a2b",
            "qword_40",
            "locret_1234",
        ):
            self.assertTrue(is_auto(name), name)
        for name in (
            "FooDriver::sendCachedRequest_gated",
            "BarEncoder::setUpFirmware",
            "sub_total",
            "locate_device",
        ):
            self.assertFalse(is_auto(name), name)

    def test_rejects_mismatched_real_symbols(self):
        hooks, diaphora = self.make_hooks()
        result = hooks.on_match(
            {"ea": "0x100", "name": "FooDriver::sendCachedRequest_gated"},
            {"ea": "0x200", "name": "BarEncoder::setUpFirmware"},
            "generic heuristic",
            0.9,
        )
        self.assertEqual(result, (False, 0.0))
        self.assertEqual(len(hooks.rejected), 1)
        hooks.on_finish()
        self.assertTrue(any("rejected 1 mismatched named-function pairs" in m for m in diaphora.messages))

    def test_allows_auto_names_and_same_names(self):
        hooks, _ = self.make_hooks()
        self.assertEqual(
            hooks.on_match(
                {"ea": "0x1", "name": "sub_1111"},
                {"ea": "0x2", "name": "sub_2222"},
                "generic",
                0.8,
            ),
            (True, 0.8),
        )
        self.assertEqual(
            hooks.on_match(
                {"ea": "0x1", "name": "real_symbol"},
                {"ea": "0x2", "name": "real_symbol"},
                "same name",
                0.7,
            ),
            (True, 0.7),
        )

    def test_low_ratio_same_symbol_keeps_diaphoras_decision(self):
        hooks, diaphora = self.make_hooks()
        self.assertEqual(
            hooks.on_match(
                {"ea": "0x1", "name": "real_symbol"},
                {"ea": "0x2", "name": "real_symbol"},
                "same name",
                0.2,
            ),
            (True, 0.2),
        )
        hooks.on_finish()
        self.assertFalse(any("rejected 1" in m for m in diaphora.messages))

    def test_normalized_names_are_not_rejected(self):
        hooks, _ = self.make_hooks()
        for name1, name2 in (
            ("__ZN5IOFoo8copyDataEPv", "__ZN5IOFoo8copyDataEPvm"),
            ("__ZNK5IOFoo3getEv", "__ZN5IOFoo3getEj"),
            ("IOFoo::copyData(void *)", "IOFoo::copyData(void *, unsigned long)"),
            ("parse_header.cold.1", "parse_header"),
            ("helper.constprop.0", "helper.isra.2"),
            ("walk.part.3", "walk"),
            ("-[Foo bar:]", "-[Foo(Private) bar:]"),
        ):
            result = hooks.on_match({"ea": "0x1", "name": name1}, {"ea": "0x2", "name": name2}, "h", 0.8)
            self.assertEqual(result, (True, 0.8), (name1, name2))
        self.assertEqual(hooks.rejected, [])
        self.assertEqual(
            hooks.on_match({"ea": "0x1", "name": "__ZN5IOFoo8copyDataEPv"},
                           {"ea": "0x2", "name": "__ZN5IOFoo9clearDataEPv"}, "h", 0.8),
            (False, 0.0),
        )

    def test_auto_name_rule_matches_the_cli(self):
        sys.path.insert(0, str(ROOT))
        try:
            import diaphora_changes as dc
        finally:
            sys.path.remove(str(ROOT))
        self.assertEqual(self.mod.LOCAL_AUTO_NAME_PATTERN, dc.AUTO_NAME.pattern)
        for name in ("_OUTLINED_FUNCTION_12", "FUN_1234", "def_401200", "sub_1234", "sub_total"):
            self.assertEqual(self.mod._is_auto_name(name), dc.is_auto_name(name), name)
        self.assertIn("OUTLINED_FUNCTION", self.mod.EXACT_SYMBOL_HEURISTIC["sql"])
        for prefix in self.mod.AUTO_SQL_PREFIXES:
            self.assertTrue(dc.is_auto_name(f"{prefix}_1A2B"), prefix)
            self.assertIn(f"'{prefix}_[0-9A-Fa-f]*'", self.mod.EXACT_SYMBOL_HEURISTIC["sql"])

    def test_rejected_pairs_are_written_for_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            primary = pathlib.Path(tmp) / "old.sqlite"
            primary.write_bytes(b"")
            hooks, diaphora = self.make_hooks()
            diaphora.db_name = str(primary)
            hooks.on_match({"ea": "0x100", "name": "alpha"}, {"ea": "0x200", "name": "beta"}, "Bytes hash", 0.9)
            hooks.on_finish()
            report = pathlib.Path(tmp) / "old.sqlite-rejected-matches.tsv"
            self.assertTrue(report.is_file())
            lines = report.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines[1].split("\t")[:5], ["0x100", "alpha", "0x200", "beta", "0.900"])
            self.assertTrue(any(str(report) in m for m in diaphora.messages))
            self.assertTrue(any("alpha" in m for m in diaphora.messages))

    def test_chains_to_diaphoras_default_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = pathlib.Path(tmp) / "patch_diff_vulns.py"
            script.write_text(
                "class Default:\n"
                "    def __init__(self, diaphora):\n"
                "        self.calls = []\n"
                "        diaphora.default_hooks = self\n"
                "    def on_match(self, f1, f2, desc, ratio):\n"
                "        self.calls.append(('on_match', f1['name'], ratio))\n"
                "        return True, ratio\n"
                "    def get_heuristics(self, category, heuristics):\n"
                "        return heuristics + [{'name': 'default'}]\n"
                "    def on_finish(self):\n"
                "        self.calls.append(('on_finish',))\n"
                "HOOKS = {'DiaphoraHooks': Default}\n",
                encoding="utf-8",
            )
            config = types.ModuleType("diaphora_config")
            config.RUN_DEFAULT_SCRIPTS = True
            config.DEFAULT_SCRIPT_PATCH_DIFF = str(script)
            sys.modules["diaphora_config"] = config
            try:
                hooks, diaphora = self.make_hooks()
            finally:
                del sys.modules["diaphora_config"]
            default = diaphora.default_hooks
            hooks.on_match({"ea": "0x1", "name": "f"}, {"ea": "0x2", "name": "f"}, "same", 0.5)
            hooks.on_match({"ea": "0x1", "name": "alpha"}, {"ea": "0x2", "name": "beta"}, "h", 0.9)
            names = [h["name"] for h in hooks.get_heuristics("Best", [])]
            hooks.on_finish()
            self.assertEqual(names, [self.mod.HEURISTIC_NAME, "default"])
            self.assertEqual(default.calls, [("on_match", "f", 0.5), ("on_finish",)])

    def test_heuristic_inserted_once_in_best_only(self):
        hooks, _ = self.make_hooks()
        existing = [{"name": "other"}]
        result = hooks.get_heuristics("Best", existing)
        self.assertEqual(result[0]["name"], self.mod.HEURISTIC_NAME)
        self.assertEqual(len(result), 2)

        again = hooks.get_heuristics("Best", result)
        self.assertEqual(len(again), 2)

        partial = hooks.get_heuristics("Partial", existing)
        self.assertIs(partial, existing)

    def test_heuristic_definition(self):
        heur = self.mod.EXACT_SYMBOL_HEURISTIC
        self.assertEqual(heur["category"], "Best")
        self.assertEqual(heur["min"], 0.35)
        self.assertIn("%POSTFIX%", heur["sql"])
        self.assertIn("f.instructions > 2", heur["sql"])
        self.assertIn("df.instructions > 2", heur["sql"])


if __name__ == "__main__":
    unittest.main()
