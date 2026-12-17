import importlib.util
import pathlib
import sys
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
        self.assertEqual(len(hooks.rejected_named_mismatches), 1)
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

    def test_rejects_low_ratio_same_symbol(self):
        hooks, _ = self.make_hooks()
        self.assertEqual(
            hooks.on_match(
                {"ea": "0x1", "name": "real_symbol"},
                {"ea": "0x2", "name": "real_symbol"},
                "same name",
                0.2,
            ),
            (False, 0.0),
        )
        self.assertEqual(len(hooks.rejected_low_ratio_symbols), 1)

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
