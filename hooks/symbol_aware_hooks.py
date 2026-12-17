# SPDX-License-Identifier: AGPL-3.0-or-later
"""Diaphora project hook for symbol-aware function matching.

Select this file in Diaphora's ``Project specific rules -> Python script``
field before starting a new diff. It does not modify either input database.

The hook adds a heuristic that pairs functions whose symbol name occurs once in
each database, and it rejects a match between two different real symbol names.
Names that differ only in a C++ signature, an optimizer suffix such as
``.cold.1``, or an Objective-C category still match. Same-name matches keep
Diaphora's decision whatever their ratio, so heavily patched functions stay in
the results.

Setting a project script stops Diaphora from loading its default patch-diffing
script, ``scripts/patch_diff_vulns.py``. This hook loads that script itself and
passes every event on to it, so the "Interesting matches" list still appears.

At the end of a diff the hook logs how many pairs it rejected and writes them
to ``<primary export>-rejected-matches.tsv``, or to the file named by the
``DIAPHORA_CHANGES_REJECTED_FILE`` environment variable.
"""

from __future__ import annotations

import importlib.util
import os
import re
import threading

import diaphora_heuristics as dh

HEURISTIC_NAME = "Project: unique exact symbol name"
MIN_SYMBOL_RATIO = 0.35
REJECTED_FILE_VARIABLE = "DIAPHORA_CHANGES_REJECTED_FILE"
LOGGED_EXAMPLES = 10

# The same rule as diaphora_changes.AUTO_NAME. A test keeps the two equal.
LOCAL_AUTO_NAME_PATTERN = (
    r"^(?:(?:sub|nullsub|loc|locret|off|unk|byte|word|dword|qword|oword|tbyte|xmmword|ymmword"
    r"|zmmword|flt|dbl|asc|stru|algn|jpt|def|funcs|seg|var)_[0-9A-Fa-f]+"
    r"|j_(?:sub|nullsub|loc)_[0-9A-Fa-f]+|FUN_[0-9A-Fa-f]+|_?OUTLINED_FUNCTION_(?:\d+|N)(?:_\d+)?)$"
)
try:
    from diaphora_changes import AUTO_NAME
except ImportError:
    AUTO_NAME = re.compile(LOCAL_AUTO_NAME_PATTERN)

# Prefixes of the auto names above, for the SQL heuristic.
AUTO_SQL_PREFIXES = (
    "sub", "nullsub", "loc", "locret", "off", "unk", "byte", "word", "dword", "qword", "oword", "tbyte",
    "xmmword", "ymmword", "zmmword", "flt", "dbl", "asc", "stru", "algn", "jpt", "def", "funcs", "seg",
    "var", "j_sub", "j_nullsub", "j_loc", "FUN",
)
AUTO_SQL = "\n".join(f"           and f.name not glob '{p}_[0-9A-Fa-f]*'" for p in AUTO_SQL_PREFIXES)

# Added to the first Diaphora category. The similarity ratio is still computed
# by Diaphora, so changed functions remain partial matches instead of being
# promoted to 100% identical just because their symbols match.
#
# Note: Diaphora runs heuristics within a category in parallel threads, so
# prepending this entry does not guarantee scheduling priority. Same-name
# matches still win over conflicting matches because add_match() special-cases
# identical names.
EXACT_SYMBOL_HEURISTIC = {
    "name": HEURISTIC_NAME,
    "category": "Best",
    "ratio": dh.HEUR_TYPE_RATIO_MAX_TRUSTED,
    "min": MIN_SYMBOL_RATIO,
    "sql": (
        "select "
        + dh.get_query_fields(HEURISTIC_NAME)
        + """
          from functions f,
               diff.functions df
         where f.name = df.name
           and f.name != ''
"""
        + AUTO_SQL
        + """
           and f.name not like '%OUTLINED_FUNCTION_%'
           and (select count(*) from functions fx
                 where fx.name = f.name) = 1
           and (select count(*) from diff.functions dfx
                 where dfx.name = df.name) = 1
           and f.instructions > 2
           and df.instructions > 2
           %POSTFIX%
         order by abs(f.instructions - df.instructions),
                  abs(f.nodes - df.nodes)
        """
    ),
    "flags": [dh.HEUR_FLAG_SAME_CPU],
}

OPTIMIZER_SUFFIX = re.compile(r"(?:\.(?:cold|constprop|isra|part|llvm)(?:\.\d+)?)+$")
OBJC_METHOD = re.compile(r"^([-+])\[(\S+?)(?:\([^)]*\))? (.+)\]$")


def _canonical_name(value):
    return re.sub(r"\s+", " ", str(value or "").strip())


def _is_auto_name(value):
    return bool(AUTO_NAME.match(_canonical_name(value)))


def _itanium_base(name):
    """Return Class::method for an Itanium-mangled name, without its parameters."""
    match = re.match(r"_{1,2}Z", name)
    if not match:
        return None
    text, pos, parts = name[match.end():], 0, []

    def source_name(at):
        end = at
        while end < len(text) and text[end].isdigit():
            end += 1
        length = int(text[at:end])
        return text[end:end + length], end + length

    if text.startswith("N"):
        pos = 1
        while pos < len(text) and text[pos] in "rVKRO":
            pos += 1
        while pos < len(text) and text[pos] != "E":
            if text[pos].isdigit():
                part, pos = source_name(pos)
                parts.append(part)
            elif text[pos] in "CD" and text[pos + 1:pos + 2].isdigit():
                parts.append(text[pos:pos + 2])
                pos += 2
            elif text.startswith("St", pos):
                parts.append("std")
                pos += 2
            else:
                # Templates and substitutions: compare the full names instead.
                return None
        return "::".join(parts) if parts and pos < len(text) else None
    if text[:1].isdigit():
        part, pos = source_name(0)
        return part or None
    return None


def _demangled_base(name):
    """Return the part of a demangled name before its parameter list."""
    text = name.replace("(anonymous namespace)", "{anonymous}")
    depth = 0
    for index, char in enumerate(text):
        depth += char == "<"
        depth -= char == ">"
        if char == "(" and depth == 0:
            return text[:index].strip() or None
    return None


def normalized_name(value):
    """Return a name without its C++ parameters, optimizer suffix or ObjC category."""
    name = OPTIMIZER_SUFFIX.sub("", _canonical_name(value))
    objc = OBJC_METHOD.match(name)
    if objc:
        sign, owner, selector = objc.groups()
        return f"{sign}[{owner} {selector}]"
    return _itanium_base(name) or _demangled_base(name) or name


def _hex(value):
    text = str(value)
    if isinstance(value, int) or text.isdigit():
        return hex(int(text))
    return text


def _load_default_hooks(diaphora_obj, log):
    """Load Diaphora's default patch-diffing script, which a project script replaces."""
    try:
        import diaphora_config as config
    except ImportError:
        return None
    path = getattr(config, "DEFAULT_SCRIPT_PATCH_DIFF", None)
    if not getattr(config, "RUN_DEFAULT_SCRIPTS", False) or not path or not os.path.isfile(path):
        return None
    if os.path.realpath(path) == os.path.realpath(__file__):
        return None
    try:
        spec = importlib.util.spec_from_file_location("diaphora_default_hooks", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.HOOKS["DiaphoraHooks"](diaphora_obj)
    except Exception as exc:  # noqa: BLE001 - the diff goes on without the default script
        log(f"[Symbol-aware hook] could not load {path}: {exc}")
        return None


class SymbolAwareMatchHooks:
    def __init__(self, diaphora_obj):
        self.diaphora = diaphora_obj
        self.lock = threading.Lock()
        self.rejected = []
        self.rejected_keys = set()
        self.normalized_matches = set()
        self.low_ratio_same_names = set()
        self.default_hooks = _load_default_hooks(diaphora_obj, self.log)

    def __getattr__(self, name):
        # Events this hook does not handle go to Diaphora's default script.
        default = self.__dict__.get("default_hooks")
        if default is not None and not name.startswith("_"):
            return getattr(default, name)
        raise AttributeError(name)

    def log(self, message):
        log_method = getattr(self.diaphora, "log", None)
        if callable(log_method):
            log_method(message)
        else:
            print(message)

    @staticmethod
    def _pair_key(func1, func2):
        ea1 = str(func1.get("ea", func1.get("address", "")))
        ea2 = str(func2.get("ea", func2.get("address", "")))
        return (ea1, ea2)

    def get_heuristics(self, category, heuristics):
        if category == "Best" and not any(item.get("name") == HEURISTIC_NAME for item in heuristics):
            heuristics = [EXACT_SYMBOL_HEURISTIC] + list(heuristics)
        if self.default_hooks is not None and hasattr(self.default_hooks, "get_heuristics"):
            heuristics = self.default_hooks.get_heuristics(category, heuristics)
        return heuristics

    def _accept(self, func1, func2, description, ratio):
        if self.default_hooks is not None and hasattr(self.default_hooks, "on_match"):
            return self.default_hooks.on_match(func1, func2, description, ratio)
        return True, ratio

    def _reject(self, func1, func2, description, ratio):
        key = self._pair_key(func1, func2)
        with self.lock:
            if key not in self.rejected_keys:
                self.rejected_keys.add(key)
                self.rejected.append((
                    _hex(key[0]), _canonical_name(func1.get("name")), _hex(key[1]),
                    _canonical_name(func2.get("name")), ratio, str(description or ""),
                ))
        return False, 0.0

    def on_match(self, func1, func2, description, ratio):
        name1 = _canonical_name(func1.get("name"))
        name2 = _canonical_name(func2.get("name"))

        if name1 == name2:
            # A same-name match below the heuristic's minimum ratio is often a
            # heavily patched function, so Diaphora's decision stands.
            if name1 and ratio is not None and float(ratio) < MIN_SYMBOL_RATIO:
                with self.lock:
                    self.low_ratio_same_names.add(self._pair_key(func1, func2))
            return self._accept(func1, func2, description, ratio)

        # A real symbol is semantic evidence. Do not let a generic CFG/hash
        # heuristic pair two different named functions.
        if name1 and name2 and not _is_auto_name(name1) and not _is_auto_name(name2):
            if normalized_name(name1) != normalized_name(name2):
                return self._reject(func1, func2, description, ratio)
            with self.lock:
                self.normalized_matches.add(self._pair_key(func1, func2))

        # For stripped/address-derived names, preserve Diaphora's normal logic.
        return self._accept(func1, func2, description, ratio)

    def _rejected_file(self):
        configured = os.environ.get(REJECTED_FILE_VARIABLE)
        if configured:
            return configured
        primary = str(getattr(self.diaphora, "db_name", "") or "")
        if primary and primary != ":memory:" and os.path.isfile(primary):
            return f"{primary}-rejected-matches.tsv"
        return None

    def _write_rejected(self):
        path = self._rejected_file()
        if path is None or not self.rejected:
            return None
        try:
            with open(path, "w", encoding="utf-8") as output:
                output.write("primary_address\tprimary_name\tsecondary_address\tsecondary_name\tratio\theuristic\n")
                for ea1, name1, ea2, name2, ratio, description in self.rejected:
                    fields = (ea1, name1, ea2, name2, f"{float(ratio or 0):.3f}", description)
                    output.write("\t".join(str(f).replace("\t", " ") for f in fields) + "\n")
        except OSError as exc:
            self.log(f"[Symbol-aware hook] could not write {path}: {exc}")
            return None
        return path

    def on_finish(self):
        message = f"[Symbol-aware hook] rejected {len(self.rejected)} mismatched named-function pairs"
        if self.normalized_matches:
            message += f"; kept {len(self.normalized_matches)} pairs whose names match after normalization"
        if self.low_ratio_same_names:
            message += (
                f"; kept {len(self.low_ratio_same_names)} same-symbol pairs below ratio {MIN_SYMBOL_RATIO}"
            )
        self.log(message)
        for ea1, name1, ea2, name2, ratio, description in self.rejected[:LOGGED_EXAMPLES]:
            self.log(f"  rejected {name1} ({ea1}) - {name2} ({ea2}), ratio {float(ratio or 0):.3f}, {description}")
        path = self._write_rejected()
        if path:
            self.log(f"[Symbol-aware hook] rejected pairs written to {path}")
        if self.default_hooks is not None and hasattr(self.default_hooks, "on_finish"):
            self.default_hooks.on_finish()


HOOKS = {"DiaphoraHooks": SymbolAwareMatchHooks}
