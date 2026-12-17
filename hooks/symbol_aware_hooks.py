# SPDX-License-Identifier: AGPL-3.0-or-later
"""Diaphora project hook for symbol-aware function matching.

Select this file in Diaphora's ``Project specific rules -> Python script``
field before starting a new diff. It does not modify either input database.

For best results also enable ``Ignore all function names`` (or set
``DIAPHORA_IGNORE_ALL_NAMES=1`` when running inside IDA). Otherwise Diaphora's
built-in ``find_same_name`` pass runs first and matches same-name functions
without this hook's uniqueness, CPU-architecture or minimum-ratio filters; the
``on_match`` guard below still applies in either case.
"""

from __future__ import annotations

import re

import diaphora_heuristics as dh

HEURISTIC_NAME = "Project: unique exact symbol name"
MIN_SYMBOL_RATIO = 0.35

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
           and substr(f.name, 1, 4) not in ('sub_', 'loc_', 'off_', 'unk_')
           and substr(f.name, 1, 8) != 'nullsub_'
           and substr(f.name, 1, 2) != 'j_'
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

# IDA auto-generated / address-derived names. Keep this in sync with common IDA
# naming schemes; projects with custom tooling may need extra prefixes.
AUTO_NAME_RE = re.compile(
    r"^(?:"
    r"(?:sub|loc|locret|nullsub|off|unk|byte|word|dword|qword|asc|stru|jpt|"
    r"algn|flt|dbl|tbyte|xmmword|ymmword|zmmword)_?[0-9a-f]+"
    r"|j_(?:sub_)?[0-9a-f]+"
    r")$",
    re.IGNORECASE,
)


def _canonical_name(value):
    return re.sub(r"\s+", " ", str(value or "").strip())


def _is_auto_name(value):
    return bool(AUTO_NAME_RE.fullmatch(_canonical_name(value)))


class SymbolAwareMatchHooks:
    def __init__(self, diaphora_obj):
        self.diaphora = diaphora_obj
        self.rejected_named_mismatches = set()
        self.rejected_low_ratio_symbols = set()

    @staticmethod
    def _pair_key(func1, func2):
        ea1 = str(func1.get("ea", func1.get("address", "")))
        ea2 = str(func2.get("ea", func2.get("address", "")))
        return (ea1, ea2)

    def get_heuristics(self, category, heuristics):
        if category != "Best":
            return heuristics
        if any(item.get("name") == HEURISTIC_NAME for item in heuristics):
            return heuristics
        return [EXACT_SYMBOL_HEURISTIC] + list(heuristics)

    def on_match(self, func1, func2, description, ratio):
        name1 = _canonical_name(func1.get("name"))
        name2 = _canonical_name(func2.get("name"))
        auto1 = _is_auto_name(name1)
        auto2 = _is_auto_name(name2)

        if name1 == name2:
            # find_same_name() has no minimum-ratio threshold, so enforce the
            # documented minimum here for real symbol names as well.
            if (
                name1
                and not auto1
                and ratio is not None
                and float(ratio) < MIN_SYMBOL_RATIO
            ):
                self.rejected_low_ratio_symbols.add(self._pair_key(func1, func2))
                return False, 0.0
            return True, ratio

        # A real symbol is semantic evidence. Do not let a generic CFG/hash
        # heuristic pair two different named functions.
        if name1 and name2 and not auto1 and not auto2:
            self.rejected_named_mismatches.add(self._pair_key(func1, func2))
            return False, 0.0

        # For stripped/address-derived names, preserve Diaphora's normal logic.
        return True, ratio

    def on_finish(self):
        message = (
            "[Symbol-aware hook] rejected "
            f"{len(self.rejected_named_mismatches)} mismatched named-function pairs"
        )
        if self.rejected_low_ratio_symbols:
            message += (
                f"; rejected {len(self.rejected_low_ratio_symbols)} same-symbol "
                f"pairs below ratio {MIN_SYMBOL_RATIO}"
            )
        log_method = getattr(self.diaphora, "log", None)
        if callable(log_method):
            log_method(message)
        else:
            print(message)


HOOKS = {"DiaphoraHooks": SymbolAwareMatchHooks}
