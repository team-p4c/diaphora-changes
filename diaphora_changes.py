#!/usr/bin/env python3
"""List Diaphora matches whose code changed, with what each patch added or removed."""

from __future__ import annotations

import argparse
import csv
import html
import io
import json
import re
import shlex
import sqlite3
import sys
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path, PureWindowsPath
from urllib.parse import quote

__version__ = "0.1.0"

MATCH_TYPES = ("best", "partial", "problematic", "unreliable")
ORDERS = ("auto", "primary-secondary", "secondary-primary")
PRESETS = {
    "tiny": "--min-ratio 0.9 --max-delta 3",
    "structural": "--min-delta 3",
    "major": "--min-delta-pct 25",
}
AUTO_NAME = re.compile(
    r"^(?:(?:sub|nullsub|loc|locret|off|unk|byte|word|dword|qword|oword|tbyte|xmmword|ymmword"
    r"|zmmword|flt|dbl|asc|stru|algn|jpt|def|funcs|seg|var)_[0-9A-Fa-f]+"
    r"|j_(?:sub|nullsub|loc)_[0-9A-Fa-f]+|FUN_[0-9A-Fa-f]+|_?OUTLINED_FUNCTION_(?:\d+|N)(?:_\d+)?)$"
)
FORMAT = re.compile(r"%[-+ #0-9.]*[a-zA-Z]")
# Machine-outliner fragments get new numbers in every build, so Diaphora pairs
# unrelated fragments by name. Their changes show up in their callers.
OUTLINED_FRAGMENT = re.compile(r"^_?OUTLINED_FUNCTION_\d+(?:_\d+)?$")
KERNEL_POINTERS = range(0xFFFF000000000000, 0xFFFFFFFF00000000)
# Image addresses below this overlap the small numbers that patches add, so an
# image based lower only loses its page addresses (ADRP operands).
SMALL_NUMBER_LIMIT = 1 << 28
# Compiler-numbered labels, such as foo._os_log_fmt.18, kalloc_type_view_356, and
# _OUTLINED_FUNCTION_24, get new numbers in every build.
COUNTER = re.compile(r"(?<=[A-Za-z_])\.\d+$|(?<=kalloc_type_view_)\d+$|(?<=_OUTLINED_FUNCTION_)\d+(?:_\d+)?$")
METRICS = {"edges": "edges", "instructions": "insns", "cyclomatic_complexity": "cc", "loops": "loops"}
FIELDS = (
    "rank", "match_type", "ratio", "left_label", "right_label", "left_bblocks", "right_bblocks",
    "delta_bblocks", "abs_delta_bblocks", "delta_pct", "left_address", "right_address",
    "left_name", "right_name", "description", "evidence", "same_evidence_as",
)
NOTE = (
    "Delta = right BBlocks - left BBlocks. Delta % = |Delta| / max(left, right) BBlocks. "
    "Evidence lists the references and constants that the right side added (+) or removed (-). "
    "This list is a triage aid, not proof of a vulnerability."
)


def is_auto_name(name: str) -> bool:
    return bool(AUTO_NAME.match(name.strip()))




class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def _bounded(kind, low, high=float("inf")):
    def parse(text):
        value = kind(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"{text} is not between {low} and {high}")
        return value

    return parse


def _regex(text):
    try:
        return re.compile(text, re.IGNORECASE)
    except re.error as exc:
        raise argparse.ArgumentTypeError(f"invalid regex: {exc}") from exc


def _match_types(text):
    # Diaphora stores "problematic" matches with the type "multimatch".
    types = {"problematic" if t == "multimatch" else t for t in text.lower().split(",") if t}
    if not types or not types <= set(MATCH_TYPES):
        raise argparse.ArgumentTypeError(f"choose from {', '.join(MATCH_TYPES)}")
    return types


def build_parser(cli: bool = True) -> Parser:
    parser = Parser(
        prog="diaphora-changes",
        description="List the Diaphora matches whose code changed, with what each patch added or removed.",
    )
    add = parser.add_argument
    if cli:
        add("database", type=Path, help="saved *.diaphora results file")
        add("-o", "--output", type=Path, help="write here instead of stdout")
        add("--format", choices=RENDERERS, default="table")
        add("--summary", action="store_true", help="print counts to stderr")
        add("--primary-export", type=Path, help="primary export database")
        add("--secondary-export", type=Path, help="secondary export database")
        add("--no-evidence", action="store_true", help="skip the export databases")
        add("--version", action="version", version=f"%(prog)s {__version__}")
    add("--preset", choices=PRESETS, help="; ".join(f"{k}: {v}" for k, v in PRESETS.items()))
    add("--order", choices=ORDERS, default="auto", help="auto puts the older version on the left")
    add("--types", type=_match_types, default=set(MATCH_TYPES), help=",".join(MATCH_TYPES))
    add("--min-ratio", type=_bounded(float, 0, 1), default=0.0)
    add("--max-ratio", type=_bounded(float, 0, 1), default=1.0)
    add("--min-delta", type=_bounded(int, 0), default=0, help="minimum |BB delta|; 0 keeps changed "
        "functions with the same BB count")
    add("--max-delta", type=_bounded(int, 0), default=0, help="maximum |BB delta|, 0 for none")
    add("--min-delta-pct", type=_bounded(float, 0, 100), default=0.0, help="of the larger count")
    add("--delta-sign", choices=("any", "up", "down"), default="any")
    add("--name", type=_regex, help="regex over both names and the description")
    add("--evidence", type=_regex, help="regex over added or removed references and constants")
    add("--same-name-only", action="store_true")
    add("--exclude-auto", action="store_true", help="drop pairs of auto-generated names")
    add("--sort", choices=SORT_KEYS, default="suspicious")
    return parser


def parse_options(argv: list[str], cli: bool = True) -> argparse.Namespace:
    """Parse *argv*. A preset expands in front, so explicit options override it."""
    parser = build_parser(cli)
    options = parser.parse_args(argv)
    if options.preset:
        options = parser.parse_args(shlex.split(PRESETS[options.preset]) + argv)
    if options.min_ratio > options.max_ratio:
        raise ValueError("--min-ratio is larger than --max-ratio")
    if options.max_delta and options.max_delta < options.min_delta:
        raise ValueError("--max-delta is smaller than --min-delta")
    return options




@dataclass(frozen=True)
class Facts:
    terms: frozenset = frozenset()
    metrics: dict = field(default_factory=dict)


def is_constant(term: str) -> bool:
    return term[0] in '"0('


def _term_order(term: str):
    return (is_constant(term), term)


@dataclass(frozen=True)
class Evidence:
    added: tuple = ()
    removed: tuple = ()
    metrics: tuple = ()

    @classmethod
    def between(cls, left: Facts, right: Facts) -> Evidence:
        return cls(
            tuple(sorted(right.terms - left.terms, key=_term_order)),
            tuple(sorted(left.terms - right.terms, key=_term_order)),
            tuple(
                (name, value, right.metrics[name])
                for name, value in left.metrics.items()
                if name in right.metrics and right.metrics[name] != value
            ),
        )

    def without(self, terms: set) -> Evidence:
        return Evidence(
            tuple(t for t in self.added if t not in terms),
            tuple(t for t in self.removed if t not in terms),
            self.metrics,
        )

    def meaningful(self) -> bool:
        return bool(self.added or self.removed) or any(
            name in ("instructions", "edges") for name, _, _ in self.metrics
        )

    def search_terms(self) -> list[str]:
        return [json.loads(t) if t.startswith('"') else t for t in self.added + self.removed]

    def summary(self) -> str:
        parts = [f"+{t}" for t in self.added] + [f"-{t}" for t in self.removed]
        return " ".join(parts + [f"{METRICS[n]} {a}->{b}" for n, a, b in self.metrics])


@dataclass(frozen=True)
class Change:
    """A match whose code changed, oriented left to right."""

    match_type: str
    ratio: float
    left_address: str
    left_name: str
    left_bblocks: int
    right_address: str
    right_name: str
    right_bblocks: int
    description: str
    item: object = field(default=None, compare=False, repr=False)
    evidence: Evidence | None = None

    @property
    def delta(self) -> int:
        return self.right_bblocks - self.left_bblocks

    @property
    def delta_pct(self) -> float:
        return 100.0 * abs(self.delta) / max(self.left_bblocks, self.right_bblocks, 1)


SORT_KEYS = {
    "suspicious": lambda c: (-abs(c.delta), c.ratio, c.left_name.casefold()),
    "delta": lambda c: (-abs(c.delta), c.left_name.casefold()),
    "relative": lambda c: (-c.delta_pct, c.ratio, c.left_name.casefold()),
    "ratio": lambda c: (c.ratio, -abs(c.delta), c.left_name.casefold()),
    "name": lambda c: (c.left_name.casefold(), c.ratio),
}


def naming_noise(identical: list[Evidence], changed: list[Evidence]) -> set[str]:
    """Return terms that differ between builds without a code change.

    That is every term that differs in a pair Diaphora rates identical, and
    then every name that is the whole remaining evidence of three or more
    changed matches.
    """
    noise = {term for evidence in identical for term in evidence.added + evidence.removed}
    lone = Counter()
    for evidence in changed:
        terms = evidence.without(noise)
        rest = terms.added + terms.removed
        if not terms.metrics and len(rest) == 1 and not is_constant(rest[0]):
            lone[rest[0]] += 1
    return noise | {name for name, count in lone.items() if count >= 3}


def select(items, order: str, options: argparse.Namespace, facts=None) -> list[Change]:
    """Return the changed matches that *options* keeps, sorted by ``options.sort``.

    *items* holds ``(match_type, item)`` pairs in Diaphora's chooser layout: line,
    address, name, address2, name2, ratio, bblocks1, bblocks2, description.
    *order* is primary-secondary or secondary-primary. *facts*, when given, maps
    the two addresses of a match to its pair of ``Facts``.

    A match with different BB counts changed. A match with equal BB counts is
    kept only when Diaphora's ratio is below 1 and the evidence shows a
    change, so it needs *facts*. ``naming_noise`` terms are dropped from all
    evidence before the options apply.
    """
    if options.evidence and facts is None:
        raise ValueError("--evidence needs both Diaphora export databases")
    candidates, identical = [], []
    for match_type, item in items:
        try:
            ratio, bblocks1, bblocks2 = float(item[5]), int(item[6]), int(item[7])
        except (IndexError, TypeError, ValueError):
            continue
        pair = list(facts(str(item[1]), str(item[3]))) if facts is not None else [None]
        if bblocks1 == bblocks2 and ratio >= 1:
            if None not in pair:
                identical.append(Evidence.between(*pair))
            continue
        names = (str(item[2] or ""), str(item[4] or ""), str(item[8] or ""))
        if OUTLINED_FRAGMENT.match(names[0]) and OUTLINED_FRAGMENT.match(names[1]):
            continue
        sides = [(str(item[1]), names[0], bblocks1), (str(item[3]), names[1], bblocks2)]
        if order == "secondary-primary":
            sides.reverse()
            pair.reverse()
        evidence = Evidence.between(*pair) if None not in pair else None
        change = Change(match_type, ratio, *sides[0], *sides[1], names[2], item, evidence)
        candidates.append((names, change))

    noise = naming_noise(identical, [c.evidence for _, c in candidates if c.evidence])
    kept, seen = [], set()
    for (name1, name2, description), c in candidates:
        if c.evidence and noise:
            c = replace(c, evidence=c.evidence.without(noise))
        if (
            c.match_type not in options.types
            or (c.delta == 0 and not (c.evidence and c.evidence.meaningful()))
            or (options.same_name_only and name1 != name2)
            or (options.exclude_auto and is_auto_name(name1) and is_auto_name(name2))
            or (options.name and not any(map(options.name.search, (name1, name2, description))))
            or not options.min_ratio <= c.ratio <= options.max_ratio
            or abs(c.delta) < options.min_delta
            or (options.max_delta and abs(c.delta) > options.max_delta)
            or c.delta_pct < options.min_delta_pct
            or (options.delta_sign == "up" and c.delta <= 0)
            or (options.delta_sign == "down" and c.delta >= 0)
            or (options.evidence and not (
                c.evidence and any(map(options.evidence.search, c.evidence.search_terms()))
            ))
            or (c.item[1], c.item[3]) in seen
        ):
            continue
        seen.add((c.item[1], c.item[3]))
        kept.append(c)
    return sorted(kept, key=SORT_KEYS[options.sort])


def database_labels(primary_db: object, secondary_db: object) -> tuple[str, str]:
    """Name each side by its folder, or by its file name when both share a folder."""
    texts = ["" if str(p or "") == ":memory:" else str(p or "") for p in (primary_db, secondary_db)]
    paths = [PureWindowsPath(text) for text in texts]
    folders = [p.parent.name or p.stem for p in paths]
    labels = [p.stem for p in paths] if folders[0] == folders[1] else folders
    return labels[0] or "primary", labels[1] or "secondary"


def version_key(label: str) -> tuple:
    return tuple((0, int(part)) if part.isdigit() else (1, part.upper())
                 for part in re.findall(r"\d+|[A-Za-z]+", label))


def resolve_order(order: str, primary_db: object, secondary_db: object) -> str:
    """Resolve auto: swap sides only when the labels differ first in a version part.

    A version part is a number, or a single letter such as the B in 24B83.
    Labels that differ first in a word, such as unpatched and patched, keep
    Diaphora's order.
    """
    if order != "auto":
        return order
    primary, secondary = map(version_key, database_labels(primary_db, secondary_db))
    for a, b in zip(primary, secondary):
        if a != b:
            version_part = a[0] == b[0] and (a[0] == 0 or len(a[1]) == len(b[1]) == 1)
            return "secondary-primary" if version_part and a > b else "primary-secondary"
    # 26.2.1 is newer than 26.2: the longer label continues with a number.
    longer = len(primary) > len(secondary) and primary[len(secondary)][0] == 0
    return "secondary-primary" if longer else "primary-secondary"




def connect_read_only(path: Path) -> sqlite3.Connection:
    """Open *path* read-only without leaving ``-shm`` or ``-wal`` files next to it.

    Only a database that Diaphora is still writing, with a non-empty ``-wal``
    file, opens without ``immutable``, so that SQLite reads the log.
    """
    path = Path(path).resolve()
    wal = Path(f"{path}-wal")
    flags = "mode=ro" if wal.is_file() and wal.stat().st_size else "mode=ro&immutable=1"
    return sqlite3.connect(f"file:{quote(str(path), safe='/')}?{flags}", uri=True)


def find_export(recorded: str, results: Path | None = None) -> Path | None:
    """Find an export by the path in the results file.

    A relative path is tried against the folder of the results file first.
    """
    if not recorded or recorded == ":memory:":
        return None
    relative = results is not None and not Path(recorded).is_absolute()
    candidates = ([results.parent / recorded] if relative else []) + [Path(recorded)]
    return next((path for path in candidates if path.is_file()), None)


def _json_list(text) -> list:
    try:
        value = json.loads(text) if text else []
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _small_negative(value: int) -> int | None:
    for bits in (32, 64):
        if (1 << bits) - (1 << (bits - 8)) <= value < 1 << bits:
            return value - (1 << bits)
    return None


def _number(value: int) -> str:
    negative = _small_negative(value)
    return f"({negative})" if negative is not None else hex(value)


def _letters(text: str) -> str:
    return re.sub(r"[^0-9a-z]", "", text.lower())


class Export:
    def __init__(self, path: Path):
        self.connection = connect_read_only(path)
        try:
            columns = {row[1] for row in self.connection.execute("PRAGMA table_info(functions)")}
            if not {"address", "names"} <= columns:
                raise ValueError("the functions table lacks the address or names column")
            self.metrics = [name for name in METRICS if name in columns]
            self.constants = "constants" if "constants" in columns else "NULL"
            rva = "rva" if "rva" in columns else "0"
            # Kernel addresses overflow SQLite integers, so they are parsed here.
            rows = [
                (int(address), int(offset or 0))
                for address, offset in self.connection.execute(f"SELECT address, {rva} FROM functions")
                if str(address).isdigit() and str(offset or 0).isdigit()
            ]
        except (sqlite3.Error, ValueError) as exc:
            self.connection.close()
            raise ValueError(f"not a Diaphora export database: {path}: {exc}") from exc
        base = min((address - offset for address, offset in rows), default=0)
        self.image = range(base, base + 2 * max((offset for _, offset in rows), default=0) + (1 << 20))
        self.drops_every_image_number = base >= SMALL_NUMBER_LIMIT

    def is_address(self, value: int) -> bool:
        if value in KERNEL_POINTERS:
            return True
        page_address = value % 0x1000 == 0
        return value in self.image and (self.drops_every_image_number or page_address)

    def facts(self, hex_address: str) -> Facts | None:
        try:
            key = str(int(hex_address, 16))
        except ValueError:
            return None
        metrics = ", ".join(self.metrics) or "NULL"
        row = self.connection.execute(
            f"SELECT names, {self.constants}, {metrics} FROM functions WHERE address = ?", (key,)
        ).fetchone()
        if row is None:
            return None
        values = _json_list(row[1])
        strings = [_letters(value) for value in values if isinstance(value, str)]
        # Diaphora also reads non-string data as short strings such as "4?" or "P%".
        terms = {
            json.dumps(v, ensure_ascii=False)
            for v in values
            if isinstance(v, str) and (len(v.strip()) >= 4 or FORMAT.search(v))
        }
        terms |= {_number(v) for v in values if type(v) is int and not self.is_address(v)}
        for name in (COUNTER.sub(lambda m: m.group()[0] * (m.group()[0] == ".") + "N", str(n))
                     for n in _json_list(row[0])):
            label = _letters(re.sub(r"_[0-9]+$", "", name[1:]))
            string_label = re.match(r"a[A-Z0-9]", name) and any(s.startswith(label) for s in strings)
            if not is_auto_name(name) and not string_label:
                terms.add(name)
        metrics = {name: int(v) for name, v in zip(self.metrics, row[2:]) if v is not None}
        return Facts(frozenset(terms), metrics)

    def close(self) -> None:
        self.connection.close()


class Exports:
    """The two export databases of a diff, called with the two addresses of a match."""

    def __init__(self, primary: Path, secondary: Path):
        self.primary = Export(primary)
        try:
            self.secondary = Export(secondary)
        except ValueError:
            self.primary.close()
            raise

    def __call__(self, primary_address: str, secondary_address: str):
        return self.primary.facts(primary_address), self.secondary.facts(secondary_address)

    def close(self) -> None:
        self.primary.close()
        self.secondary.close()




@dataclass(frozen=True)
class Report:
    config: dict
    changes: list
    left_label: str
    right_label: str
    results: str = ""


def _address(value: str) -> str:
    return value if not value or value.lower().startswith("0x") else f"0x{value}"


def first_with_same_evidence(changes: list) -> list[int]:
    first, owners = {}, []
    for index, c in enumerate(changes):
        terms = (c.evidence.added, c.evidence.removed) if c.evidence else ((), ())
        owners.append(first.setdefault(terms, index) if any(terms) else index)
    return owners


def report_rows(report: Report) -> list[dict]:
    rows = []
    owners = first_with_same_evidence(report.changes)
    for rank, (c, owner) in enumerate(zip(report.changes, owners), 1):
        values = (
            rank, c.match_type, c.ratio, report.left_label, report.right_label, c.left_bblocks,
            c.right_bblocks, c.delta, abs(c.delta), round(c.delta_pct, 2),
            _address(c.left_address), _address(c.right_address), c.left_name, c.right_name,
            c.description, c.evidence.summary() if c.evidence else "",
            owner + 1 if owner != rank - 1 else None,
        )
        rows.append(dict(zip(FIELDS, values)))
    return rows


def _grouped(report: Report):
    owners = first_with_same_evidence(report.changes)
    for index, c in enumerate(report.changes):
        if owners[index] == index:
            yield index, c, [o for i, o in enumerate(report.changes) if owners[i] == index and i != index]


def render_summary(report: Report) -> str:
    changes = report.changes
    if not changes:
        return "summary: 0 matches"
    up, down = sum(c.delta > 0 for c in changes), sum(c.delta < 0 for c in changes)
    types = sorted({c.match_type for c in changes})
    top = max(changes, key=lambda c: abs(c.delta))
    lines = [
        f"summary: {len(changes)} matches ({up} up, {down} down, "
        f"{len(changes) - up - down} with the same BB count)",
        "types: " + ", ".join(f"{t}={sum(c.match_type == t for c in changes)}" for t in types),
        f"largest delta: {top.left_name} {top.left_bblocks}->{top.right_bblocks} "
        f"({top.delta:+d}, ratio {top.ratio:.3f})",
    ]
    groups = [others for _, _, others in _grouped(report) if others]
    if groups:
        lines.append(
            f"same evidence: {sum(len(g) + 1 for g in groups)} functions in {len(groups)} groups"
        )
    added = [t for c in changes if c.evidence for t in c.evidence.added if not is_constant(t)]
    if added:
        common = sorted(set(added), key=lambda t: (-added.count(t), t))[:8]
        lines.append("most added references: " + ", ".join(f"{t} ({added.count(t)})" for t in common))
    return "\n".join(lines)


HEADINGS = ("#", "type", "ratio", "BBlocks L->R", "delta", "delta%", "function", "evidence")


def _function(c: Change, others: list) -> str:
    name = c.left_name if c.left_name == c.right_name else f"{c.left_name} -> {c.right_name}"
    return f"{name} (+{len(others)} with the same evidence)" if others else name


def render_table(report: Report) -> str:
    rows = [
        (
            str(index + 1), c.match_type, f"{c.ratio:.3f}", f"{c.left_bblocks}->{c.right_bblocks}",
            f"{c.delta:+d}", f"{c.delta_pct:.1f}%", _function(c, others),
            c.evidence.summary() if c.evidence else "",
        )
        for index, c, others in _grouped(report)
    ]
    if not rows:
        return "No changed matches.\n"
    headings = HEADINGS if any(row[-1] for row in rows) else HEADINGS[:-1]
    rows = [row[: len(headings)] for row in rows]
    widths = [max(len(row[i]) for row in (headings, *rows)) for i in range(len(headings))]
    lines = [headings, tuple("-" * w for w in widths), *rows]
    return "".join("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() + "\n" for r in lines)


def render_csv(report: Report) -> str:
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=FIELDS)
    writer.writeheader()
    formula = ("=", "+", "-", "@", "\t", "\r")
    for row in report_rows(report):
        # Names come from the binary, so stop spreadsheets running them as formulas.
        writer.writerow(
            {k: f"'{v}" if isinstance(v, str) and v.startswith(formula) else v for k, v in row.items()}
        )
    return output.getvalue()


def render_json(report: Report) -> str:
    rows = report_rows(report)
    for row, c in zip(rows, report.changes):
        row["evidence"] = c.evidence and {
            "added": list(c.evidence.added),
            "removed": list(c.evidence.removed),
            "metrics": {name: [a, b] for name, a, b in c.evidence.metrics},
        }
    payload = {"config": report.config, "count": len(rows), "matches": rows}
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


HTML_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<style>
:root{{color-scheme:light dark;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--head:#f6f8fa;
--add:#1a7f37;--add-bg:#dafbe1;--del:#cf222e;--del-bg:#ffebe9;--tag:#eff2f5}}
@media (prefers-color-scheme:dark){{:root{{--fg:#e6edf3;--muted:#9198a1;--line:#3d444d;
--head:#151b23;--add:#57ab5a;--add-bg:#1b3a24;--del:#e5534b;--del-bg:#40201f;--tag:#262c36}}}}
body{{font:14px/1.45 system-ui,sans-serif;margin:2rem;color:var(--fg)}} h1{{font-size:1.4rem}}
.meta,.note,code{{color:var(--muted)}} code{{font-size:12px}}
input{{font:inherit;padding:.35rem .6rem;width:min(28rem,100%);margin:0 0 1rem;color:inherit;
background:none;border:1px solid var(--line);border-radius:6px}}
table{{border-collapse:collapse;width:100%}}
th,td{{border-bottom:1px solid var(--line);padding:.4rem .5rem;text-align:left;vertical-align:top}}
th{{background:var(--head);position:sticky;top:0;white-space:nowrap}}
th button{{all:unset;cursor:pointer;font-weight:600}} th button:focus-visible{{outline:2px solid}}
th[aria-sort=ascending] button::after{{content:" \\25B2"}}
th[aria-sort=descending] button::after{{content:" \\25BC"}}
td[data-v]{{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}}
.add,.del,.tag{{display:inline-block;margin:0 .2rem .2rem 0;padding:0 .35rem;border-radius:4px;
font:12px ui-monospace,monospace}} .add{{color:var(--add);background:var(--add-bg)}}
.del{{color:var(--del);background:var(--del-bg)}} .tag{{background:var(--tag)}}
</style></head><body>
<h1>{title}</h1><p class="meta">{meta}</p>
<input type="search" placeholder="Filter rows, for example lock or memcpy" aria-label="Filter rows">
<table><thead><tr>{headers}</tr></thead><tbody>{rows}</tbody></table>
<p class="note">{note}</p>
<script>
const body = document.querySelector("tbody"), rows = [...body.rows];
document.querySelector("input").oninput = (event) => {{
  const query = event.target.value.toLowerCase();
  for (const row of rows) row.hidden = query && !row.textContent.toLowerCase().includes(query);
}};
document.querySelectorAll("th").forEach((th, i) => th.querySelector("button").onclick = () => {{
  const up = th.getAttribute("aria-sort") !== "ascending";
  document.querySelectorAll("th").forEach((other) => other.removeAttribute("aria-sort"));
  th.setAttribute("aria-sort", up ? "ascending" : "descending");
  const numeric = rows.every((row) => row.cells[i].dataset.v !== undefined);
  const key = (row) => numeric ? Number(row.cells[i].dataset.v) : row.cells[i].textContent;
  rows.sort((a, b) => (numeric ? key(a) - key(b) : key(a).localeCompare(key(b))) * (up ? 1 : -1));
  rows.forEach((row) => body.appendChild(row));
}});
</script></body></html>
"""


def _html_row(row: dict, c: Change, others: list) -> str:
    e = html.escape
    evidence = c.evidence or Evidence()
    tags = [f'<span class="add">+{e(t)}</span>' for t in evidence.added]
    tags += [f'<span class="del">-{e(t)}</span>' for t in evidence.removed]
    tags += [f'<span class="tag">{METRICS[n]} {a}&rarr;{b}</span>' for n, a, b in evidence.metrics]
    numbers = (
        (row["rank"], row["rank"]), (c.ratio, f"{c.ratio:.3f}"), (c.left_bblocks, c.left_bblocks),
        (c.right_bblocks, c.right_bblocks), (c.delta, f"{c.delta:+d}"),
        (c.delta_pct, f"{c.delta_pct:.1f}%"),
    )
    cells = [f'<td data-v="{value}">{text}</td>' for value, text in numbers]
    cells.insert(1, f"<td>{e(c.match_type)}</td>")
    cells += [
        f"<td>{e(c.left_name)}<br><code>{e(row['left_address'])}</code>"
        + (
            f"<details><summary>+{len(others)} with the same evidence</summary>"
            + "<br>".join(e(o.left_name) for o in others) + "</details>"
            if others else ""
        )
        + "</td>",
        f"<td>{e(c.right_name)}<br><code>{e(row['right_address'])}</code></td>",
        f"<td>{' '.join(tags)}</td>",
    ]
    return "<tr>" + "".join(cells) + "</tr>"


def render_html(report: Report) -> str:
    e = html.escape
    left, right = e(report.left_label), e(report.right_label)
    labels = ("#", "Type", "Ratio", f"BB {left}", f"BB {right}", "Delta", "Delta %", left, right, "Evidence")
    results = f"{e(report.results)} &middot; " if report.results else ""
    rows = report_rows(report)
    return HTML_PAGE.format(
        title=f"{len(report.changes)} functions changed from {left} to {right}",
        meta=f"{results}Diaphora {e(report.config.get('version') or 'unknown')}",
        headers="".join(f'<th scope="col"><button type="button">{x}</button></th>' for x in labels),
        rows="".join(
            _html_row(rows[index], c, others) for index, c, others in _grouped(report)
        ),
        note=e(NOTE),
    )


RENDERERS = {
    "table": render_table,
    "csv": render_csv,
    "json": render_json,
    "html": render_html,
}




def read_results(database: Path) -> tuple[dict, list]:
    if not database.is_file():
        raise ValueError(f"results database does not exist: {database}")
    connection = connect_read_only(database)
    try:
        config = connection.execute("SELECT main_db, diff_db, version, date FROM config").fetchone()
        rows = connection.execute(
            "SELECT type, line, address, name, address2, name2, ratio, nodes1, nodes2, description"
            " FROM results"
        ).fetchall()
    except sqlite3.Error as exc:
        raise ValueError(f"invalid Diaphora database: {exc}") from exc
    finally:
        connection.close()
    if config is None:
        raise ValueError("invalid Diaphora database: config row is missing")
    keys = ("primary_db", "secondary_db", "version", "date")
    items = [("problematic" if row[0] == "multimatch" else str(row[0]), row[1:]) for row in rows]
    return dict(zip(keys, (str(value or "") for value in config))), items


def open_exports(options: argparse.Namespace, config: dict) -> Exports | None:
    if options.no_evidence:
        return None
    paths = []
    for side in ("primary", "secondary"):
        given, recorded = getattr(options, f"{side}_export"), config[f"{side}_db"]
        if given is not None and not given.is_file():
            raise ValueError(f"export database does not exist: {given}")
        path = given or find_export(recorded, options.database)
        if path is None:
            print(
                f"note: no evidence: export database {recorded or '(not recorded)'} was not found. "
                f"Pass --{side}-export, or --no-evidence to skip this note.",
                file=sys.stderr,
            )
            return None
        paths.append(path)
    return Exports(*paths)


def main(argv: list[str] | None = None) -> int:
    try:
        options = parse_options(sys.argv[1:] if argv is None else list(argv))
        config, items = read_results(options.database)
        order = resolve_order(options.order, config["primary_db"], config["secondary_db"])
        exports = open_exports(options, config)
        try:
            changes = select(items, order, options, exports)
        except sqlite3.Error as exc:
            raise ValueError(f"cannot read the export databases: {exc}") from exc
        finally:
            if exports:
                exports.close()
        missing = sum(c.evidence is None for c in changes)
        if exports and missing:
            print(
                f"note: {missing} of {len(changes)} matches have no row in an export database, "
                "so their evidence is empty. Check that the export databases belong to this diff.",
                file=sys.stderr,
            )
        left, right = database_labels(config["primary_db"], config["secondary_db"])
        if order == "secondary-primary":
            left, right = right, left
        report = Report(config, changes, left, right, str(options.database))
        if options.summary:
            print(render_summary(report), file=sys.stderr)
        text = RENDERERS[options.format](report)
        if options.output is None:
            sys.stdout.write(text)
        else:
            options.output.parent.mkdir(parents=True, exist_ok=True)
            options.output.write_text(text, encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
