#!/usr/bin/env python3
"""List Diaphora matches whose code changed, with what each patch added or removed."""

from __future__ import annotations

import argparse
import csv
import difflib
import html
import importlib.util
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

__version__ = "0.2.0"

MATCH_TYPES = ("best", "partial", "problematic", "unreliable", "new", "removed")
UNMATCHED_TYPES = ("new", "removed")
ORDERS = ("auto", "primary-secondary", "secondary-primary")
PRESETS = {
    "tiny": "--min-ratio 0.9 --max-delta 3",
    "structural": "--min-delta 3",
    "major": "--min-delta-pct 25",
}
# The symbol-aware hook keeps a copy of this pattern, and a test keeps the two equal.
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
# Constants within this distance below 2**32 show as negative numbers.
SMALL_NEGATIVE_LIMIT = 1 << 16
# Compiler-numbered labels, such as foo._os_log_fmt.18, kalloc_type_view_356, and
# _OUTLINED_FUNCTION_24, get new numbers in every build.
COUNTER = re.compile(r"(?<=[A-Za-z_])\.\d+$|(?<=kalloc_type_view_)\d+$|(?<=_OUTLINED_FUNCTION_)\d+(?:_\d+)?$")
METRICS = {"edges": "edges", "instructions": "insns", "cyclomatic_complexity": "cyclo", "loops": "loops"}
FIELDS = (
    "rank", "match_type", "ratio", "left_label", "right_label", "left_bblocks", "right_bblocks",
    "delta_bblocks", "abs_delta_bblocks", "delta_pct", "left_address", "right_address",
    "left_name", "right_name", "description", "evidence", "same_evidence_as", "tag", "score", "why",
)
NOTE = (
    "Delta = right BBlocks - left BBlocks. Delta % = |Delta| / max(left, right) BBlocks. "
    "Evidence lists the references, constants and compares that the right side added (+) or "
    "removed (-). The score ranks security-relevant signals, and Why names them. "
    "This list is a triage aid, not proof of a vulnerability."
)
# Public values from IOKit's IOReturn.h: iokit_common_err(x) is 0xe0000000 | x.
IORETURN = {
    f"0x{0xE0000000 | code:x}": name
    for code, name in (
        (0x2BC, "kIOReturnError"), (0x2BD, "kIOReturnNoMemory"), (0x2BE, "kIOReturnNoResources"),
        (0x2BF, "kIOReturnIPCError"), (0x2C0, "kIOReturnNoDevice"), (0x2C1, "kIOReturnNotPrivileged"),
        (0x2C2, "kIOReturnBadArgument"), (0x2C5, "kIOReturnExclusiveAccess"),
        (0x2C7, "kIOReturnUnsupported"), (0x2C9, "kIOReturnInternalError"), (0x2CA, "kIOReturnIOError"),
        (0x2CD, "kIOReturnNotOpen"), (0x2D0, "kIOReturnNotAligned"), (0x2D5, "kIOReturnBusy"),
        (0x2D6, "kIOReturnTimeout"), (0x2D8, "kIOReturnNotReady"), (0x2DB, "kIOReturnNoSpace"),
        (0x2E1, "kIOReturnMessageTooLarge"), (0x2E2, "kIOReturnNotPermitted"),
        (0x2E8, "kIOReturnOverrun"), (0x2EB, "kIOReturnAborted"), (0x2F0, "kIOReturnNotFound"),
        (0x001, "kIOReturnInvalid"),
    )
}


def is_auto_name(name: str) -> bool:
    return bool(AUTO_NAME.match(name.strip()))


def hook_path() -> Path:
    """Return the symbol-aware hook in a checkout, or in the installed package."""
    local = Path(__file__).resolve().parent / "hooks" / "symbol_aware_hooks.py"
    if local.is_file():
        return local
    spec = importlib.util.find_spec("diaphora_changes_hooks")
    for folder in (spec.submodule_search_locations or []) if spec else []:
        path = Path(folder) / "symbol_aware_hooks.py"
        if path.is_file():
            return path
    raise ValueError("the symbol-aware hook is not installed")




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
        add("database", type=Path, nargs="?", help="saved *.diaphora results file")
        add("-o", "--output", type=Path, help="write here instead of stdout")
        add("--format", choices=RENDERERS, default="table")
        add("--summary", action="store_true", help="print counts to stderr")
        add("--primary-export", type=Path, help="primary export database")
        add("--secondary-export", type=Path, help="secondary export database")
        add("--no-evidence", action="store_true", help="skip the export databases")
        add("--max-hunk-lines", type=_bounded(int, 1), default=40,
            help="diff lines per function in the md format")
        add("--hook-path", action="store_true", help="print the path of the symbol-aware Diaphora hook")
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
    add("--evidence", type=_regex, help="regex over added or removed references, constants and compares")
    add("--same-name-only", action="store_true")
    add("--exclude-auto", action="store_true", help="drop pairs of auto-generated names")
    add("--sort", choices=SORT_KEYS, default="score")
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




def _small_negative(value: int) -> int | None:
    if (1 << 32) - SMALL_NEGATIVE_LIMIT < value < 1 << 32:
        return value - (1 << 32)
    return None


def _number(value: int) -> str:
    """Format a constant. A 64-bit sign extension of a 32-bit value folds to 32 bits."""
    value &= (1 << 64) - 1
    if value >> 32 == 0xFFFFFFFF and value & 0x80000000:
        value &= 0xFFFFFFFF
    negative = _small_negative(value)
    return f"({negative})" if negative is not None else hex(value)


def display_term(term: str) -> str:
    label = IORETURN.get(term)
    return f"{term} ({label})" if label else term


ASM_LABEL = re.compile(r"^[\w.$@?]+:$")
ADDRESS_NAME = re.compile(
    r"\b((?:loc|locret|sub|nullsub|off|unk|byte|word|dword|qword|oword|xmmword|ymmword|asc|stru"
    r"|jpt|def|algn|flt|dbl|tbyte|seg|funcs|j_sub)_)[0-9A-Fa-f]{4,}\b"
)
LONG_HEX = re.compile(r"\b0x[0-9A-Fa-f]{9,}\b|\b[0-9A-F]{9,}h\b")
ASM_COUNTER = re.compile(
    r"(?<=[A-Za-z_])\.\d+\b|(?<=kalloc_type_view_)\d+\b|(?<=OUTLINED_FUNCTION_)\d+(?:_\d+)?\b"
)
IMMEDIATE = re.compile(r"#?(-?)(?:0x([0-9a-f]+)|([0-9][0-9a-f]*)h|(\d+))", re.IGNORECASE)
CHECKS = {"cmp", "cmn", "ccmp", "ccmn", "tst", "test", "tbz", "tbnz", "cbz", "cbnz"}
ARM_CC = {
    "eq": "eq", "ne": "ne", "cs": "hs", "hs": "hs", "cc": "lo", "lo": "lo", "mi": "mi", "pl": "pl",
    "vs": "vs", "vc": "vc", "hi": "hi", "ls": "ls", "ge": "ge", "lt": "lt", "gt": "gt", "le": "le",
}
X86_CC = {
    "e": "eq", "z": "eq", "ne": "ne", "nz": "ne", "a": "hi", "nbe": "hi", "ae": "hs", "nb": "hs",
    "nc": "hs", "b": "lo", "nae": "lo", "c": "lo", "be": "ls", "na": "ls", "g": "gt", "nle": "gt",
    "ge": "ge", "nl": "ge", "l": "lt", "nge": "lt", "le": "le", "ng": "le", "s": "mi", "ns": "pl",
    "o": "vs", "no": "vc",
}
ARM_CC_OPERAND = {
    "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "fcsel", "ccmp", "ccmn",
    "fccmp", "fccmpe",
}
CC_CLASS = {
    "gt": "signed", "ge": "signed", "lt": "signed", "le": "signed",
    "hi": "unsigned", "hs": "unsigned", "lo": "unsigned", "ls": "unsigned",
    "eq": "equality", "ne": "equality",
}
# A condition swap is reported only within a small replaced run of instructions.
SWAP_BLOCK_LIMIT = 6


def normalize_asm(text: str) -> tuple:
    """Return instruction lines without labels, comments, addresses or build counters."""
    lines = []
    for raw in str(text).splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line or ASM_LABEL.match(line):
            continue
        mnemonic, _, operands = " ".join(line.split()).partition(" ")
        operands = ASM_COUNTER.sub("N", LONG_HEX.sub("ADDR", ADDRESS_NAME.sub(r"\1X", operands)))
        lines.append(f"{mnemonic.lower()} {operands}".rstrip())
    return tuple(lines)


def _operands(text: str) -> list[str]:
    parts, depth, current = [], 0, ""
    for char in text:
        depth += char in "[({"
        depth -= char in "])}"
        if char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += char
    return parts + [current.strip()] if current.strip() else parts


def _immediate(text: str) -> int | None:
    match = IMMEDIATE.fullmatch(text.strip())
    if not match:
        return None
    sign, hex0x, hexh, decimal = match.groups()
    value = int(hex0x, 16) if hex0x else int(hexh, 16) if hexh else int(decimal)
    return (-value if sign else value) & ((1 << 64) - 1)


def condition(line: str) -> str | None:
    """Return the condition code an instruction tests, in ARM spelling."""
    mnemonic, _, operands = line.partition(" ")
    if mnemonic.startswith(("b.", "bc.")):
        return ARM_CC.get(mnemonic.split(".", 1)[1])
    if mnemonic in ARM_CC_OPERAND:
        return ARM_CC.get(operands.rsplit(",", 1)[-1].strip().lower())
    for prefix in ("j", "set", "cmov"):
        if mnemonic.startswith(prefix) and mnemonic != "jmp":
            return X86_CC.get(mnemonic[len(prefix):])
    return None


def check_term(line: str) -> str | None:
    """Describe a compare or test instruction without its registers, such as ``cmp 0x100``."""
    mnemonic, _, operands = line.partition(" ")
    if mnemonic not in CHECKS:
        return None
    if mnemonic in ("cbz", "cbnz"):
        return mnemonic
    parts = _operands(operands)
    value = _immediate(parts[1]) if len(parts) > 1 else None
    if mnemonic in ("tbz", "tbnz"):
        return f"{mnemonic} bit {value}" if value is not None else mnemonic
    return f"{mnemonic} {_number(value)}" if value is not None else f"{mnemonic} reg"


def asm_blocks(left: tuple, right: tuple) -> tuple:
    matcher = difflib.SequenceMatcher(None, left, right, autojunk=len(left) + len(right) > 4000)
    return tuple(
        (left[i1:i2], right[j1:j2]) for tag, i1, i2, j1, j2 in matcher.get_opcodes() if tag != "equal"
    )


def condition_swaps(blocks: tuple) -> tuple:
    """Return condition changes that a branch inversion or operand swap cannot explain.

    Inverting a branch or swapping compare operands keeps a condition in its class
    (signed, unsigned or equality), so only a change of class is reported.
    """
    swaps = []
    for removed, added in blocks:
        if not removed or not added or max(len(removed), len(added)) > SWAP_BLOCK_LIMIT:
            continue
        old = [c for c in map(condition, removed) if c in CC_CLASS]
        new = [c for c in map(condition, added) if c in CC_CLASS]
        for cc in list(old):
            if cc in new:
                old.remove(cc)
                new.remove(cc)
        for cc in old:
            if not new:
                break
            same = [n for n in new if CC_CLASS[n] == CC_CLASS[cc]]
            ordered = [n for n in new if (CC_CLASS[n] == "equality") == (CC_CLASS[cc] == "equality")]
            partner = (same or ordered or new)[0]
            new.remove(partner)
            if CC_CLASS[partner] != CC_CLASS[cc]:
                swaps.append(f"{cc}->{partner} ({CC_CLASS[cc]}->{CC_CLASS[partner]})")
    return tuple(swaps)


def _drop_renames(removed: tuple, added: tuple, names) -> tuple:
    """Drop line pairs that differ only in the names that *names* matches."""
    if len(removed) != len(added):
        return removed, added
    kept = [(r, a) for r, a in zip(removed, added) if names.sub("_", r) != names.sub("_", a)]
    return tuple(r for r, _ in kept), tuple(a for _, a in kept)




@dataclass(frozen=True)
class Facts:
    terms: frozenset = frozenset()
    metrics: dict = field(default_factory=dict)
    asm: tuple | None = None
    nodes: int | None = None


def is_constant(term: str) -> bool:
    return term[0] in '"0('


def _term_order(term: str):
    return (is_constant(term), term)


@dataclass(frozen=True)
class Evidence:
    added: tuple = ()
    removed: tuple = ()
    metrics: tuple = ()
    checks_added: tuple = ()
    checks_removed: tuple = ()
    cc_swaps: tuple = ()
    # Changed runs of normalized instructions, or None when an export lacks assembly.
    asm_blocks: tuple | None = None

    @classmethod
    def between(cls, left: Facts, right: Facts, assembly: bool = True) -> Evidence:
        extra = {}
        if assembly and left.asm is not None and right.asm is not None:
            blocks = asm_blocks(left.asm, right.asm)
            old = Counter(filter(None, map(check_term, left.asm)))
            new = Counter(filter(None, map(check_term, right.asm)))
            extra = {
                "checks_added": tuple(sorted(t for t in new if new[t] > old[t])),
                "checks_removed": tuple(sorted(t for t in old if old[t] > new[t])),
                "cc_swaps": condition_swaps(blocks),
                "asm_blocks": blocks,
            }
        return cls(
            tuple(sorted(right.terms - left.terms, key=_term_order)),
            tuple(sorted(left.terms - right.terms, key=_term_order)),
            tuple(
                (name, value, right.metrics[name])
                for name, value in left.metrics.items()
                if name in right.metrics and right.metrics[name] != value
            ),
            **extra,
        )

    def without(self, terms: set, names=None) -> Evidence:
        blocks = self.asm_blocks
        if blocks and names is not None:
            blocks = tuple(b for b in (_drop_renames(r, a, names) for r, a in blocks) if b[0] or b[1])
        return replace(
            self,
            added=tuple(t for t in self.added if t not in terms),
            removed=tuple(t for t in self.removed if t not in terms),
            asm_blocks=blocks,
        )

    @property
    def asm_lines(self) -> int | None:
        if self.asm_blocks is None:
            return None
        return sum(len(removed) + len(added) for removed, added in self.asm_blocks)

    def meaningful(self) -> bool:
        return bool(
            self.added or self.removed or self.checks_added or self.checks_removed or self.cc_swaps
        ) or any(name in ("instructions", "edges") for name, _, _ in self.metrics)

    def group_key(self) -> tuple | None:
        key = (self.added, self.removed, self.checks_added, self.checks_removed, self.cc_swaps)
        return key if any(key) else None

    def search_terms(self) -> list[str]:
        terms = [json.loads(t) if t.startswith('"') else t for t in self.added + self.removed]
        terms += [IORETURN[t] for t in self.added + self.removed if t in IORETURN]
        return terms + list(self.checks_added + self.checks_removed) + [f"cc {s}" for s in self.cc_swaps]

    def summary(self) -> str:
        parts = [f"+{display_term(t)}" for t in self.added] + [f"-{display_term(t)}" for t in self.removed]
        parts += [f"+{t}" for t in self.checks_added] + [f"-{t}" for t in self.checks_removed]
        parts += [f"cc {s}" for s in self.cc_swaps]
        parts += [f"{METRICS[n]} {a}->{b}" for n, a, b in self.metrics]
        if not parts and self.asm_lines:
            lines = self.asm_lines
            parts.append(f"asm only: {lines} line{'s' if lines != 1 else ''} differ{'s' if lines == 1 else ''}")
        return " ".join(parts)

    def as_dict(self) -> dict:
        return {
            "added": list(self.added),
            "removed": list(self.removed),
            "metrics": {name: [a, b] for name, a, b in self.metrics},
            "checks_added": list(self.checks_added),
            "checks_removed": list(self.checks_removed),
            "cc_swaps": list(self.cc_swaps),
            "asm_lines": self.asm_lines,
        }


@dataclass(frozen=True)
class Change:
    """A match whose code changed, oriented left to right.

    New and removed functions are changes with one empty side.
    """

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
    tag: str = ""
    score: float = 0.0
    why: tuple = ()

    @property
    def delta(self) -> int:
        return self.right_bblocks - self.left_bblocks

    @property
    def delta_pct(self) -> float:
        return 100.0 * abs(self.delta) / max(self.left_bblocks, self.right_bblocks, 1)

    @property
    def unmatched(self) -> bool:
        return self.match_type in UNMATCHED_TYPES

    @property
    def name(self) -> str:
        if not self.left_name or not self.right_name or self.left_name == self.right_name:
            return self.left_name or self.right_name
        return f"{self.left_name} -> {self.right_name}"


SORT_KEYS = {
    "score": lambda c: (c.unmatched, -c.score, -abs(c.delta), c.ratio, c.name.casefold()),
    "suspicious": lambda c: (c.unmatched, -abs(c.delta), c.ratio, c.name.casefold()),
    "delta": lambda c: (c.unmatched, -abs(c.delta), c.name.casefold()),
    "relative": lambda c: (c.unmatched, -c.delta_pct, c.ratio, c.name.casefold()),
    "ratio": lambda c: (c.unmatched, c.ratio, -abs(c.delta), c.name.casefold()),
    "name": lambda c: (c.name.casefold(), c.ratio),
}


SYNC = re.compile(r"(?<![bc])lock|mutex|semaphore|lck_|synchroniz", re.IGNORECASE)
REFCOUNT = re.compile(r"retain|release|refcnt|refcount|ref_count|os_ref_|kref|incref|decref", re.IGNORECASE)
VALIDATION = re.compile(r"copyin|check(?!sum)|valid|verif|bound|sanitiz|overflow", re.IGNORECASE)
ZEROING = re.compile(r"bzero|memset", re.IGNORECASE)
UNSAFE_COPY = re.compile(r"memcpy|memmove|strcpy|strcat|sprintf|bcopy", re.IGNORECASE)
ERROR_CALL = re.compile(r"error|fail|panic|abort|assert", re.IGNORECASE)
ERROR_TEXT = re.compile(
    r"invalid|\bbad\b|error|overflow|too (?:large|long|big|small|many)|out of (?:range|bounds)"
    r"|exceed|corrupt|mismatch|unexpected|fail",
    re.IGNORECASE,
)
# Changes this large, counted in blocks and terms, lose points in proportion.
TARGETED_CHURN = 8


def _signals(e: Evidence) -> list:
    """Return (reason, points) for the signals of a security fix in *e*."""
    names = [t for t in e.added if not is_constant(t)]
    gone = [t for t in e.removed if not is_constant(t)]
    texts = [t for t in e.added if t.startswith('"')]
    signedness = [s for s in e.cc_swaps if "signed->unsigned" in s or "unsigned->signed" in s]
    found = [
        ("adds locking", 3, any(map(SYNC.search, names))),
        ("adds validation call", 3, any(map(VALIDATION.search, names))),
        ("signedness change", 3, bool(signedness)),
        ("condition change", 1, len(signedness) < len(e.cc_swaps)),
        ("adds retain/release", 2, any(map(REFCOUNT.search, names))),
        ("adds zeroing", 2, any(map(ZEROING.search, names))),
        ("adds error code", 2, any(t in IORETURN for t in e.added)),
        ("removes unsafe copy", 2, any(map(UNSAFE_COPY.search, gone))),
        ("adds error path", 1, any(map(ERROR_CALL.search, names)) or any(map(ERROR_TEXT.search, texts))),
    ]
    if e.checks_added:
        found.append(("adds compare " + ", ".join(e.checks_added[:3]), 2 + min(len(e.checks_added) - 1, 2), True))
    return [(reason, points) for reason, points, hit in found if hit]


def score_change(c: Change) -> tuple[float, tuple]:
    """Return a security-relevance score and the reasons behind it.

    Signals add points. A change larger than ``TARGETED_CHURN`` blocks and
    terms loses points in proportion, so small targeted patches rank above
    large rewrites. Rows without evidence keep a neutral score.
    """
    if c.unmatched:
        return 0.1, (f"{c.match_type} function",)
    e = c.evidence
    if e is None:
        return 0.5, ()
    signals = _signals(e)
    points = sum(value for _, value in signals)
    why = [reason for reason, _ in signals]
    churn = abs(c.delta) + len(e.added) + len(e.removed)
    factor = 1.0 if churn <= TARGETED_CHURN else max(0.3, TARGETED_CHURN / churn)
    if points and factor < 1:
        why.append(f"large change x{factor:.1f}")
    base = 0.2 if c.tag == "asm-only" else 1.0
    return round(base + points * factor, 2), tuple(why)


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


def _names_pattern(noise: set):
    names = sorted((t for t in noise if not is_constant(t)), key=len, reverse=True)
    if not names:
        return None
    return re.compile(r"(?<![\w.$@])(?:" + "|".join(map(re.escape, names)) + r")(?![\w.$@])")


def _unmatched_changes(unmatched, order: str, facts) -> list:
    lookup = getattr(facts, "side", None)
    changes = []
    for side, address, name in unmatched:
        found = lookup(side, address) if lookup else None
        nodes = (found.nodes or 0) if found else 0
        terms = tuple(sorted(found.terms, key=_term_order)) if found else ()
        new = (side == "secondary") == (order == "primary-secondary")
        sides = [(address, name, nodes), ("", "", 0)]
        item = ["", address, name, "", "", 0.0, nodes, 0, ""]
        if side == "secondary":
            item = ["", "", "", address, name, 0.0, 0, nodes, ""]
        if new:
            sides.reverse()
            evidence = Evidence(added=terms) if found else None
        else:
            evidence = Evidence(removed=terms) if found else None
        changes.append(Change("new" if new else "removed", 0.0, *sides[0], *sides[1], "", item, evidence))
    return changes


def select(items, order: str, options: argparse.Namespace, facts=None, unmatched=()) -> list[Change]:
    """Return the changed matches that *options* keeps, sorted by ``options.sort``.

    *items* holds ``(match_type, item)`` pairs in Diaphora's chooser layout: line,
    address, name, address2, name2, ratio, bblocks1, bblocks2, description.
    *order* is primary-secondary or secondary-primary. *facts*, when given, maps
    the two addresses of a match to its pair of ``Facts``. *unmatched* holds
    ``(side, address, name)`` for the functions that only one side has.

    A match with different BB counts changed. A match with equal BB counts and
    a ratio below 1 is kept unless the export shows the same normalized
    assembly, or only renamed symbols. Without other evidence it is tagged
    asm-only. ``naming_noise`` terms are dropped from all evidence before the
    options apply.
    """
    if options.evidence and facts is None:
        raise ValueError("--evidence needs both Diaphora export databases")
    light = getattr(facts, "light", facts)
    candidates, identical = [], []
    for match_type, item in items:
        try:
            ratio, bblocks1, bblocks2 = float(item[5]), int(item[6]), int(item[7])
        except (IndexError, TypeError, ValueError):
            continue
        if bblocks1 == bblocks2 and ratio >= 1:
            pair = list(light(str(item[1]), str(item[3]))) if facts is not None else [None]
            if None not in pair:
                identical.append(Evidence.between(*pair, assembly=False))
            continue
        names = (str(item[2] or ""), str(item[4] or ""), str(item[8] or ""))
        if OUTLINED_FRAGMENT.match(names[0]) and OUTLINED_FRAGMENT.match(names[1]):
            continue
        pair = list(facts(str(item[1]), str(item[3]))) if facts is not None else [None]
        sides = [(str(item[1]), names[0], bblocks1), (str(item[3]), names[1], bblocks2)]
        if order == "secondary-primary":
            sides.reverse()
            pair.reverse()
        evidence = Evidence.between(*pair) if None not in pair else None
        change = Change(match_type, ratio, *sides[0], *sides[1], names[2], item, evidence)
        candidates.append((names, change))
    for c in _unmatched_changes(unmatched, order, facts):
        candidates.append(((c.left_name, c.right_name, ""), c))

    noise = naming_noise(identical, [c.evidence for _, c in candidates if c.evidence])
    renamed = _names_pattern(noise)
    kept, seen = [], set()
    for (name1, name2, description), c in candidates:
        raw = c.evidence
        if c.evidence and noise:
            c = replace(c, evidence=c.evidence.without(noise, renamed))
        if c.delta == 0 and not c.unmatched and c.evidence is not None and not c.evidence.meaningful():
            lines = c.evidence.asm_lines
            if lines == 0 or (lines is None and raw.added + raw.removed):
                continue
            c = replace(c, tag="asm-only")
        if (
            c.match_type not in options.types
            or (options.same_name_only and name1 != name2)
            or (options.exclude_auto and is_auto_name(name1 or name2) and is_auto_name(name2 or name1))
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
        score, why = score_change(c)
        kept.append(replace(c, score=score, why=why))
    return sorted(kept, key=SORT_KEYS[options.sort])


def database_labels(primary_db: object, secondary_db: object) -> tuple[str, str]:
    """Name each side by its folder, or by its file name when both share a folder."""
    texts = ["" if str(p or "") == ":memory:" else str(p or "") for p in (primary_db, secondary_db)]
    paths = [PureWindowsPath(text) for text in texts]
    folders = [p.parent.name or p.stem for p in paths]
    labels = [p.stem for p in paths] if folders[0] == folders[1] else folders
    return labels[0] or "primary", labels[1] or "secondary"


VERSION_TOKEN = re.compile(
    r"(?P<build>(?<![A-Za-z0-9])\d+[A-Z]\d+[a-z]?(?![A-Za-z0-9]))|(?P<number>\d+)|(?P<word>[A-Za-z]+)"
)
APPLE_BUILD = re.compile(r"(\d+)([A-Z])(\d+)([a-z]?)")
HEX_ID = re.compile(r"[0-9a-f]{6,}|[0-9A-F]{6,}")


def version_key(label: str) -> tuple:
    """Split *label* into ("build", parts), ("number", n) and ("word", text) tokens.

    Letters are version parts only inside Apple build numbers such as 24B83.
    """
    tokens = []
    for match in VERSION_TOKEN.finditer(label):
        kind = match.lastgroup
        if kind == "build":
            major, letter, build, suffix = APPLE_BUILD.fullmatch(match.group()).groups()
            tokens.append(("build", (int(major), letter, int(build), suffix)))
        elif kind == "number":
            tokens.append(("number", int(match.group())))
        else:
            tokens.append(("word", match.group().lower()))
    return tuple(tokens)


def explain_order(order: str, primary_db: object, secondary_db: object) -> tuple[str, str]:
    """Resolve auto and say why: swap sides only when the labels differ first in a version part.

    Labels that differ first in a word, such as unpatched and patched, and
    labels that look like hexadecimal ids keep Diaphora's order.
    """
    if order != "auto":
        return order, "set by --order"
    labels = database_labels(primary_db, secondary_db)
    keep = "primary-secondary"
    primary, secondary = map(version_key, labels)
    builds = any(kind == "build" for kind, _ in primary + secondary)
    if not builds and all(HEX_ID.fullmatch(label) for label in labels):
        return keep, f"auto: {labels[0]} and {labels[1]} look like ids, so Diaphora's order is kept"
    for a, b in zip(primary, secondary):
        if a != b:
            if a[0] == b[0] and a[0] in ("build", "number"):
                if a > b:
                    return "secondary-primary", f"auto: {labels[1]} is older than {labels[0]}"
                return keep, f"auto: {labels[0]} is older than {labels[1]}"
            return keep, f"auto: {labels[0]} and {labels[1]} differ first in a word, so Diaphora's order is kept"
    # 26.2.1 is newer than 26.2: the longer label continues with a number.
    if len(primary) > len(secondary) and primary[len(secondary)][0] == "number":
        return "secondary-primary", f"auto: {labels[1]} is older than {labels[0]}"
    if len(secondary) > len(primary) and secondary[len(primary)][0] == "number":
        return keep, f"auto: {labels[0]} is older than {labels[1]}"
    return keep, f"auto: {labels[0]} and {labels[1]} have no version to compare, so Diaphora's order is kept"


def resolve_order(order: str, primary_db: object, secondary_db: object) -> str:
    return explain_order(order, primary_db, secondary_db)[0]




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
    candidates = ([Path(results).parent / recorded] if relative else []) + [Path(recorded)]
    return next((path for path in candidates if path.is_file()), None)


def _json_list(text) -> list:
    try:
        value = json.loads(text) if text else []
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _letters(text: str) -> str:
    return re.sub(r"[^0-9a-z]", "", text.lower())


def _first(columns: set, *names: str) -> str | None:
    return next((name for name in names if name in columns), None)


class Export:
    def __init__(self, path: Path):
        self.connection = connect_read_only(path)
        try:
            columns = {row[1] for row in self.connection.execute("PRAGMA table_info(functions)")}
            if not {"address", "names"} <= columns:
                raise ValueError("the functions table lacks the address or names column")
            self.metrics = [name for name in METRICS if name in columns]
            self.constants = "constants" if "constants" in columns else "NULL"
            # Without assembly text, the mnemonics still show condition-code swaps.
            self.assembly = _first(columns, "assembly", "clean_assembly", "mnemonics") or "NULL"
            self.nodes = "nodes" if "nodes" in columns else "NULL"
            self.pseudocode = _first(columns, "clean_pseudo", "pseudocode")
            self.prototype = "prototype" if "prototype" in columns else "NULL"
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

    def _row(self, hex_address: str, columns: str):
        try:
            key = str(int(hex_address, 16))
        except ValueError:
            return None
        return self.connection.execute(f"SELECT {columns} FROM functions WHERE address = ?", (key,)).fetchone()

    def facts(self, hex_address: str, assembly: bool = True) -> Facts | None:
        metrics = ", ".join(self.metrics) or "NULL"
        asm = self.assembly if assembly else "NULL"
        row = self._row(hex_address, f"names, {self.constants}, {self.nodes}, {asm}, {metrics}")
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
        metrics = {name: int(v) for name, v in zip(self.metrics, row[4:]) if v is not None}
        nodes = int(row[2]) if str(row[2] or "").isdigit() else None
        return Facts(frozenset(terms), metrics, self._asm(row[3]), nodes)

    def _asm(self, value) -> tuple | None:
        if value is None:
            return None
        return normalize_asm("\n".join(map(str, _json_list(value))) if self.assembly == "mnemonics" else value)

    def source(self, hex_address: str) -> dict:
        """Return the prototype and pseudocode, and the normalized assembly, as lists of lines."""
        if not hex_address:
            return {"pseudocode": [], "assembly": []}
        pseudo = self.pseudocode or "NULL"
        row = self._row(hex_address, f"{self.prototype}, {pseudo}, {self.assembly}")
        if row is None:
            return {}
        found = {}
        if row[1] is not None:
            found["pseudocode"] = ([str(row[0])] if row[0] else []) + str(row[1]).splitlines()
        if row[2] is not None:
            found["assembly"] = list(self._asm(row[2]))
        return found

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

    def light(self, primary_address: str, secondary_address: str):
        """Facts without assembly, for pairs that only feed ``naming_noise``."""
        return (self.primary.facts(primary_address, assembly=False),
                self.secondary.facts(secondary_address, assembly=False))

    def side(self, side: str, address: str) -> Facts | None:
        return (self.primary if side == "primary" else self.secondary).facts(address)

    def sources(self, primary_address: str, secondary_address: str):
        """Return (kind, primary lines, secondary lines), preferring pseudocode, or None."""
        left = self.primary.source(primary_address)
        right = self.secondary.source(secondary_address)
        for kind in ("pseudocode", "assembly"):
            if kind in left and kind in right:
                return kind, left[kind], right[kind]
        return None

    def close(self) -> None:
        self.primary.close()
        self.secondary.close()


def collect_diffs(changes: list, exports: Exports, order: str, labels: tuple) -> dict:
    """Map (left address, right address) to (kind, unified diff lines) for each change."""
    diffs = {}
    for c in changes:
        found = exports.sources(str(c.item[1] or ""), str(c.item[3] or ""))
        if found is None:
            continue
        kind, left, right = found
        if order == "secondary-primary":
            left, right = right, left
        lines = list(difflib.unified_diff(left, right, labels[0], labels[1], lineterm="", n=3))
        diffs[(c.left_address, c.right_address)] = (kind, lines[2:])
    return diffs




@dataclass(frozen=True)
class Report:
    config: dict
    changes: list
    left_label: str
    right_label: str
    results: str = ""
    order: str = "primary-secondary"
    order_reason: str = ""
    evidence_note: str = ""
    diffs: dict = field(default_factory=dict)
    max_hunk_lines: int = 40

    def header(self) -> str:
        text = f"{self.left_label} -> {self.right_label}"
        return f"{text} ({self.order_reason})" if self.order_reason else text

    def diff(self, c: Change) -> tuple:
        return self.diffs.get((c.left_address, c.right_address), ("", []))


def _address(value: str) -> str:
    return value if not value or value.lower().startswith("0x") else f"0x{value}"


def _dominated(member: Change, owner: Change) -> bool:
    """Whether every change of *member* is at most as large as the same change of *owner*."""
    if abs(member.delta) > abs(owner.delta):
        return False
    sizes = {name: abs(b - a) for name, a, b in (owner.evidence.metrics if owner.evidence else ())}
    return all(abs(b - a) <= sizes.get(name, 0) for name, a, b in member.evidence.metrics)


def first_with_same_evidence(changes: list) -> list[int]:
    """Return, for each change, the index of the row that shows it.

    A change joins the first row with the same evidence only when its own block
    and metric changes are not larger.
    """
    first, owners = {}, []
    for index, c in enumerate(changes):
        key = c.evidence.group_key() if c.evidence else None
        owner = first.setdefault(key, index) if key else index
        owners.append(owner if owner == index or _dominated(c, changes[owner]) else index)
    return owners


def _grouped(report: Report):
    owners = first_with_same_evidence(report.changes)
    members = {}
    for index, owner in enumerate(owners):
        if owner != index:
            members.setdefault(owner, []).append(report.changes[index])
    for index, c in enumerate(report.changes):
        if owners[index] == index:
            yield index, c, members.get(index, [])


def _deltas(c: Change, arrow: str = "->") -> str:
    metrics = " ".join(f"{METRICS[n]} {a}{arrow}{b}" for n, a, b in (c.evidence.metrics if c.evidence else ()))
    return f"{c.left_bblocks}{arrow}{c.right_bblocks} ({c.delta:+d})" + (f" {metrics}" if metrics else "")


def _evidence_text(c: Change) -> str:
    text = c.evidence.summary() if c.evidence else ""
    if not text and c.tag == "asm-only":
        return "asm only: the export has no assembly"
    return text


def report_rows(report: Report) -> list[dict]:
    rows = []
    owners = first_with_same_evidence(report.changes)
    for rank, (c, owner) in enumerate(zip(report.changes, owners), 1):
        values = (
            rank, c.match_type, c.ratio, report.left_label, report.right_label, c.left_bblocks,
            c.right_bblocks, c.delta, abs(c.delta), round(c.delta_pct, 2),
            _address(c.left_address), _address(c.right_address), c.left_name, c.right_name,
            c.description, _evidence_text(c), owner + 1 if owner != rank - 1 else None,
            c.tag, c.score, "; ".join(c.why),
        )
        rows.append(dict(zip(FIELDS, values)))
    return rows


def render_summary(report: Report) -> str:
    changes = report.changes
    if not changes:
        return "summary: 0 matches"
    matched = [c for c in changes if not c.unmatched]
    up, down = sum(c.delta > 0 for c in matched), sum(c.delta < 0 for c in matched)
    types = sorted({c.match_type for c in changes})
    lines = [
        f"summary: {len(matched)} matches ({up} up, {down} down, "
        f"{len(matched) - up - down} with the same BB count)",
        "types: " + ", ".join(f"{t}={sum(c.match_type == t for c in changes)}" for t in types),
    ]
    if matched:
        top = max(matched, key=lambda c: abs(c.delta))
        lines.append(
            f"largest delta: {top.left_name} {top.left_bblocks}->{top.right_bblocks} "
            f"({top.delta:+d}, ratio {top.ratio:.3f})"
        )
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


HEADINGS = ("#", "score", "type", "ratio", "BBlocks L->R", "delta", "delta%", "function", "evidence", "why")


def _function(c: Change, others: list) -> str:
    return f"{c.name} (+{len(others)} with the same evidence)" if others else c.name


def _bblocks(c: Change) -> str:
    return f"{c.left_bblocks}->{c.right_bblocks}"


def _header_lines(report: Report) -> str:
    lines = [report.header()] + ([f"note: {report.evidence_note}"] if report.evidence_note else [])
    return "".join(f"{line}\n" for line in lines)


def render_table(report: Report) -> str:
    rows = [
        (
            str(index + 1), f"{c.score:.1f}", c.match_type, f"{c.ratio:.3f}", _bblocks(c),
            f"{c.delta:+d}", f"{c.delta_pct:.1f}%", _function(c, others), _evidence_text(c),
            "; ".join(c.why),
        )
        for index, c, others in _grouped(report)
    ]
    if not rows:
        return _header_lines(report) + "No changed matches.\n"
    keep = [i for i, heading in enumerate(HEADINGS) if i < 8 or any(row[i] for row in rows)]
    table = [tuple(row[i] for i in keep) for row in [HEADINGS, *rows]]
    widths = [max(len(row[i]) for row in table) for i in range(len(keep))]
    table.insert(1, tuple("-" * w for w in widths))
    lines = ["  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() + "\n" for r in table]
    return _header_lines(report) + "".join(lines)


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


def _config(report: Report) -> dict:
    return {**report.config, "order": report.order, "order_reason": report.order_reason,
            "evidence_note": report.evidence_note}


def render_json(report: Report) -> str:
    rows = report_rows(report)
    for row, c in zip(rows, report.changes):
        row["evidence"] = c.evidence and c.evidence.as_dict()
        row["why"] = list(c.why)
    payload = {"config": _config(report), "count": len(rows), "matches": rows}
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


HTML_DIFF_LINES = 400
HTML_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<style>
:root{{color-scheme:light dark;--fg:#1f2328;--muted:#59636e;--line:#d1d9e0;--head:#f6f8fa;
--add:#1a7f37;--add-bg:#dafbe1;--del:#cf222e;--del-bg:#ffebe9;--tag:#eff2f5}}
@media (prefers-color-scheme:dark){{:root{{--fg:#e6edf3;--muted:#9198a1;--line:#3d444d;
--head:#151b23;--add:#57ab5a;--add-bg:#1b3a24;--del:#e5534b;--del-bg:#40201f;--tag:#262c36}}}}
body{{font:14px/1.45 system-ui,sans-serif;margin:2rem;color:var(--fg)}} h1{{font-size:1.4rem}}
.meta,.note,code,.why{{color:var(--muted)}} code{{font-size:12px}}
input[type=search]{{font:inherit;padding:.35rem .6rem;width:min(28rem,100%);margin:0 0 1rem;color:inherit;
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
pre{{font:12px/1.4 ui-monospace,monospace;margin:.3rem 0;max-height:28rem;overflow:auto;
max-width:min(40rem,45vw)}} td.why{{min-width:9rem;max-width:14rem}}
pre .a{{color:var(--add);background:var(--add-bg)}} pre .d{{color:var(--del);background:var(--del-bg)}}
pre .h{{color:var(--muted)}} tr.done{{opacity:.5}} summary{{cursor:pointer}}
</style></head><body>
<h1>{title}</h1><p class="meta">{meta}</p>
<input type="search" placeholder="Filter rows, for example lock or memcpy" aria-label="Filter rows">
<table><thead><tr>{headers}</tr></thead><tbody>{rows}</tbody></table>
<p class="note">{note}</p>
<script>
const body = document.querySelector("tbody"), rows = [...body.rows];
document.querySelector("input[type=search]").oninput = (event) => {{
  const query = event.target.value.toLowerCase();
  for (const row of rows) row.hidden = query && !row.textContent.toLowerCase().includes(query);
}};
const store = (() => {{ try {{ return window.localStorage; }} catch (error) {{ return null; }} }})();
for (const box of document.querySelectorAll("input.reviewed")) {{
  const key = "diaphora-changes:" + document.body.dataset.results + ":" + box.dataset.key;
  const mark = () => {{ box.closest("tr").classList.toggle("done", box.checked);
    box.closest("td").dataset.v = box.checked ? 1 : 0; }};
  box.checked = store !== null && store.getItem(key) === "1";
  mark();
  box.onchange = () => {{ if (store) box.checked ? store.setItem(key, "1") : store.removeItem(key); mark(); }};
}}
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


def _html_diff(report: Report, c: Change) -> str:
    kind, lines = report.diff(c)
    if not lines:
        return ""
    e = html.escape
    styled = []
    for line in lines[:HTML_DIFF_LINES]:
        css = {"+": "a", "-": "d", "@": "h"}.get(line[:1], "")
        styled.append(f'<span class="{css}">{e(line)}</span>' if css else e(line))
    if len(lines) > HTML_DIFF_LINES:
        styled.append(f'<span class="h">... {len(lines) - HTML_DIFF_LINES} more lines</span>')
    return f"<details><summary>{e(kind)} diff</summary><pre>" + "\n".join(styled) + "</pre></details>"


def _html_row(report: Report, row: dict, c: Change, others: list) -> str:
    e = html.escape
    evidence = c.evidence or Evidence()
    tags = [f'<span class="add">+{e(display_term(t))}</span>' for t in evidence.added]
    tags += [f'<span class="del">-{e(display_term(t))}</span>' for t in evidence.removed]
    tags += [f'<span class="add">+{e(t)}</span>' for t in evidence.checks_added]
    tags += [f'<span class="del">-{e(t)}</span>' for t in evidence.checks_removed]
    tags += [f'<span class="tag">cc {e(s).replace("-&gt;", "&rarr;")}</span>' for s in evidence.cc_swaps]
    tags += [f'<span class="tag">{METRICS[n]} {a}&rarr;{b}</span>' for n, a, b in evidence.metrics]
    if c.tag:
        tags.append(f'<span class="tag">{e(_evidence_text(c))}</span>')
    numbers = (
        (row["rank"], row["rank"]), (c.score, f"{c.score:.1f}"), (c.ratio, f"{c.ratio:.3f}"),
        (c.left_bblocks, c.left_bblocks), (c.right_bblocks, c.right_bblocks), (c.delta, f"{c.delta:+d}"),
        (c.delta_pct, f"{c.delta_pct:.1f}%"),
    )
    cells = [f'<td data-v="{value}">{text}</td>' for value, text in numbers]
    cells.insert(2, f"<td>{e(c.match_type)}</td>")
    members = "".join(f"<br>{e(o.name)} {_deltas(o, '&rarr;')}" for o in others)
    key = e(f"{row['left_address']}:{row['right_address']}")
    cells += [
        f"<td>{e(c.left_name)}<br><code>{e(row['left_address'])}</code>"
        + (f"<details><summary>+{len(others)} with the same evidence</summary>{members[4:]}</details>"
           if others else "")
        + "</td>",
        f"<td>{e(c.right_name)}<br><code>{e(row['right_address'])}</code></td>",
        f"<td>{' '.join(tags)}{_html_diff(report, c)}</td>",
        f'<td class="why">{e("; ".join(c.why))}</td>',
        f'<td data-v="0"><input type="checkbox" class="reviewed" data-key="{key}" aria-label="Reviewed"></td>',
    ]
    return "<tr>" + "".join(cells) + "</tr>"


def render_html(report: Report) -> str:
    e = html.escape
    left, right = e(report.left_label), e(report.right_label)
    labels = ("#", "Score", "Type", "Ratio", f"BB {left}", f"BB {right}", "Delta", "Delta %", left, right,
              "Evidence", "Why", "Reviewed")
    results = f"{e(report.results)} &middot; " if report.results else ""
    meta = f"{results}Diaphora {e(report.config.get('version') or 'unknown')} &middot; {e(report.header())}"
    if report.evidence_note:
        meta += f" &middot; {e(report.evidence_note)}"
    rows = report_rows(report)
    page = HTML_PAGE.format(
        title=f"{len(report.changes)} functions changed from {left} to {right}",
        meta=meta,
        headers="".join(f'<th scope="col"><button type="button">{x}</button></th>' for x in labels),
        rows="".join(
            _html_row(report, rows[index], c, others) for index, c, others in _grouped(report)
        ),
        note=e(NOTE),
    )
    return page.replace("<body>", f'<body data-results="{e(report.results, quote=True)}">', 1)


def _md_cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _md_code(text: str) -> str:
    run = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * (run + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def render_md(report: Report) -> str:
    left, right = report.left_label, report.right_label
    out = [f"# {len(report.changes)} functions changed from {_md_cell(left)} to {_md_cell(right)}", ""]
    meta = [f"Results: {_md_code(report.results)}"] if report.results else []
    meta += [f"Diaphora {report.config.get('version') or 'unknown'}", f"Order: {report.header()}"]
    if report.evidence_note:
        meta.append(f"Note: {report.evidence_note}")
    out += [" · ".join(meta), ""]
    grouped = list(_grouped(report))
    if not grouped:
        return "\n".join(out + ["No changed matches.", ""])
    out += ["| # | score | type | BBlocks | function | why |", "|---|---|---|---|---|---|"]
    for index, c, _ in grouped:
        out.append(f"| {index + 1} | {c.score:.1f} | {c.match_type} | {_bblocks(c)} | "
                   f"{_md_cell(_md_code(c.name))} | {_md_cell('; '.join(c.why))} |")
    for index, c, others in grouped:
        out += ["", f"## {index + 1}. {_md_cell(c.name)}", ""]
        out.append(f"- Type: {c.match_type}{f' ({c.tag})' if c.tag else ''}, ratio {c.ratio:.3f}, "
                   f"BBlocks {_bblocks(c)} ({c.delta:+d}), score {c.score:.1f}")
        out.append(f"- Addresses: {_address(c.left_address) or '-'} -> {_address(c.right_address) or '-'}")
        if c.evidence:
            out.append(f"- Evidence: {_md_code(_evidence_text(c)) if _evidence_text(c) else 'none'}")
        if c.why:
            out.append(f"- Why: {'; '.join(c.why)}")
        if others:
            out.append("- Same evidence: " + ", ".join(f"{_md_code(o.name)} {_deltas(o)}" for o in others))
        kind, lines = report.diff(c)
        if lines:
            shown = lines[: report.max_hunk_lines]
            text = "\n".join(shown)
            fence = "`" * max(3, max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
            out += ["", f"{kind} diff:", "", f"{fence}diff", text, fence]
            if len(lines) > len(shown):
                out.append(f"{len(lines) - len(shown)} more diff lines not shown.")
    return "\n".join(out) + "\n"


RENDERERS = {
    "table": render_table,
    "csv": render_csv,
    "json": render_json,
    "html": render_html,
    "md": render_md,
}




def read_results(database: Path) -> tuple[dict, list, list]:
    """Return the config row, the matches and the unmatched functions of a results file."""
    if not database.is_file():
        raise ValueError(f"results database does not exist: {database}")
    connection = connect_read_only(database)
    try:
        config = connection.execute("SELECT main_db, diff_db, version, date FROM config").fetchone()
        rows = connection.execute(
            "SELECT type, line, address, name, address2, name2, ratio, nodes1, nodes2, description"
            " FROM results"
        ).fetchall()
        try:
            unmatched = connection.execute("SELECT type, address, name FROM unmatched").fetchall()
        except sqlite3.Error:
            unmatched = []
    except sqlite3.Error as exc:
        raise ValueError(f"invalid Diaphora database: {exc}") from exc
    finally:
        connection.close()
    if config is None:
        raise ValueError("invalid Diaphora database: config row is missing")
    keys = ("primary_db", "secondary_db", "version", "date")
    items = [("problematic" if row[0] == "multimatch" else str(row[0]), row[1:]) for row in rows]
    lost = [(str(side), str(address), str(name or "")) for side, address, name in unmatched
            if side in ("primary", "secondary") and address]
    return dict(zip(keys, (str(value or "") for value in config))), items, lost


def open_exports(options: argparse.Namespace, config: dict) -> tuple[Exports | None, str]:
    """Open both exports, or return None and the reason the evidence will be empty."""
    if options.no_evidence:
        return None, "evidence skipped with --no-evidence"
    paths = []
    for side in ("primary", "secondary"):
        given, recorded = getattr(options, f"{side}_export"), config[f"{side}_db"]
        if given is not None and not given.is_file():
            raise ValueError(f"export database does not exist: {given}")
        path = given or find_export(recorded, options.database)
        if path is None:
            note = f"no evidence: export database {recorded or '(not recorded)'} was not found"
            print(f"note: {note}. Pass --{side}-export, or --no-evidence to skip this note.", file=sys.stderr)
            return None, note
        paths.append(path)
    return Exports(*paths), ""


def main(argv: list[str] | None = None) -> int:
    try:
        options = parse_options(sys.argv[1:] if argv is None else list(argv))
        if options.hook_path:
            print(hook_path())
            return 0
        if options.database is None:
            raise ValueError("the following arguments are required: database")
        config, items, unmatched = read_results(options.database)
        order, reason = explain_order(options.order, config["primary_db"], config["secondary_db"])
        left, right = database_labels(config["primary_db"], config["secondary_db"])
        if order == "secondary-primary":
            left, right = right, left
        print(f"order: {order}, {left} -> {right} ({reason})", file=sys.stderr)
        exports, note = open_exports(options, config)
        diffs = {}
        try:
            changes = select(items, order, options, exports, unmatched)
            if exports and options.format in ("html", "md"):
                diffs = collect_diffs(changes, exports, order, (left, right))
        except sqlite3.Error as exc:
            raise ValueError(f"cannot read the export databases: {exc}") from exc
        finally:
            if exports:
                exports.close()
        missing = sum(c.evidence is None for c in changes)
        if exports and missing:
            note = (f"{missing} of {len(changes)} matches have no row in an export database, "
                    "so their evidence is empty")
            print(f"note: {note}. Check that the export databases belong to this diff.", file=sys.stderr)
        report = Report(config, changes, left, right, str(options.database), order, reason, note, diffs,
                        options.max_hunk_lines)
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
