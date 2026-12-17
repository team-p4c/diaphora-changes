# diaphora-changes

[한국어](README.ko.md)

After a [Diaphora](https://github.com/joxeankoret/diaphora) diff, diaphora-changes
lists the matched functions whose code changed and what each patch added or
removed: calls, globals, strings, constants, compares and branch conditions. It
ranks them by signals that often mark a security fix. It runs as an IDA plugin
or as a CLI, and it only reads the Diaphora databases. It is not part of the
Diaphora project.

![HTML report for the example patch](docs/report.png)

## Install

The plugin needs IDA 9 and Diaphora 3.4 or later. It was tested with Diaphora
3.5.1. Clone the repository into IDA's plugin folder:

```sh
git clone https://github.com/team-p4c/diaphora-changes ~/.idapro/plugins/diaphora-changes
```

The CLI is one file and needs only Python 3.9 or later. Run
`python3 diaphora_changes.py`, or install it with `pipx install .`.

## Use

In IDA, load the Diaphora results, then press `Ctrl+Shift+B`. On macOS the
shortcut also uses Control. Type filter options such as `--preset tiny`, or
leave the line empty to see every changed function. The list keeps Diaphora's
right-click commands. Every diff command shows the older build on the left.

On the command line:

```sh
diaphora-changes results.diaphora
diaphora-changes results.diaphora --format html --output report.html
diaphora-changes results.diaphora --format md --max-hunk-lines 60 > triage.md
```

This is the result for the two builds of
[`examples/patchdemo/patchdemo.c`](examples/patchdemo/patchdemo.c):

```console
$ diaphora-changes results.diaphora
1.0 -> 1.1 (auto: 1.0 is older than 1.1)
#  score  type     ratio  BBlocks L->R  delta  function       evidence                                                                why
1  6.0    partial  0.385  1->4          +3     _update_entry  +_pthread_mutex_lock +_pthread_mutex_unlock +_table_lock +cmp 0x3f ...  adds locking; adds compare cmp 0x3f
2  5.0    partial  0.746  3->6          +3     _parse_header  +_report_error +"bad payload length" +cmp 0x100 +cmp reg -cmp 0x3 ...   adds error path; adds compare cmp 0x100, cmp reg
3  4.0    partial  0.935  3->3          +0     _read_slot     cc le->ls (signed->unsigned)                                            signedness change
4  1.0    partial  0.983  3->3          +0     _type_name     +_type_name.names
5  1.0    partial  0.990  5->5          +0     _main          +_type_name.names -_dump_packet insns 60->58
6  0.1    removed  0.000  1->0          -1     _dump_packet   -_fprintf -"dump: type %u, %u bytes\n"                                  removed function
7  0.1    new      0.000  0->1          +1     _report_error  +_fprintf +_type_name.names +"error: %s (%u)\n"                         new function
```

Some columns are cut here. The patch added a lock to `update_entry`, a length
check to `parse_header`, and an unsigned bounds check to `read_slot`. The last
one keeps every block, instruction and edge count, so only the assembly shows
it. A `+` term appears only in the new build and a `-` term only in the old one.

## What the evidence shows

- Added and removed calls, globals, strings and constants, with IOReturn names.
- Compares with their immediates, such as `+cmp 0x100`, even below 0x1000.
- Branch conditions that changed class, such as `cc le->ls (signed->unsigned)`.
- Instruction, edge, cyclomatic complexity and loop counts.
- `asm only` when only the assembly changed, and new or removed functions last.

The score adds points for new locks, validation calls, error codes, zeroing,
compares and signedness changes, and the why column names them. Large rewrites
lose points. `--sort suspicious` gives the old order by block delta.

The options you will use most:

| Option | Effect |
|---|---|
| `--preset tiny` | Small patches: ratio 0.9 or higher and at most 3 blocks changed. |
| `--evidence REGEX` | Keep functions whose added or removed terms match. |
| `--name REGEX` | Keep functions whose name matches. |
| `--types new,removed` | Keep only new and removed functions. |
| `--format csv\|json\|html\|md` | Output format. The default is a table. |

`--order auto` puts the older build on the left when the folder or file names
hold a version such as `26.2` or `24B83`, and says why on stderr. The HTML
report adds a pseudocode diff and a reviewed box per function. The Markdown
report suits issues and LLM triage. `diaphora-changes --help` lists the rest.

## Optional matching hook

`hooks/symbol_aware_hooks.py` is a Diaphora project script for binaries that
keep their function symbols, such as kexts and drivers. It pairs two functions
when they share a name that occurs once in each database, and it rejects a
match between two different real symbol names. Names that differ only in a C++
signature, an optimizer suffix such as `.cold.1`, or an Objective-C category
still match. It writes the rejected pairs next to the primary export as
`*-rejected-matches.tsv`. It also runs Diaphora's default patch-diffing script,
so "Interesting matches" still appears. Its effect on match quality has not
been measured.

To use it, set "Python script" under "Project specific rules" in the Diaphora
dialog to this file, check "Ignore all function names", and start a new diff.
`diaphora-changes --hook-path` prints where pip installed it. For a scripted
diff inside IDA, set `DIAPHORA_PROJECT_SCRIPT` to the file and
`DIAPHORA_IGNORE_ALL_NAMES` to `1`.

## Limitations

- A listed function is a lead to check in the pseudocode, not proof of a fix.
  The score is a heuristic too.
- Exports without assembly show no compares or condition changes.

On zlib 1.2.12 to 1.2.13, version 0.1.0 listed 16 of the 17 functions whose
assembly changed and none that did not change.

## Tests

```sh
python3 -m unittest discover -s tests
```

## License

AGPL-3.0-or-later, the same as Diaphora.
