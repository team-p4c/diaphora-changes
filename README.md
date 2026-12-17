# diaphora-changes

[한국어](README.ko.md)

After a [Diaphora](https://github.com/joxeankoret/diaphora) diff, diaphora-changes
lists the matched functions whose code changed and what each patch added or
removed: calls, globals, strings and constants. It runs as an IDA plugin or as
a CLI, and it only reads the Diaphora databases. It is not part of the Diaphora
project.

![HTML report for the example patch](docs/report.png)

## Install

The plugin needs IDA 9 and Diaphora 3.4. Clone the repository into IDA's plugin
folder:

```sh
git clone https://github.com/team-p4c/diaphora-changes ~/.idapro/plugins/diaphora-changes
```

The CLI is one file and needs only Python 3.9 or later. Run
`python3 diaphora_changes.py`, or install it with `pipx install .`.

## Use

In IDA, load the Diaphora results, then press `Ctrl+Shift+B`. On macOS the
shortcut also uses Control. Type filter options such as `--preset tiny`, or leave the line empty to
see every changed function. The list keeps Diaphora's right-click commands,
such as the pseudocode diff.

On the command line:

```sh
diaphora-changes results.diaphora
diaphora-changes results.diaphora --preset tiny --evidence 'lock|len'
diaphora-changes results.diaphora --format html --output report.html
```

This is the result for the two builds of
[`examples/patchdemo/patchdemo.c`](examples/patchdemo/patchdemo.c):

```console
$ diaphora-changes results.diaphora
#  type     ratio  BBlocks L->R  delta  delta%  function       evidence
-  -------  -----  ------------  -----  ------  -------------  ---------------------------------------------------------------------------------------
1  partial  0.374  1->4          +3     75.0%   _update_entry  +_pthread_mutex_lock +_pthread_mutex_unlock +_table_lock edges 0->6 insns 1->13 cc 1->4
2  partial  0.746  3->6          +3     50.0%   _parse_header  +_report_error +"bad payload length" edges 4->12 insns 18->28 cc 3->8
3  partial  0.983  3->3          +0     0.0%    _type_name     +_type_name.names
4  partial  0.991  5->5          +0     0.0%    _main          +_type_name.names +_update_entry insns 47->52
```

The patch added a lock to `update_entry` and a length check to `parse_header`.
A `+` term appears only in the new build and a `-` term only in the old one.

The options you will use most:

| Option | Effect |
|---|---|
| `--preset tiny` | Small patches: ratio 0.9 or higher and at most 3 blocks changed. |
| `--evidence REGEX` | Keep functions whose added or removed terms match. |
| `--name REGEX` | Keep functions whose name matches. |
| `--delta-sign up` | Keep functions that gained blocks. |
| `--format csv\|json\|html` | Output format. The default is a table. |

`diaphora-changes --help` lists the rest.

## Optional matching hook

`hooks/symbol_aware_hooks.py` is a Diaphora project script for binaries that
keep their function symbols, such as kexts and drivers. It pairs two functions
when they share a name that occurs once in each database, and it rejects a
match between two different real symbol names. Its effect on match quality has
not been measured.

To use it, set "Python script" under "Project specific rules" in the Diaphora
dialog to this file, check "Ignore all function names", and start a new diff.
The checkbox stops Diaphora's own same-name pass, so the hook's stricter rule
decides same-name matches. For a scripted diff inside IDA, set
`DIAPHORA_PROJECT_SCRIPT` to the file and `DIAPHORA_IGNORE_ALL_NAMES` to `1`.

## Limitations

- A listed function is a lead to check in the pseudocode, not proof of a fix.
- A change that keeps the block, instruction and edge counts and adds no new
  call, string or constant is missed.
- Diaphora ignores constants below 0x1000, so small changed numbers do not show.

On zlib 1.2.12 to 1.2.13, it listed 16 of the 17 functions whose assembly
changed and none that did not change.

## Tests

```sh
python3 -m unittest discover -s tests
```

## License

AGPL-3.0-or-later, the same as Diaphora.
