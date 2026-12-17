# Changelog

## 0.2.0

### Fixed

- Matches that keep their block count are no longer dropped when nothing but
  the assembly changed. Rows without export databases stay in the list, and
  the report says why their evidence is empty.
- `--order auto` treats letters as version parts only in Apple build numbers
  such as `24B83`. Names such as `x_d` and `x_a`, or hexadecimal ids, keep
  Diaphora's order. The chosen order and its reason print to stderr and in
  the report header.
- A function whose block or metric change is larger than its group's first row
  keeps its own row. Each grouped function shows its own deltas. Grouping runs
  in one pass.
- Sign-extended 32-bit constants fold to 32 bits, so `0xffffffffe00002c2` and
  `0xe00002c2` match the same filter. Only small values show as negative.
- The IDA plugin reorients every Diaphora diff command when the older build is
  the secondary database. It finds the export databases from the attached
  SQLite files, or relative to the IDB folder.
- The symbol-aware hook keeps same-name matches below ratio 0.35, accepts names
  that differ only in a C++ signature, an optimizer suffix or an Objective-C
  category, shares the auto-name rule with the CLI, and skips outlined
  fragments.

### Added

- Evidence from the assembly: condition-code changes between signed, unsigned
  and equality tests, added or removed compares with their immediates, and an
  `asm-only` tag for rows with no other evidence.
- Names for well-known IOReturn values in the evidence.
- New and removed functions from the results file, in every format. Filter them
  with `--types new,removed`.
- A security-relevance score with a why column. `--sort score` is the default.
- A pseudocode diff and a reviewed checkbox for each row of the HTML report.
- `--format md` with evidence, score and diff hunks, capped by
  `--max-hunk-lines`.
- The hook ships in the wheel as `diaphora_changes_hooks`, and
  `diaphora-changes --hook-path` prints its path.
- The hook writes rejected pairs to `<primary export>-rejected-matches.tsv` and
  chains to Diaphora's default patch-diffing script.
- The patchdemo fixture keeps the assembly and pseudocode columns, and its
  source adds a signedness fix and a removed function.

### Changed

- The cyclomatic complexity metric is labelled `cyclo` instead of `cc`.
- CSV and JSON rows gain the `tag`, `score` and `why` fields.

## 0.1.0

- First release. An IDA plugin and a CLI that list the Diaphora matches whose
  code changed, with the calls, globals, strings and constants each patch
  added or removed, in table, CSV, JSON and HTML formats.
- An optional symbol-aware Diaphora hook for binaries that keep their symbols.
