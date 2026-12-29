# Changelog

## Unreleased

### Behaviour changes

- **The p-code gate is on by default** (`--no-pcode-gate` to turn it off). A matched function whose
  size and references stayed the same was never compared, so a changed bound, a retargeted branch or
  two swapped calls went unreported. The gate also diffs those pairs when their normalized p-code
  changed. On 65 binaries from an OS update, it reports 25% more modified functions and adds 42% to
  diff time (14% to a run that includes analysis). On the Windows test binaries it adds 2 functions to
  afd.sys (12 to 14) and 4 to ntoskrnl.exe (6 to 10).

### Changed

- `--pcode-gate` is 3 to 4 times faster. An instruction's p-code is read from Ghidra as one string and
  parsed, instead of with a Java call per op and varnode. On 65 binaries from an OS update, the gate added
  137% to diff time; it now adds 41%.
- `--pcode-gate` no longer surfaces a pair whose only difference is a call, branch or reference that one
  side's analysis resolved and the other's left on a bare address or an unnamed external (`unresolved`
  in `pcode_dropped`): the analyses differ, not the code. Names a toolchain renumbers are masked too:
  libc++ `[abi:…]` tags, `__block_descriptor_tmp.N`, Swift merged functions (`…Tm`), and
  `objc_claimAutoreleasedReturnValue` for `objc_retainAutoreleasedReturnValue`. On the same binaries the
  gate surfaces 46% fewer pairs, and every fix in the gold cases is still found.
- `--pcode-gate` handles Windows builds. A linker that folds identical functions or data (MSVC `/OPT:ICF`)
  keeps one copy under several names, and which is primary changes between builds; the gate now names an
  address by the least of its names. WPP trace helpers (`WPP_SF_*`), Ghidra's switch-case labels (`caseD_N`)
  and a string one side defined and the other only labeled (`u_Name`, `??_C@…`) no longer count as changes,
  and pairs matched by their decompiled C (`Decomp Match`) are not hashed. On ntoskrnl.exe
  (10.0.22621.2792 to .2861) the gate surfaced 531 pairs and now surfaces 4; on afd.sys, 27 and now 2.

### Fixed

- `--pcode-gate` sees changes in where control goes. A branch now hashes by the block it reaches, and a
  call to an unnamed function by its 1:1 match; before, a retargeted branch, or two calls swapped between
  unnamed functions, changed nothing the gate hashed, and the pair was never diffed.
  `tests/fixtures/ctrlflow` covers both, with and without symbols, and recompiled reorderings.

## 1.1.0 (2026-12-08)

Most of this release is about arm64e (Apple) binaries: finding changes that were missed, and
making the emitted diff readable.

### Behaviour changes

These change results for existing users. Counts of modified and code-changed functions can differ
from 1.0.0 on the same inputs.

- **`m_ratio` now measures mnemonics.** The mnemonic list held the same string for every
  instruction, so `m_ratio` only compared instruction counts, and a change that kept the count and
  the sorted block mnemonics was not tagged `code`.
- **The `code` tag uses unrounded ratios.** `m_ratio` and `b_ratio` are still reported rounded to
  two places, but a few changed instructions in a large function no longer round back to 1.0 and
  lose the tag.
- **Same-named inputs are diffed correctly.** With `old/libfoo.dylib` and `new/libfoo.dylib`, the
  old side was decompiled against the new program. Decompilers and cached symbols are now keyed by
  program, not by name.
- **AArch64 switch repair is on by default** (`--no-switch-repair` to turn it off). Ghidra 12.0 and
  12.2 do not recover Apple's hardened arm64e jump tables when the cases do not start at 0. The
  function body then ends at the switch, and a change inside a case is never compared. ghidriff
  reads the table and adds the missing cases after analysis; the result is saved in the Ghidra
  project and the `.gzf`.
- **The symbol-count preflight is relative.** It stopped the diff when symbol counts differed by
  4,000 or more. It now stops only when the difference is also at least 25% of the larger program,
  and warns with both counts otherwise.
- **No heap dump by default.** `-XX:+HeapDumpOnOutOfMemoryError` wrote a dump the size of the heap
  into the working directory. Pass `--jvm-args=-XX:+HeapDumpOnOutOfMemoryError` to get one.
- **BSim is bounded.** BSim pairs every two functions with similar feature vectors. Thousands of
  identical small functions, or thousands of externals (which share one vector), made hundreds of
  millions of candidate pairs: hours, then out of memory, on Mail.framework, Music.app and Maps.app.
  ghidriff now counts the pairs first (from one function per distinct vector). Under
  `--bsim-max-pairs` (default 25,000,000) no function is left out; over it, the functions whose
  vectors make the most pairs are left out of BSim. `--bsim-timeout` (default 1800 s) stops it and
  keeps the matches accepted so far. `--bsim-max-external-pairs` now applies only when the bound
  cannot be (BSim internals changed in a later Ghidra).
- **Large one-to-many buckets are no longer paired.** StructuralGraphHash and
  BulkBasicBlockMnemonicHash paired every function in a bucket with every other: 33 million pairs
  on Mail.framework. A bucket with more than `--max-one-to-many-bucket` (default 100) functions on
  a side is now matched as a group: its functions are not paired, and not reported added or deleted.
  Implied matches drawn from those pairs are gone too.
- **SimpleDiff is deprecated** and kept as an example engine. Its `Address:Length` match compared a
  function to itself.

### Added

- `--emit-asm-diff`: an `asm_diff` per code-modified function, with build-specific addresses
  removed, in the JSON and as a collapsed section in the markdown report.
- `--pcode-gate` (experimental): also diffs matched functions of the same size whose normalized
  p-code changed, such as a changed bound or stack size. These get `pcode` in `diff_type` and a
  `pcode` entry (`hash`, `change_class`, `const_deltas`), and are in the markdown report. A changed
  constant that is compared (`cmp`, `tst`, ...) has the class `compare` and is never dropped as a
  layout shift.
- `--align-names`: renames the new side's locals, labels and matched functions to the old side's
  in the emitted C diff. Each modified function gets a `name_map` that reverses it exactly.
  `--align-unresolved` also aligns `func_0x`/`DAT_`/`PTR_` references (inferred).
- The JSON records which build made it: `ghidriff: {version, commit}`.
- `stats.ambiguous_modified_len` and `ambiguous_match: true` on modified entries that share an old
  or new function with another entry (a one-to-many match).
- Ghidra 12.2 support. CI runs on Ghidra 12.0.4, 12.1.4 and 12.2.
- `--bsim-accept-seeds` (experimental, off): seed BSim with the symbol and exact matches found before
  it, as ghidriff always meant to. Since 0.6.0 the loop that accepts them ran over the wrong match
  set, so BSim chose all its seeds itself; that stays the default. Seeded BSim made fewer wrong
  matches on functions whose names were hidden from the matchers (major macOS updates), but on a
  stripped iOS minor update it paired small lookalike functions wrongly (#175).
- `make test-gold` (`tests/test_gold_cases.py`): known fixes on real binary pairs, each diffed without and
  with `--pcode-gate`, with a report per case (in modified, diff_type, change class, constant deltas,
  pairs surfaced and dropped, seconds). CI runs real binary pairs from ghidriff-test-data (two iOS
  kexts with same-size changes, and an iOS dylib with a change inside a switch case) and the synthetic
  operand fixture; more cases can live in a local, gitignored file (`GHIDRIFF_GOLD_CASES`).
- `stats.bsim`: what BSim did (`status` ran, cut, timeout or skipped; candidate pairs; functions left
  out; time per phase) and `stats.one_to_many_capped`: the buckets matched as a group, per correlator.

### Fixed

- Markdown tables and headers escape `|` and line breaks in function names.
- Matcher fixes in `correlators.py` and `structural_graph_diff.py`; a program opened twice is
  closed once.
- The test suite no longer hangs or fails under pytest 9.2.
- Implied matches and decomp correlation no longer take quadratic time in the number of matches and
  unmatched functions. Implied matching rebuilt the list of all matches for each candidate caller.
