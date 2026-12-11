"""
Control-flow-only changes (tests/fixtures/ctrlflow, rebuilt with build.sh): a bounds check moved or a branch
retargeted around it, two calls swapped in the source or by swapping their targets, with and without symbols.
Sizes and reference counts stay the same, so triage by size and references never diffs these pairs. The p-code
gate must find each one, and nothing for the unchanged control.
"""
from pathlib import Path

import pytest

from ghidriff import get_parser, VersionTrackingDiff, GhidraDiffEngine

BINS = Path(__file__).parent / 'fixtures' / 'ctrlflow' / 'bin'

# (old, new, the function that changed)
PAIRS = [('base', 'same', None),
         ('base', 'order', '_place'),               # bounds check moved after the write (source)
         ('base', 'calls', '_drop'),                # the two calls in the other order (source)
         ('base', 'jump', '_place'),                # one branch retargeted around the bounds check (1 byte)
         ('base', 'callswap', '_drop'),             # the two call targets swapped (2 bytes)
         ('base.strip', 'calls.strip', '_drop'),    # as calls, callees unnamed
         ('base.strip', 'callswap.strip', '_drop')]  # as callswap, callees unnamed


@pytest.mark.forked
def test_control_flow_only_changes(tmp_path: Path):
    """
    runs forked because each jpype jvm can only be initialized 1x
    """
    projects = tmp_path / 'ghidra_projects'
    projects.mkdir()
    parser = get_parser()
    GhidraDiffEngine.add_ghidra_args_to_parser(parser)
    args = parser.parse_args([str(BINS / 'ctrlflow.base'), str(BINS / 'ctrlflow.same'), '-p', str(projects)])
    d: GhidraDiffEngine = VersionTrackingDiff(args=args,
                                              verbose=True,
                                              threaded=args.threaded,
                                              max_ram_percent=args.max_ram_percent,
                                              engine_log_path=tmp_path / 'ghidriff.log',
                                              engine_log_level=args.log_level,
                                              engine_file_log_level=args.file_log_level,
                                              no_symbols=True)
    d.setup_project([BINS / f'ctrlflow.{v}' for v in sorted({v for pair in PAIRS for v in pair[:2]})],
                    projects, 'ctrlflow', args.symbols_path)
    d.analyze_project()

    for old, new, changed in PAIRS:
        for gate in (False, True):
            d.pcode_gate = gate
            d.pcode_surfaced = set()  # a gated diff leaves its surfaced pairs on the engine
            pdiff = d.diff_bins(BINS / f'ctrlflow.{old}', BINS / f'ctrlflow.{new}')
            modified = {f['old']['name']: f['diff_type'] for f in pdiff['functions']['modified']}
            if not gate or changed is None:
                # without the gate, only pairs whose size or references changed are diffed
                assert modified == {}, (old, new, gate, modified)
            else:
                assert list(modified) == [changed], (old, new, modified)
                assert 'pcode' in modified[changed]
