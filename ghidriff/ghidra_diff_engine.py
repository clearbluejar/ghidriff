from abc import ABCMeta, abstractmethod
from pathlib import Path
import json
import difflib
import argparse
import re
from time import time
from datetime import datetime
from collections import Counter
from importlib.metadata import PackageNotFoundError, version
import concurrent.futures
from queue import Queue
from threading import Lock
from types import SimpleNamespace
from typing import List, Tuple, Union, TYPE_CHECKING
from argparse import Namespace
import logging

from pyghidra.launcher import PyGhidraLauncher
from .name_align import align_lines, name_matches_to_functions
from .switch_repair import repair_switches
from .utils import get_build_commit, mask_asm_target, mask_zero_page_offset, normalize_asm_text, stable_symbol_name, sha1_file, get_microsoft_download_url, get_pe_extra_data
from .markdown import GhidriffMarkdown

import multiprocessing

from ghidriff import __version__

if TYPE_CHECKING:
    import ghidra
    from ghidra_builtins import *


class HeadlessLoggingPyGhidraLauncher(PyGhidraLauncher):
    """
    Headless pyghidra launcher
    Slightly Modified from PyGhidra to allow the Ghidra log path to be set
    """

    def __init__(self, verbose=False, log_path=None):
        super().__init__(verbose)
        self.log_path = log_path

    def _launch(self):
        from pyghidra.launcher import _silence_java_output
        from ghidra.framework import Application, HeadlessGhidraApplicationConfiguration
        from java.io import File
        with _silence_java_output(not self.verbose, not self.verbose):
            config = HeadlessGhidraApplicationConfiguration()
            if self.log_path:
                log = File(self.log_path)
                config.setApplicationLogFile(log)

            Application.initializeApplication(self._layout, config)


class GhidraDiffEngine(GhidriffMarkdown, metaclass=ABCMeta):
    """
    Base Ghidra Diff Engine
    """

    def __init__(
            self,
            args: Namespace = None,
            verbose: bool = True,
            threaded: bool = False,
            max_workers=multiprocessing.cpu_count(),
            max_ram_percent: float = 60.0,
            print_jvm_flags: bool = False,
            jvm_args: List[str] = None,
            force_analysis: bool = False,
            force_diff: bool = False,
            verbose_analysis: bool = False,
            no_symbols: bool = False,
            engine_log_path: Path = None,
            engine_log_level: int = logging.INFO,
            engine_file_log_level: int = logging.INFO,
            max_section_funcs: int = 200,
            min_func_len: int = 10,
            use_calling_counts: bool = False,
            bsim: bool = True,
            bsim_full: bool = False,
            bsim_max_external_pairs: int = 25_000_000,
            bsim_max_pairs: int = 25_000_000,
            bsim_timeout: int = 1800,
            bsim_accept_seeds: bool = False,
            max_one_to_many_bucket: int = 100,
            gdts: list = None,
            base_address: int = None,
            program_options: dict = None,
            decompiler_timeout: int = 60,
            emit_asm_diff: bool = False,
            pcode_gate: bool = True,
            switch_repair: bool = True,
            align_names: bool = False,
            align_unresolved: bool = False) -> None:

        # setup engine logging
        self.logger = self.setup_logger(engine_log_level)

        self.logger.info('Init Ghidra Diff Engine...')
        self.logger.info(f'Engine Console Log: {engine_log_level}')

        if engine_log_path:
            # send application log to output path
            self.add_log_to_path(engine_log_path, engine_log_level)
            self.logger.info(f'Engine File Log:  {engine_log_path} {engine_file_log_level}')
        else:
            self.logger.warn('Engine File Log: {engine_log_path}')

        # Init PyGhidra
        launcher = HeadlessLoggingPyGhidraLauncher(verbose=verbose, log_path=engine_log_path)

        # JVM Settings

        # max % of host RAM
        launcher.add_vmargs(f'-XX:MaxRAMPercentage={max_ram_percent}')

        # want JVM to crash if we run out of memory (otherwise no error it propagated)
        launcher.add_vmargs('-XX:+CrashOnOutOfMemoryError')
        # No heap dump by default: it is the size of the heap and lands in the working directory
        # (113 GB for one large framework). To get one: --jvm-args=-XX:+HeapDumpOnOutOfMemoryError

        # Set Ghidra Heap Max
        # Ghidra/RuntimeScripts/Linux/support/analyzeHeadless#L7
        # MAX_MEM = "16G"
        # launcher.add_vmargs(f"-Xmx{MAX_MEM}")

        if print_jvm_flags:
            launcher.add_vmargs('-XX:+PrintFlagsFinal')

        if jvm_args is None:
            jvm_args = []

        if jvm_args:
            for jvm_arg in jvm_args:
                self.logger.info(f'Adding JVM arg {jvm_arg}')
                launcher.add_vmargs(jvm_arg)

        self.logger.info(f'Starting Ghidra...')
        self.logger.debug(f'Starting JVM with args: {launcher.vm_args}')

        launcher.start()
        self.launcher = launcher

        self.logger.info(f'GHIDRA_INSTALL_DIR: {self.launcher._install_dir}')
        app_prop = self.get_ghidra_application_info(launcher)
        self.logger.info(
            f'GHIDRA {app_prop.applicationVersion}  Build Date: {app_prop.applicationBuildDate} Release: {app_prop.applicationReleaseName}')
        self.check_runtime_compatibility(app_prop.applicationVersion)
        self.build_commit = get_build_commit()
        self.logger.info(f'ghidriff {__version__} commit: {self.build_commit}')
        self.logger.info(f"Engine Args:")
        for arg in vars(args):
            self.logger.info('\t%-20s%s', f'{arg}:', vars(args)[arg])

        self.threaded = threaded
        self.max_workers = max_workers
        if not self.threaded:
            self.logger.warn('--no-threaded flag forcing max_workers to 1')
            self.max_workers = 1
        self.max_section_funcs = max_section_funcs
        self.min_func_len = min_func_len
        self.emit_asm_diff = emit_asm_diff
        self.pcode_gate = pcode_gate
        self.switch_repair = switch_repair
        # --align-unresolved is a further tier of --align-names
        self.align_names = align_names or align_unresolved
        self.align_unresolved = align_unresolved
        # (old addr, new addr) -> pcode hash info, filled per diff when pcode_gate is set
        self.pcode_pairs = {}
        self.pcode_surfaced = set()
        self.pcode_dropped = Counter()

        # store args used from init
        self.args = args

        # Setup decompiler interface
        self.decompilers = {}

        self.project: "ghidra.base.project.GhidraProject" = None

        self.version = __version__

        # Global instance var to store symbol lookup results
        self.esym_memo = {}

        # set instance preferences
        self.force_analysis = force_analysis
        self.force_diff = force_diff
        self.verbose_analysis = verbose_analysis
        self.no_symbols = no_symbols

        # if looking up more than calling_count_funcs_limit symbols, skip function counts
        self.use_calling_counts = use_calling_counts

        self.bsim = bsim
        self.bsim_full = bsim_full
        self.bsim_max_external_pairs = bsim_max_external_pairs
        self.bsim_max_pairs = bsim_max_pairs
        self.bsim_timeout = bsim_timeout
        self.bsim_accept_seeds = bsim_accept_seeds
        self.max_one_to_many_bucket = max_one_to_many_bucket
        # what the correlators left out or cut short (find_matches), reported in the diff's stats
        self.match_stats = {}
        self.decompiler_timeout = decompiler_timeout
        self.analysis_lock = Lock()

        self.gdts = gdts or []
        self.base_address = base_address
        if program_options is not None:
            self.program_options = json.loads(Path(program_options).read_text())
        else:
            self.program_options = None

        self.logger.debug(f'{vars(self)}')

    @staticmethod
    def get_ghidra_application_info(launcher) -> SimpleNamespace:
        """
        Return Ghidra application metadata from the active layout or launcher config.

        PyGhidraLauncher.start() returns early when JPype already has a JVM, so a
        new launcher can have no layout even though launcher.app_info is valid.
        """

        if getattr(launcher, "_layout", None) is not None:
            return launcher._layout.getApplicationProperties()

        app_info = launcher.app_info
        return SimpleNamespace(
            applicationVersion=app_info.version,
            applicationBuildDate=app_info.build_date,
            applicationReleaseName=app_info.release_name,
        )

    def check_runtime_compatibility(self, ghidra_version: str) -> None:
        """
        Warn when the active Ghidra/pyghidra runtime is older than the supported minimum.
        """

        min_ghidra = (12, 0)
        try:
            running = tuple(int(part) for part in re.findall(r'\d+', str(ghidra_version))[:2])
        except ValueError:
            running = ()

        if len(running) < 2:
            self.logger.warning(f"Could not parse Ghidra version {ghidra_version!r}.")
        elif running < min_ghidra:
            self.logger.warning(
                f"Ghidra {ghidra_version} is older than the supported minimum "
                f"{'.'.join(map(str, min_ghidra))}. Results may differ or fail."
            )

        try:
            pyghidra_version = version("pyghidra")
        except PackageNotFoundError:
            self.logger.warning("Could not determine installed pyghidra version.")
            return

        if not pyghidra_version.startswith("3."):
            self.logger.warning(f"Expected pyghidra 3.x; running pyghidra {pyghidra_version}.")

    @staticmethod
    def add_ghidra_args_to_parser(parser: argparse.ArgumentParser) -> None:
        """
        Add required Ghidra args to a parser
        """

        def _parse_ba(input_str: str) -> int:
            try:
                # Check if the string is hexadecimal
                if input_str.lower().startswith("0x") or any(char in "abcdefABCDEF" for char in input_str):
                    return int(input_str, 16)  # Convert from hexadecimal
                else:
                    return int(input_str, 10)  # Convert from decimal
            except ValueError:
                raise ValueError(f"Invalid input string: {input_str}. Ensure it's a valid hex or decimal value.")

        def _load_program_options(file_path: str) -> int:

            # try:
            # Ensure the input is a valid Path object
            path = Path(file_path)

            # Check if the file exists and is a valid JSON file
            if not path.is_file():
                raise FileNotFoundError(f"The file '{file_path}' does not exist.")

            # Load the JSON content

            data = None
            try:
                data = json.loads(path.read_text())
            except Exception as ex:
                raise argparse.ArgumentTypeError(
                    f"Json {path.absolute()} could not be loaded as json. Check file. Exception:{ex}")

            # Check for the existence of keys
            if not data.get('program_options') or not data['program_options'].get('Analyzers'):
                raise argparse.ArgumentTypeError(
                    f"Missing keys in json: {path.absolute()}. Missing 'program_options' or 'Analyzers' key.")

            return file_path

        group = parser.add_argument_group('Ghidra Project Options')
        group.add_argument('-p', '--project-location', help='Ghidra Project Path', default='ghidra_projects')
        group.add_argument('-n', '--project-name', help='Ghidra Project Name', default='ghidriff')
        group.add_argument('-s', '--symbols-path', help='Ghidra local symbol store directory', default='symbols')
        group.add_argument('-g', '--gzfs-path', help='Location to store GZFs of analyzed binaries', default='gzfs')
        group.add_argument('--ba', '--base-address', dest='base_address', type=_parse_ba,
                           help='Set base address from both programs. 0x2000 or 8192'),
        group.add_argument('--program-options', type=_load_program_options,
                           help='Path to json file with Program Options (custom analyzer settings)')

        group = parser.add_argument_group('Engine Options')
        group.add_argument('--threaded', help='Use threading during import, analysis, and diffing. Recommended',
                           default=True,  action=argparse.BooleanOptionalAction)
        group.add_argument('--force-analysis', help='Force a new binary analysis each run (slow)',
                           action='store_true')
        group.add_argument('--force-diff', help='Force binary diff (ignore arch/symbols mismatch)',
                           action='store_true')
        group.add_argument('--no-symbols', help='Turn off symbols for analysis', action='store_true')
        group.add_argument('--log-level', help='Set console log level',
                           default='INFO', choices=logging._nameToLevel.keys())
        group.add_argument('--file-log-level', help='Set log file level',
                           default='INFO', choices=logging._nameToLevel.keys())
        group.add_argument('--log-path', help='Set ghidriff log path.', default='ghidriff.log')
        group.add_argument('--va', '--verbose-analysis',
                           help='Verbose logging for analysis step.', action='store_true')
        group.add_argument('--min-func-len', help='Minimum function length to consider for diff',
                           type=int, default=10),
        group.add_argument('--use-calling-counts', help='Add calling/called reference counts', default=False,
                           action=argparse.BooleanOptionalAction)
        group.add_argument('--max-one-to-many-bucket', type=int, default=100,
                           help='One-to-many correlators (StructuralGraphHash, BulkBasicBlockMnemonicHash) pair every function '
                                'in a hash bucket with every other. A bucket with more functions than this on a side is not paired; '
                                'its functions count as matched instead. 0 = no limit')
        group.add_argument('--emit-asm-diff', dest='emit_asm_diff', action='store_true',
                           help='Add an address-normalized unified diff of disassembly (asm_diff) to each function with code changes, '
                                'including pairs surfaced by --pcode-gate (json + markdown). Increases output size')
        group.add_argument('--align-names', dest='align_names', action='store_true',
                           help='Emit the C diff with the new side\'s per-build names (locals, labels, matched functions) '
                                'renamed to the old side\'s; renames are recorded in name_map. Ratios and diff_type '
                                'are unchanged')
        group.add_argument('--align-unresolved', dest='align_unresolved', action='store_true',
                           help='With --align-names, also align unresolved references (func_0x, DAT_, PTR_). '
                                'Inferred: a one-use changed target is indistinguishable from a relocation')
        group.add_argument('--switch-repair', dest='switch_repair', default=True, action=argparse.BooleanOptionalAction,
                           help='Recover AArch64 switch tables Ghidra leaves unresolved (Spectre-hardened index), '
                                'which otherwise truncate function bodies at the switch')
        group.add_argument('--pcode-gate', dest='pcode_gate', default=True, action=argparse.BooleanOptionalAction,
                           help='Also diff matched functions of the same size whose normalized p-code changed: a constant, '
                                'branch target or callee changed in place (adds pcode info and a "pcode" diff_type). '
                                '--no-pcode-gate diffs only pairs whose size or references changed, and is faster')
        group.add_argument('--gdt', action='append', help='Path to GDT file for analysis', default=[])

        group = parser.add_argument_group('BSIM Options')
        group.add_argument('--bsim', help='Toggle using BSIM correlation', default=True,
                           action=argparse.BooleanOptionalAction)
        group.add_argument('--bsim-full', help='Slower but better matching. Use only when needed', default=False,
                           action=argparse.BooleanOptionalAction)
        group.add_argument('--bsim-max-pairs', type=int, default=25_000_000,
                           help='Bound on BSIM candidate pairs (~140 bytes of heap each). BSIM pairs every two functions with similar '
                                'feature vectors, so thousands of identical small functions (or externals, which share one vector) '
                                'make hundreds of millions of pairs. Above the bound, the functions whose vectors make the most pairs '
                                'are left out of BSIM. 0 = no limit')
        group.add_argument('--bsim-accept-seeds', default=False, action=argparse.BooleanOptionalAction,
                           help='Experimental: seed BSIM with the symbol and exact matches found before it (externals only, '
                                'unless --bsim-full). Off by default: on stripped minor updates it can mis-pair small '
                                'lookalike functions (ghidriff #175)')
        group.add_argument('--bsim-timeout', type=int, default=1800,
                           help='Seconds before BSIM is stopped; the matches it accepted by then are kept. 0 = no limit')
        group.add_argument('--bsim-max-external-pairs', type=int, default=25_000_000,
                           help='Only when --bsim-max-pairs cannot be applied (BSim internals changed in this Ghidra): skip BSIM '
                                'when external functions (old) x external functions (new) exceeds this. 0 = no limit')

        # TODO add following option
        # group.add_argument('--exact-matches', help='Only consider exact matches', action='store_true')

        group = parser.add_argument_group('JVM Options')
        group.add_argument('--max-ram-percent', help='Set JVM Max Ram %% of host RAM', type=float, default=60.0)
        group.add_argument('--print-flags', help='Print JVM flags at start', action='store_true')
        group.add_argument('--jvm-args', action='append', default=[],
                           help='JVM arg to add at start. Repeat as needed; use --jvm-args=-Xmx8G for values beginning with "-".')
        group.add_argument('--decompiler-timeout', type=int, default=60,
                           help='Decompiler timeout in seconds per function')

        group = parser.add_argument_group('Markdown Options')
        group.add_argument('--sxs', dest='side_by_side', action='store_true',
                           help='Include side by side code diff')
        group.add_argument('--max-section-funcs',
                           help='Max number of functions to display per section.', type=int, default=200)
        group.add_argument('--md-title', help='Overwrite default title for markdown diff', type=str, default=None)

    def get_ghidra_version(self) -> str:

        return self.launcher.app_info.version

    def get_default_args(self) -> list:
        """
        Return list of default args for engine
        """

        parser = argparse.ArgumentParser()

        self.add_ghidra_args_to_parser(parser)

        defaults = vars(parser.parse_args([]))

        return defaults

    def setup_logger(self, level: int = logging.INFO) -> logging.Logger:
        """
        Setup Class Instance Logger
        """
        logging.basicConfig(
            format='%(levelname)-5s| %(name)s | %(message)s',
            datefmt='%H:%M:%S'
        )

        logger = logging.getLogger(__package__)
        logger.setLevel(level)

        return logger

    def add_log_to_path(self, log_path: Path, level: int = logging.INFO):
        """
        Directory to write log to
        """
        file_handler = logging.FileHandler(log_path)
        formatter = logging.Formatter('%(asctime)s %(name)s %(levelname)-8s %(message)s')

        file_handler.setFormatter(formatter)
        file_handler.setLevel(level)
        self.logger.addHandler(file_handler)

    def gen_credits(self, html: bool = False) -> str:
        """
        Generate script credits
        """
        now = datetime.now().replace(microsecond=0).isoformat()
        if html:
            text = f"\n<sub>Generated with <code>{__package__}</code> version: {self.version} on {now}</sub>"
        else:
            text = f"\n<sub>Generated with `{__package__}` version: {self.version} on {now}</sub>"

        return text

    @staticmethod
    def _program_key(prog: 'ghidra.program.model.listing.Program') -> str:
        """
        Key for per-program state (decompiler pool, esym_memo).
        Must be program identity, not name: old and new binaries commonly share a basename.
        """

        return f'{prog.name}-{prog.getUniqueProgramID()}'

    def enhance_sym(self, sym: 'ghidra.program.model.symbol.Symbol', thread_id: int = 0, timeout: int = 15, get_decomp_info: bool = False, use_calling_counts: bool = False) -> dict:
        """
        Standardize enhanced symbol. Use esym_memo to speed things up.
        esyms are memoized and can be later just read from memory
        Inspired by Ghidra/Features/VersionTracking/src/main/java/ghidra/feature/vt/api/main/VTMatchInfo.java
        timeout is for decompiler. -1 is infinite, and too long
        """

        from ghidra.program.model.symbol import SymbolType

        # key = f'{sym.iD}-{sym.program.name}-{get_decomp_info}-{use_calling_counts}'
        key = f'{sym.iD}-{self._program_key(sym.program)}'

        if key not in self.esym_memo:

            from ghidra.util.task import ConsoleTaskMonitor

            monitor = ConsoleTaskMonitor()
            prog = sym.program
            func: 'ghidra.program.model.listing.Function' = prog.functionManager.getFunctionAt(sym.address)

            if not sym.symbolType == SymbolType.FUNCTION:

                # process symbol

                calling = set()
                ref_types = set()

                for ref in sym.references:
                    ref_types.add(ref.getReferenceType().toString())
                    f = prog.getFunctionManager().getFunctionContaining(ref.getFromAddress())
                    if f:
                        calling.add(f.getName())

                calling = list(calling)
                ref_types = list(ref_types)

                if sym.parentSymbol is not None:
                    parent = str(sym.parentSymbol)
                else:
                    parent = None

                self.esym_memo[key] = {'name': sym.getName(), 'fullname': sym.getName(True), 'parent':  parent, 'refcount': sym.getReferenceCount(), 'reftypes': ref_types,  'calling': calling,
                                       'address': str(sym.getAddress()), 'sym_type': str(sym.getSymbolType()), 'sym_source': str(sym.source), 'external': sym.external}
            else:
                # proces function

                instructions = []
                mnemonics = []
                asm = []
                blocks = []
                called_funcs = []
                calling_funcs = []
                code = ''

                if get_decomp_info:

                    code_units = func.getProgram().getListing().getCodeUnits(func.getBody(), True)

                    adrp_regs = set()

                    # instruction and mnemonic bulker
                    for code in code_units:
                        instructions.append(str(code))
                        mnemonics.append(str(code.getMnemonicString()))

                        if self.emit_asm_diff:
                            asm.append(self.normalize_asm_instruction(func, code, adrp_regs))

                    from ghidra.program.model.block import BasicBlockModel

                    # Basic Block Bulker
                    basic_model = BasicBlockModel(func.getProgram(), True)
                    basic_blocks = basic_model.getCodeBlocksContaining(func.getBody(), monitor)

                    for block in basic_blocks:
                        code_units = func.getProgram().getListing().getCodeUnits(block, True)
                        units = []
                        for code in code_units:
                            units.append(str(code.mnemonicString))

                        # sort - This case handles the case for compiler optimizations
                        blocks.extend(sorted(units))

                    if not func.external:
                        error, code = self.decompile_func(func.program, func, timeout,)

                        if error:
                            err = f'Failed to decompile {func.program} {func} : {error}'
                            self.logger.warn(err)
                            code = err

                if use_calling_counts:
                    MAX_FUNC_REFS = 200

                    for f in func.getCalledFunctions(monitor):
                        count = 0
                        ref_count = len(f.symbol.references)

                        if ref_count > MAX_FUNC_REFS:
                            self.logger.debug(f'Skipping {func} count calling, too many refs: {ref_count}')
                            called_funcs.append(f'{f}')
                        else:
                            for ref in f.symbol.references:
                                if func.getBody().contains(ref.getFromAddress(), ref.getFromAddress()):
                                    count += 1
                            called_funcs.append(f'{f}-{count}')

                    for f in func.getCallingFunctions(monitor):
                        count = 0
                        ref_count = len(f.symbol.references)

                        if ref_count > MAX_FUNC_REFS:
                            self.logger.debug(f'Skipping {func} count calling, too many refs: {ref_count}')
                            calling_funcs.append(f'{f}')
                        else:
                            for ref in func.symbol.references:
                                if f.getBody().contains(ref.getFromAddress(), ref.getFromAddress()):
                                    count += 1
                            calling_funcs.append(f'{f}-{count}')
                else:
                    for f in func.getCalledFunctions(monitor):
                        called_funcs.append(f'{f}')
                    for f in func.getCallingFunctions(monitor):
                        calling_funcs.append(f'{f}')

                called_funcs = sorted(called_funcs)
                calling_funcs = sorted(calling_funcs)
                parent_namespace = sym.getParentNamespace().toString().split('@')[0]

                self.esym_memo[key] = {'name': sym.getName(), 'fullname': sym.getName(True),  'parent':  parent_namespace, 'refcount': sym.getReferenceCount(), 'length': func.body.numAddresses, 'called': called_funcs,
                                       'calling': calling_funcs, 'paramcount': func.parameterCount, 'address': str(sym.getAddress()), 'sig': str(func.getSignature(False)), 'code': code,
                                       'instructions': instructions, 'mnemonics': mnemonics, 'asm': asm, 'blocks': blocks, 'sym_type': str(sym.getSymbolType()), 'sym_source': str(sym.source), 'external': sym.external}

        return self.esym_memo[key]

    def normalize_asm_instruction(self, func: 'ghidra.program.model.listing.Function', code: 'ghidra.program.model.listing.CodeUnit', adrp_regs: set = None) -> str:
        """
        Render one instruction as address-independent text for asm diffing.

        Operands are rendered from Ghidra's operand objects so only the address-like
        parts are masked (`[x8, #0x10]` keeps its offset, `adrp x8, 0x1c3000` does not).
        `adrp_regs` carries the registers holding an adrp page base across the instructions
        of one function: the low 12 bit offset applied to them (`add x0,x0,#0xb56`,
        `ldr x1,[x1,#0xbd0]`) is an address fragment and is masked too.
        Fallback is regex normalization of the plain instruction text.
        """

        if adrp_regs is None:
            adrp_regs = set()

        try:
            from ghidra.program.model.address import Address
            from ghidra.program.model.scalar import Scalar
            from ghidra.program.model.lang import Register

            program = func.getProgram()
            body = func.getBody()
            symtab = program.getSymbolTable()
            fm = program.getFunctionManager()

            def _mask_addr(addr, is_call: bool) -> str:
                if body.contains(addr):
                    return mask_asm_target('loc')
                sym = symtab.getPrimarySymbol(addr)
                # keep meaningful names (imports, stubs, named symbols), mask FUN_/DAT_/etc
                if sym is not None and not sym.isDynamic() and str(sym.getSource()) != 'DEFAULT':
                    return stable_symbol_name(sym.getName())
                # call targets in other images are often unresolved (no function there), still a call
                return mask_asm_target('func' if is_call or fm.getFunctionAt(addr) is not None else 'data')

            mnemonic = str(code.getMnemonicString())
            all_elems = [code.getDefaultOperandRepresentationList(i) for i in range(code.getNumOperands())]

            # registers read as a base by this instruction (everything after the destination operand)
            read_regs = {str(e) for elems in all_elems[1:] for e in elems if isinstance(e, Register)}
            uses_adrp_base = len(read_regs & adrp_regs) > 0
            # adrp/adr operands are pc-relative addresses whatever their size (a binary based at 0 has
            # 4-digit pages that the regex fallback does not catch)
            pc_relative = mnemonic in ('adrp', 'adr')

            operands = []

            for i, elems in enumerate(all_elems):
                sep = code.getSeparator(i)
                if sep:
                    operands.append(sep)

                refs = code.getOperandReferences(i)
                has_reg = any(isinstance(e, Register) for e in elems)
                has_mem_ref = any(r.isMemoryReference() for r in refs)
                is_call = any(r.getReferenceType().isCall() for r in refs)
                parts = []
                for e in elems:
                    if isinstance(e, Address):
                        parts.append(_mask_addr(e, is_call))
                    elif isinstance(e, Scalar) and pc_relative and i > 0:
                        parts.append(mask_asm_target('page' if mnemonic == 'adrp' else 'addr'))
                    elif isinstance(e, Scalar) and ((has_mem_ref and not has_reg and len(elems) == 1) or (uses_adrp_base and i > 0)):
                        # bare immediate that resolves to a reference, or page offset of an adrp pair
                        parts.append(mask_asm_target('imm'))
                    else:
                        parts.append(str(e))
                operands.append(mask_zero_page_offset(''.join(parts), adrp_regs) if i > 0 else ''.join(parts))

            # track adrp page bases; a register written by anything else no longer holds one
            if len(all_elems) > 0:
                dest = [str(e) for e in all_elems[0] if isinstance(e, Register)]
                if mnemonic == 'adrp':
                    adrp_regs.update(dest)
                elif not mnemonic.startswith('st'):
                    adrp_regs.difference_update(dest)

            text = mnemonic + ' ' + ''.join(operands).strip() if operands else mnemonic
            return normalize_asm_text(text)

        except Exception as err:  # never fail a diff because of asm rendering
            self.logger.debug(f'asm operand normalize failed for {code}: {err}')
            return normalize_asm_text(str(code))

    def gen_asm_diff(self, old_asm: list, new_asm: list, from_name: str, to_name: str, n: int = 3) -> str:
        """
        Unified diff of normalized instruction listings
        """

        return ''.join(difflib.unified_diff([line + '\n' for line in old_asm], [line + '\n' for line in new_asm],
                                            fromfile=from_name, tofile=to_name, n=n))

    def setup_project(
            self,
            binary_paths: List[Union[str, Path]],
            project_location: Union[str, Path],
            project_name: str,
            symbols_path: Union[str, Path],
            gzfs_path: Union[str, Path] = None,
            symbol_urls: list = None,

    ) -> list:
        """
        Setup and verify Ghidra Project
        1. Creat / Open Project
        2. Import / Open Binaries
        3. Configure and verify symbols
        """
        from ghidra.base.project import GhidraProject
        from ghidra.util.exception import NotFoundException
        from java.io import IOException
        from ghidra.app.plugin.core.analysis import PdbAnalyzer
        from ghidra.app.plugin.core.analysis import PdbUniversalAnalyzer

        project_location = Path(project_location) / project_name
        project_location.mkdir(exist_ok=True, parents=True)

        if gzfs_path is not None:
            gzfs_path = Path(gzfs_path)
            gzfs_path.mkdir(exist_ok=True, parents=True)
        self.gzfs_path = gzfs_path

        pdb = None

        self.logger.info(f'Setting Up Ghidra Project...')

        # Open/Create project
        project = None

        if self.project is not None:
            self.logger.warning("Project Already Open! Closing project and saving")
            self.project.project.save()
            self.project.close()
            self.project = None

        try:
            project = GhidraProject.openProject(project_location, project_name, True)
            self.logger.info(f'Opened project: {project.project.name}')
        except (IOException, NotFoundException):
            project = GhidraProject.createProject(project_location, project_name, False)
            self.logger.info(f'Created project: {project.project.name}')

        self.project = project

        self.logger.info(f'Project Location: {project.project.projectLocator.location}')

        bin_results = []
        proj_programs = []

        # remove duplicate paths, maintain order
        import_paths = list(dict.fromkeys(binary_paths))

        # remove duplicate files (different path, but same content)
        bin_hashes = []
        for i, bin_hash in enumerate([sha1_file(path) for path in import_paths]):

            if bin_hash in bin_hashes:
                self.logger.warn(f'Duplicate file detected {import_paths[i]} with sha1: {bin_hash}')
            else:
                bin_hashes.append(bin_hash)

        # Import binaries and configure symbols
        for program_path in import_paths:

            # add sha1 to prevent files with same name collision
            program_name = self.gen_proj_bin_name_from_path(program_path)

            # Import binaries and configure symbols
            if not project.getRootFolder().getFile(program_name):
                self.logger.info(f'Importing {program_path} as {program_name}')
                program = project.importProgram(program_path)
                project.saveAs(program, "/", program_name, True)
            else:
                self.logger.info(f'Opening {program_path}')
                program = self.project.openProgram("/", program_name, False)

            self.logger.info(f'Loaded {program}')

            # set base address if provided
            img_base = program.getImageBase()
            if self.base_address is not None and self.base_address != img_base.offset:
                self.logger.info(f'Setting {program} base address: 0x{img_base} to {hex(self.base_address)}')
                new_image_base = img_base.getNewAddress(self.base_address)
                program.setImageBase(new_image_base, True)
                project.save(program)
            else:
                self.logger.info(f'Image base address: 0x{img_base}')

            proj_programs.append(program)

        # Print of project files
        self.logger.info('Project Files:')
        for df in self.project.getRootFolder().getFiles():
            self.logger.info(df)

        # Setup Symbols Server
        if not self.no_symbols:
            if any(self.prog_is_windows(prog) for prog in proj_programs):
                # Windows level 1 symbol server location
                level = 1
            else:
                # Symbols stored in specified symbols path
                level = 0
            self.setup_symbol_server(symbols_path, level, server_urls=symbol_urls)

        for program in proj_programs:

            if not self.no_symbols:
                # Enable Remote Symbol Servers

                if hasattr(PdbUniversalAnalyzer, 'setAllowUntrustedOption'):
                    # Ghidra 11.2 +
                    PdbUniversalAnalyzer.setAllowUntrustedOption(program, True)
                    PdbAnalyzer.setAllowUntrustedOption(program, True)
                else:
                    # Ghidra < 11.2
                    PdbUniversalAnalyzer.setAllowRemoteOption(program, True)
                    PdbAnalyzer.setAllowRemoteOption(program, True)

                pdb = self.get_pdb(program)
            else:
                # Run get_pdb to make sure the symbols dont exist locally
                pdb = self.get_pdb(program, allow_remote=False)

                if pdb:
                    err = f'Symbols are disabled, but the symbol is already downloaded {pdb}. Delete symbol or remove --no-symbol flag'  # nopep8
                    self.logger.error(err)
                    raise FileExistsError(err)

            if pdb is None and not self.no_symbols:
                self.logger.warn(f"PDB not found for {program.getName()}!")

            from ghidra.app.util.pdb import PdbProgramAttributes

            pdb_attr = PdbProgramAttributes(program)

            imported = program is not None
            has_pdb = pdb is not None
            pdb_loaded = pdb_attr.pdbLoaded
            prog_analyzed = pdb_attr.programAnalyzed

            bin_results.append([program.getDomainFile().name, imported, has_pdb, pdb_loaded, prog_analyzed])

            project.close(program)

        for result in bin_results:
            self.logger.info('Program: %s imported: %s has_pdb: %s pdb_loaded: %s analyzed %s', *result)

        return bin_results

    def setup_decompliers(
        self,
        p1: "ghidra.program.model.listing.Program",
        p2: "ghidra.program.model.listing.Program"
    ) -> bool:
        """
        Setup decompliers to use during diff bins. Each one must be initialized with a program.
        """

        from ghidra.app.decompiler import DecompInterface
        from ghidra.app.decompiler import DecompileOptions

        p1_options = DecompileOptions()
        p2_options = DecompileOptions()

        # grab default options from program
        p1_options.grabFromProgram(p1)
        p2_options.grabFromProgram(p2)

        # increase maxpayload size to 100MB (default 50MB)
        p1_options.setMaxPayloadMBytes(100)
        p2_options.setMaxPayloadMBytes(100)

        if self.threaded:
            decompiler_count = 2 * self.max_workers
            self.decompilers.setdefault(self._program_key(p1), {}).setdefault('available', Queue())
            self.decompilers.setdefault(self._program_key(p2), {}).setdefault('available', Queue())
            for i in range(self.max_workers):
                self.decompilers.setdefault(self._program_key(p1), {}).setdefault(i, DecompInterface())
                self.decompilers.setdefault(self._program_key(p2), {}).setdefault(i, DecompInterface())
                self.decompilers[self._program_key(p1)][i].setOptions(p1_options)
                self.decompilers[self._program_key(p2)][i].setOptions(p2_options)
                self.decompilers[self._program_key(p1)][i].openProgram(p1)
                self.decompilers[self._program_key(p2)][i].openProgram(p2)
                self.decompilers[self._program_key(p1)]['available'].put(i)
                self.decompilers[self._program_key(p2)]['available'].put(i)
        else:
            decompiler_count = 2
            self.decompilers.setdefault(self._program_key(p1), {}).setdefault('available', Queue())
            self.decompilers.setdefault(self._program_key(p2), {}).setdefault('available', Queue())
            self.decompilers.setdefault(self._program_key(p1), {}).setdefault(0, DecompInterface())
            self.decompilers.setdefault(self._program_key(p2), {}).setdefault(0, DecompInterface())
            self.decompilers[self._program_key(p1)][0].setOptions(p1_options)
            self.decompilers[self._program_key(p2)][0].setOptions(p2_options)
            self.decompilers[self._program_key(p1)][0].openProgram(p1)
            self.decompilers[self._program_key(p2)][0].openProgram(p2)
            self.decompilers[self._program_key(p1)]['available'].put(0)
            self.decompilers[self._program_key(p2)]['available'].put(0)

        self.logger.info(f'Setup {decompiler_count} decompliers')

        return True

    def shutdown_decompilers(
        self,
        p1: "ghidra.program.model.listing.Program",
        p2: "ghidra.program.model.listing.Program"
    ) -> bool:
        """
        Shutdown decompliers
        """

        if self.threaded:
            for i in range(self.max_workers):
                self.decompilers[self._program_key(p1)][i].closeProgram()
                self.decompilers[self._program_key(p2)][i].closeProgram()
        else:
            self.decompilers[self._program_key(p1)][0].closeProgram()
            self.decompilers[self._program_key(p2)][0].closeProgram()

        self.decompilers = {}

    def _close_programs(self, p1, p2) -> None:
        """Close p1 and p2, closing a shared handle only once.

        When the two inputs are the same binary, diff_bins sets ``p2 = p1``;
        closing both references double-closes one program object. Close distinct
        handles by identity.
        """
        seen = set()
        for prog in (p1, p2):
            if prog is None or id(prog) in seen:
                continue
            seen.add(id(prog))
            self.project.close(prog)

    def decompile_func(
        self,
        prog: "ghidra.program.model.listing.Program",
        func: 'ghidra.program.model.listing.Function',
        timeout: int = 15
    ) -> List[str]:

        from ghidra.util.task import ConsoleTaskMonitor

        code = ''
        error = ''
        monitor = ConsoleTaskMonitor()
        decomp_id = self.decompilers[self._program_key(prog)]['available'].get()
        try:
            results: 'ghidra.app.decompiler.DecompileResults' = self.decompilers[self._program_key(prog)][decomp_id].decompileFunction(
                func, timeout, monitor)

            error = results.getErrorMessage()
            if error == '':
                code = results.getDecompiledFunction().getC()
            else:
                error = f'Error: Decompile error: {error}'
        finally:
            self.decompilers[self._program_key(prog)]['available'].put(decomp_id)

        return error, code

    def get_pdb(self, prog: "ghidra.program.model.listing.Program", allow_remote=True) -> "java.io.File":
        """
        Searches the currently configured symbol server paths for a Pdb symbol file.
        If remote is enabled, downloads pdb to saved SymbolService path
        """

        from pdb_.symbolserver import FindOption
        from ghidra.util.task import ConsoleTaskMonitor
        from pdb_ import PdbPlugin

        if allow_remote:
            if hasattr(FindOption, 'ALLOW_UNTRUSTED'):
                # Ghidra 11.2 +
                find_opts = FindOption.of(FindOption.ALLOW_UNTRUSTED)
            else:
                # Ghidra < 11.2
                find_opts = FindOption.of(FindOption.ALLOW_REMOTE)
        else:
            find_opts = FindOption.NO_OPTIONS

        # Ghidra/Features/PDB/src/main/java/pdb/PdbPlugin.java#L191
        pdb = PdbPlugin.findPdb(prog, find_opts, ConsoleTaskMonitor())

        if pdb is not None:
            self.logger.info(f'Pdb stored at: {pdb}')

        return pdb

    def download_project_program_pdbs(self) -> List[List]:
        """
        Downloads PDBs for all programs within project
        """

        pdb_list = []

        if self.project is None:
            raise Exception('ProjectNotSet')

        for domainFile in self.project.getRootFolder().getFiles():
            prog_name = domainFile.getName()

            # open readonly prog
            prog = self.project.openProgram("/", prog_name, True)
            pdb = self.get_pdb(prog)

            if pdb is not None:
                pdb = Path(pdb.absoluteFile.toString())
                self.logger.info(f"PDB {pdb} found for {prog_name}")

            pdb_list.append([prog_name, pdb])

        return pdb_list

    # program: "ghidra.program.model.listing.Program",
    def setup_symbol_server(self,  symbols_path: Union[str, Path], level=0, server_urls=None) -> None:
        """setup symbols to allow Ghidra to download as needed
        1. Configures symbol_path as local symbol store path
        2. Sets Index level for local symbol path
        - Level 0 indexLevel is a special Ghidra construct that is just a user-friendlier plain directory with a collection of Pdb files
        [symbol-store-folder-tree](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/symbol-store-folder-tree) (applies to 1 and 2)
        - Level 1, with pdb files stored directly underthe root directory
        - Level 2, using the first 2 characters of the pdb filename as a bucket to place each pdb file-directory in
        """

        self.logger.info("Setting up Symbol Server for symbols...")
        self.logger.info(f"path: {symbols_path} level: {level}")

        symbols_path = Path(symbols_path).absolute()

        from pdb_ import PdbPlugin
        from pdb_.symbolserver import LocalSymbolStore
        from pdb_.symbolserver import HttpSymbolServer
        from pdb_.symbolserver import SymbolServerService
        from ghidra.framework import Application

        from java.io import File
        from java.net import URI
        from java.util import ArrayList

        # Configure local symbols directory
        symbolsDir = File(symbols_path)
        localSymbolStore = LocalSymbolStore(symbols_path)

        # Create loacl symbold soCreates a MS-compatible symbol server directory location. pdb/symbolserver/LocalSymbolStore.java#L67
        localSymbolStore.create(symbolsDir, level)

        # Configure symbol urls
        if server_urls is None:
            # load wellknown servers
            # Ghidra/Features/PDB/src/main/java/pdb/symbolserver/ui/WellKnownSymbolServerLocation.java#L89
            known_urls = []
            pdbUrlFiles = Application.findFilesByExtensionInApplication(".pdburl")
            for pdbFile in pdbUrlFiles:
                data = Path(pdbFile.absolutePath).read_text()
                self.logger.debug(f"Loaded well known {pdbFile.absolutePath}' length: {len(data)}'")
                for line in data.splitlines(True):
                    cat, location, warning = line.split('|')
                    known_urls.append(location)
            server_urls = known_urls
        else:
            if not isinstance(server_urls, list):
                raise TypeError('server_urls must be a list of urls')

        sym_servers = ArrayList()

        for url in server_urls:
            sym_servers.add(HttpSymbolServer(URI.create(url)))

        symbolServerService = SymbolServerService(localSymbolStore, sym_servers)

        PdbPlugin.saveSymbolServerServiceConfig(symbolServerService)

        self.logger.info(f'Symbol Server Configured path: {symbolServerService.toString().strip()}')

    def apply_gdt(self, program: "ghidra.program.model.listing.Program", gdt_path:  Union[str, Path], verbose: bool = False):
        """
        Apply GDT to program
        """

        from ghidra.app.cmd.function import ApplyFunctionDataTypesCmd
        from ghidra.program.model.symbol import SourceType
        from java.io import File
        from java.util import List
        from ghidra.program.model.data import FileDataTypeManager
        from ghidra.util.task import ConsoleTaskMonitor, TaskMonitor

        gdt_path = Path(gdt_path)

        if verbose:
            print('Enabling verbose gdt..')
            monitor = ConsoleTaskMonitor()
        else:
            monitor = TaskMonitor.DUMMY

        archiveGDT = File(gdt_path)
        archiveDTM = FileDataTypeManager.openFileArchive(archiveGDT, False)
        always_replace = True
        createBookmarksEnabled = True
        cmd = ApplyFunctionDataTypesCmd(List.of(archiveDTM), None, SourceType.USER_DEFINED,
                                        always_replace, createBookmarksEnabled)
        cmd.applyTo(program, monitor)

    def analyze_program(self, df_or_prog: Union["ghidra.framework.model.DomainFile", "ghidra.program.model.listing.Program"], require_symbols: bool, force_analysis: bool = False, verbose_analysis: bool = False):

        from ghidra.program.flatapi import FlatProgramAPI
        from ghidra.framework.model import DomainFile
        from ghidra.program.model.listing import Program
        from ghidra.util.task import ConsoleTaskMonitor
        from ghidra.program.util import GhidraProgramUtilities
        from ghidra.app.script import GhidraScriptUtil
        from ghidra.app.util.pdb import PdbProgramAttributes

        if isinstance(df_or_prog, DomainFile):
            program = self.project.openProgram("/", df_or_prog.getName(), False)
        elif isinstance(df_or_prog, Program):
            program = df_or_prog

        self.logger.info(f"Analyzing: {program}")

        for gdt in self.gdts:
            self.logger.info(f"Loading GDT: {gdt}")
            if not Path(gdt).exists():
                raise FileNotFoundError(f'GDT Path not found {gdt}')
            self.apply_gdt(program, gdt)

        gdt_names = [name for name in program.getDataTypeManager().getSourceArchives()]
        if len(gdt_names) > 0:
            print(f'Using file gdts: {gdt_names}')

        try:
            if verbose_analysis or self.verbose_analysis:
                monitor = ConsoleTaskMonitor()
                flat_api = FlatProgramAPI(program, monitor)
            else:
                flat_api = FlatProgramAPI(program)

            pdb_attr = PdbProgramAttributes(program)
            # force_reload_for_symbols = not pdb_attr.isPdbLoaded(
            # ) and not self.no_symbols and pdb_attr.isProgramAnalyzed()
            force_reload_for_symbols = False

            if force_reload_for_symbols:
                self.set_analysis_option(program, 'PDB Universal', True)
                self.logger.info('Symbols missing. Re-analysis is required. Setting PDB Universal: True')
                self.logger.debug(f'pdb loaded: {pdb_attr.isPdbLoaded()} prog analyzed: {pdb_attr.isProgramAnalyzed()}')

            if GhidraProgramUtilities.shouldAskToAnalyze(program) or force_analysis or self.force_analysis or force_reload_for_symbols:
                GhidraScriptUtil.acquireBundleHostReference()

                # handle large binaries more efficiently
                # see ghidra/issues/4573 (turn off feature Shared Return Calls )
                if program and program.getFunctionManager().getFunctionCount() > 1000:
                    if self.program_options is not None and self.program_options['program_options']['Analyzers'].get('Shared Return Calls.Assume Contiguous Functions Only') is None:
                        self.logger.warn(f"Turning off 'Shared Return Calls' for {program}")
                        self.set_analysis_option(
                            program, 'Shared Return Calls.Assume Contiguous Functions Only', False)

                # This really helps with decompilation, was turned off by default in 10.x
                # Will set by default unless specified by user
                if self.program_options is not None and self.program_options['program_options']['Analyzers'].get('Decompiler Parameter ID') is None:
                    self.set_analysis_option(program, 'Decompiler Parameter ID', True)

                if self.program_options:
                    analyzer_options = self.program_options['program_options']['Analyzers']
                    for k, v in analyzer_options.items():
                        self.logger.info(f"Setting prog option:{k} with value:{v}")
                        self.set_analysis_option(program, k, v)

                if self.no_symbols:
                    self.logger.warn(f'Disabling symbols for analysis! --no-symbols flag: {self.no_symbols}')
                    self.set_analysis_option(program, 'PDB Universal', False)

                self.logger.info(f'Starting Ghidra analysis of {program}...')
                try:
                    with self.analysis_lock:
                        flat_api.analyzeAll(program)
                        if hasattr(GhidraProgramUtilities, 'setAnalyzedFlag'):
                            GhidraProgramUtilities.setAnalyzedFlag(program, True)
                        elif hasattr(GhidraProgramUtilities, 'markProgramAnalyzed'):
                            GhidraProgramUtilities.markProgramAnalyzed(program)
                        else:
                            raise Exception('Missing set analyzed flag method!')
                finally:
                    GhidraScriptUtil.releaseBundleHostReference()
                    self.project.save(program)
            else:
                self.logger.info(f"Analysis already complete.. skipping {program}!")

            # runs once per program (recorded in its options), so analyzed projects and gzfs are repaired too
            if self.switch_repair:
                repair_switches(program, self.logger)
                self.project.save(program)
        finally:
            # optionally save GZF
            if self.gzfs_path is not None:
                from java.io import File
                self.project.saveAsPackedFile(program, File((self.gzfs_path / f"{df_or_prog.getName()}.gzf").absolute()), True)
            self.project.close(program)

        self.logger.info(f"Analysis for {df_or_prog} complete")

        return df_or_prog

    def analyze_project(self, require_symbols: bool = True, force_analysis: bool = False, verbose_analysis: bool = False) -> None:
        """
        Analyzes all files found within the project
        """
        self.logger.info(f'Starting analysis for {len(self.project.getRootFolder().getFiles())} binaries')

        completed_count = 0
        prog_count = len([domainFile for domainFile in self.project.getRootFolder().getFiles()
                         if domainFile.getContentType() == 'Program'])

        if self.threaded:
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                futures = (executor.submit(self.analyze_program, *[domainFile, require_symbols, force_analysis, verbose_analysis])
                           for domainFile in self.project.getRootFolder().getFiles() if domainFile.getContentType() == 'Program')
                for future in concurrent.futures.as_completed(futures):
                    completed_count += 1
                    self.logger.info(f"Analyis % complete: {round(completed_count/prog_count, 2)*100}")
                    prog = future.result()
        else:
            for domainFile in self.project.getRootFolder().getFiles():
                self.analyze_program(domainFile, require_symbols, force_analysis)

    def get_metadata(
        self,
        prog: "ghidra.program.model.listing.Program"
    ) -> dict:
        """
        Generate dict from program metadata
        """

        meta = prog.getMetadata()

        return dict(meta)

    def get_pe_download_url(
        self,
        path: Path,
        filename: str
    ) -> str:
        """
        Generate Microsoft PE download URL 
        """

        path = Path(path)
        try:
            pe_info = get_pe_extra_data(path)
            url = get_microsoft_download_url(filename, pe_info['timestamp'], pe_info['image_size'])
        except:
            self.logger.warn(f'PE Parsing error. Exception thrown parsing {path.name}')
            url = None

        # from ghidra.app.util.bin.format.pe import PortableExecutable
        # from ghidra.app.util.bin import FileByteProvider

        # from java.nio.file import AccessMode
        # from java.io import File

        # file_path = File(path)

        # bp = FileByteProvider(file_path, None, AccessMode.READ)

        # pe = PortableExecutable(bp, PortableExecutable.SectionLayout.FILE)
        # ntHeader = pe.getNTHeader()
        # if ntHeader is not None and ntHeader.getOptionalHeader() is not None:
        #     timestamp = abs(ntHeader.getFileHeader().getTimeDateStamp())
        #     virtual_size = ntHeader.getOptionalHeader().getSizeOfImage()

        # if timestamp is not None and virtual_size is not None and filename is not None:
        #     timestamp = format(timestamp, '08X')
        #     virtual_size = format(virtual_size, 'X')

        #     url = f'https://msdl.microsoft.com/download/symbols/{filename}/{timestamp}{virtual_size}/{filename}'

        return url

    def get_all_program_options(self,
                                prog: "ghidra.program.model.listing.Program"
                                ) -> dict:
        """
        Retrieve all program options
        Inspired by: Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java#L1272
        """

        all_options = {}

        for opt_name in prog.getOptionsNames():
            all_options[opt_name] = self.get_program_options(prog, opt_name)

        return all_options

    def get_program_options(
        self,
        prog: "ghidra.program.model.listing.Program",
        name: str
    ) -> dict:
        """
        Generate dict program options
        Inspired by: Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java#L1272
        """

        from ghidra.program.model.listing import Program

        possible_props = prog.getOptionsNames()

        if name not in possible_props:
            err = f'Program property name not found: {name} in {possible_props}'
            self.logger.error(err)
            raise ValueError(err)

        prog_options = prog.getOptions(name)
        options = {}

        for propName in prog_options.getOptionNames():
            options[propName] = prog_options.getValueAsString(propName)

        return options

    def set_analysis_option(
        self,
        prog: "ghidra.program.model.listing.Program",
        option_name: str,
        value: bool
    ) -> None:
        """
        Set boolean program analysis options
        Inspired by: Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java#L1272
        """

        from ghidra.program.model.listing import Program

        prog_options = prog.getOptions(Program.ANALYSIS_PROPERTIES)

        # prog_options = prog.getOptions(name)
        options = {}

        for propName in prog_options.getOptionNames():
            prog_options.getType(propName)

        option_type = prog_options.getType(option_name)

        match str(option_type):
            case "INT_TYPE":
                self.logger.debug(f'Setting type: INT')
                prog_options.setInt(option_name, int(value))
            case "LONG_TYPE":
                self.logger.debug(f'Setting type: LONG')
                prog_options.setLong(option_name, int(value))
            case "STRING_TYPE":
                self.logger.debug(f'Setting type: STRING')
                prog_options.setString(option_name, value)
            case "DOUBLE_TYPE":
                self.logger.debug(f'Setting type: DOUBLE')
                prog_options.setDouble(option_name, float(value))
            case "FLOAT_TYPE":
                self.logger.debug(f'Setting type: FLOAT')
                prog_options.setFloat(option_name, float(value))
            case "BOOLEAN_TYPE":
                self.logger.debug(f'Setting type: BOOLEAN')
                if isinstance(value, str):
                    temp_bool = value.lower()
                    if temp_bool in {"true", "false"}:
                        prog_options.setBoolean(option_name, temp_bool == "true")
                elif isinstance(value, bool):
                    prog_options.setBoolean(option_name, value)
                else:
                    raise ValueError(f"Failed to setBoolean on {option_name} {option_type}")

            case "ENUM_TYPE":
                self.logger.debug(f'Setting type: ENUM')
                enum_for_option = prog_options.getEnum(option_name, None)
                if enum_for_option is None:
                    raise ValueError(
                        f"Attempted to set an Enum option {option_name} without an " + "existing enum value alreday set.")

                from java.lang import Enum
                new_enum = None
                try:
                    new_enum = Enum.valueOf(enum_for_option.getClass(), value)
                except:
                    for enumValue in enum_for_option.values():
                        if value == enumValue.toString():
                            new_enum = enumValue
                            break

                if new_enum is None:
                    raise ValueError(
                        f"Attempted to set an Enum option {option_name} without an " + "existing enum value alreday set.")

                prog_options.setEnum(option_name, new_enum)

            case _:
                # do nothing; don't allow user to set these options (doesn't make any sense)
                self.logger.warning(f'option {option_type} set not supported, ignoring')

    def set_analysis_option_bool(
        self,
        prog: "ghidra.program.model.listing.Program",
        option_name: str,
        value: bool
    ) -> None:
        """
        Set boolean program analysis options
        Inspired by: Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java#L1272
        """

        from ghidra.program.model.listing import Program

        prog_options = prog.getOptions(Program.ANALYSIS_PROPERTIES)

        # prog_options = prog.getOptions(name)
        options = {}

        for propName in prog_options.getOptionNames():
            options[propName] = prog_options.getValueAsString(propName)
            prog_options.getType(propName)

        prog_options.setBoolean(option_name, value)

    def set_proginfo_option_bool(
        self,
        prog: "ghidra.program.model.listing.Program",
        option_name: str,
        value: bool
    ) -> None:
        """
        Set boolean program info options
        See: Ghidra/Features/Base/src/main/java/ghidra/app/script/GhidraScript.java#L1272
        """

        from ghidra.program.model.listing import Program

        prog_options = prog.getOptions(Program.PROGRAM_INFO)

        prog_options.setBoolean(option_name, value)

    def prog_is_windows(
        self,
        prog: "ghidra.program.model.listing.Program"
    ) -> bool:
        """
        Determines if program is Windows
        "Compiler ID" == "windows"
        """

        meta = self.get_metadata(prog)

        return meta['Compiler ID'] == 'windows'

    def get_funcs_from_addr_set(
            self,
            prog: 'ghidra.program.database.ProgramDB',
            addr_set: 'ghidra.program.model.address.AddressSet',
            min_fun_len=None):
        """
        Build a list of functions that match a provided address set
        Ignores Thunks and functions smaller than `min_fun_len`
        """

        funcs = []

        if min_fun_len is None:
            min_fun_len = self.min_func_len

        for func in prog.functionManager.getFunctions(addr_set, True):
            if (not func.isThunk() and func.getBody().getNumAddresses() >= min_fun_len):
                funcs.append(func)

        return funcs

    @abstractmethod
    def find_matches(
            self,
            p1: "ghidra.program.model.listing.Program",
            p2: "ghidra.program.model.listing.Program"
    ) -> list:
        """
        Find matching and unmatched functions between `p1` and `p2`
        return `[unmatched, matched, skip_types]`
        `unmatched` : list of symbols that have not been matched
        `matched` : list of symbols that have been matched
        `skip_types`: list of match combinations that should not be considered for diffing. skip types will undergo less processing
        """
        raise NotImplementedError

    # based on Features/Base/src/main/java/ghidra/app/plugin/match/MatchSymbol.java
    def is_sym_string(self, sym: 'ghidra.program.model.symbol.Symbol') -> bool:

        sym_addr = sym.getAddress()
        if sym_addr is not None:
            data = sym.getProgram().getListing().getDataAt(sym_addr)
            if data is not None and data.hasStringValue():
                return True

        return False

    def diff_nf_symbols(
        self,
        p1: "ghidra.program.model.listing.Program",
        p2: "ghidra.program.model.listing.Program"
    ) -> list:
        """
        Find matching and unmatched (non-function) symbols between p1 and p2
        """

        # find added and deleted symbols
        from ghidra.program.model.symbol import SymbolUtilities
        from ghidra.program.model.symbol import SourceType
        from ghidra.program.model.symbol import SymbolType
        from ghidra.program.model.listing import Function

        all_p1_syms = {}
        all_p2_syms = {}

        # build symbols dict

        # follow pattern for Ghidra/Features/Base/src/main/java/ghidra/app/plugin/match/MatchSymbol.java
        for sym in p1.getSymbolTable().getAllSymbols(True):
            if not sym.referenceCount == 0:
                # skip functions
                if not sym.symbolType == SymbolType.FUNCTION:
                    # don't include DEFAULT (FUN_ LAB_) but do include strings s_something
                    if sym.getSource() != SourceType.DEFAULT or self.is_sym_string(sym):
                        # skip local symbols
                        if not isinstance(sym.getParentNamespace(), Function):
                            # get name lacking '_' or '@'
                            clean_name = SymbolUtilities.getCleanSymbolName(sym.getName(), sym.address)
                            all_p1_syms[clean_name] = sym

        self.logger.info(f'p1 sym count: reported: {p1.symbolTable.numSymbols} analyzed: {len(all_p1_syms)}')

        for sym in p2.getSymbolTable().getAllSymbols(True):
            if not sym.referenceCount == 0:
                # skip functions
                if not sym.symbolType == SymbolType.FUNCTION:
                    # don't include DEFAULT (FUN_ LAB_) but do include strings s_something
                    if sym.getSource() != SourceType.DEFAULT or self.is_sym_string(sym):
                        # skip local symbols
                        if not isinstance(sym.getParentNamespace(), Function):
                            # get name lacking '_' or '@'
                            clean_name = SymbolUtilities.getCleanSymbolName(sym.getName(), sym.address)
                            all_p2_syms[clean_name] = sym

        self.logger.info(f'p2 sym count: reported: {p2.symbolTable.numSymbols} analyzed: {len(all_p2_syms)}')

        deleted_sym_keys = list(set(all_p1_syms.keys()).difference(all_p2_syms.keys()))
        added_syms_keys = list(set(all_p2_syms.keys()).difference(all_p1_syms.keys()))
        matching_sym_keys = list(set(all_p1_syms.keys()).intersection(all_p2_syms.keys()))

        unmatched = []
        matched = []

        # translate keys to symbols
        unmatched.extend([all_p1_syms[key] for key in deleted_sym_keys])
        unmatched.extend([all_p2_syms[key] for key in added_syms_keys])
        matched = [all_p1_syms[key] for key in matching_sym_keys]

        self.logger.info(f'Found unmatched: {len(unmatched)} matched: {len(matched)} symbols')

        return [unmatched, matched]

    def syms_need_diff(
        self,
        sym: 'ghidra.program.model.symbol.Symbol',
        sym2: 'ghidra.program.model.symbol.Symbol',
        match_types: list,
        skip_types: list = []
    ) -> bool:
        """
        Determine quickly if a function match requires a deeper diff
        If the the match type == any of the skip types. Return false.
        """

        func: 'ghidra.program.model.listing.Function' = sym.program.functionManager.getFunctionAt(sym.address)
        func2: 'ghidra.program.model.listing.Function' = sym2.program.functionManager.getFunctionAt(sym2.address)

        if func is None or func2 is None:
            self.logger.warning(f'Skipping invalid function match: {sym} {sym2} {match_types}')
            return False

        need_diff = False

        if not any(skip_type in match_types for skip_type in skip_types):
            if func.body.numAddresses != func2.body.numAddresses:
                need_diff = True
            elif sym.referenceCount != sym2.referenceCount:
                need_diff = True
            elif (
                {
                    'StructuralGraphHash',
                    'StructuralGraphExactHash',
                    'BulkInstructionHash',
                    'BulkBasicBlockMnemonicHash',
                    'BSIM',
                    'Decomp Match',
                }.intersection(match_types)
                and self.min_func_len < 10
                and min(func.body.numAddresses, func2.body.numAddresses) <= self.min_func_len
            ):
                need_diff = True

        # same size and refcount, but the normalized p-code changed (see find_pcode_changes)
        if not need_diff and (str(sym.address), str(sym2.address)) in getattr(self, 'pcode_surfaced', ()):
            need_diff = True

        return need_diff

    def find_pcode_changes(
        self,
        p1: "ghidra.program.model.listing.Program",
        p2: "ghidra.program.model.listing.Program",
        matched: list,
        skip_types: list = []
    ) -> None:
        """
        Hash the normalized low p-code of each matched pair and classify how the pair differs.
        Pairs that syms_need_diff would skip are surfaced for diffing when their hashes differ
        and the change is not build noise (layout shift, immediate ids, build paths).
        Fills self.pcode_pairs, self.pcode_surfaced and self.pcode_dropped.
        """

        from .pcode_hash import PcodeHasher, hash_tokens, classify_pair, shift_deltas, NOISE_CLASSES, U64
        from .bsim import SEED_MATCH_TYPES

        start = time()
        self.pcode_pairs = {}
        self.pcode_surfaced = set()
        self.pcode_dropped = Counter()

        # an address in several matches (one stub matched to many) is an ambiguous match, not a change
        old_counts = Counter(str(sym.address) for sym, _, _ in matched)
        new_counts = Counter(str(sym2.address) for _, sym2, _ in matched)

        # unnamed functions are told apart by their 1:1 match: both sides of a match get its old address. Only
        # symbol and exact matches: a fuzzy match between two lookalikes would make an unchanged call look changed
        old_ids, new_ids = {}, {}
        for sym, sym2, match_types in matched:
            old_addr, new_addr = str(sym.address), str(sym2.address)
            if old_counts[old_addr] == 1 and new_counts[new_addr] == 1 and \
                    any(match_type in SEED_MATCH_TYPES for match_type in match_types):
                old_ids[old_addr] = old_addr
                new_ids[new_addr] = old_addr

        hasher1 = PcodeHasher(p1, old_ids)
        hasher2 = PcodeHasher(p2, new_ids)
        candidates = []

        for sym, sym2, match_types in matched:
            key = (str(sym.address), str(sym2.address))
            if key in self.pcode_pairs:
                continue
            # a decomp match pairs leftover functions whose decompiled C is the same: their instructions differ
            # by construction, and the diff would show nothing
            if 'Decomp Match' in match_types:
                continue

            func = p1.functionManager.getFunctionAt(sym.address)
            func2 = p2.functionManager.getFunctionAt(sym2.address)
            if func is None or func2 is None:
                continue

            try:
                old_toks = hasher1.tokens(func)
                new_toks = hasher2.tokens(func2)
            except Exception as ex:
                self.logger.debug(f'pcode hash failed for {sym} {sym2}: {ex}')
                continue

            hashes = [hash_tokens(old_toks), hash_tokens(new_toks)]
            # most pairs are unchanged: equal hashes settle it without rebuilding the token texts
            change_class, deltas = ('same', []) if hashes[0] == hashes[1] else classify_pair(old_toks, new_toks)
            self.pcode_pairs[key] = {'hash': hashes, 'change_class': change_class, 'const_deltas': deltas}

            if old_counts[key[0]] > 1 or new_counts[key[1]] > 1:
                continue

            if not self.syms_need_diff(sym, sym2, match_types, skip_types):
                candidates.append(key)

        # a constant delta shared by several functions is a layout shift, not a logic change
        shifts = shift_deltas([(info['change_class'], info['const_deltas']) for info in self.pcode_pairs.values()])
        for info in self.pcode_pairs.values():
            if info['change_class'] == 'const' and info['const_deltas']:
                deltas = {(b - a) & U64 for a, b in info['const_deltas']}
                if len(deltas) == 1 and deltas <= shifts:
                    info['change_class'] = 'shift'

        for key in candidates:
            change_class = self.pcode_pairs[key]['change_class']
            if change_class == 'same':
                continue
            if change_class in NOISE_CLASSES:
                self.pcode_dropped[change_class] += 1
                continue
            self.pcode_surfaced.add(key)

        self.logger.info(f'pcode gate: hashed {len(self.pcode_pairs)} pairs in {time() - start:.1f}s, '
                         f'surfaced {len(self.pcode_surfaced)} same-size pairs, dropped as noise: {dict(self.pcode_dropped)}')

    def gen_proj_bin_name_from_path(self, path: Path):
        """
        Generate unique project name from binary for Ghidra Project
        """

        return '-'.join((path.name, sha1_file(path.absolute())[:6]))

    def normalize_ghidra_decomp(self, code: list):
        """
        Normalize some of the dynamic labels to simplify the diff
        ie. Translate LAB_0003234 to LAB_0,LAB_1, etc.
        Renames based on first appearance in decompilation

        """

        default_labels = ['LAB', 'DAT', 'SUB', 'UNK', 'EXT', 'FUN_', 'OFF_']

        matches = {}
        for i, line in enumerate(code):

            for label in default_labels:

                match = re.search(fr'{label}_[0-9a-f]+', line)
                if match is not None:
                    if matches.get(match.group(0)) is None:
                        prefix = match.group(0).split('_')[0]
                        matches[match.group(0)] = f'{prefix}_{len(matches)}'
                    code[i] = line.replace(match.group(0), matches[match.group(0)])
                    # TODO fix this line to work when a line has multiple default label

    @staticmethod
    def compare_instruction_lists(old_mnemonics: list, new_mnemonics: list, old_blocks: list,
                                  new_blocks: list) -> Tuple[bool, float, float]:
        """
        Return (changed, m_ratio, b_ratio). `changed` is decided on the unrounded ratios: rounding to
        2 places hides a few changed instructions in a large function (R4.9). The returned ratios are
        rounded for the report.
        """
        mnemonics_ratio = difflib.SequenceMatcher(None, old_mnemonics, new_mnemonics).ratio()
        blocks_ratio = difflib.SequenceMatcher(None, old_blocks, new_blocks).ratio()
        changed = mnemonics_ratio < 1.0 or blocks_ratio < 1.0
        return changed, round(mnemonics_ratio, 2), round(blocks_ratio, 2)

    def remove_code_sig(self, code, split_char='{'):
        """
        Find the first '{' and remove everything before it
        """
        if code is None:
            return []

        if isinstance(code, list):
            code = ''.join(code)
        else:
            code = f'{code}'

        if "Failed to decompile" not in code and split_char in code:
            return code.split(split_char, 1)[1].splitlines(True)

        return code.splitlines(True)

    # preflight: symbol counts must differ by at least this many, and this fraction of the larger program, to stop
    SYMBOL_COUNT_DIFF_MIN = 4000
    SYMBOL_COUNT_DIFF_RATIO = 0.25

    @staticmethod
    def mark_ambiguous_matches(modified_funcs: list) -> int:
        """
        Flag modified entries whose old or new function is also in another entry. One-to-many
        correlators pair every function of a look-alike group with every other, so a function can
        be reported against several partners (and `modified` can outnumber the functions).
        Returns the number of entries flagged.
        """
        old_seen = Counter(func['old']['address'] for func in modified_funcs)
        new_seen = Counter(func['new']['address'] for func in modified_funcs)
        flagged = 0
        for func in modified_funcs:
            if old_seen[func['old']['address']] > 1 or new_seen[func['new']['address']] > 1:
                func['ambiguous_match'] = True
                flagged += 1
        return flagged

    def check_diff_preconditions(
        self,
        p1: "ghidra.program.model.listing.Program",
        p2: "ghidra.program.model.listing.Program",
    ) -> None:
        """
        Fail early with actionable errors when two programs are unlikely to diff correctly.
        """

        if p1.languageID != p2.languageID:
            raise ValueError(
                f"Language mismatch: {p1.name}:{p1.languageID} != {p2.name}:{p2.languageID}. "
                "Use --force-diff only if this mismatch is expected."
            )

        # One binary with symbols and one without differ by most of their symbols. A large binary that
        # grew differs by thousands of analysis-created labels but only a small fraction, so the test is
        # relative as well as absolute.
        old_count, new_count = p1.getSymbolTable().numSymbols, p2.getSymbolTable().numSymbols
        sym_count_diff = abs(old_count - new_count)
        if sym_count_diff >= self.SYMBOL_COUNT_DIFF_MIN:
            counts = f"{p1.name}: {old_count}, {p2.name}: {new_count}, difference {sym_count_diff}"
            if sym_count_diff / max(old_count, new_count, 1) >= self.SYMBOL_COUNT_DIFF_RATIO:
                raise ValueError(
                    f"Symbol counts between programs differ by {sym_count_diff} ({counts}). "
                    "This usually means one binary has symbols and the other does not, or analysis failed. "
                    "Check Ghidra analysis/PDB loading, or use --force-diff to bypass this preflight."
                )
            self.logger.warning(f"Symbol counts differ ({counts}), under "
                                f"{int(self.SYMBOL_COUNT_DIFF_RATIO * 100)}% of the larger program. Continuing.")

    def diff_bins(
            self,
            old: Union[str, Path],
            new: Union[str, Path],
            ignore_FUN: bool = False,
            force_diff=False
    ) -> dict:
        """
        Diff the old and new binary from the GhidraProject.
        ignore_FUN : skip nameless functions matching names containing "FUN_". Useful for increasing speed of diff.
        last_attempt : flag to prevent infinte loop on recursive instances
        """

        self.logger.info(f'Diffing bins: {old} - {new}')

        start = time()
        self.match_stats = {}

        # reset pdiff
        pdiff = {}

        old = Path(old)
        new = Path(new)

        p1_name = self.gen_proj_bin_name_from_path(old)
        p2_name = self.gen_proj_bin_name_from_path(new)

        # analysis options used
        pdiff['program_options'] = {}

        # need RW program to get full options
        p1 = self.project.openProgram("/", p1_name, False)

        if p1_name == p2_name:
            self.logger.warn(f'Diffed files have the same content. Are you sure you want to do this??')
            p2 = p1
        else:
            p2 = self.project.openProgram("/", p2_name, False)

        pdiff['program_options'][p1.name] = self.get_all_program_options(p1)
        pdiff['program_options'][p2.name] = self.get_all_program_options(p2)

        self._close_programs(p1, p2)

        # now open both programs read-only
        p1 = self.project.openProgram("/", p1_name, True)
        if p1_name == p2_name:
            p2 = p1
        else:
            p2 = self.project.openProgram("/", p2_name, True)

        # setup decompilers
        self.setup_decompliers(p1, p2)

        self.logger.info(f"Loaded old program: {p1.name}")
        self.logger.info(f"Loaded new program: {p2.name}")

        if not force_diff and not self.force_diff:
            self.check_diff_preconditions(p1, p2)

        # Find (non function) symbols
        unmatched_nf_syms, _ = self.diff_nf_symbols(p1, p2)

        # Find functions matches
        unmatched, matched, skip_types = self.find_matches(p1, p2)

        if self.pcode_gate:
            self.find_pcode_changes(p1, p2, matched, skip_types)

        self.logger.info('Generating matches json...')
        address_matches = {}
        name_matches = {}
        for sym1, sym2, m_types in matched:
            address_matches.setdefault(str(sym1.address), []).append([str(sym2.address), m_types])
            name_matches.setdefault(str(sym1.getName(True)), []).append([str(sym2.getName(True)), m_types])

        pdiff['matches'] = {}
        pdiff['matches']['address_matches'] = address_matches
        pdiff['matches']['name_matches'] = name_matches
        align_functions = name_matches_to_functions(name_matches) if self.align_names else {}

        self.logger.info('Deduping symbols and functions...')

        dupes = []
        for func in unmatched:
            for sym in unmatched_nf_syms:
                # ensure they are from different progs
                if func.getName(True) == sym.getName(True) and func.getProgram() != sym.getProgram():
                    dupes.append(func)
                    dupes.append(sym)

        for dupe in dupes:
            if dupe in unmatched:
                self.logger.warn(f'Removing function dupe: {dupe}')
                unmatched.remove(dupe)
            if dupe in unmatched_nf_syms:
                self.logger.warn(f'Removing symbol dupe: {dupe}')
                unmatched_nf_syms.remove(dupe)

        deleted_symbols = []
        added_symbols = []
        deleted_strings = []
        added_strings = []

        self.logger.info('Sorting symbols and strings...')

        for sym in unmatched_nf_syms:
            if sym.program == p1:
                if self.is_sym_string(sym):
                    self.logger.debug(f'Found deleted string: {sym}')
                    deleted_strings.append(sym)
                else:
                    deleted_symbols.append(sym)
            else:
                if self.is_sym_string(sym):
                    self.logger.debug(f'Found added string: {sym}')
                    added_strings.append(sym)
                else:
                    added_symbols.append(sym)

        symbols = {}
        funcs = {}
        strings = {}
        symbols['added'] = []
        symbols['deleted'] = []
        strings['added'] = []
        strings['deleted'] = []

        deleted_funcs = []
        added_funcs = []
        modified_funcs = []
        all_match_types = []
        all_first_matches = []
        all_diff_types = []
        funcs_need_decomp = []

        self.logger.info('Sorting functions...')

        esym_lookups = []

        esym_lookups.extend(deleted_strings)
        esym_lookups.extend(added_strings)
        esym_lookups.extend(unmatched)

        # TODO consider removing this complexity
        funcs_need_decomp.extend(unmatched)

        for sym, sym2, match_types in matched:

            if not self.syms_need_diff(sym, sym2, match_types, skip_types):
                continue

            funcs_need_decomp.append(sym)
            funcs_need_decomp.append(sym2)

        esym_lookups.extend(funcs_need_decomp)

        # there can be duplicate multiple function matches, just do this once
        # esym_lookups = list(set(esym_lookups))

        self.logger.info(f'Starting esym lookups for {len(esym_lookups)} symbols using {self.max_workers} threads')

        completed = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = (executor.submit(self.enhance_sym, sym, thread_id % self.max_workers, self.decompiler_timeout, (sym in funcs_need_decomp), (self.use_calling_counts and sym in funcs_need_decomp))
                       for thread_id, sym in enumerate(esym_lookups))

            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                completed += 1
                if (completed % int((len(esym_lookups) * .05) + 1) == 0):
                    self.logger.info(f'Completed {completed} at {int(completed/len(esym_lookups)*100)}%')

        for sym in deleted_symbols:
            symbols['deleted'].append(sym.name)

        for sym in added_symbols:
            symbols['added'].append(sym.name)

        for sym in deleted_strings:
            strings['deleted'].append(self.enhance_sym(sym))

        for sym in added_strings:
            strings['added'].append(self.enhance_sym(sym))

        for lost in unmatched:
            elost = self.enhance_sym(lost)

            # deleted func
            if lost.getProgram().getUniqueProgramID() == p1.getUniqueProgramID():
                deleted_funcs.append(elost)
            else:
                added_funcs.append(elost)

        for sym, sym2, match_types in matched:

            first_match = match_types[0]
            all_first_matches.append(first_match)
            all_match_types.extend(match_types)

            if not self.syms_need_diff(sym, sym2, match_types, skip_types):
                continue

            diff_type = []
            diff = ''
            only_code_diff = ''

            ematch_1 = self.enhance_sym(sym)
            ematch_2 = self.enhance_sym(sym2)

            old_code = ematch_1['code'].splitlines(True)
            new_code = ematch_2['code'].splitlines(True)

            old_instructions = ematch_1['instructions']
            new_instructions = ematch_2['instructions']

            instructions_ratio = round(difflib.SequenceMatcher(None, old_instructions, new_instructions).ratio(), 2)

            instructions_changed, mnemonics_ratio, blocks_ratio = self.compare_instruction_lists(
                ematch_1['mnemonics'], ematch_2['mnemonics'], ematch_1['blocks'], ematch_2['blocks'])

            self.normalize_ghidra_decomp(old_code)
            self.normalize_ghidra_decomp(new_code)

            old_code_no_sig = self.remove_code_sig(ematch_1['code'])
            new_code_no_sig = self.remove_code_sig(ematch_2['code'])
            self.normalize_ghidra_decomp(old_code_no_sig)
            self.normalize_ghidra_decomp(new_code_no_sig)

            # ignore signature for ratio
            ratio = round(difflib.SequenceMatcher(None, old_code_no_sig, new_code_no_sig).ratio(), 2)

            from_file_name = ematch_1['fullname']
            to_file_name = ematch_2['fullname']

            diff = ''.join(list(difflib.unified_diff(old_code, new_code, lineterm='\n',
                           fromfile=from_file_name, tofile=to_file_name, n=1000)))
            only_code_diff = ''.join(list(difflib.unified_diff(old_code_no_sig, new_code_no_sig, lineterm='\n',
                                     fromfile=from_file_name, tofile=to_file_name)))  # ignores name changes

            if len(only_code_diff) > 0 and instructions_changed:

                # handle bad match external match (sometimes occurs with implied matches)
                if ratio == 0.0 and (blocks_ratio == 0.0):
                    self.logger.info(f"Skipping match: {ematch_1['name']} -  {ematch_2['name']} with match_types: {match_types}! Ratio {ratio} B Ratio: {blocks_ratio}")  # nopep8
                    continue

                # TODO remove this hack to find false positives
                # potential decompile jumptable issue ghidra/issues/2452
                if "Could not recover jumptable" not in diff:
                    diff_type.append('code')
                else:
                    self.logger.warn(
                        f"Code diff type not appended for {ematch_1['name']} due to jumptable decomp issue")

            if ematch_1['name'] != ematch_2['name']:
                diff_type.append('name')

            if ematch_1['fullname'] != ematch_2['fullname']:
                diff_type.append('fullname')

            if ematch_1['refcount'] != ematch_2['refcount']:
                diff_type.append('refcount')

            if ematch_1['length'] != ematch_2['length']:
                diff_type.append('length')

            if ematch_1['sig'] != ematch_2['sig']:
                diff_type.append('sig')

            if ematch_1['address'] != ematch_2['address']:
                diff_type.append('address')

            if not (len(ematch_1['calling']) == len(ematch_2['calling']) and len(set(ematch_2['calling']).union(set(ematch_1['calling']))) == len(ematch_1['calling'])):
                diff_type.append('calling')

            if not (len(ematch_1['called']) == len(ematch_2['called']) and len(set(ematch_2['called']).union(set(ematch_1['called']))) == len(ematch_1['called'])):
                diff_type.append('called')

            if ematch_1['parent'] != ematch_2['parent']:
                diff_type.append('parent')

            pcode_key = (str(sym.address), str(sym2.address))
            if pcode_key in self.pcode_surfaced:
                diff_type.append('pcode')

            # if no differences were found, there should not be a match (see modified func ident)
            if len(diff_type) == 0:
                self.logger.warn(f'no diff: {sym} {sym2} {match_types}')
                continue

            all_diff_types.extend(diff_type)

            modified_func = {'old': ematch_1, 'new': ematch_2, 'diff': diff, 'diff_type': diff_type, 'ratio': ratio,
                             'i_ratio': instructions_ratio, 'm_ratio': mnemonics_ratio, 'b_ratio': blocks_ratio, 'match_types': match_types}

            # opt-in; for functions reported as code modified, and same-size pairs the p-code gate surfaced
            # (an operand-only change is often clearest at the instruction level)
            if self.emit_asm_diff and ('code' in diff_type or 'pcode' in diff_type):
                modified_func['asm_diff'] = self.gen_asm_diff(
                    ematch_1.get('asm', []), ematch_2.get('asm', []), from_file_name, to_file_name)

            # emitted text only: ratios and diff_type above are unchanged. Without the unresolved tier,
            # align on the text emitted today (normalize_ghidra_decomp masks some relocated DAT_/LAB_
            # references); with it, on the raw decompiler output, since that tier aligns them itself.
            if self.align_names:
                if self.align_unresolved:
                    old_base, new_base = ematch_1['code'].splitlines(True), ematch_2['code'].splitlines(True)
                else:
                    old_base, new_base = old_code, new_code
                new_aligned, name_map = align_lines(old_base, new_base, functions=align_functions,
                                                    infer_unresolved=self.align_unresolved)
                modified_func['diff'] = ''.join(difflib.unified_diff(old_base, new_aligned, lineterm='\n',
                                                                     fromfile=from_file_name, tofile=to_file_name,
                                                                     n=1000))
                modified_func['name_map'] = name_map

            pcode_info = self.pcode_pairs.get(pcode_key)
            if pcode_info is not None:
                modified_func['pcode'] = {'hash': pcode_info['hash'], 'change_class': pcode_info['change_class'],
                                          'const_deltas': [[hex(a), hex(b)] for a, b in pcode_info['const_deltas'][:32]]}

            modified_funcs.append(modified_func)

        # Set funcs
        funcs['added'] = added_funcs
        funcs['deleted'] = deleted_funcs
        funcs['modified'] = modified_funcs

        ambiguous_modified_len = self.mark_ambiguous_matches(modified_funcs)
        if ambiguous_modified_len > 0:
            self.logger.warning(f'{ambiguous_modified_len} modified entries share an old or new function with another '
                                'entry (one-to-many match). At most one pairing per function is right; they are '
                                "flagged 'ambiguous_match'.")

        # TODO Build Call Graphs

        # Set pdiff
        elapsed = time() - start
        items_to_process = len(added_funcs) + len(deleted_funcs) + len(modified_funcs) + \
            len(symbols['added']) + len(symbols['deleted'])
        unmatched_funcs_len = len(added_funcs) + len(deleted_funcs)
        total_funcs_len = p1.functionManager.functionCount + p2.functionManager.functionCount
        matched_funcs_len = total_funcs_len - unmatched_funcs_len
        matched_funcs_with_code_changes_len = len(
            [mod_func for mod_func in modified_funcs if 'code' in mod_func['diff_type']])
        matched_funcs_with_non_code_changes_len = len(
            [mod_func for mod_func in modified_funcs if 'code' not in mod_func['diff_type']])
        matched_funcs_no_changes_len = matched_funcs_len - \
            matched_funcs_with_code_changes_len - matched_funcs_with_non_code_changes_len

        match_func_similarity_percent = 0.0
        func_match_overall_percent = 0.0

        if matched_funcs_len > 0:
            match_func_similarity_percent = f'{((matched_funcs_no_changes_len / matched_funcs_len)*100):.4f}%'
        if total_funcs_len > 0:
            func_match_overall_percent = f'{((matched_funcs_len / total_funcs_len)*100):.4f}%'

        pdiff['stats'] = {'ambiguous_modified_len': ambiguous_modified_len, 'added_funcs_len': len(added_funcs), 'deleted_funcs_len': len(deleted_funcs), 'modified_funcs_len': len(modified_funcs), 'added_symbols_len': len(
            symbols['added']), 'deleted_symbols_len': len(symbols['deleted']), 'diff_time': elapsed, 'deleted_strings_len': len(deleted_strings), 'added_strings_len': len(added_strings),
            'match_types': Counter(all_match_types), 'items_to_process': items_to_process, 'diff_types': Counter(all_diff_types), 'unmatched_funcs_len': unmatched_funcs_len,
            'total_funcs_len': total_funcs_len, 'matched_funcs_len': matched_funcs_len, 'matched_funcs_with_code_changes_len': matched_funcs_with_code_changes_len,
            'matched_funcs_with_non_code_changes_len': matched_funcs_with_non_code_changes_len, 'matched_funcs_no_changes_len': matched_funcs_no_changes_len,
            'match_func_similarity_percent': match_func_similarity_percent, 'func_match_overall_percent': func_match_overall_percent, 'first_matches': Counter(all_first_matches)}

        if self.pcode_gate:
            pdiff['stats']['pcode_surfaced_len'] = len(self.pcode_surfaced)
            pdiff['stats']['pcode_dropped'] = dict(self.pcode_dropped)

        # bsim: what BSIM did (status ran/cut/timeout/skipped, candidate pairs, functions left out, phase timings);
        # one_to_many_capped: hash buckets too large to pair, whose functions count as matched
        pdiff['stats'].update(self.match_stats)

        pdiff['symbols'] = symbols
        pdiff['strings'] = strings
        pdiff['functions'] = funcs

        pdiff['old_meta'] = self.get_metadata(p1)
        pdiff['new_meta'] = self.get_metadata(p2)

        # add pe url
        if 'visualstudio' in p1.compiler and 'visualstudio' in p2.compiler:

            if pdiff['old_meta'].get('OriginalFilename') is not None:
                # handle Ghidra pe_key before 10.2
                pe_key = 'OriginalFilename'
            else:
                pe_key = 'PE Property[OriginalFilename]'

            if pdiff['old_meta'].get(pe_key) is not None:
                pdiff['old_pe_url'] = self.get_pe_download_url(old, pdiff['old_meta'][pe_key])
                pdiff['new_pe_url'] = self.get_pe_download_url(new, pdiff['new_meta'][pe_key])
            else:
                self.logger.warn('Missing pe information. Not able to generate MSDL download link')

        # which build produced this diff
        pdiff['ghidriff'] = {'version': self.version, 'commit': getattr(self, 'build_commit', None)}

        pdiff['md_credits'] = self.gen_credits()
        pdiff['html_credits'] = self.gen_credits(html=True)

        self.shutdown_decompilers(p1, p2)

        # reset global esym OTHERWISE this gets big
        self.esym_memo = {}

        self._close_programs(p1, p2)

        self.logger.info("Finished diffing old program: {}".format(p1.getName()))
        self.logger.info("Finished diffing program: {}".format(p2.getName()))

        self.logger.debug(json.dumps(pdiff['stats'], indent=2))

        return pdiff

    def gen_diff_cmd_line(self, old_name: str, new_name: str) -> list:
        """
        Return command line used to start engine implementation
        """

        known_cmd_line = []
        extra_cmd_line = []
        full_cmd_line = []

        known_skip_args = ['old', 'new']

        if not self.args:
            err = 'Could not generate command line. No args passed to init of GhidraDiffEngine.'
            known_cmd_line.append(err)
            extra_cmd_line.append(err)
            full_cmd_line.append(err)
            self.logger.error(err)
        else:
            args = self.args
            defaults = self.get_default_args()

            self.logger.debug(f'Engine Args {args}')
            self.logger.debug(f'Engine Arg Defaults {defaults}')

            known_cmd_line.append(__package__)

            for arg in vars(args):

                opt = arg.replace("_", "-")
                val = getattr(args, arg)

                full_cmd_line.append(f'--{opt}')
                full_cmd_line.append(f'{val}')

                if arg in known_skip_args:
                    self.logger.debug(f'Skipping known_skip_arg: {arg}')
                    continue

                if val is None:
                    continue

                # which cmd_line
                if arg not in defaults:
                    cmd_line = extra_cmd_line
                else:
                    cmd_line = known_cmd_line

                # handle bool options
                if isinstance(val, bool):
                    if val:
                        cmd_line.append(f'--{opt}')
                else:
                    cmd_line.append(f'--{opt}')
                    cmd_line.append(f'{val}')

            # add binary names
            known_cmd_line.append(old_name)
            known_cmd_line.append(new_name)

        known_cmd_line = ' '.join(known_cmd_line)
        extra_cmd_line = ' '.join(extra_cmd_line)
        full_cmd_line = ' '.join(full_cmd_line)

        self.logger.info('Known Command line: %s', known_cmd_line)
        self.logger.info('Extra Command line: %s', extra_cmd_line)
        self.logger.debug('Extra Command line: %s', extra_cmd_line)

        return [known_cmd_line, extra_cmd_line, full_cmd_line]

    def validate_diff_json(
        self,
        results: json
    ) -> bool:

        is_valid = False
        try:
            json.loads(results)
            is_valid = True
        except ValueError as err:
            self.logger.error(err)
            raise err

        return is_valid

    def minimise_pdiff(self, pdiff: dict):
        """
        Function to allow subclasses to modify pdiff before writing to disk.
        Simply override this method. It will be called in `dump_pdiff_to_dir`
        """

        # reduce size of esym with hashes
        for func_type in ['added', 'deleted', 'modified']:

            for func in pdiff['functions'][func_type]:

                # normalized asm is only kept as the rendered asm_diff
                if func_type == 'modified':
                    for func_mod_type in ['old', 'new']:
                        func[func_mod_type].pop('asm', None)
                else:
                    func.pop('asm', None)

                for field in ['instructions', 'mnemonics', 'blocks']:

                    if func_type == 'modified':

                        for func_mod_type in ['old', 'new']:

                            if func[func_mod_type].get(field) is not None:
                                if isinstance(func[func_mod_type][field], list) and len(func[func_mod_type][field]) > 0:
                                    func[func_mod_type][field] = hash(tuple(func[func_mod_type][field]))

                    else:

                        if func.get(field) is None:
                            continue

                        if isinstance(func[field], list) and len(func[field]) > 0:
                            func[field] = hash(tuple(func[field]))

        return pdiff

    def dump_pdiff_to_path(
        self,
        name: str,
        pdiff: Union[str, dict],
        output_path: Union[str, Path],
        side_by_side: bool = False,
        max_section_funcs: int = None,
        md_title: str = None,
        write_diff: bool = True,
        write_json: bool = True,
        write_matches: bool = True

    ) -> None:
        """
        Dump pdiff result to directory
        """

        def _clean_func(func, max=30) -> str:
            func = re.sub('`', '', func)
            func = func.replace('`', '')
            if len(func) > max:
                func = func[:max] + '...'
            return func.strip()

        if not write_diff and not write_json and not side_by_side:
            self.logger.warn('Not writing json or diff.md.')
            return

        if isinstance(pdiff, str):
            pdiff = json.loads(pdiff)

        pdiff = self.minimise_pdiff(pdiff)

        output_path = Path(output_path)
        output_path.mkdir(exist_ok=True)

        if write_diff:
            md_path = output_path / Path(name + '.md')
            self.logger.info(f'Writing md diff...')

            diff_text = self.gen_diff_md(
                pdiff,
                side_by_side=side_by_side,
                max_section_funcs=max_section_funcs,
                title=md_title)

            with md_path.open('w', encoding='utf-8') as f:
                f.write(diff_text)

        if write_json:
            json_base_path = output_path / 'json'
            json_base_path.mkdir(exist_ok=True)
            json_path = json_base_path / Path(name + '.json')
            self.logger.info(f'Writing pdiff json...')

            with json_path.open('w', encoding='utf-8') as f:
                json.dump(pdiff, f, indent=2)

        if write_matches:

            if pdiff.get('matches') is not None:
                json_base_path = output_path / 'json'
                json_base_path.mkdir(exist_ok=True)
                matches_json_path = json_base_path / Path(name + '.matches.json')
                self.logger.info(f'Writing matches json...')

                with matches_json_path.open('w', encoding='utf-8') as f:
                    json.dump(pdiff['matches'], f, indent=2)
            else:
                self.logger.warn('No matches key found in pdiff')

        if side_by_side:
            sxs_output_path = output_path / Path('sxs_html')
            sxs_output_path.mkdir(exist_ok=True)

            sxs_diff_htmls = GhidriffMarkdown.gen_sxs_html_from_pdiff(pdiff)

            for func_name, sxs_diff_html in sxs_diff_htmls:

                # give line ending md despite html so it will render in gists and vscode
                sxs_diff_path = sxs_output_path / Path('.'.join([name, _clean_func(func_name), 'md']))
                sxs_diff_path.write_text(sxs_diff_html, encoding='utf-8')

            combined_sxs_diff_html = GhidriffMarkdown.gen_combined_sxs_html_from_pdiff(pdiff)
            combined_sxs_diff_path = sxs_output_path / Path('.'.join([name, 'combined', 'html']))
            combined_sxs_diff_path.write_text(combined_sxs_diff_html, encoding='utf-8')

        if write_diff:
            self.logger.info(f'Wrote {md_path} (size: {round(md_path.stat().st_size/1000)}K)')
        if write_json:
            self.logger.info(f'Wrote {json_path} (size: {round(json_path.stat().st_size/1000)}K)')
        if write_matches and pdiff.get('matches') is not None:
            self.logger.info(f'Wrote {matches_json_path} (size: {round(matches_json_path.stat().st_size/1000)}K)')
        if side_by_side:
            self.logger.info(f'Wrote {len(sxs_diff_htmls)} sxs hmtl diffs to {sxs_output_path}')
