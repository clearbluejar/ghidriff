"""
Normalized low p-code hash per function (L_sym_lin), used to detect changed logic in
matched functions whose size and reference count did not change.

Ported from the patch-diffing prototype (pcode_hash.py) with these changes:
  - memory operands are symbolized from the instruction's data references
    (Instruction.getReferencesFrom) rather than by tracking ADRP pages by hand,
    so cross-block ADRP, zero-offset loads and neighbour-symbol folds hash alike
  - direct and GOT references to the same symbol produce the same token
  - BuildRoots / com.apple.xbs UUID paths and __DATE__/__TIME__ strings are masked
  - `.N` suffixes are stripped from block_invoke / block_literal_global names
  - each token keeps its constants separately so a pair can be classified
    (classify_pair) instead of only compared
  - a branch keeps the block it reaches (its index in the function), and a call to an
    unnamed function the identity its 1:1 match gives it, so a change in where control
    goes shows even when every instruction stays the same
  - an instruction's p-code is read as one string (java.util.Arrays.toString) and parsed
    here: a Java call per op and varnode made the gate cost more than the rest of the diff
"""

import bisect
import hashlib
import re
from collections import Counter
from typing import List, Tuple, TYPE_CHECKING

from .utils import stable_symbol_name

if TYPE_CHECKING:
    import ghidra

U64 = (1 << 64) - 1

# hex runs inside names are build specific (FUN_..., __stub_fffffff00aa31c88, ...)
_HEXRUN = re.compile(r'(?<=[_.:$])[0-9a-fA-F]{3,}|0x[0-9a-fA-F]+|[0-9a-fA-F]{8,}')
_BUILD_PATHS = [
    # older builds use a UUID, iOS/macOS 27 an opaque token (BuildRoots/4~CWFdugDfP269.../)
    (re.compile(r'/AppleInternal/Library/BuildRoots/[^/]+/'), '/AppleInternal/Library/BuildRoots/<UUID>/'),
    (re.compile(r'/Library/Caches/com\.apple\.xbs/[^/]+/'), '/Library/Caches/com.apple.xbs/<UUID>/'),
]
_DATE = re.compile(r'^[A-Z][a-z]{2} [ \d]\d \d{4}$')  # __DATE__  "Nov  7 2026"
_TIME = re.compile(r'^\d{2}:\d{2}:\d{2}$')  # __TIME__  "12:34:56"

# constant and symbol placeholders inside a Token template (never present in names or strings, see _clean_*)
_PH = '\x1f'
_SY = '\x1e'
_SLOT = re.compile('([\x1e\x1f])')
# symbol tokens for an address nothing is known about (no function, string, named symbol or pointer), or an
# external function the loader left unnamed
_UNRESOLVED = {'A', 'J:A', 'P>A', 'X:EXT_FUN_#'}
# the label Ghidra gives a string it did not define as data (u_Name, s_Name), or MSVC's name for a string
# literal (??_C@...)
_STRING_LABEL = re.compile(r'^D:(?:[us]_|\?\?_C@)')
# callees one build calls where the other calls an equivalent: Swift merges lookalike functions into one
# taking an extra argument (fooTm), and newer SDKs replace objc_retainAutoreleasedReturnValue with claim
_SWIFT_MERGED = re.compile(r'^(.*swift.*|_*\$s.*)Tm$')
# Windows WPP trace helpers are generated per format signature and renamed between builds (WPP_SF_l -> WPP_SF_L)
_WPP_HELPER = re.compile(r'^(WPP_(?:RECORDER_)?SF_)\w*$')
# Itanium (_Z), Swift ($s) and MSVC (?) mangled names
_MANGLED = re.compile(r'^(?:_{1,3}Z[NLKSTZ0-9]|_{0,3}\$s|\?)')
# Ghidra names code shared by several switch cases after the first case it reaches (caseD_6 or caseD_4)
_SWITCH_LABEL = re.compile(r'^(caseD|switchD|switchdataD)_\w+$')
_EQUIVALENT_NAMES = {'_objc_claimAutoreleasedReturnValue': '_objc_retainAutoreleasedReturnValue',
                     'objc_claimAutoreleasedReturnValue': 'objc_retainAutoreleasedReturnValue'}

# change classes that are build noise rather than logic, never surfaced by the gate
NOISE_CLASSES = {'shift', 'imm-id', 'build-path', 'unresolved'}

_WIDE_IMM_MNEMONICS = {'mov', 'movk', 'movz', 'movn'}
# instructions whose immediate is compared or tested (flag-setting): a changed bound, limit or bit
_COMPARE_MNEMONICS = {'cmp', 'cmn', 'ccmp', 'ccmn', 'tst', 'teq', 'test', 'tbz', 'tbnz', 'subs', 'adds', 'ands'}

_BRANCHY = {'BRANCH', 'CBRANCH'}
_CALLY = {'CALL'}
_KEEP_INPUT0 = {'LOAD', 'STORE', 'CALLOTHER'}  # input 0 is a space id or userop index
# java.util.Arrays.toString(PcodeOp[]): ops joined by ', ', each `out MNEMONIC in , in` (` --- ` for no output),
# a varnode `(space, 0xoffset, size)`
_PCODE_TOKEN = re.compile(r'\((\w+), 0x([0-9a-f]+), (\d+)\)|( ?[A-Z][A-Z0-9_]* )|( --- | , |, |null)')


def _clean_name(name: str) -> str:
    name = _EQUIVALENT_NAMES.get(name, name)
    name = _SWITCH_LABEL.sub(r'\1_#', _WPP_HELPER.sub(r'\1#', _SWIFT_MERGED.sub(r'\1', name)))
    # sequence suffixes first: the hex-run mask would turn `.339` into `.#` but leave `.89`
    return _HEXRUN.sub('#', stable_symbol_name(name)).replace(_PH, ' ').replace(_SY, ' ')


def _clean_string(value: str) -> str:
    for pattern, repl in _BUILD_PATHS:
        value = pattern.sub(repl, value)
    if _DATE.match(value):
        return '<DATE>'
    if _TIME.match(value):
        return '<TIME>'
    return value.replace(_PH, ' ').replace(_SY, ' ')


class Token:
    """One p-code op: a template free of constants and symbols, plus the constants and symbols it carries."""

    __slots__ = ('template', 'consts', 'syms')

    def __init__(self, template: str, consts: Tuple[Tuple[int, int, str], ...], syms: Tuple[str, ...] = ()):
        self.template = template
        # (value, size, mnemonic of the instruction it came from)
        self.consts = consts
        # symbol tokens (symtok) of the addresses it calls, branches to or references
        self.syms = syms

    def text(self) -> str:
        if not self.consts and not self.syms:
            return self.template
        parts = _SLOT.split(self.template)
        consts, syms = iter(self.consts), iter(self.syms)
        out = [parts[0]]
        for slot, part in zip(parts[1::2], parts[2::2]):
            if slot == _PH:
                value, size, _ = next(consts)
                out.append(f'#{value:x}:{size}')
            else:
                out.append(next(syms))
            out.append(part)
        return ''.join(out)


class PcodeHasher:
    """Per-program hasher; caches symbol tokens across functions."""

    def __init__(self, program: 'ghidra.program.model.listing.Program', function_ids: dict = None):
        """
        function_ids: {entry address: identity} for functions without a name of their own. A call or reference to
        one hashes by its identity, which a 1:1 match makes the same on both sides; without one, as unnamed.
        """
        from java.util import Arrays
        from ghidra.program.model.address import AddressSpace
        from ghidra.program.model.block import BasicBlockModel
        from ghidra.program.model.symbol import SourceType

        self.Arrays = Arrays
        self.TYPE_RAM = AddressSpace.TYPE_RAM
        self.DEFAULT = SourceType.DEFAULT
        self.function_ids = function_ids
        self.prog = program
        self.fm = program.getFunctionManager()
        self.listing = program.getListing()
        self.st = program.getSymbolTable()
        self.mem = program.getMemory()
        self.ram = program.getAddressFactory().getDefaultAddressSpace()
        self.bbm = BasicBlockModel(program)
        self.symcache = {}
        self.vncache = {}  # (space, offset) -> symtok
        self.ramcache = {}  # constant -> symtok
        self.spaces = {}  # space name -> _space

        blocks = []
        for block in self.mem.getBlocks():
            if not block.getStart().isMemoryAddress() or block.isOverlay():
                continue
            blocks.append((block.getStart().getOffset() & U64, block.getEnd().getOffset() & U64))
        blocks.sort()
        self.blk_starts = [start for start, _ in blocks]
        self.blks = blocks

        self.callee_saved = set()
        for name in [f'x{i}' for i in range(19, 30)]:
            reg = program.getRegister(name)
            if reg is not None:
                self.callee_saved.add(reg.getOffset())

    # ------------------------------------------------------------------ symbols
    def _in_mem(self, value: int) -> bool:
        if value < 0x1000:
            return False
        i = bisect.bisect_right(self.blk_starts, value) - 1
        return i >= 0 and self.blks[i][0] <= value <= self.blks[i][1]

    def _addr(self, value: int):
        value &= U64
        try:
            return self.ram.getAddress(value - (1 << 64) if value >= (1 << 63) else value)
        except Exception:
            return None

    def _is_got(self, addr) -> bool:
        block = self.mem.getBlock(addr)
        return block is not None and 'got' in block.getName().lower()

    def _canonical_name(self, addr, name: str) -> str:
        """
        The least of the names at an address. A linker that folds identical functions or data (MSVC /OPT:ICF)
        keeps one copy under several names, and which of them is primary changes from build to build. A mangled
        name is kept beside its demangled one and carries what demangling drops (libc++ ABI tags), so it is
        only used when the address has no other name.
        """
        names = {_clean_name(name)}
        for sym in self.st.getSymbols(addr):
            if sym.getSource() != self.DEFAULT:
                names.add(_clean_name(sym.getName()))
        plain = {n for n in names if not _MANGLED.match(n)}
        return min(plain or names)

    def symtok(self, addr, depth: int = 0) -> str:
        """Relocation-invariant token for a memory address."""
        key = (str(addr), depth)
        if key in self.symcache:
            return self.symcache[key]
        tok = 'A'
        try:
            func = self.fm.getFunctionAt(addr)
            if func is not None:
                if func.isThunk():
                    thunked = func.getThunkedFunction(True)
                    if thunked is not None:
                        func = thunked
                if func.isExternal():
                    tok = 'X:' + _clean_name(func.getName())
                else:
                    tok = 'F:' + self._canonical_name(func.getEntryPoint(), func.getName())
                if self.function_ids is not None and not func.isExternal() and func.getSymbol().getSource() == self.DEFAULT:
                    # FUN_<address> names every unnamed function alike: a swap between two would not show
                    tok = 'F@' + self.function_ids.get(str(func.getEntryPoint()), '?')
            else:
                data = self.listing.getDataAt(addr)
                if data is not None and data.hasStringValue():
                    tok = 'S:' + _clean_string(str(data.getValue()))[:80]
                else:
                    sym = self.st.getPrimarySymbol(addr)
                    if sym is not None and str(sym.getSource()) != 'DEFAULT':
                        tok = 'D:' + self._canonical_name(addr, sym.getName())
                    elif data is not None and data.isPointer() and depth == 0:
                        value = data.getValue()
                        if value is not None:
                            if value.isExternalAddress():
                                ext = self.st.getPrimarySymbol(value)
                                tok = 'P>X:' + (ext.getName() if ext else '?')
                            elif value.isMemoryAddress():
                                tok = 'P>' + self.symtok(value, 1)
        except Exception:
            tok = 'A'
        tok = tok.replace('\n', ' ')
        self.symcache[key] = tok
        return tok

    def reftok(self, addr) -> str:
        """Token for a data reference target; a GOT slot is replaced by what it points at."""
        if self._is_got(addr):
            data = self.listing.getDataAt(addr)
            if data is not None and data.isPointer():
                value = data.getValue()
                if value is not None and (value.isMemoryAddress() or value.isExternalAddress()):
                    if value.isExternalAddress():
                        ext = self.st.getPrimarySymbol(value)
                        return 'X:' + (ext.getName() if ext else '?')
                    return self.symtok(value)
        return self.symtok(addr)

    # ---------------------------------------------------------------- tokens
    def _space(self, name: str):
        """(space, is RAM type (Varnode.isAddress), is memory space, is stack space) for a space name."""
        info = self.spaces.get(name)
        if info is None:
            space = self.prog.getAddressFactory().getAddressSpace(name)
            if space is None:
                info = (None, False, False, False)
            else:
                info = (space, space.getType() == self.TYPE_RAM, space.isMemorySpace(), space.isStackSpace())
            self.spaces[name] = info
        return info

    def _vntok(self, name: str, offset: int) -> str:
        """symtok of a memory varnode's address, cached by (space, offset) so no Address is built on a hit."""
        key = (name, offset)
        tok = self.vncache.get(key)
        if tok is None:
            space = self._space(name)[0]
            tok = self.symtok(space.getAddress(offset - (1 << 64) if offset >= (1 << 63) else offset))
            self.vncache[key] = tok
        return tok

    def _ramtok(self, value: int) -> str:
        tok = self.ramcache.get(value)
        if tok is None:
            tok = self.symtok(self._addr(value))
            self.ramcache[value] = tok
        return tok

    @staticmethod
    def _parse_pcode(text: str):
        """
        [(mnemonic, output, inputs)] from java.util.Arrays.toString(PcodeOp[]), a varnode being (space, offset, size)
        and a null one None; None when the text is not all p-code (the caller then asks Java op by op).
        """
        if text[:1] != '[' or text[-1:] != ']':
            return None
        ops = []
        cur = None  # [mnemonic, output, inputs]
        used = 2  # characters the tokens account for; short of len(text) when something was skipped
        for space, offset, size, mnem, sep in _PCODE_TOKEN.findall(text, 1, len(text) - 1):
            if space:
                used += len(space) + len(offset) + len(size) + 8
                vn = (space, int(offset, 16), int(size))
                if cur is None:
                    cur = [None, vn, []]
                elif cur[0] is None:
                    return None
                else:
                    cur[2].append(vn)
            elif mnem:
                used += len(mnem)
                if cur is None or cur[0] is not None:
                    return None
                cur[0] = mnem.strip()
            else:
                used += len(sep)
                if sep == ' , ':
                    continue
                if sep == ', ':
                    if cur is None or cur[0] is None:
                        return None
                    ops.append(cur)
                    cur = None
                elif sep == ' --- ':
                    if cur is not None:
                        return None
                    cur = [None, None, []]
                else:  # null input
                    if cur is None or cur[0] is None:
                        return None
                    cur[2].append(None)
        if used != len(text):
            return None
        if cur is not None:
            if cur[0] is None:
                return None
            ops.append(cur)
        return ops

    def _java_pcode(self, jops):
        """As _parse_pcode, asking Java for each op and varnode."""
        def vn(v):
            if v is None:
                return None
            return (str(v.getAddress().getAddressSpace().getName()), v.getOffset() & U64, v.getSize())
        return [[str(op.getMnemonic()), vn(op.getOutput()), [vn(v) for v in op.getInputs()]] for op in jops]

    def tokens(self, func: 'ghidra.program.model.listing.Function') -> List[Token]:
        from ghidra.util.task import TaskMonitor

        raw_blocks = []
        it = self.bbm.getCodeBlocksContaining(func.getBody(), TaskMonitor.DUMMY)
        while it.hasNext():
            block = it.next()
            raw_blocks.append((block.getMinAddress().getOffset() & U64, block))
        raw_blocks.sort(key=lambda x: x[0])
        # a branch hashes by the block it reaches (its index in address order), so a retargeted jump shows
        body = []
        for rng in func.getBody().getAddressRanges():
            lo, hi = rng.getMinAddress(), rng.getMaxAddress()
            body.append((str(lo.getAddressSpace().getName()), lo.getOffset() & U64, hi.getOffset() & U64))
        block_starts = [start for start, _ in raw_blocks]

        ren = {}
        toks = []

        def var(vn, opc, pos, mnemonic, consts, syms):
            if vn is None:
                return '_'
            name, offset, size = vn
            if name == 'const':
                value = offset
                if pos == 0 and opc in _KEEP_INPUT0:
                    return f'c{value}:{size}'  # space id / userop index: stable
                if size >= 4 and self._in_mem(value):
                    syms.append(self._ramtok(value))
                    return _SY + f':{size}'
                if size == 8 and value >= (1 << 44) and (value >> 48) != 0xffff:
                    return 'TP:8'  # arm64e chained-fixup / PAC-tagged pointer
                consts.append((value, size, mnemonic))
                return _PH
            if name == 'register' or name == 'unique':
                key = ('r' if name == 'register' else 'u', offset)
                if key not in ren:
                    ren[key] = len(ren)
                return f'{key[0]}{ren[key]}:{size}'
            _, is_ram, is_memory, is_stack = self._space(name)
            if is_ram and is_memory:
                if pos == 0 and opc in _BRANCHY:
                    if any(name == s and lo <= offset <= hi for s, lo, hi in body):
                        return f'L{bisect.bisect_right(block_starts, offset) - 1}'
                    syms.append('J:' + self._vntok(name, offset))
                    return _SY
                syms.append(self._vntok(name, offset))
                if pos == 0 and opc in _CALLY:
                    return _SY
                return 'M[' + _SY + f']:{size}'
            if is_stack:
                key = ('s', offset)
                if key not in ren:
                    ren[key] = len(ren)
                return f's{ren[key]}:{size}'
            return f'o:{name}:{size}'

        pages = {}  # register offset -> ADRP page value, carried across blocks in address order

        def reg_tok(reg):
            key = ('r', reg.getOffset())
            if key not in ren:
                ren[key] = len(ren)
            return f'r{ren[key]}:{reg.getMinimumByteSize()}'

        for _, block in raw_blocks:
            for ins in self.listing.getInstructions(block, True):
                mnemonic = str(ins.getMnemonicString()).lower()
                jops = ins.getPcode()
                # one call for the instruction's p-code, parsed here, rather than one per op and varnode
                ops = self._parse_pcode(str(self.Arrays.toString(jops)))
                if ops is None:
                    ops = self._java_pcode(jops)

                if mnemonic == 'adrp':
                    # the page alone means nothing; the instruction completing the address names the target
                    out = ops[0][1] if ops else None
                    for _, o, inputs in ops:
                        if o is not None and o[0] == 'register':
                            for vn in inputs:
                                if vn is not None and vn[0] == 'const':
                                    pages[o[1]] = vn[1]
                    syms = []
                    toks.append(Token('ADRP ' + var(out, None, -1, mnemonic, [], syms) + ' = PAGE', (), tuple(syms)))
                    continue

                # target addresses: Ghidra's data references to named things, plus the tracked ADRP page + offset.
                # A reference to an unnamed address carries no information and is not always present on both
                # sides, so it is ignored.
                targets = [ref.getToAddress() for ref in ins.getReferencesFrom()
                           if ref.isMemoryReference() and not ref.getReferenceType().isFlow()
                           and ref.getToAddress().isMemoryAddress() and self.reftok(ref.getToAddress()) != 'A']
                address_inputs = {inputs[1][1] for opc, _, inputs in ops
                                  if opc in ('LOAD', 'STORE') and inputs[1] is not None and inputs[1][0] == 'unique'}
                alias = {}  # unique -> base register, for address arithmetic folded into the REF token
                dropped = set()  # unique offsets whose defining COPY/INT_ADD is dropped
                uconst = {}  # AArch64 lifts `add xD, xB, #imm` as `COPY u = #imm; INT_ADD xD = xB, u`
                for opc, o, inputs in ops:
                    if opc == 'COPY' and o is not None and o[0] == 'unique' and inputs[0] is not None and inputs[0][0] == 'const':
                        uconst[o[1]] = inputs[0][1]
                    if opc != 'INT_ADD' or o is None:
                        continue
                    a, b = inputs[0], inputs[1]
                    if a is None or a[0] != 'register' or b is None:
                        continue
                    if b[0] == 'const':
                        imm = b[1]
                    elif b[0] == 'unique' and b[1] in uconst:
                        imm = uconst[b[1]]
                    else:
                        continue
                    on_page = a[1] in pages and imm < 0x1000
                    if on_page and not targets:
                        targets.append(self._addr(pages[a[1]] + imm))
                    # fold only the arithmetic that forms the referenced address
                    if o[0] == 'unique' and (on_page or (targets and imm < 0x1000 and o[1] in address_inputs)):
                        alias[o[1]] = a
                        dropped.add(o[1])
                        if b[0] == 'unique':
                            dropped.add(b[1])
                if not targets:
                    # zero page offset: `ldr x0, [x8]` straight off the page register
                    for opc, _, inputs in ops:
                        if opc in ('LOAD', 'STORE'):
                            base = inputs[1]
                            if base is not None and base[0] == 'register' and base[1] in pages:
                                targets.append(self._addr(pages[base[1]]))
                ref_tokens = sorted({self.reftok(t) for t in targets if t is not None})

                folded = False
                if ref_tokens and mnemonic in ('add', 'ldr', 'ldur'):
                    dest = ins.getRegister(0) if ins.getNumOperands() > 0 else None
                    is_got = all(t is not None and self._is_got(t) for t in targets)
                    if dest is not None and (mnemonic == 'add' or is_got):
                        # direct `add xD, xB, #off` and GOT `ldr xD, [xB, #off]` both materialise the symbol's address
                        toks.append(Token(f'ADDR {reg_tok(dest)} = ' + ' '.join(_SY for _ in ref_tokens), (), tuple(ref_tokens)))
                        folded = True
                if not folded:
                    for opc, o, inputs in ops:
                        if o is not None and o[0] == 'unique' and o[1] in dropped and opc in ('INT_ADD', 'COPY'):
                            continue  # address arithmetic folded into the REF token
                        consts = []
                        syms = []
                        ins_t = []
                        for i, vn in enumerate(inputs):
                            if vn is not None and vn[0] == 'unique' and vn[1] in alias:
                                vn = alias[vn[1]]
                            ins_t.append(var(vn, opc, i, mnemonic, consts, syms))
                        out_syms = []  # registers are numbered as first seen, inputs first; the output's slot comes first
                        out_t = var(o, opc, -1, mnemonic, [], out_syms) if o is not None else ''
                        toks.append(Token(f'{opc} {out_t} = ' + ' '.join(ins_t), tuple(consts), tuple(out_syms + syms)))
                    if ref_tokens:
                        toks.append(Token('REF ' + ' '.join(_SY for _ in ref_tokens), (), tuple(ref_tokens)))

                # a register overwritten by this instruction no longer holds a page; calls clobber caller-saved
                for opc, o, _ in ops:
                    if o is not None and o[0] == 'register':
                        pages.pop(o[1], None)
                    if opc in ('CALL', 'CALLIND'):
                        for k in [k for k in pages if k not in self.callee_saved]:
                            pages.pop(k)

        return toks


def _analyses_differ(sa: str, sb: str) -> bool:
    """Two symbol tokens for one address that differ only in what each side's analysis made of it."""
    if sa in _UNRESOLVED or sb in _UNRESOLVED:
        return True
    # a string one side defined as data and the other only labeled
    return (sa[:2] == 'S:' and bool(_STRING_LABEL.match(sb))) or (sb[:2] == 'S:' and bool(_STRING_LABEL.match(sa)))


def hash_tokens(toks: List[Token]) -> str:
    if not toks:
        return 'EMPTY'
    return hashlib.sha1('\n'.join(tok.text() for tok in toks).encode()).hexdigest()[:16]


def classify_pair(old: List[Token], new: List[Token]) -> Tuple[str, list]:
    """
    Classify how two token lists differ.
    Returns (change_class, const_deltas) where change_class is one of
      'same'     identical
      'const'    same structure, only constants differ
      'compare'  same structure, and a constant that is compared or tested differs (cmp, tst, tbz, ...):
                 the shape of a changed bound. Never treated as a layout shift, even when several
                 functions share the delta (a fix inlined into its callers changes them all alike).
      'imm-id'   only wide immediates materialised by mov/movk differ (typed-malloc ids, PAC discriminators)
      'unresolved' only symbols differ, and each where one side's address resolves to nothing (a call,
                 branch or reference the other side's analysis named) or to a string it only labeled:
                 the analyses differ, not the code
      'code'     structure differs, or a call, branch or reference goes somewhere else
    'shift' is assigned later across the whole binary (see shift_deltas), to 'const' pairs only.
    const_deltas lists (old, new) for each differing constant.
    """
    if [t.text() for t in old] == [t.text() for t in new]:
        return 'same', []
    if len(old) != len(new) or any(a.template != b.template or len(a.consts) != len(b.consts)
                                   or len(a.syms) != len(b.syms) for a, b in zip(old, new)):
        return 'code', []
    for a, b in zip(old, new):
        for sa, sb in zip(a.syms, b.syms):
            if sa != sb and not _analyses_differ(sa, sb):
                return 'code', []
    deltas = []
    wide_only = True
    compared = False
    for a, b in zip(old, new):
        for (va, sa, ma), (vb, _, _) in zip(a.consts, b.consts):
            if va != vb:
                deltas.append((va, vb))
                if ma in _COMPARE_MNEMONICS:
                    compared = True
                if not (ma in _WIDE_IMM_MNEMONICS and (ma == 'movk' or max(va, vb) >= 0x10000)):
                    wide_only = False
    if not deltas:
        return 'unresolved', []
    if compared:
        return 'compare', deltas
    return ('imm-id' if wide_only else 'const'), deltas


def shift_deltas(classified: List[Tuple[str, list]], min_functions: int = 2) -> set:
    """Deltas shared by every changed constant of a function, recurring in >= min_functions functions."""
    per_function = Counter()
    for change_class, deltas in classified:
        if change_class != 'const' or not deltas:
            continue
        ds = {(b - a) & U64 for a, b in deltas}
        if len(ds) == 1:
            per_function[next(iter(ds))] += 1
    return {d for d, n in per_function.items() if n >= min_functions}
