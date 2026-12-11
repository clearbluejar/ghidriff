import pytest

from ghidriff.pcode_hash import (Token, PcodeHasher, classify_pair, hash_tokens, shift_deltas, _clean_name,
                                 _clean_string, _MANGLED, _PH, _SY)


pytestmark = pytest.mark.fast


def tok(template, *consts):
    return Token(template, tuple(consts))


def call(target):
    return Token(f'CALL  = {_SY}', (), (target,))


def test_identical_pair_is_same():
    a = [tok(f'INT_LESS u0:1 = r0:8 {_PH}', (0x48, 8, 'cmp')), tok('RETURN  = ')]
    b = [tok(f'INT_LESS u0:1 = r0:8 {_PH}', (0x48, 8, 'cmp')), tok('RETURN  = ')]
    assert classify_pair(a, b) == ('same', [])
    assert hash_tokens(a) == hash_tokens(b)


def test_compare_bound_change_is_compare():
    # scanName in the Swift fixture: cmp #0x48 -> cmp #0x24, same size
    a = [tok(f'INT_LESS u0:1 = r0:8 {_PH}', (0x48, 8, 'cmp'))]
    b = [tok(f'INT_LESS u0:1 = r0:8 {_PH}', (0x24, 8, 'cmp'))]
    assert classify_pair(a, b) == ('compare', [(0x48, 0x24)])
    assert hash_tokens(a) != hash_tokens(b)


def test_non_compare_constant_change_is_const():
    # a stack frame size: sub sp,sp,#0x140 -> #0xc0
    a = [tok(f'INT_SUB r0:8 = r0:8 {_PH}', (0x140, 8, 'sub'))]
    b = [tok(f'INT_SUB r0:8 = r0:8 {_PH}', (0xc0, 8, 'sub'))]
    assert classify_pair(a, b) == ('const', [(0x140, 0xc0)])


def test_compare_change_shared_by_two_functions_is_not_a_shift():
    # a bound changed in a function and in its inlined copy: same delta in both, still a real change
    old = [tok(f'INT_LESS u0:1 = r0:8 {_PH}', (0x40, 8, 'cmp'))]
    new = [tok(f'INT_LESS u0:1 = r0:8 {_PH}', (0x20, 8, 'cmp'))]
    classified = [classify_pair(old, new), classify_pair(old, new)]
    assert [c for c, _ in classified] == ['compare', 'compare']
    assert shift_deltas(classified) == set()
    # a mixed pair (one compared constant, one not) is also a compare
    mixed_old = old + [tok(f'COPY r1:4 = {_PH}', (0x10, 4, 'mov'))]
    mixed_new = new + [tok(f'COPY r1:4 = {_PH}', (0x18, 4, 'mov'))]
    assert classify_pair(mixed_old, mixed_new)[0] == 'compare'


def test_wide_immediate_change_is_imm_id():
    a = [tok(f'COPY r0:8 = {_PH}', (0x1234, 2, 'movk'))]
    b = [tok(f'COPY r0:8 = {_PH}', (0x5678, 2, 'movk'))]
    assert classify_pair(a, b)[0] == 'imm-id'


def test_structure_change_is_code():
    a = [tok('LOAD r0:4 = c0:8 r1:8')]
    b = [tok(f'INT_ADD u0:8 = r1:8 {_PH}', (4, 8, 'add')), tok('LOAD r0:4 = c0:8 r1:8')]
    assert classify_pair(a, b) == ('code', [])


def test_unresolved_target_on_one_side_is_unresolved():
    # one build's analysis named the callee, the other's left the call on a bare address
    a = [call('X:_pthread_mutex_lock'), tok('RETURN  = ')]
    b = [call('A'), tok('RETURN  = ')]
    assert classify_pair(a, b) == ('unresolved', [])
    assert hash_tokens(a) != hash_tokens(b)


def test_string_defined_on_one_side_only_is_unresolved():
    # one analysis defined the wide string, the other only labeled it
    a = [Token(f'COPY r0:8 = {_SY}:8', (), ('S:IncludeScope',))]
    b = [Token(f'COPY r0:8 = {_SY}:8', (), ('D:u_IncludeScope',))]
    assert classify_pair(a, b) == ('unresolved', [])
    msvc = [Token(f'COPY r0:8 = {_SY}:8', (), ('D:??_C@_1BK@KMOEEMNF@?$AAI?$AAn@NNGAKEGL@',))]
    assert classify_pair(a, msvc) == ('unresolved', [])
    # two different strings are a change
    c = [Token(f'COPY r0:8 = {_SY}:8', (), ('S:ExcludeScope',))]
    assert classify_pair(a, c) == ('code', [])


def test_call_to_another_function_is_code():
    a = [call('F:_set_group'), call('F:_set_user')]
    b = [call('F:_set_user'), call('F:_set_group')]
    assert classify_pair(a, b) == ('code', [])
    # an unnamed callee by its match, and one with none
    assert classify_pair([call('F@100003f20')], [call('F@?')]) == ('code', [])


def test_unresolved_target_does_not_hide_a_constant_change():
    a = [call('X:_foo'), tok(f'INT_LESS u0:1 = r0:8 {_PH}', (0x48, 8, 'cmp'))]
    b = [call('A'), tok(f'INT_LESS u0:1 = r0:8 {_PH}', (0x24, 8, 'cmp'))]
    assert classify_pair(a, b) == ('compare', [(0x48, 0x24)])


def test_token_text_puts_symbols_and_constants_in_order():
    t = Token(f'STORE  = c433:8 M[{_SY}]:8 {_PH} {_SY}:8', ((0x10, 8, 'str'),), ('D:_g', 'S:hello'))
    assert t.text() == 'STORE  = c433:8 M[D:_g]:8 #10:8 S:hello:8'


def test_parse_pcode():
    text = ('[(unique, 0x74000, 8) COPY (register, 0x40a0, 8), (register, 0x8, 8) INT_ADD (register, 0x8, 8) , '
            '(const, 0xffffffffffffffe0, 8),  ---  CALL (ram, 0x18498c374, 8)]')
    assert PcodeHasher._parse_pcode(text) == [
        ['COPY', ('unique', 0x74000, 8), [('register', 0x40a0, 8)]],
        ['INT_ADD', ('register', 0x8, 8), [('register', 0x8, 8), ('const', 0xffffffffffffffe0, 8)]],
        ['CALL', None, [('ram', 0x18498c374, 8)]]]
    assert PcodeHasher._parse_pcode('[]') == []
    assert PcodeHasher._parse_pcode('[ ---  STORE (const, 0x1b1, 8) , null , (register, 0x0, 8)]') == [
        ['STORE', None, [('const', 0x1b1, 8), None, ('register', 0x0, 8)]]]
    # anything it does not account for sends the instruction back to Java, op by op
    assert PcodeHasher._parse_pcode('[(over::lay, 0x10, 8) COPY (register, 0x8, 8)]') is None
    assert PcodeHasher._parse_pcode('(register, 0x8, 8) COPY (register, 0x8, 8)') is None


def test_shift_needs_two_functions():
    one = [('const', [(0x3dd0, 0x3dfc)])]
    assert shift_deltas(one) == set()
    two = one + [('const', [(0x4000, 0x402c)])]
    assert shift_deltas(two) == {0x2c}


def test_names_and_strings_are_build_invariant():
    assert _clean_name('FUN_100003d58') == _clean_name('FUN_100003d84')
    assert _clean_name('__foo_block_invoke.12') == _clean_name('__foo_block_invoke.3')
    assert _clean_string('/AppleInternal/Library/BuildRoots/0A1B2C3D-1111/x.c') == \
        _clean_string('/AppleInternal/Library/BuildRoots/FFEE0011-2222/x.c')
    assert _clean_string('Nov  7 2026') == '<DATE>'


def test_current_buildroots_token_is_masked():
    old = ('/AppleInternal/Library/BuildRoots/4~CWFdugDfP269IgLhhk5QxA5zD4K6Rngkv8vRhSc/Library/Caches/'
           'com.apple.xbs/TemporaryDirectory.E5D0jw/Sources/TimeMachine/TMDeviceRulesEngine.m')
    new = ('/AppleInternal/Library/BuildRoots/4~Cax5ugBBSea4NSZRTVdt94DTapNKqWnrMBpTU9M/Library/Caches/'
           'com.apple.xbs/TemporaryDirectory.Qx81aa/Sources/TimeMachine/TMDeviceRulesEngine.m')
    assert _clean_string(old) == _clean_string(new)
    assert 'TMDeviceRulesEngine.m' in _clean_string(new)


def test_outlined_function_renumbering_is_masked():
    assert _clean_name('_OUTLINED_FUNCTION_1') == _clean_name('_OUTLINED_FUNCTION_22')
    assert _clean_name('_OUTLINED_FUNCTION_5') == '_OUTLINED_FUNCTION_#'
    # other short numeric suffixes keep their meaning
    assert _clean_name('_foo_2') != _clean_name('_foo_3')


def test_toolchain_renamings_are_masked():
    # libc++ version tags, block descriptor numbering, Swift merged functions, the ARC call newer SDKs emit
    assert _clean_name('length_error[abi:nqe210106]') == _clean_name('length_error[abi:fqe220106]')
    assert _clean_name('__block_descriptor_tmp.14') == _clean_name('__block_descriptor_tmp.17')
    assert _clean_name('___swift_project_boxed_opaque_existential_1Tm') == \
        _clean_name('___swift_project_boxed_opaque_existential_1')
    assert _clean_name('_objc_claimAutoreleasedReturnValue') == _clean_name('_objc_retainAutoreleasedReturnValue')
    # a C function ending in Tm keeps its name
    assert _clean_name('_mktimeTm') != _clean_name('_mktime')
    # Windows WPP trace helpers, per format signature
    assert _clean_name('WPP_SF_l') == _clean_name('WPP_SF_L') == 'WPP_SF_#'
    assert _clean_name('WPP_RECORDER_SF_qd') == _clean_name('WPP_RECORDER_SF_')
    # the label Ghidra gives code that several switch cases share
    assert _clean_name('caseD_6') == _clean_name('caseD_4')


def test_mangled_names_are_recognized():
    # a folded address is named by its least plain name; a mangled one keeps the ABI tags demangling drops
    for name in ('__ZNKSt9type_infoeqB8nqe210106ERKS_', '_ZN3foo3barEv', '$s7Example3fooyyF', '?Foo@@YAXXZ'):
        assert _MANGLED.match(name), name
    for name in ('Zebra', '_Zap', '_main', 'AlpcpFreeBuffer', 'operator=='):
        assert not _MANGLED.match(name), name


def test_unnamed_external_is_unresolved():
    assert classify_pair([call('X:_pthread_mutex_lock')], [call(f"X:{_clean_name('EXT_FUN_00001234')}")]) == \
        ('unresolved', [])


def test_block_sequence_suffixes_are_masked_whatever_their_length():
    # .89 -> .339 crossed the hex-run mask's three-character minimum and read as a different callee
    assert _clean_name('___foo_block_invoke.89') == _clean_name('___foo_block_invoke.339')
    assert _clean_name('___foo_block_invoke_2.12') == _clean_name('___foo_block_invoke_2.7')
    assert _clean_name('___foo_block_invoke_2.12') != _clean_name('___foo_block_invoke_3.12')
    assert _clean_name('___Block_byref_object_copy_.79') == _clean_name('___Block_byref_object_copy_.101')
    assert _clean_name('___block_literal_global.89') == _clean_name('___block_literal_global.86')
    # the cold part a call goes to is kept
    assert _clean_name('___foo_block_invoke.339.cold.2') == _clean_name('___foo_block_invoke.12.cold.2')
    assert _clean_name('_foo.cold.1') != _clean_name('_foo.cold.2')
