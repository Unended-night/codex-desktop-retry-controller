"""Semantic regressions for split kind/Duration policies; no fixture execution."""
import copy
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'research/.deps'))
import capstone
import capstone.x86_const as x
from controller.native_return import delegated_classifier, direct_invalid_request_layout
from controller.native_v4 import outer, locate_outlined, register_families
from controller.native_compact import returned_compact_sites, locate_compaction
from controller.native_delegate import prove_frame_argument, report_arguments
from controller.native_errors import error_policy


class DelegatedPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT/'tests/fixtures/delegated-retry.json').read_text(encoding='utf-8'))

    def setUp(self):
        self.error_name = self.fixture['error_name']
        self.chunks = copy.deepcopy(self.fixture['chunks'])
        for chunk in self.chunks:
            chunk['raw'] = bytearray.fromhex(chunk.pop('hex'))
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True

    def chunk(self, name):
        return next(c for c in self.chunks if c['name'] == name)

    def body(self, name, delta=0):
        chunk = self.chunk(name)
        return list(self.cs.disasm(chunk['raw'], chunk['address']+delta))

    def environment(self, delta=0):
        data = bytearray()
        maps = []
        for chunk in self.chunks:
            raw = bytearray(chunk['raw'])
            if chunk['name'] == 'string-vtable':
                struct.pack_into('<Q', raw, 24, struct.unpack_from('<Q', raw, 24)[0]+delta)
            maps.append((chunk['address']+delta, len(data), len(raw), chunk))
            data.extend(raw)
        def off(address):
            for base, start, size, _ in maps:
                if base <= address < base+size:
                    return start+address-base
            raise ValueError('outside fixture')
        def va(offset):
            for base, start, size, _ in maps:
                if start <= offset < start+size:
                    return base+offset-start
            raise ValueError('outside fixture')
        def function(offset):
            for base, start, size, chunk in maps:
                if start <= offset < start+size and chunk.get('function'):
                    return (base, base+size), self.body(chunk['name'], delta)
            raise ValueError('outside fixture function')
        return data, off, va, function

    def helper(self, delta=0, none=0xffffffff):
        data, off, _, function = self.environment(delta)
        return delegated_classifier(self.body('helper', delta), none, data, off, function)

    def error(self, delta=0):
        data, off, _, _ = self.environment(delta)
        body = self.body('debug', delta)
        index = next(n for n, i in enumerate(body) if i.address == self.error_name+delta)
        return direct_invalid_request_layout(body, index, data, off, self.cs, self.helper(delta))

    def inline_debug_arguments(self):
        # Move only this enum arm, retaining the other arms and their targets.
        # Rebase its RIP-relative references and inline the shared arguments.
        body = self.body('debug')
        n = next(n for n, i in enumerate(body) if i.address == self.error_name)
        k = next(k for k, i in enumerate(body) if i.address == body[n+1].operands[0].imm)
        chunk = self.chunk('debug')
        start = chunk['address']+len(chunk['raw'])
        shift = start-body[n-4].address
        for item in body[n-4:n+1]:
            raw = bytearray(item.bytes)
            if item.mnemonic == 'lea':
                struct.pack_into('<i', raw, item.disp_offset, item.disp-shift)
            chunk['raw'].extend(raw)
        chunk['raw'].extend(body[k].bytes+body[k+1].bytes)
        target = body[k+2].operands[0].imm
        end = chunk['address']+len(chunk['raw'])+5
        chunk['raw'].extend(b'\xe9'+struct.pack('<i', target-end))
        table = next(c for c in self.chunks if c['name'].startswith('debug-table-'))
        struct.pack_into('<i', table['raw'], 18*4, start-table['address'])
        self.error_name += shift

    def test_direct_debug_inlined_arguments_relocate(self):
        self.inline_debug_arguments()
        for delta in (0, 0x12340000):
            self.assertEqual(self.error(delta), dict(tag=18, tag_offset=16, tag_size=1, pointer=32, length=40))

    def test_inlined_debug_keeps_payload_and_name_proof(self):
        for kind in ('slot', 'length', 'partial-pointer', 'conditional-tail'):
            with self.subTest(kind=kind):
                self.setUp()
                self.inline_debug_arguments()
                body = self.body('debug')
                n = next(n for n, i in enumerate(body) if i.address == self.error_name)
                pointer, length, tail = body[n+1:n+4]
                if kind == 'slot':
                    self.displacement('debug', pointer, pointer.disp+8)
                elif kind == 'length':
                    self.immediate('debug', length, 13)
                else:
                    item = pointer if kind == 'partial-pointer' else tail
                    at = item.address-self.chunk('debug')['address']
                    raw = self.chunk('debug')['raw']
                    if kind == 'partial-pointer':
                        raw[at] = 0x44  # LEA R9D loses the full pointer.
                    else:
                        raw[at:at+5] = b'\x75\x00\x90\x90\x90'
                with self.assertRaisesRegex(ValueError, 'payload'):
                    self.error()

    def test_shared_debug_arguments_require_an_unconditional_jump(self):
        body = self.body('debug')
        n = next(n for n, i in enumerate(body) if i.address == self.error_name)
        at = body[n+1].address-self.chunk('debug')['address']
        self.chunk('debug')['raw'][at] = 0x75  # JNE cannot prove the fallthrough.
        with self.assertRaisesRegex(ValueError, 'payload'):
            self.error()

    def sampling(self, number, delta=0):
        data, off, _, _ = self.environment(delta)
        body = self.body(f'sampling{number}', delta)
        index = next(n for n, i in enumerate(body) if i.address == self.fixture['sampling_calls'][number]+delta)
        return outer(body, index, self.helper(delta), data, off)

    def compact(self, number, delta=0):
        data, off, _, _ = self.environment(delta)
        body = self.body(f'compact{number}', delta)
        index = next(n for n, i in enumerate(body) if i.address == self.fixture['compact_calls'][number]+delta)
        return returned_compact_sites(body, index, data, off, self.helper(delta))

    def displacement(self, name, instruction, value):
        chunk = self.chunk(name)
        struct.pack_into('<i' if instruction.disp_size == 4 else '<b', chunk['raw'],
                         instruction.address-chunk['address']+instruction.disp_offset, value)

    def immediate(self, name, instruction, value):
        chunk = self.chunk(name)
        struct.pack_into({1:'<B',4:'<I',8:'<Q'}[instruction.imm_size], chunk['raw'],
                         instruction.address-chunk['address']+instruction.imm_offset, value)

    def test_split_policy_and_direct_debug_relocate_together(self):
        for delta in (0, 0x12340000):
            helper = self.helper(delta)
            self.assertTrue(helper['delegated'])
            self.assertEqual(len(helper['targets']), 51)
            self.assertEqual(self.error(delta), dict(tag=18, tag_offset=16, tag_size=1, pointer=32, length=40))
            sites = [self.sampling(n, delta) for n in range(4)]
            self.assertEqual(len({s['reporter'] for s in sites}), 1)
            self.assertEqual(len({s['helper'] for s in sites}), 1)
            for site in sites+[self.compact(n, delta) for n in range(3)]:
                self.assertGreater(site['policy'], site['call'])
                self.assertGreaterEqual(site['policy_size'], 5)
                self.assertNotEqual(site['policy_present'], site['policy_absent'])

    def test_reordered_enum_tags_are_derived_from_both_tables(self):
        for prefix in ('delegate-table-', 'debug-table-'):
            raw = next(c['raw'] for c in self.chunks if c['name'].startswith(prefix))
            raw[18*4:19*4], raw[33*4:34*4] = raw[33*4:34*4], raw[18*4:19*4]
        self.assertEqual(self.error()['tag'], 33)

    def test_tag_and_string_field_drift_is_not_a_version_identity(self):
        for name in ('delegate', 'debug'):
            tag = next(i for i in self.body(name) if i.mnemonic == 'movzx' and i.operands[1].type == 3)
            self.displacement(name, tag, 20)
        for item in self.body('formatter')[2:4]:
            self.displacement('formatter', item, item.disp+8)
        self.assertEqual(self.error(), dict(tag=18, tag_offset=20, tag_size=1, pointer=40, length=48))

    def test_none_value_must_agree_with_native_helper_and_callers(self):
        with self.assertRaisesRegex(ValueError, 'flow|None'):
            self.helper(none=1_000_000_000)
        data, off, _, _ = self.environment()
        helper = self.helper()
        helper['none_value'] = 1_000_000_000
        for name, call in [('sampling0', self.fixture['sampling_calls'][0]),
                           ('compact0', self.fixture['compact_calls'][0])]:
            body = self.body(name)
            index = next(n for n, i in enumerate(body) if i.address == call)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'None disagrees'):
                if name.startswith('sampling'):
                    outer(body, index, helper, data, off)
                else:
                    returned_compact_sites(body, index, data, off, helper)

    def test_deadline_sources_must_be_the_same_error_object(self):
        loads = [i for i in self.body('helper') if i.mnemonic == 'mov' and i.op_str.startswith('eax, dword ptr')]
        self.assertEqual(len(loads), 2)
        self.displacement('helper', loads[1], loads[1].disp+8)
        with self.assertRaisesRegex(ValueError, 'deadline source'):
            self.helper()

    def test_argument_registers_cannot_alias(self):
        raw = self.chunk('helper')['raw']
        self.assertIn(bytes.fromhex('4889ce'), raw)  # saved error RSI
        raw[:] = raw.replace(bytes.fromhex('4889ce'), bytes.fromhex('4889d6'), 1)
        with self.assertRaisesRegex(ValueError, 'arguments'):
            self.helper()

    def test_frame_budget_address_must_match_its_reported_state_field(self):
        site = self.sampling(2)
        producer = next(i for i in self.body('sampling2') if i.mnemonic == 'lea' and i.disp == site['budget_field'])
        self.displacement('sampling2', producer, producer.disp+8)
        with self.assertRaisesRegex(ValueError, 'budget pointer'):
            self.sampling(2)

    def test_sampling_error_reload_and_reporter_must_agree(self):
        body = self.body('sampling0')
        index = next(n for n, i in enumerate(body) if i.address == self.fixture['sampling_calls'][0])
        self.displacement('sampling0', body[index-1], body[index-1].disp+8)
        with self.assertRaisesRegex(ValueError, 'bounded gate|nonvolatile'):
            self.sampling(0)

    def test_nonvolatile_error_argument_uses_the_reporters_frame_slot(self):
        original = self.sampling(2)
        name = 'sampling2'
        call = self.fixture['sampling_calls'][2]
        body = self.body(name)
        index = next(n for n, i in enumerate(body) if i.address == call)
        store, argument = body[index-2:index]
        chunk = self.chunk(name)
        start = store.address-chunk['address']
        end = call-chunk['address']
        replay = bytes.fromhex('4889f1')  # MOV RCX, RSI.
        chunk['raw'][start:end] = bytes.fromhex('0f1f4000') + store.bytes + replay
        site = self.sampling(2)
        self.assertEqual(site['error_reload'], replay)
        self.assertEqual(site['error_frame_check'], argument.disp)
        self.assertEqual(site['reporter'], original['reporter'])
        chunk['raw'][end-1] = 0xd1  # MOV RCX, RDX.
        with self.assertRaisesRegex(ValueError, 'cannot be replayed'):
            self.sampling(2)

    def test_shared_state_argument_checks_both_incoming_paths(self):
        raw = bytes.fromhex(
            '48895530'    # Save the incoming state in [RBP+0x30].
            '84c0'        # Choose between keeping and reloading RDX.
            '7504'
            '488b5530'
            '4889d1'      # Use the same state as the error argument.
            '48895160'
            'e800010000')
        base = 0x140001000
        for image, expected in ((raw, None), (raw[:8]+bytes.fromhex('b2009090')+raw[12:], 'overwritten')):
            body = list(self.cs.disasm(image, base))
            args = (body, len(body)-1, x.X86_REG_RCX, 0x30, image, lambda address: address-base)
            if expected:
                with self.assertRaisesRegex(ValueError, expected):
                    prove_frame_argument(*args)
            else:
                prove_frame_argument(*args)

    def test_live_nonvolatile_error_reload_is_replayed_and_checked(self):
        found = False
        for number in range(4):
            site = self.sampling(number)
            body = self.body(f'sampling{number}')
            begin = next(n for n, i in enumerate(body) if i.address == site['connection'])
            for item in body[begin:]:
                if item.mnemonic.startswith('j') or item.mnemonic == 'call':
                    break
                if (item.mnemonic == 'mov' and item.op_str.startswith('r13, qword ptr [rbp')
                        and bytes(item.bytes) in site['bounded_reload']):
                    found = True
                    self.displacement(f'sampling{number}', item, item.disp+8)
                    with self.assertRaisesRegex(ValueError, 'nonvolatile'):
                        self.sampling(number)
                    break
            if found:
                break
        self.assertTrue(found, 'fixture must cover the live nonvolatile error pointer')

    def test_early_notification_error_and_rescheduled_duration(self):
        name = 'sampling2'
        original = self.sampling(2)
        body = self.body(name)
        chunk = self.chunk(name)
        begin = next(n for n, i in enumerate(body) if i.address == original['bounded'])
        end = next(n for n in range(begin, len(body)) if body[n].mnemonic == 'call')
        reload = body[end-1]
        seconds = next(i for i in body[begin:end]
                       if i.mnemonic == 'mov' and i.op_str.startswith('r8, qword ptr [r10'))
        spill = next(i for i in body[begin:end] if i.op_str == 'qword ptr [rsp + 0x28], r8')

        def replace(instruction, data):
            offset = instruction.address-chunk['address']
            chunk['raw'][offset:offset+instruction.size] = data

        # Install the same error load on the fallthrough and both incoming
        # branch paths in this fixture. Keep all branch offsets fixed.
        early = [body[begin-2]]
        for n, i in enumerate(body[:begin-1]):
            if i.mnemonic.startswith('j') and i.operands[0].type == 2 and i.operands[0].imm == original['bounded']:
                early.append(next(j for j in reversed(body[n-2:n]) if j.mnemonic == 'cmp'))
        self.assertEqual(len(early), 3)
        for i in early:
            replace(i, b'\x90'*(i.size-reload.size)+bytes(reload.bytes))
        replace(reload, bytes.fromhex('0f1f8000000000'))
        replace(seconds, bytes.fromhex('4d8b9a')+bytes(seconds.bytes[3:]))  # Load seconds into R11.
        replace(spill, bytes.fromhex('4c895c2428'))  # Pass R11 in the same stack argument.
        site = self.sampling(2)
        self.assertEqual(site['reporter'], original['reporter'])
        self.assertEqual(site['bounded_reload'], original['bounded_reload']+bytes(reload.bytes))

        replace(spill, bytes.fromhex('4c89542428'))  # The other field cannot supply seconds.
        with self.assertRaisesRegex(ValueError, 'bounded gate'):
            self.sampling(2)
        replace(spill, bytes.fromhex('4c895c2428'))

        # A branch using a different saved error fails the join proof.
        replace(early[-1], b'\x90'+bytes(reload.bytes[:3])+struct.pack('<i', reload.disp+8))
        with self.assertRaisesRegex(ValueError, 'different source'):
            self.sampling(2)

    def test_direct_debug_vtable_and_name_length_are_proven(self):
        self.chunk('string-vtable')['raw'][8] = 16
        with self.assertRaisesRegex(ValueError, 'borrowed String'):
            self.error()
        self.setUp()
        body = self.body('debug')
        index = next(n for n, i in enumerate(body) if i.address == self.fixture['error_name'])
        target = body[index+1].operands[0].imm
        index = next(n for n, i in enumerate(body) if i.address == target)
        item = body[index+1]
        self.immediate('debug', item, 13)
        with self.assertRaisesRegex(ValueError, 'slice/payload'):
            self.error()

    def test_debug_tag_offset_must_match_the_kind_classifier(self):
        item = next(i for i in self.body('debug') if i.mnemonic == 'movzx' and i.operands[1].type == 3)
        self.displacement('debug', item, item.disp+4)
        with self.assertRaisesRegex(ValueError, 'disagrees'):
            self.error()

    def test_short_compare_redirect_is_a_stackless_leaf_with_both_native_exits(self):
        for site in [self.sampling(0), self.compact(0), self.compact(1), self.compact(2)]:
            origin = 0x150000000
            code = error_policy(dict(site, invalid_request=self.error()),
                                dict(max_retries=3, interval_ms=125), address=origin)
            body = list(self.cs.disasm(code, origin))
            self.assertEqual(sum(i.size for i in body), len(code))
            self.assertFalse(any(i.mnemonic in ('call','push','pop','ret') for i in body))
            external = {i.operands[0].imm for i in body if i.mnemonic.startswith('j')
                        and i.operands[0].type == 2 and not origin <= i.operands[0].imm < origin+len(code)}
            self.assertEqual(external, {site['policy_present'], site['policy_absent']})

    def test_scheduled_nonvolatile_reload_stays_before_the_compaction_patch(self):
        site = self.compact(2)
        body = self.body('compact2')
        index = next(n for n, i in enumerate(body) if i.address == self.fixture['compact_calls'][2])
        reload = body[index+2]
        self.assertEqual(reload.mnemonic, 'mov')
        self.assertEqual(reload.address+reload.size, site['policy'])
        raw = self.chunk('compact2')['raw']
        at = reload.address-self.chunk('compact2')['address']
        self.assertEqual(raw[at:at+3], bytes.fromhex('4c8ba5'))
        raw[at:at+3] = bytes.fromhex('488b95')  # RDX would destroy the returned discriminant.
        with self.assertRaisesRegex(ValueError, 'duration option branch'):
            self.compact(2)

    def test_compaction_state_copy_can_follow_the_error_address(self):
        original = self.compact(0)
        chunk = self.chunk('compact0')
        call = self.fixture['compact_calls'][0]
        body = self.body('compact0')
        index = next(n for n, i in enumerate(body) if i.address == call)
        alias, pointer = body[index-10:index-8]
        start = alias.address-chunk['address']
        end = pointer.address+pointer.size-chunk['address']
        chunk['raw'][start:end] = pointer.bytes + alias.bytes
        self.assertEqual(self.compact(0), original)
        chunk['raw'][end-1] = 0xce  # MOV RSI, RCX instead of MOV RSI, RDX.
        with self.assertRaisesRegex(ValueError, 'gate fallthrough'):
            self.compact(0)

    def test_recognized_compaction_cannot_be_silently_omitted(self):
        # One damaged instance must reject the complete adaptation, even while
        # the other instance still matches and would pass a superficial count.
        body = self.body('compact1')
        index = next(n for n, i in enumerate(body) if i.address == self.fixture['compact_calls'][1])
        self.displacement('compact1', body[index-3], body[index-3].disp+8)
        data, off, va, function = self.environment()
        entry = dict(call=self.fixture['sampling_calls'][0], returned_classifier=self.helper())
        refs = lambda target: [(off(call), 5) for call in self.fixture['compact_calls']]
        with self.assertRaisesRegex(ValueError, 'unproven local compaction instance'):
            locate_compaction(data, entry, function, off, va, refs)

    def test_recognized_sampling_cannot_be_silently_omitted(self):
        body = self.body('sampling3')
        index = next(n for n, i in enumerate(body) if i.address == self.fixture['sampling_calls'][3])
        self.displacement('sampling3', body[index-1], body[index-1].disp+8)
        data, off, va, function = self.environment()
        with self.assertRaisesRegex(ValueError, 'unproven delegated sampling instance'):
            locate_outlined(data, function, off, va, lambda *args: [], self.cs)


class ReportArgumentsTests(unittest.TestCase):
    def setUp(self):
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True
        self.raw = bytes.fromhex(
            '410fb68ba0020000 410fb693a1020000 498b8358020000 '
            '4d8b9368020000 4c8b00 4983c010 498b8398020000 '
            '458b9b70020000 44895c2438 4c89542430 4889442428 '
            '4c894c2420 4c8b8d105a0000')

    def inspect(self, raw=None, delta=0, fields=0):
        body = list(self.cs.disasm(self.raw if raw is None else raw, 0x1000+delta))
        return report_arguments(body, x.X86_REG_R11, 0x268+fields, 0x270+fields,
                                0x258+fields, register_families())

    def test_extra_flag_moves_error_and_counter_without_fixed_report_abi(self):
        for delta in (0, 0x12340000):
            result = self.inspect(delta=delta)
            self.assertEqual(result['budget'], 0x298)
            self.assertEqual(result['error_register'], x.X86_REG_R9)
            self.assertEqual(result['error'].disp, 0x5a10)

    def test_fields_and_scratch_registers_can_move(self):
        raw = bytearray(self.raw)
        for item in self.cs.disasm(self.raw, 0x1000):
            if any(operand.type == 3 and operand.mem.base == x.X86_REG_R11 for operand in item.operands):
                struct.pack_into('<i', raw, item.address-0x1000+item.disp_offset, item.disp+0x100)
        result = self.inspect(raw, fields=0x100)
        self.assertEqual(result['budget'], 0x398)
        changed = self.raw.replace(bytes.fromhex('4d8b93'), bytes.fromhex('4d8b83'))
        changed = changed.replace(bytes.fromhex('4c89542430'), bytes.fromhex('4c89442430'))
        self.assertIsNone(self.inspect(changed))
        changed = self.raw.replace(bytes.fromhex('4d8b93'), bytes.fromhex('498b9b'))
        changed = changed.replace(bytes.fromhex('4c89542430'), bytes.fromhex('48895c2430'))
        self.assertEqual(self.inspect(changed)['budget'], 0x298)

    def test_argument_corruption_cannot_be_accepted_as_a_new_abi(self):
        mutations = (
            ('4889442428', '4889442420'),
            ('4c894c2420', '4c89542420'),
            ('4c89542430', '4c895c2430'),
            ('44895c2438', '44895c243c'),
            ('4983c010', '4983c018'),
            ('4c8b00', '4c8b4008'),
            ('458b9b70020000', '458b9b74020000'),
            ('410fb693a1020000', '418b93a1020000'),
            ('4c89542430', '4489542430'),
        )
        for old, new in mutations:
            with self.subTest(mutation=old):
                self.assertIsNone(self.inspect(self.raw.replace(bytes.fromhex(old), bytes.fromhex(new))))

    def test_partial_copies_and_frame_base_changes_destroy_provenance(self):
        for prefix in ('89ed', '4883c408', '4531db'):
            with self.subTest(prefix=prefix):
                self.assertIsNone(self.inspect(bytes.fromhex(prefix)+self.raw))
        for copy in ('4589d2', '4589c9'):
            raw = self.raw.replace(bytes.fromhex('44895c2438'), bytes.fromhex(copy+'44895c2438'))
            self.assertIsNone(self.inspect(raw))
