"""Shared compaction must reach a structurally proven retry function."""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'research/.deps'))
import capstone
from controller.native_compact import shared_compaction_sites


class SharedCompactionTests(unittest.TestCase):
    def locate(self, depth=1, delta=0, disconnected=False, fake_call=False, missing_purpose=False):
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        decoder.detail = True
        data = bytearray(0x7000)
        functions, references = {}, {}
        prompt = b'Context window exceeded while compacting; removing oldest history item.'
        data[0x6000:0x6000+len(prompt)] = prompt

        def add(address, target=None, scope=False):
            raw = bytearray()
            if scope:
                raw.extend(b'\x48\x8d\x0d'+struct.pack('<i', 0x6000-address-7))
            if target is not None:
                if fake_call and not scope:
                    raw.extend(b'\x48\xb8')
                call = address+len(raw)
                raw.extend(b'\xe8'+struct.pack('<i', target-call-5))
                references.setdefault(target+delta, []).append((call, 5))
                if fake_call and not scope:
                    raw.extend(b'\0'*3)
            raw.append(0xc3)
            data[address:address+len(raw)] = raw
            functions[address] = (address+len(raw), list(decoder.disasm(raw, address+delta)))

        add(0x1000)
        target = 0x1000
        for number in range(depth):
            address = 0x1200+number*0x200
            add(address, target)
            target = address
        add(0x4000, 0x5000 if disconnected else target, not missing_purpose)

        def function(offset):
            for start, (end, body) in functions.items():
                if start <= offset < end:
                    return (start+delta, end+delta), body
            raise ValueError('outside function')

        return shared_compaction_sites(bytes(data), [dict(call=0x1000+delta)], function,
                                       lambda address: address-delta, lambda offset: offset+delta,
                                       lambda target: references.get(target, []))

    def test_direct_and_bounded_wrappers_relocate_with_the_shared_loop(self):
        for depth in range(3):
            for delta in (0, 0x140000000):
                with self.subTest(depth=depth, delta=delta):
                    result = self.locate(depth=depth, delta=delta)
                    self.assertEqual(len(result), 1)
                    self.assertEqual(result[0]['shared_sampling'], 0x1000+delta)
                    self.assertEqual(result[0]['caller'], 0x4000+delta)
                    self.assertEqual(len(result[0]['wrappers']), depth)

    def test_disconnected_text_and_unaligned_call_bytes_are_not_scope_evidence(self):
        self.assertEqual(self.locate(disconnected=True), [])
        self.assertEqual(self.locate(fake_call=True), [])
        self.assertEqual(self.locate(missing_purpose=True), [])

    def test_excessive_wrapper_depth_does_not_silently_approve_compaction(self):
        self.assertEqual(self.locate(depth=3), [])
