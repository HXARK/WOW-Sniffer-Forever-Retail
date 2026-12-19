"""Regression tests for large, fragmented login frames."""
import struct
import unittest

from .world import MAX_WORLD_BODY, WorldFramer


class WorldFrameTests(unittest.TestCase):
    greeting = b'WORLD OF WARCRAFT CONNECTION - SERVER TO CLIENT - V2\n'

    def test_fragmented_login_frame(self):
        for size in (1_814_875, MAX_WORLD_BODY):
            with self.subTest(size=size):
                framer = WorldFramer('server')
                header = struct.pack('<I', size) + bytes(12)
                self.assertEqual(framer.feed(self.greeting + header + bytes(size - 1)), [])
                self.assertEqual(framer.feed(b'x'), [(bytes(12), bytes(size - 1) + b'x')])
                framer.finish()

    def test_invalid_length(self):
        for size in (3, MAX_WORLD_BODY + 1):
            with self.subTest(size=size):
                framer = WorldFramer('server')
                with self.assertRaisesRegex(ValueError, 'body_length'):
                    framer.feed(self.greeting + struct.pack('<I', size))
