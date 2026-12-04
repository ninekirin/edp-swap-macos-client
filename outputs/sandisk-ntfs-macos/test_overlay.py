"""Exercise staged block I/O with a disposable ciphertext file, without macFUSE."""

import errno
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from edp_overlay import HEADER, PAGE, STATUS, Overlay, receive
from edp_read import SECTOR, Exchange, sm4_cipher
from edp_write import crypt, write_at


class OverlayTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name)
        self.key = bytes(range(16))
        self.exchange = Exchange(16, 3 * PAGE, 0, 0, b'')
        self.prefix = b'P' * (self.exchange.lba * SECTOR)
        self.suffix = b'Q' * SECTOR
        self.initial = self.prefix + self.encrypted(b'\0' * self.exchange.size) + self.suffix
        raw = (self.path / 'test-device').open('w+b', buffering=0)
        self.addCleanup(raw.close)
        raw.write(self.initial)
        self.fd = raw.fileno()
        self.store = Overlay(self.fd, self.exchange, self.key, 'fixture', self.path)
        self.store.initialize()

    def encrypted(self, data):
        return crypt(sm4_cipher(self.key), data, encrypt=True)

    def raw(self):
        return os.pread(self.fd, len(self.initial), 0)

    @staticmethod
    def request(sock, op, offset=0, data=b'', size=0):
        sock.sendall(HEADER.pack(ord(op), len(data) or size, offset) + data)
        code, = STATUS.unpack(receive(sock, STATUS.size))
        if code:
            raise OSError(code, os.strerror(code))
        if op == 'R':
            return bytes(receive(sock, size))
        return None

    def stage(self, offset, data, *, interrupt=False):
        with self.store.mount_session() as path, socket.socket(socket.AF_UNIX) as client:
            client.connect(str(path))
            self.request(client, 'W', offset, data)
            self.assertEqual(self.request(client, 'R', offset, size=len(data)), data)
            if interrupt:
                raise InterruptedError('simulate process interruption')
            self.request(client, 'S')
            self.request(client, 'C')

    def test_unaligned_writes_stay_local_until_save_and_preserve_boundaries(self):
        offset = PAGE - 3
        payload = b'An unaligned local edit'
        self.stage(offset, payload)
        self.assertEqual(self.raw(), self.initial)
        self.assertEqual(self.store.work.stat().st_blocks, 0)
        self.assertNotIn(payload, self.store.db.read_bytes())
        self.assertEqual(self.store.commit(), 2)
        expected = bytearray(self.exchange.size)
        expected[offset:offset + len(payload)] = payload
        self.assertEqual(self.raw(), self.prefix + self.encrypted(expected) + self.suffix)
        self.assertFalse(self.store.db.exists())

    def test_interrupted_session_cannot_replace_successfully_staged_content(self):
        self.stage(0, b'stage one')
        with self.assertRaises(InterruptedError):
            self.stage(0, b'untrusted after interruption', interrupt=True)
        self.store.initialize()
        self.assertTrue(self.store.has_changes())
        with self.store.mount_session() as path, socket.socket(socket.AF_UNIX) as client:
            client.connect(str(path))
            self.assertEqual(self.request(client, 'R', 0, size=9), b'stage one')
            self.request(client, 'C')
        self.store.commit()
        self.assertTrue(self.store.db.exists())  # Retain the isolated interrupted session.
        with self.store.connect() as conn:
            self.assertEqual(conn.execute('SELECT state FROM sessions').fetchone()[0], 'interrupted')

    def test_external_change_blocks_commit_before_any_sector_is_written(self):
        self.stage(0, b'pending')
        write_at(self.fd, self.encrypted(b'X' * SECTOR), len(self.prefix) + PAGE - SECTOR)
        changed_outside = self.raw()
        with self.assertRaisesRegex(OSError, '原盘在暂存后发生变化'):
            self.store.commit()
        self.assertEqual(self.raw(), changed_outside)
        self.assertTrue(self.store.has_changes())
        self.assertFalse(self.store.tx.path.exists())

    def test_second_write_failure_rolls_back_and_keeps_local_edits(self):
        self.stage(0, b'one')
        self.stage(PAGE, b'two')
        attempts = 0

        def fail_once(fd, data, offset):
            nonlocal attempts
            attempts += 1
            if attempts == 2:
                raise OSError(errno.EIO, 'injected failure')
            write_at(fd, data, offset)

        with patch('edp_write.write_at', side_effect=fail_once):
            with self.assertRaisesRegex(OSError, 'injected failure'):
                self.store.commit()
        self.assertEqual(self.raw(), self.initial)
        self.assertTrue(self.store.has_changes())
        self.assertEqual(self.store.commit(), 2)


if __name__ == '__main__':
    unittest.main()
