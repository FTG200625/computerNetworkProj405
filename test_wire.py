"""Focused tests for attachment metadata and receive-side cleanup."""

import hashlib
import socket
import tempfile
import unittest
from pathlib import Path

from wire import Failure, metadata, receive_files


class MetadataTests(unittest.TestCase):
    def test_valid_metadata(self):
        digest = hashlib.sha256(b"data").hexdigest()
        self.assertEqual(
            metadata([{"name": "x.bin", "size": 4, "sha256": digest}]),
            [{"name": "x.bin", "size": 4, "sha256": digest}],
        )

    def test_rejects_malformed_metadata(self):
        invalid = [
            None,
            [None],
            [{}],
            [{"name": "../x", "size": 1, "sha256": "0" * 64}],
            [{"name": "x", "size": True, "sha256": "0" * 64}],
            [{"name": "x", "size": 1, "sha256": 123}],
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                metadata(value)


class ReceiveFilesTests(unittest.TestCase):
    def receive(self, payload, items, directory, timeout=1):
        receiver, sender = socket.socketpair()
        try:
            receiver.settimeout(timeout)
            if payload is not None:
                sender.sendall(payload)
                sender.shutdown(socket.SHUT_WR)
            return receive_files(receiver, items, directory)
        finally:
            receiver.close()
            sender.close()

    def test_valid_and_zero_byte_attachments(self):
        payload = b"verified payload"
        items = [
            {"name": "one.bin", "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()},
            {"name": "empty.bin", "size": 0, "sha256": hashlib.sha256(b"").hexdigest()},
        ]
        with tempfile.TemporaryDirectory() as directory:
            paths = self.receive(payload, items, directory)
            self.assertEqual([path.read_bytes() for path in paths], [payload, b""])

    def test_checksum_mismatch_cleans_every_file(self):
        first = b"first"
        second = b"second"
        items = [
            {"name": "first.bin", "size": len(first), "sha256": "0" * 64},
            {"name": "second.bin", "size": len(second), "sha256": hashlib.sha256(second).hexdigest()},
        ]
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(Failure) as raised:
                self.receive(first + second, items, directory)
            self.assertEqual(raised.exception.code, 451)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_short_transfer_cleans_partial_file(self):
        payload = b"partial"
        item = [{"name": "large.bin", "size": 100, "sha256": hashlib.sha256(b"x" * 100).hexdigest()}]
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(EOFError):
                self.receive(payload, item, directory)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_timeout_cleans_partial_file(self):
        receiver, sender = socket.socketpair()
        try:
            receiver.settimeout(0.05)
            sender.sendall(b"partial")
            item = [{"name": "large.bin", "size": 100, "sha256": "0" * 64}]
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(socket.timeout):
                    receive_files(receiver, item, directory)
                self.assertEqual(list(Path(directory).iterdir()), [])
        finally:
            receiver.close()
            sender.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
