"""Local commands take turns on their ledger instead of failing."""
import os
import tempfile
import threading
import unittest

from coldaisle_connect.ledger import Ledger


class WaitTests(unittest.TestCase):
    def test_a_second_holder_waits_and_without_a_wait_still_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "l.db")
            first = Ledger(path)
            with self.assertRaises(BlockingIOError):
                Ledger(path)
            release = threading.Timer(0.2, lambda: os.close(first.lock_fd))
            release.start()
            second = Ledger(path, wait=5)
            release.join()
            os.close(second.lock_fd)
