#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check inverse journal refusal and preservation across write failures."""

from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


C = SimpleNamespace(**run_path(str(Path(__file__).with_name("asahi629_installed_inverse.py"))))


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.journal = self.directory / C.JOURNAL
        self.intent = {"phase": "commit-started", "generation": C.T.pin(b"generation")}
        self.completed = self.intent | {"phase": "completed"}

    def test_durable_intent_and_completed_readback(self):
        self.assertEqual(C.durable_write(self.directory, self.intent), C.T.pin(self.journal.read_bytes()))
        self.assertEqual(C.T.decode(self.journal.read_bytes()), self.intent)
        self.assertEqual(C.durable_write(self.directory, self.completed, previous=self.intent),
                         C.T.pin(self.journal.read_bytes()))
        self.assertEqual(C.T.decode(self.journal.read_bytes()), self.completed)

    def test_repeat_intent_does_not_replace_journal(self):
        C.durable_write(self.directory, self.intent)
        with self.assertRaises(FileExistsError):
            C.durable_write(self.directory, self.completed)
        self.assertEqual(C.T.decode(self.journal.read_bytes()), self.intent)

    def test_conflicting_journal_refuses_completion(self):
        other = self.intent | {"generation": C.T.pin(b"other")}
        C.durable_write(self.directory, other)
        with self.assertRaisesRegex(ValueError, "Changed pinned bytes|Expected file length"):
            C.durable_write(self.directory, self.completed, previous=self.intent)
        self.assertEqual(C.T.decode(self.journal.read_bytes()), other)

    def test_completion_io_failure_retains_durable_commit_intent(self):
        C.durable_write(self.directory, self.intent)
        with patch.object(C.os, "replace", side_effect=OSError("injected write failure")):
            with self.assertRaisesRegex(OSError, "injected write failure"):
                C.durable_write(self.directory, self.completed, previous=self.intent)
        self.assertEqual(C.T.decode(self.journal.read_bytes()), self.intent)

    def test_symlink_journal_refused_without_touching_its_target(self):
        other = self.directory / "other"
        other.write_bytes(b"owner evidence")
        self.journal.symlink_to(other)
        with self.assertRaises(FileExistsError):
            C.durable_write(self.directory, self.intent)
        self.assertEqual(other.read_bytes(), b"owner evidence")


class HookEvidenceTests(unittest.TestCase):
    def test_scriptlet_event_is_collected_and_bounded(self):
        backend = C.ALPM
        session = backend.Session(None, None, None, {})
        event = backend.Scriptlet(backend.SCRIPTLET_INFO, b"hook line\n")
        pointer = backend.C.cast(backend.C.byref(event), backend.C.POINTER(backend.C.c_int))
        session.record_event(None, pointer)
        self.assertEqual(session.scriptlet_output, b"hook line\n")
        self.assertFalse(session.rejected)
        event.line = b"x" * (2 << 20)
        session.record_event(None, pointer)
        self.assertEqual(session.scriptlet_output, b"hook line\n")
        self.assertTrue(session.rejected)


if __name__ == "__main__":
    unittest.main()
