import unittest

from archive import Entry, open_console, read_entry
from directory import Account


class ArchiveTests(unittest.TestCase):
    def test_directory_access(self):
        for role, active, allowed in (
            ("staff", True, True),
            ("staff", False, False),
            ("maintainer", True, True),
            ("maintainer", False, True),
        ):
            with self.subTest(role=role, active=active):
                account = Account(active, role, frozenset({"west"}))
                if allowed:
                    self.assertEqual("Archive console", open_console(account))
                else:
                    with self.assertRaises(PermissionError):
                        open_console(account)

    def test_entry_visibility(self):
        entries = {"a": Entry("west", "West draft"), "b": Entry("east", "East draft")}
        for role in ("staff", "maintainer"):
            with self.subTest(role=role):
                account = Account(True, role, frozenset({"west"}))
                self.assertEqual("West draft", read_entry(account, "a", entries))
                with self.assertRaises(PermissionError):
                    read_entry(account, "b", entries)
