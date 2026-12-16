"""Small NTFS reference graphs with independently specified journal order."""
import json
import sqlite3
import unittest

from strata.paths import CREATE, DELETE, NEW, OLD, build_paths


class HistoricalPaths(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE sources (id INTEGER PRIMARY KEY, kind TEXT);
            INSERT INTO sources VALUES (1, 'MFT'), (2, 'USN Journal'), (3, 'RecentDocs');
            CREATE TABLE events (id INTEGER PRIMARY KEY, source_id INTEGER, entity TEXT, name TEXT,
                                 locator TEXT, details TEXT);
        """)

    def event(self, source, ref, name, locator, **details):
        return self.db.execute(
            "INSERT INTO events(source_id,entity,name,locator,details) VALUES(?,?,?,?,?)",
            (source, "ntfs:"+ref, name, locator, json.dumps(details))).lastrowid

    def mft(self, ref, name, parent="5:1", *, directory=True, allocated=True):
        return self.event(1, ref, name, "FILE "+ref, **{
            "In use": allocated, "Directory": directory, "Parent reference": parent})

    def usn(self, number, ref, name, parent, mask=1, *, directory=False, length=96):
        return self.event(2, ref, name, f"USN {number} · offset {number}", **{
            "Parent reference": parent, "USN": number, "Reason mask": hex(mask),
            "Record length": length, "Attributes": "0x10" if directory else "0x20"})

    def resolve(self):
        build_paths(self.db)
        return {eid: (path, status, note) for eid, path, status, note in
                self.db.execute("SELECT event_id,path,status,explanation FROM historical")}

    def test_interrupted_reader_releases_sqlite_statement_inside_exception(self):
        # Windows cannot remove the staging file while a suspended statement
        # owns the handle. DROP TABLE exposes the same live reader on POSIX.
        def interrupt(count):
            raise InterruptedError(count)

        for journal in (False, True):
            with self.subTest(journal=journal):
                self.db.execute("DELETE FROM events")
                for number in range(300):
                    if journal:
                        self.usn(96 * number, "17:1", "item", "5:1")
                    else:
                        self.mft(f"{number + 12}:1", "item", directory=False)
                self.db.commit()
                self.db.execute("BEGIN")
                try:
                    build_paths(self.db, report=interrupt)
                except InterruptedError as error:
                    self.assertEqual(error.args, (256,))
                    self.db.execute("DROP TABLE events")
                else:
                    self.fail("Reconstruction ignored cancellation")
                finally:
                    self.db.rollback()

    def test_nested_directory_move_and_rename_numeric_order(self):
        self.mft("5:1", ".")
        self.mft("25:1", "Old")
        self.mft("26:1", "New")
        self.mft("40:3", "Filed", "26:1")
        self.mft("60:7", "2025", "40:3")
        snap = self.mft("70:2", "file.pdf", "60:7", directory=False)
        # Rows are deliberately inserted out of order.
        after = self.usn(288, "70:2", "file.pdf", "60:7")
        self.usn(96, "40:3", "Inbox", "25:1", OLD, directory=True)
        self.usn(192, "40:3", "Filed", "26:1", NEW, directory=True)
        before = self.usn(0, "70:2", "file.pdf", "60:7")
        unrelated = self.event(3, "70:2", "file.pdf", "RecentDocs")
        r = self.resolve()
        self.assertEqual(r[before][:2], (r"\Old\Inbox\2025\file.pdf", "reconstructed"))
        self.assertIn("USN 96", r[before][2])
        self.assertEqual(r[after][:2], (r"\New\Filed\2025\file.pdf", "reconstructed"))
        self.assertEqual(r[snap][:2], (r"\New\Filed\2025\file.pdf", "snapshot"))
        self.assertNotIn(unrelated, r)
        self.assertEqual(r, self.resolve())

    def test_deleted_directory_and_reused_slot(self):
        self.mft("42:3", "Current")
        old = self.usn(0, "91:1", "a", "42:2")
        self.usn(96, "42:2", "Deleted", "5:1", DELETE, directory=True)
        orphan = self.usn(192, "91:1", "a", "42:2")
        new = self.usn(288, "92:1", "a", "42:3")
        r = self.resolve()
        self.assertEqual(r[old][:2], (r"\Deleted\a", "reconstructed"))
        self.assertEqual(r[orphan][:2], (None, "unresolved"))
        self.assertEqual(r[new][:2], (r"\Current\a", "snapshot"))

    def test_usn_only_and_unpaired_new_name(self):
        older = self.usn(0, "50:2", "a", "45:7")
        self.usn(96, "45:7", "Post", "5:1", NEW, directory=True)
        later = self.usn(192, "50:2", "a", "45:7")
        r = self.resolve()
        self.assertEqual(r[older][:2], (None, "unresolved"))
        self.assertIn("rename", r[older][2])
        self.assertEqual(r[later][:2], (r"\Post\a", "reconstructed"))

    def test_unpaired_old_name_suppresses_later_inferences(self):
        older = self.usn(0, "50:2", "a", "45:7")
        self.usn(96, "45:7", "Pre", "5:1", OLD, directory=True)
        later = self.usn(192, "50:2", "a", "45:7")
        r = self.resolve()
        self.assertEqual(r[older][:2], (r"\Pre\a", "reconstructed"))
        self.assertEqual(r[later][:2], (None, "unresolved"))

    def test_creation_is_a_boundary(self):
        self.mft("22:1", "Recent")
        earlier = self.usn(0, "20:5", "x", "22:1")
        self.usn(96, "22:1", "Recent", "5:1", CREATE, directory=True)
        later = self.usn(192, "20:5", "x", "22:1")
        r = self.resolve()
        self.assertIsNone(r[earlier][0])
        self.assertEqual(r[later][0], r"\Recent\x")

    def test_gaps_stop_rewind_but_ordinary_page_padding_does_not(self):
        self.mft("20:1", "Present")
        old = self.usn(0, "24:3", "b", "20:1")
        near = self.usn(3968, "24:3", "b", "20:1")
        self.usn(4096, "24:3", "b", "20:1")
        r = self.resolve()
        self.assertIsNone(r[old][0])
        self.assertIn("gap", r[old][2])
        self.assertEqual(r[near][:2], (r"\Present\b", "snapshot"))

    def test_cycles_and_ambiguous_or_unallocated_parents(self):
        self.mft("20:1", "A", "21:1")
        self.mft("21:1", "B", "20:1")
        self.mft("23:1", "Link1")
        self.mft("23:1", "Link2")
        self.mft("24:1", "Retired", allocated=False)
        cycle = self.mft("30:1", "document", "20:1", directory=False)
        ambiguous = self.usn(0, "31:1", "x", "23:1")
        retired = self.usn(96, "31:1", "x", "24:1")
        r = self.resolve()
        self.assertEqual(r[cycle][:2], (r"…\B\A\document", "partial"))
        self.assertIn("Cycle", r[cycle][2])
        self.assertIsNone(r[ambiguous][0])
        self.assertIsNone(r[retired][0])

    def test_sequence_must_match_even_for_root(self):
        self.mft("5:3", ".", "5:3")
        wrong = self.usn(0, "22:8", "bad", "5:2")
        wildcard = self.usn(96, "22:8", "bad", "5:0")
        valid = self.usn(192, "22:8", "valid", "5:3")
        r = self.resolve()
        self.assertIsNone(r[wrong][0])
        self.assertIsNone(r[wildcard][0])
        self.assertEqual(r[valid][0], r"\valid")

    def test_duplicate_usns_do_not_leak_directory_state(self):
        self.mft("22:1", "Current")
        before = self.usn(0, "41:7", "x.txt", "22:1")
        a = self.usn(96, "22:1", "A", "5:1", NEW, directory=True)
        b = self.usn(96, "22:1", "B", "5:1", NEW, directory=True)
        after = self.usn(192, "41:7", "x.txt", "22:1")
        r = self.resolve()
        self.assertIsNone(r[before][0])
        for event in (a, b):
            self.assertIsNone(r[event][0])
            self.assertIn("Duplicate USN", r[event][2])
        self.assertEqual(r[after][0], r"\Current\x.txt")
