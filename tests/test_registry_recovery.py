"""Synthetic validation of Registry log pairing and all-or-nothing replay."""
from hashlib import sha256
from io import BytesIO
from struct import pack, pack_into, unpack_from
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from strata import registry_recovery as recovery
from tests import registry_logs as logs


class _ReadOnly(BytesIO):
    def write(self, *args):
        raise AssertionError("Attempted to write an input")

    truncate = writelines = write


def _base(data, offset, value):
    """Change one REGF base field and generate a fresh checksum."""
    changed = bytearray(data)
    changed[offset:offset + len(value)] = value
    checksum = 0
    for word in unpack_from("<127I", changed):
        checksum ^= word
    if checksum in (0, 0xffffffff):
        checksum ^= 1
    pack_into("<I", changed, 508, checksum)
    return bytes(changed)


def _flip(data, offset):
    changed = bytearray(data)
    changed[offset] ^= 1
    return bytes(changed)


def _sources(*data):
    return [(f"SYSTEM.LOG{i}", lambda raw=raw: _ReadOnly(raw)) for i, raw in enumerate(data, 1)]


class RegistryRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.raw, self.one, self.two = logs.system()
        self.clean = logs.expected("SYSTEM")

    def prepare(self, sources, *, raw=None, size=None, digest=None, reader=_ReadOnly, **options):
        raw = self.raw if raw is None else raw
        source = reader(raw)
        source.seek(11)
        try:
            view, info = recovery.prepare(
                source, len(raw) if size is None else size,
                sha256(raw).hexdigest() if digest is None else digest, sources, **options)
        finally:
            self.assertEqual(source.getvalue(), raw)
        self.assertEqual(view.tell(), 0)
        if info["state"] in ("main", "skipped", "clean"):
            self.assertIs(view, source)
            self.assertEqual(info["applied"], 0)
            self.assertIsNone(info["derived_sha256"])
            self.assertIsNone(info.get("first"))
            self.assertIsNone(info.get("last"))
            for record in info["logs"]:
                self.assertNotEqual(record["status"], "applied")
                self.assertEqual(record["entries"], 0)
                self.assertIsNone(record["last"])
        else:
            self.assertIsNot(view, source)
            self.assertEqual(info["derived_sha256"], sha256(view.getvalue()).hexdigest())
        return view.getvalue(), info

    def rejected(self, sources, reason, **options):
        _, info = self.prepare(sources, **options)
        self.assertEqual(info["state"], "skipped", info)
        self.assertIn(reason.lower(), info["reason"].lower())

    def test_chain_order_and_provenance(self):
        recovered, info = self.prepare(_sources(self.one, self.two))
        self.assertEqual(recovered, self.clean)
        self.assertEqual(info["state"], "replayed")
        self.assertEqual((info["first"], info["last"], info["applied"]), (60, 61, 2))
        for record, data, seq in zip(info["logs"], (self.one, self.two), (61, 60)):
            self.assertEqual(record["status"], "applied")
            self.assertEqual(record["sha256"], sha256(data).hexdigest())
            self.assertEqual((record["size"], record["entries"]), (len(data), 1))
            self.assertEqual((record["first"], record["last"]), (seq, seq))

    def test_unneeded_or_ambiguous_sources_are_never_opened(self):
        def forbidden():
            self.fail("Opened an unnecessary or ambiguous log")

        first = ("SYSTEM.LOG1", forbidden)
        _, info = self.prepare([first], raw=self.clean)
        self.assertEqual(info["state"], "clean")
        _, info = self.prepare([first], enabled=False)
        self.assertEqual(info["state"], "main")
        for names in (("system.log1",), ("SYSTEM.LOG",), ("SYSTEM.LOG2", "SYSTEM.LOG3")):
            with self.subTest(names=names):
                self.rejected([first] + [(name, forbidden) for name in names], "ambiguous")

    def test_absent_unreadable_empty_and_truncated(self):
        def unavailable():
            raise OSError("private source path")

        _, info = self.prepare([])
        self.assertEqual(info["state"], "main")
        self.rejected([("SYSTEM.LOG1", unavailable)], "cannot open")
        self.rejected(_sources(b""), "no matching")
        self.rejected(_sources(self.one), "missing earlier")
        self.rejected(_sources(self.one, b""), "missing earlier")
        self.rejected(_sources(self.one, self.two[:511]), "base block")
        self.rejected(_sources(self.one, self.two[:512]), "no valid transactions")
        self.rejected(_sources(self.one[:-1], self.two), "truncated")

    def test_wrong_embedded_name_despite_identical_guids_and_other_pairing_failures(self):
        changed = _base(self.two, 48, "NTUSER.DAT".encode("utf-16-le").ljust(64, b"\0"))
        self.assertEqual(changed[112:168], self.raw[112:168])
        self.rejected(_sources(self.one, changed), "identification")
        for offset in (112, 128, 148):
            with self.subTest(offset=offset):
                wrong = _base(self.two, offset, b"\xff")
                self.rejected(_sources(self.one, wrong), "identification")
        self.rejected(_sources(self.two), "missing hive identifiers", raw=_base(self.raw, 112, bytes(16)))
        self.rejected(_sources(_base(self.two, 28, pack("<I", 1))), "type 6")
        self.rejected(_sources(_base(self.two, 8, pack("<I", 59))), "unfinished")

    def test_invalid_checksums_and_source_digest(self):
        pair = _sources(self.one, self.two)
        self.rejected(pair, "checksum", raw=_flip(self.raw, 508))
        self.rejected(pair, "changed", digest="0" * 64)
        for pos, reason in ((508, "base block"), (512 + 32, "header checksum"), (-1, "body checksum")):
            with self.subTest(pos=pos):
                self.rejected(_sources(_flip(self.one, pos), self.two), reason)

    def test_limits_and_length_changes(self):
        class Oversized(_ReadOnly):
            def seek(self, offset, whence=0):
                if whence == 2:
                    return recovery.MAX_LOG + 1
                return super().seek(offset, whence)

            def read(self, size=-1):
                raise AssertionError("Attempted to read an oversized log")

        self.rejected([("SYSTEM.LOG2", Oversized)], "limit")
        pair = _sources(self.one, self.two)
        self.rejected(pair, "limit", size=recovery.MAX_HIVE + 4097)
        self.rejected(pair, "truncated", raw=self.raw[:-1])
        self.rejected(pair, "incomplete", size=len(self.raw) + 1)
        self.rejected(pair, "grew", raw=self.raw + b"x", size=len(self.raw))

    def test_local_log_changed_during_capture(self):
        class LocalLog(_ReadOnly):
            def fileno(self):
                return 42

        source = LocalLog(self.two)
        with patch.object(recovery, "os") as fake:
            fake.fstat.side_effect = [SimpleNamespace(st_size=len(self.two), st_mtime_ns=t)
                                      for t in (100, 200)]
            self.rejected([("SYSTEM.LOG2", lambda: source)], "changed", local=True)
        self.assertTrue(source.closed)

    def test_transient_header_change_before_digest_verified_capture(self):
        # Only the first read presents a different identity that matches the logs.
        # The second read exactly matches the expected digest, including the true name.
        matching_head = self.raw[:512]
        original = _base(self.raw, 48, "SOFTWARE".encode("utf-16-le").ljust(64, b"\0"))

        class TransientHeader(_ReadOnly):
            observed = False

            def read(self, size=-1):
                data = super().read(size)
                if not self.observed:
                    self.observed = True
                    return matching_head + data[512:]
                return data

        self.rejected(_sources(self.one, self.two), "changed", raw=original, reader=TransientHeader)

    def test_duplicate_ambiguous_misordered_and_overlapping_ranges(self):
        self.rejected(_sources(self.two, self.two), "same starting sequence")
        self.rejected(_sources(self.one, self.two + self.one[512:]), "overlap")
        for sequence, reason in ((60 + 2**31, "ambiguous"), (62, "gap")):
            later = logs._log("SYSTEM", self.raw, self.clean, sequence)
            self.rejected(_sources(later, self.two), reason)
        self.rejected(_sources(self.one, self.two[:512] + self.one[512:]), "expected log sequence")
        self.rejected(_sources(self.two), "sequence pair", raw=_base(self.raw, 4, pack("<I", 63)))

    def test_only_contiguous_later_pair_can_report_partial_replay(self):
        raw, one, two = logs.system(secondary=59)
        self.rejected(_sources(two), "missing earlier", raw=raw)
        _, info = self.prepare(_sources(one, two), raw=raw)
        self.assertEqual((info["state"], info["applied"]), ("partial", 2))
        self.assertEqual((info["secondary"], info["first"]), (59, 60))

    def test_counters_wrap_across_logs(self):
        raw = _base(self.raw, 4, pack("<II", 0, 0xffffffff))
        start = logs._log("SYSTEM", raw, self.clean, 0xffffffff)
        end = logs._log("SYSTEM", raw, self.clean, 0)
        view, info = self.prepare(_sources(end, start), raw=raw)
        self.assertEqual(info["state"], "replayed")
        self.assertEqual((info["first"], info["last"]), (0xffffffff, 0))
        self.assertEqual(view, _base(self.clean, 4, bytes(8)))

    def test_stale_tail_must_be_valid_before_it_can_be_ignored(self):
        stale = self.two[512:]
        view, info = self.prepare(_sources(self.one + stale, self.two))
        self.assertEqual(view, self.clean)
        self.assertEqual(info["applied"], 2)
        self.assertIn("older", info["logs"][0]["reason"])
        self.rejected(_sources(self.one + _flip(stale, -1), self.two), "body checksum")
        self.rejected(_sources(self.one + self.one[512:], self.two), "repeated")

    def test_invalid_reconstructed_bins_or_root_discard_prior_transaction(self):
        root, = unpack_from("<I", self.raw, 36)
        for offset, reason in ((0, "bin header"), (4, "bin header"), (8, "bin length"),
                               (root + 4, "root key")):
            with self.subTest(offset=offset):
                damaged = _flip(self.clean, 4096 + offset)
                last = logs._log("SYSTEM", self.raw, damaged, 61)
                self.rejected(_sources(last, self.two), reason)

    def test_growth_requires_full_page_coverage_even_with_matching_trailing_bytes(self):
        new_bin = bytearray(4096)
        pack_into("<4sII", new_bin, 0, b"hbin", 4096, 4096)
        pack_into("<i", new_bin, 32, 4096 - 32)
        grown = _base(self.clean + new_bin, 40, pack("<I", 8192))
        full = logs._log("SYSTEM", self.raw, grown, 61)
        view, info = self.prepare(_sources(full, self.two))
        self.assertEqual(info["state"], "replayed")
        self.assertEqual(view, grown)
        for suffix, reason in ((new_bin[:512], "gap"), (bytes(4096), "cover")):
            with self.subTest(reason=reason):
                raw = self.raw + suffix
                incomplete = logs._log("SYSTEM", raw, grown, 61)
                self.rejected(_sources(incomplete, self.two), reason, raw=raw)

    def test_cancellation_propagates_at_capture_replay_and_validation(self):
        checks = 0
        stop = None
        cancelled = InterruptedError("Cancelled")

        def check():
            nonlocal checks
            checks += 1
            if checks == stop:
                raise cancelled

        pair = _sources(self.one, self.two)
        self.prepare(pair, check=check)
        total = checks
        self.assertGreater(total, 3)
        for stop in range(1, total + 1):
            with self.subTest(stop=stop):
                checks = 0
                with self.assertRaises(InterruptedError) as raised:
                    self.prepare(pair, check=check)
                self.assertIs(raised.exception, cancelled)
