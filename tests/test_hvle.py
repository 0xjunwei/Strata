import io
import struct
import unittest

from strata import hvle


_BASE = bytes(512)
_DATA = b"x" * 512


def transaction(sequence=3, *, flags=1, bins=4096, pages=((0, _DATA),),
                size=None, count=None, padding=0):
    descriptors = b"".join(struct.pack("<II", offset, len(data)) for offset, data in pages)
    body = descriptors + b"".join(data for _, data in pages)
    body += b"\xa5" * ((-40 - len(body)) % 512 + padding)
    header = struct.pack("<4s5IQ", b"HvLE", len(body) + 40 if size is None else size,
                         flags, sequence, bins, len(pages) if count is None else count,
                         hvle.marvin32(body))
    return header + struct.pack("<Q", hvle.marvin32(header)) + body


def entries(*records):
    return hvle.iter_entries(io.BytesIO(_BASE + b"".join(records)))


class ChecksumTests(unittest.TestCase):
    def test_registry_header_vector(self):
        # Published header fields and observed second hash from Notatin.
        # https://github.com/strozfriedberg/notatin/blob/main/src/transaction_log.rs#L710-L717
        raw = struct.pack("<4s5IQ", b"HvLE", 11776, 1, 4064, 16445440, 2, 9224533926344046332)
        self.assertEqual(hvle.marvin32(raw), 17775315420625959254)

    def test_independent_tail_and_multiblock_vectors(self):
        # https://github.com/strozfriedberg/notatin/blob/main/src/marvin32.rs#L77-L113
        for raw, digest in (
            (b"", 0x30ED35C100CD3C7D),
            (b"\xaf", 0x48E73FC77D75DDC1),
            (b"\xe7\x0f", 0xB5F6E1FC485DBFF8),
            (b"\x37\xf4\x95", 0xF0B07C789B8CF7E8),
            (bytes(range(256)), 0x7DFCAB33FCEAD72C),
        ):
            with self.subTest(length=len(raw)):
                self.assertEqual(hvle._marvin(raw, 0x004FB61A001BDBCC, lambda: None), digest)


class EntryTests(unittest.TestCase):
    def test_descriptor_order_flags_padding_and_uint32_rollover(self):
        pages = ((3584, b"z" * 512), (0, _DATA * 2), (1024, b"y" * 512))
        first = transaction(0xFFFFFFFF, pages=pages, padding=4096)
        second = transaction(0, flags=0)
        stream = io.BytesIO(_BASE + first + second + bytes(512) + transaction(1))
        stream.seek(231)
        self.assertEqual(list(hvle.iter_entries(stream)), [
            hvle.Entry(512, 0xFFFFFFFF, 1, len(first), 4096, pages),
            hvle.Entry(512 + len(first), 0, 0, len(second), 4096, ((0, _DATA),)),
        ])

    def test_eof_and_short_reads(self):
        class PartialReader(io.BytesIO):
            def read(self, size):
                return super().read(min(11, size))

        self.assertEqual(list(entries()), [])
        self.assertEqual(list(entries(b"other data")), [])
        stream = PartialReader(_BASE + transaction())
        self.assertEqual(list(hvle.iter_entries(stream)), list(entries(transaction())))
        for length in (1, 3, 4, 39, 40, 511, 1023):
            with self.subTest(length=length), self.assertRaisesRegex(ValueError, "Truncated"):
                list(entries(transaction()[:length]))

    def test_checksums_cover_header_stored_hash_descriptors_pages_and_padding(self):
        for offset in (12, 24, 32, 40, 48, -1):
            damaged = bytearray(transaction(4))
            damaged[offset] ^= 0x80
            part = "header" if 0 <= offset < 40 else "body"
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, part + " checksum"):
                list(entries(transaction(5), damaged))

    def test_structural_damage_despite_valid_checksums(self):
        for options, reason in (
            (dict(size=0), "entry size"),
            (dict(size=1025), "entry size"),
            (dict(size=0xFFFFFE00), "entry size"),
            (dict(flags=2), "flags"),
            (dict(bins=0), "bins size"),
            (dict(bins=4608), "bins size"),
            (dict(bins=0xFFFFF000), "bins size"),
            (dict(count=0), "page count"),
            (dict(count=2), "page count"),
            (dict(count=0xFFFFFFFF), "page count"),
            (dict(pages=((0, b""),), padding=512), "alignment or length"),
            (dict(pages=((0, b"x" * 513),)), "alignment or length"),
            (dict(pages=((1, _DATA),)), "alignment or length"),
            (dict(pages=((0xFFFFFE00, _DATA),)), "exceeds hive bins"),
            (dict(pages=((3584, _DATA * 2),)), "exceeds hive bins"),
            (dict(pages=((512, _DATA), (0, _DATA * 2))), "Overlapping"),
            (dict(pages=((0, _DATA), (0, _DATA))), "Overlapping"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                list(entries(transaction(**options)))

    def test_missing_page_bytes(self):
        damaged = bytearray(transaction())
        struct.pack_into("<I", damaged, 44, 1024)
        struct.pack_into("<Q", damaged, 24, hvle.marvin32(damaged[40:]))
        struct.pack_into("<Q", damaged, 32, hvle.marvin32(damaged[:32]))
        with self.assertRaisesRegex(ValueError, "page exceeds entry size"):
            list(entries(damaged))

    def test_sequence_failures_yield_only_the_valid_prefix(self):
        for previous, sequence, error, reason in (
            (3, 2, hvle.StaleEntry, "backward"),
            (0, 0xFFFFFFFF, hvle.StaleEntry, "backward"),
            (4, 4, ValueError, "repeated"),
            (1, 3, ValueError, "gap"),
            (0xFFFFFFFF, 1, ValueError, "gap"),
            (0, 0x80000000, ValueError, "Ambiguous"),
        ):
            iterator = entries(transaction(previous), transaction(sequence))
            self.assertEqual(next(iterator).sequence, previous)
            with self.subTest(previous=previous, sequence=sequence):
                with self.assertRaisesRegex(error, reason) as raised:
                    next(iterator)
                self.assertIs(type(raised.exception), error)

    def test_bounded_reads_and_cancellation_during_hash(self):
        class BoundedReader(io.BytesIO):
            def read(self, size):
                if not 0 < size <= 65536:
                    raise AssertionError("Unbounded read")
                return super().read(size)

        raw = _BASE + transaction(padding=131072)
        stream = BoundedReader(raw)
        cancelled = ValueError("Cancelled")
        calls = 0

        def check():
            nonlocal calls
            if stream.tell() == len(raw):
                calls += 1
                if calls == 2:
                    raise cancelled

        with self.assertRaises(ValueError) as raised:
            list(hvle.iter_entries(stream, check=check))
        self.assertIs(raised.exception, cancelled)
