"""Validate a single gzip member before exposing any Linux log records."""
from hashlib import sha256
from io import BytesIO
import zlib

MAX_INPUT = 64 << 20
MAX_LOG = 96 << 20
MAX_TOTAL = 512 << 20
_BLOCK = 64 << 10
PREFIX = "Gzip · decoded log · "


class InvalidLog(ValueError):
    """An expected validation failure containing only a safe diagnostic."""


def decode(stream, size, digest, progress):
    """Bound both directions and charge even invalid streams against the import budget."""
    if size > MAX_INPUT:
        raise InvalidLog("Gzip input exceeds 64 MiB. No records indexed.")
    if not progress.gzip_remaining:
        raise InvalidLog("Gzip import budget exhausted. No records indexed.")
    member = zlib.decompressobj(16 + zlib.MAX_WBITS)
    encoded, decoded = sha256(), sha256()
    output = BytesIO()
    remaining = size
    # Ignore embedded filenames, comments and modification times. zlib verifies the
    # header, DEFLATE data, CRC32 and ISIZE before reporting end of member.
    try:
        while remaining:
            progress.check()
            chunk = stream.read(min(_BLOCK, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            encoded.update(chunk)
            while chunk:
                progress.check()
                limit = min(_BLOCK, MAX_LOG - output.tell() + 1, progress.gzip_remaining + 1)
                block = member.decompress(chunk, limit)
                if len(block) > progress.gzip_remaining:
                    progress.gzip_remaining = 0
                    raise InvalidLog("Gzip import budget exceeded. No records indexed.")
                progress.gzip_remaining -= len(block)
                if output.tell() + len(block) > MAX_LOG:
                    raise InvalidLog("Decoded gzip log exceeds 96 MiB. No records indexed.")
                decoded.update(block)
                output.write(block)
                if member.eof and (member.unused_data or remaining):
                    raise InvalidLog("Multiple gzip members or trailing data. No records indexed.")
                chunk = member.unconsumed_tail
    except zlib.error:
        raise InvalidLog("Invalid gzip data or checksum. No records indexed.") from None
    if not member.eof:
        raise InvalidLog("Incomplete gzip member. No records indexed.")
    if remaining or stream.read(1) or encoded.hexdigest() != digest:
        raise InvalidLog("Gzip input changed during import. No records indexed.")
    fields = {"Compression": "gzip", "Hash scope": "Original gzip file",
              "Decoded bytes": output.tell(), "Decoded SHA-256": decoded.hexdigest()}
    output.seek(0)
    return output, fields
