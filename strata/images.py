"""Read-only access to raw, EWF1 and VMware disks. No host filesystem mounts."""
import hashlib
import os
import re
import struct
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import BinaryIO

from dissect.evidence.ewf import EWF
from dissect.ntfs import NTFS
from dissect.util.stream import RangeStream
from dissect.volume.disk import Disk as PartitionTable
from dissect.volume.exceptions import DiskError

from . import gpt

EWF_MAGIC = b"EVF\x09\r\n\xff\x00"
FLAT_WARNING = (
    "No matching VMware descriptor was found. STRATA inferred a single flat extent "
    "with logical sector 0 at byte 0 of this file. Verify the disk layout and completeness "
    "against the acquisition notes."
)


def _standalone_flat(path, header):
    """Allow a conventional base extent only when it has no container or descriptor."""
    if (header.startswith((b"KDMV", b"COWD", b"\xbe\xba\xfe\xca"))
            or re.match(rb"(?:#\s*Disk DescriptorFile|version\s*=|(?:RW|RDONLY|NOACCESS)\s+\d+)",
                        header.removeprefix(b"\xef\xbb\xbf").lstrip(), re.I)):
        return False
    if re.search(r"-[fs]\d{3,}\.vmdk$", path.name, re.I):
        raise ValueError("A split VMDK extent is incomplete. Select its descriptor")
    if not re.fullmatch(r".+-flat\.vmdk", path.name, re.I):
        return False
    descriptor = path.name[:-len("-flat.vmdk")] + ".vmdk"
    if any(item.name.casefold() == descriptor.casefold() for item in path.parent.iterdir()):
        raise ValueError(f"Matching VMDK descriptor present. Select {descriptor} to preserve its extent mapping")
    if path.stat().st_size % 512:
        raise ValueError("Standalone flat VMDK length is not a whole number of sectors")
    return True


def _at(stream, offset, size):
    stream.seek(offset)
    return stream.read(size)


def _ewf_end(path, expected):
    """Require forward section chains and validate the physical segment number.

    Dissect can skip unreadable segments. Check the chain before opening the set.
    """
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected regular E01 segment {path.name}")
    size = path.stat().st_size
    with path.open("rb") as f:
        header = f.read(13)
        if (len(header) != 13 or header[:8] != EWF_MAGIC
                or int.from_bytes(header[9:11], "little") != expected):
            raise ValueError(f"Invalid E01 header or out-of-order segment {path.name}")
        pos = 13
        while pos <= size - 76:
            section = _at(f, pos, 76)
            kind, following, length = struct.unpack_from("<16sQQ", section)
            kind = kind.rstrip(b"\0")
            if kind in (b"done", b"next"):
                return kind
            if following < pos + 76 or following > size or length > size - pos:
                break
            if kind == b"table":
                count = int.from_bytes(f.read(4), "little")
                if not count or count * 4 + 100 > length:
                    raise ValueError(f"Invalid E01 table at {path.name} offset {pos}")
            pos = following
    raise ValueError(f"Truncated or invalid E01 section chain in {path.name}")


def _ewf_parts(path):
    if path.suffix.lower() != ".e01":
        raise ValueError("Open an EWF1 set using its first .E01 file")
    # Only consecutive names from the same base. Avoid glob interpretation of evidence names.
    siblings = {}
    for item in path.parent.iterdir():
        if item.stem == path.stem and re.fullmatch(r"\.[e-z](?:\d\d|[a-z]{2})", item.suffix, re.I):
            siblings.setdefault(item.suffix.upper(), []).append(item)
    parts = []
    for i in range(1, 100 + 22 * 676):
        if i <= 99:
            suffix = f".E{i:02d}"
        else:
            block, pair = divmod(i - 100, 676)
            suffix = "." + chr(69 + block) + chr(65 + pair // 26) + chr(65 + pair % 26)
        choices = siblings.get(suffix, [])
        if len(choices) != 1:
            raise ValueError(f"Missing or ambiguous E01 segment {path.stem}{suffix}")
        part = choices[0]
        parts.append(part)
        if _ewf_end(part, i) == b"done":
            return parts
    raise ValueError("No final E01 segment found")


def _open_ewf(path, stack):
    parts = _ewf_parts(path)
    ewf = EWF(parts)

    def close():
        # Dissect manages a rolling cache of file handles for multipart images.
        for segment in ewf._segments.values():
            segment.fh.close()

    stack.callback(close)
    if len(ewf._segment_offsets) + 1 != len(parts):
        raise ValueError("E01 segment unreadable. Refusing to join an incomplete set")
    volume = ewf.volume
    sectors = volume.volume.total_sector_count
    if (not sectors or volume.sector_size not in (512, 1024, 2048, 4096)
            or not volume.sector_count or not ewf.size
            or sum(ewf.segment(i).chunk_count for i in range(len(parts))) != volume.chunk_count
            or not 0 <= ewf.size - sectors * volume.sector_size < ewf.chunk_size):
        raise ValueError("E01 chunk count or logical size mismatch")
    stream = ewf.open()
    # Avoid seeking a nonexistent segment when a buffered read reaches the final chunk.
    stream.align = ewf.chunk_size
    return RangeStream(stream, 0, sectors * volume.sector_size), parts


@dataclass(frozen=True)
class Volume:
    number: int
    offset: int
    size: int
    scheme: str
    serial: str
    filesystem: str = "NTFS"


def _volume_at(stream, disk_size, number, offset, size, scheme):
    if offset < 0 or offset + 512 > disk_size:
        return None
    boot = _at(stream, offset, 512)
    if boot[32:36] == b"NXSB" and offset+size <= disk_size and size >= 4096:
        return Volume(number, offset, size, scheme, "", "APFS")
    if boot[3:11] != b"NTFS    ":
        if size >= 2048 and offset + size <= disk_size:
            from .ext4 import probe
            uuid = probe(_at(stream, offset+1024, 1024), size)
            if uuid:
                return Volume(number, offset, size, scheme, uuid, "ext4")
        return None
    bps = int.from_bytes(boot[11:13], "little")
    count = int.from_bytes(boot[40:48], "little")
    if (len(boot) != 512 or bps not in (512, 1024, 2048, 4096) or not boot[13]
            or not count or count * bps > size or offset + size > disk_size):
        raise ValueError(f"Invalid or truncated NTFS volume at byte {offset}")
    serial = int.from_bytes(boot[72:80], "little")
    return Volume(number, offset, size, scheme, f"{serial:016X}")


def _volumes(stream, size, check):
    standalone = _volume_at(stream, size, 1, 0, size, "Standalone")
    if standalone:
        return [standalone], {}, None
    if _at(stream, 510, 2) != b"\x55\xaa":
        raise ValueError("No supported volume or partition table found")
    # Dissect follows the protective MBR. Only allow the header location
    # preflighted below so an alternate pointer cannot bypass those limits.
    mbr = _at(stream, 446, 64)
    if len(mbr) != 64:
        raise ValueError("Truncated partition table")
    for entry in range(0, 64, 16):
        if mbr[entry+4] == 0xee and struct.unpack_from("<I", mbr, entry+8)[0] != 1:
            raise ValueError("Unsupported protective MBR. Expected GPT header at LBA 1")
    for sector in (512, 4096):
        # Bound the iteration count even when a damaged GPT claims billions of entries.
        head = _at(stream, sector, 92)
        if head.startswith(b"EFI PART"):
            if len(head) < 92:
                raise ValueError("Truncated GPT")
            start, entries, stride = struct.unpack_from("<QII", head, 72)
            if not 1 <= entries <= 65536 or stride < 128 or start * sector + entries * stride > size:
                raise ValueError("Invalid GPT partition array")
        stream.seek(0)
        try:
            table = PartitionTable(stream, sector_size=sector)
        except DiskError:
            continue
        volumes, omitted = [], {}
        for part in table.partitions:
            check()
            # GPT last_lba is inclusive. Dissect 3.18 computes the difference alone.
            length = part.size + (sector if hasattr(part.raw, "last_lba") else 0)
            entry = _volume_at(stream, size, part.number, part.offset, length, type(table.scheme).__name__)
            if entry:
                volumes.append(entry)
            else:
                omitted[part.number] = part.offset, length
        if volumes:
            if len({v.number for v in volumes}.union(omitted)) != len(table.partitions):
                raise ValueError("Ambiguous partition numbering. Supply a standalone volume")
            return volumes, omitted, sector if type(table.scheme).__name__ == "GPT" else None
    raise ValueError("No readable volumes found. Check for encryption or an unsupported partition layout")


def _partition_warnings(scheme, omitted):
    # Table values are claims. Keep the inspection and case UI bounded.
    for i, (number, (offset, size)) in enumerate(omitted.items()):
        if i == 4:
            yield f"{len(omitted)-i} more {scheme} partitions omitted. Review the partition table separately."
            break
        yield (f"{scheme} partition {number} omitted · no supported volume detected. "
               f"Reported offset {offset:,} bytes · size {size:,} bytes.")


def _expand_apfs(image, check, omitted):
    """Retain existing partition numbers and allocate additional selectors for sibling volumes."""
    from .apfs import Reader
    next_number = max(v.number for v in image.volumes)+1
    volumes, warnings = [], []
    containers = 0
    for v in image.volumes:
        if v.filesystem != "APFS":
            volumes.append(v)
            continue
        containers += 1
        if containers > 16:
            raise ValueError("APFS container inspection limit exceeded")
        try:
            reader = Reader(RangeStream(image.stream, v.offset, v.size), check)
            choices = list(reader.volumes(warnings.append))
        except ValueError as exc:
            warnings.append(f"APFS partition {v.number} omitted · {exc}")
            continue
        for i, (slot, uuid, _) in enumerate(choices):
            scheme = f"{v.scheme} {v.number} · APFS slot {slot}"
            volumes.append(Volume(next_number if i else v.number, v.offset, v.size, scheme, uuid, "APFS"))
            if i:
                next_number += 1
    if not volumes:
        raise ValueError(warnings[0] if warnings else "No readable APFS volumes")
    # Preserve every non-conflicting selector. Simply shifting all siblings
    # could make a previously valid number open a different APFS volume.
    spare = max(next_number, max(omitted, default=0)+1)
    for i, volume in enumerate(volumes):
        if volume.number in omitted:
            volumes[i] = replace(volume, number=spare)
            spare += 1
    image.warnings += tuple(warnings)
    image.volumes = volumes


def _fingerprint(path):
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns


@dataclass
class Image:
    stream: BinaryIO
    format: str
    size: int
    parts: list[Path]
    volumes: list[Volume]
    warnings: tuple[str, ...] = ()
    member_name: str | None = None
    member_sha256: str | None = None
    gpt: dict | None = None

    def check_gpt(self, sector, check):
        if self.gpt and (previous := gpt.warning(self.gpt)):
            self.warnings = tuple(w for w in self.warnings if w != previous)
        self.gpt = gpt.inspect(self.stream, self.size, sector, check,
                               defer_backup=bool(self.member_name and self.member_sha256 is None))
        if note := gpt.warning(self.gpt):
            self.warnings += (note,)

    def verify_member(self, progress):
        if self.member_name and self.member_sha256 is None:
            self.member_sha256 = self.stream.verify(check=getattr(progress, "check", lambda: None),
                                                   progress=progress)
            if self.gpt:
                self.check_gpt(self.gpt["sector_bytes"], getattr(progress, "check", lambda: None))

    def select(self, number):
        if number is None and len(self.volumes) == 1:
            return self.volumes[0]
        for vol in self.volumes:
            if number == vol.number:
                return vol
        choices = ", ".join(str(v.number) for v in self.volumes)
        raise ValueError(f"Select one volume with --volume ({choices}). Use inspect for details")

    def filesystem(self, volume):
        if volume.filesystem != "NTFS":
            raise ValueError("This operation requires an NTFS volume.")
        try:
            return NTFS(RangeStream(self.stream, volume.offset, volume.size))
        except Exception as exc:
            raise ValueError(f"Cannot open NTFS volume {volume.number}: {exc}") from exc

    def metadata(self, volume, progress, *, hash_stream=None):
        self.verify_member(progress)
        parts = []
        for part in self.parts:
            size = part.stat().st_size
            progress(f"Hashing {part.name} ({size:,} bytes)")
            with part.open("rb") as fh:
                digest = (hash_stream(fh, size, part.name) if hash_stream else
                          hashlib.file_digest(fh, "sha256").hexdigest())
            parts.append({"name": part.name, "bytes": size, "sha256": digest})
        data = {"format": self.format, "disk_size": self.size, "parts": parts,
                "volume": volume.number, "offset": volume.offset, "size": volume.size,
                "serial": volume.serial, "scheme": volume.scheme, "warnings": list(self.warnings)}
        if self.gpt:
            data["gpt"] = self.gpt
        if volume.filesystem != "NTFS":
            data["filesystem"] = volume.filesystem
        if self.member_name:
            data["member"] = {"name": self.member_name, "sha256": self.member_sha256,
                              "crc32": self.stream.crc32, "bytes": self.size}
        return data


@contextmanager
def open_image(path, fmt="auto", *, progress=None):
    path = Path(path).absolute()
    if path.is_symlink() or not path.is_file():
        raise ValueError("Supply a regular disk image file, not a device or symlink")
    first = _fingerprint(path)
    with ExitStack() as stack:
        try:
            with path.open("rb") as probe:
                header = probe.read(512)
            suffix = path.suffix.casefold()
            if fmt == "auto":
                if header.startswith(EWF_MAGIC) or suffix in (".e01", ".ex01"):
                    fmt = "e01"
                elif suffix == ".zip" or header.startswith(b"PK\x03\x04"):
                    fmt = "zip"
                elif (suffix == ".vmdk" or header.startswith((b"KDMV", b"COWD"))
                      or header.lstrip().startswith(b"# Disk DescriptorFile")):
                    fmt = "vmdk"
                else:
                    fmt = "raw"
            member_name = None
            inferred = fmt == "vmdk" and _standalone_flat(path, header)
            if fmt == "e01":
                stream, parts = _open_ewf(path, stack)
                label = "E01"
            elif fmt == "zip":
                from .zipdisk import open_zip
                stream, member_name = open_zip(path, stack)
                parts = [path]
                inferred = member_name.casefold().endswith("-flat.vmdk")
                label = "ZIP (flat VMDK, inferred)" if inferred else "ZIP (raw)"
            elif fmt == "raw" or inferred:
                stream = stack.enter_context(path.open("rb"))
                parts, label = [path], "VMDK (flat, inferred)" if inferred else "Raw"
            elif fmt == "vmdk":
                from .vmdk import open_vmdk
                stream, parts = open_vmdk(path, stack)
                label = "VMDK"
            else:
                raise ValueError(f"Unknown image format {fmt}")
            before = [_fingerprint(p) for p in parts]
            size = stream.seek(0, os.SEEK_END)
            image = Image(stream, label, size, parts, [], (FLAT_WARNING,) if inferred else (), member_name)
        except (ValueError, OSError):
            raise
        except Exception as exc:
            raise ValueError(f"Unable to open {fmt} image: {exc}") from exc
        from .case import ImportCancelled

        # Import builds the DEFLATE index during the cancellable integrity pass.
        # Inspect only reads the ranges needed to identify supported volumes.
        if progress is not None:
            image.verify_member(progress)
        try:
            check = getattr(progress, "check", lambda: None)
            image.volumes, omitted, sector = _volumes(stream, size, check)
            if sector:
                image.check_gpt(sector, check)
            image.warnings += tuple(_partition_warnings(image.volumes[0].scheme, omitted))
            if any(v.filesystem == "APFS" for v in image.volumes):
                _expand_apfs(image, check, omitted)
            if inferred and any(v.filesystem == "NTFS" and _at(stream, v.offset + 510, 2) != b"\x55\xaa"
                                for v in image.volumes):
                raise ValueError("Invalid NTFS boot signature in standalone flat VMDK")
        except (ValueError, OSError, ImportCancelled):
            raise
        except Exception as exc:
            raise ValueError(f"Unable to open {fmt} image: {exc}") from exc
        yield image
        if first != _fingerprint(path) or before != [_fingerprint(p) for p in parts]:
            raise ValueError("Image components changed during import. Case discarded")
