"""Export a verified allocated Recycle Bin companion without using stored paths."""
import hashlib
import json
import re
from contextlib import ExitStack, closing
from tempfile import TemporaryDirectory
from pathlib import Path

from . import case, review
from .manager import readonly


def recover(database, event, source, output):
    if (output.suffix.lower() != ".bin" or ":" in output.name or output.exists() or output.is_symlink()
            or output.parent.resolve() == source.parent.resolve()):
        raise ValueError("Choose a new .bin in a separate private output directory.")
    with closing(readonly(database)) as db:
        row = db.execute("""SELECT e.details, s.sha256 FROM events e JOIN sources s ON e.source_id=s.id
            WHERE e.id=? AND s.kind='Recycle Bin' AND e.action='Sent to Recycle Bin'""", (event,)).fetchone()
        if not row or not (data := review.unique_metadata(row[0])):
            raise ValueError("Select a Recycle Bin case record.")
        reference = data.get("Paired $R NTFS reference")
        if reference:
            image_info, = db.execute("SELECT image FROM provenance").fetchone()
            image_info = json.loads(image_info, object_pairs_hook=review.distinct_fields)
    expected, size = data.get("Paired $R SHA-256"), data.get("Paired $R bytes")
    if (not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected)
            or type(size) is not int or not 0 <= size <= 256*1024**2):
        raise ValueError("No verified, uniquely paired content for this record.")
    with TemporaryDirectory(dir=output.parent) as temp:
        staging = Path(temp) / "content"
        with ExitStack() as stack:
            if reference:
                match = re.fullmatch(r"ntfs:([0-9]{1,15}):([0-9]{1,5})", reference)
                if not match:
                    raise ValueError("Invalid paired file reference.")
                image = stack.enter_context(case.open_image(source))
                volume = image.select(image_info["volume"])
                current = image.metadata(volume, lambda _: None)
                if any(current[k] != image_info[k] for k in ("parts", "serial", "size", "offset")):
                    raise ValueError("Image provenance differs from the indexed case.")
                if "shadow" in image_info:
                    fs = case.ntfs_history.snapshot(image, volume, image_info["shadow"]["id"], stack, current)
                else:
                    fs = image.filesystem(volume)
                record = fs.mft.get(int(match[1]))
                if (not (record.header.Flags & 1) or record.header.SequenceNumber != int(match[2])
                        or record.is_reparse_point()):
                    raise ValueError("The paired file reference is no longer usable.")
                stream = stack.enter_context(closing(record.open()))
            else:
                if source.name != data.get("Paired $R in folder") or case._link(source):
                    raise ValueError("Select the original extracted $R file.")
                stream = stack.enter_context(case._open_regular(source))
            digest = hashlib.sha256()
            total = 0
            staging.touch(mode=0o600)
            with staging.open("wb") as dest:
                while chunk := stream.read(1024*1024):
                    total += len(chunk)
                    if total > size:
                        raise ValueError("Companion size mismatch.")
                    digest.update(chunk)
                    dest.write(chunk)
            if total != size or digest.hexdigest() != expected:
                raise ValueError("Companion verification failed. No file exported.")
        case._publish(staging, output, case._Progress())
    return {"record": event, "metadata_sha256": row[1], "bytes": size, "sha256": expected,
            "original_size_matches": data.get("Paired size matches")}
