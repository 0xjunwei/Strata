"""Local analyst notes bound to an exact read-only STRATA case."""
import hashlib
import json
import os
import sqlite3
import stat
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, case, instants, review, timeline

MAX_FINDINGS = 500
MAX_NOTE = 4000
_BOOK_ID = 0x46544E42  # FTNB in the SQLite application ID field
_SUFFIXES = ("-wal", "-shm", "-journal")


def _check_id(value):
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError("Choose a valid case record.")


def records(db, ids):
    """Return timeline records in chronological order, ignoring unknown IDs."""
    ids = tuple(ids)
    if not ids:
        return []
    if len(ids) > MAX_FINDINGS:
        raise ValueError(f"Choose up to {MAX_FINDINGS} records.")
    for value in ids:
        _check_id(value)
    # Reuse the timeline projection, including its fallback for pre-path cases.
    select = timeline._filter(db, {})[0]
    slots = ",".join("?" for _ in ids)
    result = case.event_rows(db, f"SELECT * FROM ({select}) WHERE id IN ({slots}) "
                           f"ORDER BY time IS NULL, {instants.order(db, 'time')}, id", ids)
    for row in result:
        row["details"] = review.record_details(row["kind"], row["details"])
        if not isinstance(row["details"], dict):
            raise ValueError("Invalid details for this case record.")
    return result


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _case_stamp(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Choose an original case file.")
    if any(os.path.lexists(str(path) + suffix) for suffix in _SUFFIXES):
        raise ValueError("Findings require a closed case without a SQLite journal or WAL.")
    return _stamp(info)


def _changed():
    raise ValueError("The case changed. Reopen Findings and verify the record before saving.")


def _now():
    return datetime.now(timezone.utc).isoformat()


class Notebook:
    """One library stores notes and record IDs only. Source data stays in the case."""

    def __init__(self, library):
        self.path = Path(library).absolute() / ".findings.sqlite"
        self._cache = {}
        self._lock = threading.Lock()

    def _digest(self, path, stamp, editing):
        cached = self._cache.get(path)
        with path.open("rb") as stream:
            # Windows can report different device IDs and timestamps through
            # lstat and fstat. Track both independently, including on cache hits.
            opened = _stamp(os.fstat(stream.fileno()))
            if _case_stamp(path) != stamp:
                _changed()
            if cached and cached[:2] == (stamp, opened):
                return cached[2]
            if opened != stamp:
                # Confirm the path still opens the file we are about to hash
                # using a like-for-like comparison of two open handles.
                with path.open("rb") as current:
                    if _stamp(os.fstat(current.fileno())) != opened or _case_stamp(path) != stamp:
                        _changed()
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if _stamp(os.fstat(stream.fileno())) != opened or _case_stamp(path) != stamp:
                _changed()
        if cached and editing and cached[2] != digest:
            _changed()
        self._cache[path] = stamp, opened, digest
        return digest

    @contextmanager
    def _store(self, editing, creating):
        new = not os.path.lexists(self.path)
        if new and not creating:
            yield None
            return
        if new:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        for suffix in ("", *_SUFFIXES):
            file = Path(str(self.path) + suffix)
            if os.path.lexists(file):
                info = file.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
                    raise ValueError("The findings database must use regular, unlinked files.")
        mode = "rw" if editing else "ro"
        with closing(sqlite3.connect(self.path.as_uri() + f"?mode={mode}", uri=True)) as db, db:
            db.execute("PRAGMA trusted_schema=OFF")
            if new:
                db.execute("BEGIN IMMEDIATE")
                db.execute(f"PRAGMA application_id={_BOOK_ID}")
                db.execute("""CREATE TABLE notes (
                    digest TEXT, event_id INTEGER, note TEXT NOT NULL, saved_utc TEXT NOT NULL,
                    PRIMARY KEY (digest, event_id)
                ) WITHOUT ROWID""")
                # Keep the schema valid if the first note is rolled back.
                db.commit()
            elif db.execute("PRAGMA application_id").fetchone()[0] != _BOOK_ID:
                raise ValueError("The library contains an unrecognized findings database.")
            if editing:
                db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _findings(source, db, digest):
        if db is None:
            return []
        rows = db.execute("SELECT event_id, note, saved_utc FROM notes WHERE digest=? LIMIT ?",
                          (digest, MAX_FINDINGS + 1))
        notes = {key: (text, saved) for key, text, saved in rows}
        if len(notes) > MAX_FINDINGS:
            raise ValueError(f"Save up to {MAX_FINDINGS} findings per case.")
        events = records(source, notes)
        if len(notes) != len(events):
            raise ValueError("A saved finding could not be matched to a case record.")
        return [{"record": event, "note": notes[event["id"]][0], "saved_utc": notes[event["id"]][1]}
                for event in events]

    def _review(self, path, record_id=None, note=None, *, report=False, inventory=True):
        path = Path(path).absolute()
        if path.resolve() in {Path(str(self.path) + s).resolve() for s in ("", *_SUFFIXES)}:
            raise ValueError("The case and findings database must be separate files.")
        editing = record_id is not None
        with self._lock:
            stamp = _case_stamp(path)
            digest = self._digest(path, stamp, editing)
            uri = path.as_uri() + "?mode=ro&immutable=1"
            with closing(sqlite3.connect(uri, uri=True)) as source:
                source.execute("PRAGMA trusted_schema=OFF")
                source.execute("PRAGMA query_only=ON")
                if editing and not source.execute("SELECT 1 FROM events WHERE id=?", (record_id,)).fetchone():
                    raise ValueError("This case record is unavailable.")
                with self._store(editing, note is not None) as db:
                    if editing and db is not None:
                        if note is None:
                            db.execute("DELETE FROM notes WHERE digest=? AND event_id=?", (digest, record_id))
                        else:
                            db.execute("INSERT OR REPLACE INTO notes VALUES (?, ?, ?, ?)",
                                       (digest, record_id, note, _now()))
                    result = {"case_sha256": digest, "findings": self._findings(source, db, digest)}
                    if report:
                        context = case.summary(source) if inventory else {
                            "demo": bool(source.execute("SELECT demo FROM info").fetchone()[0])}
                        result.update(strata=__version__, exported_utc=_now(), case=context)
                    if _case_stamp(path) != stamp:
                        _changed()
                    return result

    def list(self, path):
        return self._review(path)

    def save(self, path, record_id, note):
        _check_id(record_id)
        if not isinstance(note, str) or len(note) > MAX_NOTE or "\0" in note:
            raise ValueError(f"Use up to {MAX_NOTE:,} characters for a note.")
        return self._review(path, record_id, note)

    def remove(self, path, record_id):
        _check_id(record_id)
        return self._review(path, record_id)

    def report(self, path, *, inventory=True):
        return self._review(path, report=True, inventory=inventory)
