"""Compare exactly the observations exposed by one reader, across two hive views."""
import json
from .readers import target_name

PENDING = "Hive has pending transactions. LOG files were not replayed"
KEY_TIMES = {"Key last write (UTC)", "Key last write (shared)", "Key last write FILETIME",
             "Key last write FILETIME status"}
MAX_RECORDS = 25000
MAX_BYTES = 16 * 1024 * 1024
MAX_EXAMPLES = 20


class Unavailable(Exception):
    """Stop the optional comparison without interrupting normal evidence import."""


def _fields(path, action, meta, time):
    return {"Target": path, "Activity": action, "Time (UTC)": time, **meta}


class Comparison:
    """Withhold differences if one of the views is incomplete or ambiguous.

    The report belongs to a single source and artifact family. Only differing
    fields reach the case, with the same omissions as the production reader.
    """

    def __init__(self, check):
        self.check = check
        self.remaining = MAX_BYTES
        self.main = {}
        self.seen = set()
        self.edits = []
        self.counts = dict(unchanged=0, changed=0, key_time_only=0, replay_only=0)
        self.reason = None

    def _limit(self, count, size):
        self.check()
        self.remaining -= size
        if count > MAX_RECORDS or self.remaining < 0:
            raise Unavailable("Comparison exceeds the per-reader record or memory limit.")

    def baseline(self, path, action, locator, meta, identity=None, time=None):
        if not target_name(path) or "\0" in path:
            raise Unavailable("Invalid main hive target.")
        if not locator or locator in self.main:
            raise Unavailable("The main hive has missing or duplicate record locators.")
        data = _fields(path, action, meta, time)
        self._limit(len(self.main) + 1, len(locator) + len(json.dumps(data)))
        self.main[locator] = data

    def main_warning(self, message):
        self.check()
        if message != PENDING:
            raise Unavailable("The main hive reader reported a warning. Compare the sources manually.")

    def stop(self, reason):
        if not self.reason:
            self.reason = reason
            self.main.clear()
            self.edits.clear()
            self.seen.clear()

    def observe(self, row_id, path, action, locator, meta, time):
        if self.reason:
            return
        if not locator or locator in self.seen:
            self.stop("The replayed hive has missing or duplicate record locators.")
            return
        try:
            self._limit(len(self.seen) + 1, len(locator) + len(json.dumps(_fields(path, action, meta, time))))
        except Unavailable as exc:
            self.stop(str(exc))
            return
        self.seen.add(locator)
        before = self.main.pop(locator, None)
        if before is None:
            self.counts["replay_only"] += 1
            self.edits.append((row_id, {"Hive comparison": "Replay only"}))
            return
        after = _fields(path, action, meta, time)
        keys = sorted(k for k in before.keys() | after.keys()
                      if k not in before or k not in after or before[k] != after[k])
        if "Target" in keys and any(k in keys and before.get(k) == before["Target"]
                                    and after.get(k) == after["Target"] for k in ("Image path", "Profile path")):
            keys.remove("Target")
        if not keys:
            self.counts["unchanged"] += 1
            return
        stamp = KEY_TIMES.issuperset(keys)
        self.counts["key_time_only" if stamp else "changed"] += 1
        self.edits.append((row_id, {
            "Hive comparison": "Key timestamp differs" if stamp else "Fields differ",
            "Main hive fields": {k: before[k] for k in keys if k in before},
            "Replayed fields": {k: after[k] for k in keys if k in after},
        }))

    def finish(self, db):
        if self.reason:
            return dict(state="unavailable", reason=self.reason)
        # Defer edits until both reads have completed without other warnings.
        for row_id, extra in self.edits:
            self.check()
            details, = db.execute("SELECT details FROM events WHERE id=?", (row_id,)).fetchone()
            db.execute("UPDATE events SET details=? WHERE id=?", (json.dumps({**json.loads(details), **extra}), row_id))
        return dict(state="compared", main_only=len(self.main),
                    main_only_locators=sorted(self.main)[:MAX_EXAMPLES], **self.counts)
