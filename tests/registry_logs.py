"""Deterministic REGF and HvLE inputs. LOG2 precedes LOG1 in transaction order."""
import codecs
from struct import pack_into

from strata import sample, sample_registry as reg
from strata.readers import RECENT


ORIGINAL = reg.EXAMPLE
INTERMEDIATE = r"C:\Tools\updated.exe"
RECOVERED = r"C:\Tools\current.exe"
NAMES = ("SYSTEM", "SOFTWARE", "NTUSER.DAT")


_header = reg.transaction_header
_log = reg.transaction_log


def _system(path):
    return reg.hive({
        "Select": {"Current": 1},
        reg.SERVICE: {"DisplayName": "Example Service", "ImagePath": path, "Start": 2, "Type": 16},
    })


def _software(path):
    # The profile moves in transaction 60 only. Applying LOG1 alone must lose that change.
    return reg.hive({
        reg.PROFILE: {"ProfileImagePath": r"C:\Users\Casey" if path == ORIGINAL else r"C:\Users\Robin"},
        reg.RUN: {"ExampleMonitor": path},
    })


def _ntuser(path):
    activity = bytearray(72)
    pack_into("<I", activity, 4, 1)
    pack_into("<Q", activity, 60, sample.stamp("09:10"))
    return reg.hive({
        RECENT: {"0": (path.split("\\")[-1] + "\0").encode("utf-16-le")},
        reg.COUNT: {codecs.encode(path, "rot_13"): bytes(activity)},
        reg.USER_RUN: {"CaseyNotes": path},
    })


_BUILD = {"SYSTEM": _system, "SOFTWARE": _software, "NTUSER.DAT": _ntuser}


def expected(name):
    """Construct the final clean hive directly, without running the replay engine."""
    after = _BUILD[name](RECOVERED)
    return _header(after, name, 61, 61) + after[512:]


def _chain(name, secondary):
    before, middle, after = (_BUILD[name](path) for path in (ORIGINAL, INTERMEDIATE, RECOVERED))
    raw = _header(before, name, secondary + 1, secondary) + before[512:]
    return raw, _log(name, middle, after, 61), _log(name, before, middle, 60)


def system(*, secondary=60):
    return _chain("SYSTEM", secondary)


def software(*, secondary=60):
    return _chain("SOFTWARE", secondary)


def ntuser(*, secondary=60):
    return _chain("NTUSER.DAT", secondary)


def files(name="SYSTEM", *, secondary=60):
    """Map the primary hive and its sibling log filenames to file contents."""
    return dict(zip((name, name + ".LOG1", name + ".LOG2"), _chain(name, secondary)))
