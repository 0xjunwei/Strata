"""Optional, explicit offline Volatility 3 runner. Never select code from an evidence path."""
import json
import os
import re
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory

PLUGINS = ("pslist.PsList", "psscan.PsScan", "pstree.PsTree", "dlllist.DllList",
           "sessions.Sessions", "handles.Handles", "svcscan.SvcScan", "malware.malfind.Malfind",
           "netscan.NetScan", "netstat.NetStat")
UNIX_PLUGINS = {"linux": ("linux.pslist.PsList", "linux.lsmod.Lsmod"),
                "macos": ("mac.pslist.PsList", "mac.lsmod.Lsmod")}
LIMIT = 128 * 1024 * 1024
TIMEOUT = 1800

# An isolated interpreter from the analyst's trusted installation. No package
# discovery in the capture directory. --offline also disables symbol downloads.
_WORKER = r"""
import datetime, json, sys, time
def offline(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
                 "socket.sendto", "subprocess.Popen", "os.system"):
        raise PermissionError("Offline analysis")
sys.addaudithook(offline)
if sys.argv[-1] == "mac.pslist.PsList":
    # Some upstream versions call fromtimestamp() without a timezone.
    # Refuse host-dependent rendering. Zone-free output remains undated.
    if hasattr(time, "tzset"):
        time.tzset()
    for stamp in (946684800, 962409600):
        if datetime.datetime.fromtimestamp(stamp) != datetime.datetime.fromtimestamp(
                stamp, datetime.timezone.utc).replace(tzinfo=None):
            raise RuntimeError("UTC worker required")
sys.argv[0] = "vol"
from volatility3 import cli, framework
from volatility3.framework import constants
class Output:
    def __init__(self):
        self.total = 0
        self.file = open("rows.csv", "xb")
    def write(self, text):
        raw = text.encode("utf-8")
        self.total += len(raw)
        if self.total > 134217728:
            raise ValueError("CSV limit")
        self.file.write(raw)
        return len(text)
    def flush(self):
        self.file.flush()
sys.stdout = Output()
cli.main()
sys.stdout.flush()
plugin = framework.list_plugins()[sys.argv[-1]]
with open("versions.json", "x") as f:
    json.dump([str(constants.PACKAGE_VERSION), ".".join(map(str, plugin.version))], f)
"""


def interpreter():
    path = Path(os.environ.get("STRATA_VOL_PYTHON", ""))
    if not path.is_absolute() or not path.is_file() or str(path).startswith(("//", "\\\\")):
        raise ValueError("Set STRATA_VOL_PYTHON to a trusted local Python with Volatility 3 and offline symbols.")
    return path


def run(python, capture, plugin, folder, check):
    if plugin in PLUGINS:
        qualified = "windows." + plugin
    elif any(plugin in allowed for allowed in UNIX_PLUGINS.values()):
        qualified = plugin
    else:
        raise ValueError("Unsupported memory plugin.")
    # Separate config, home and cache from both evidence and the user's profile.
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "LANG") if k in os.environ}
    env.update(dict.fromkeys(("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR", "APPDATA",
                              "LOCALAPPDATA", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"), str(folder)))
    env["TZ"] = "UTC0"
    args = [str(python), "-I", "-B", "-X", "utf8", "-c", _WORKER, "--offline", "-q",
            "--hide-columns", "Cmd", "Audit", "Hexdump", "Disasm", "Binary", "File output",
            "Load Arguments", "Taints",
            "--parallelism", "off", "--cache-path", str(folder.parent / "symbols"),
            "-r", "csv", "-f", str(capture), qualified]
    with subprocess.Popen(args, cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as child:
        start = time.monotonic()
        try:
            while child.poll() is None:
                check()
                if time.monotonic() - start > TIMEOUT:
                    raise ValueError("Plugin timed out")
                time.sleep(.1)
        finally:
            if child.poll() is None:
                child.kill()
        if child.returncode:
            raise ValueError("Plugin unavailable")
    with (folder / "versions.json").open() as f:
        version, revision = json.loads(f.read(160))
    if not all(isinstance(v, str) and re.fullmatch(r"[0-9.]{1,32}", v) for v in (version, revision)):
        raise ValueError("Invalid plugin version")
    csv = folder / "rows.csv"
    if not 0 < csv.stat().st_size <= LIMIT:
        raise ValueError("Invalid plugin output")
    return csv, version, revision


def analyze(db, capture, work, progress, system, digest):
    from . import case
    python = interpreter()
    if str(capture).startswith(("//", "\\\\")):
        raise ValueError("Select a local capture.")
    success = 0
    (work / "symbols").mkdir(mode=0o700)
    db.execute("CREATE TABLE IF NOT EXISTS memory_runs(source_id INTEGER PRIMARY KEY, report TEXT NOT NULL)")
    for plugin in (PLUGINS if system == "windows" else UNIX_PLUGINS[system]):
        progress.check()
        progress("Offline memory review · " + plugin, force=True)
        name = "windows." + plugin if system == "windows" else plugin
        label = name + ".csv"
        with TemporaryDirectory(dir=work) as tmp:
            try:
                csv, version, revision = run(python, capture, plugin, Path(tmp), progress.check)
            except (OSError, ValueError):
                reason = "Plugin unavailable, timed out or exceeded output limit. Check capture layout, offline symbols and versions."
                sid = db.execute("INSERT INTO sources(kind,path,issues,warnings) VALUES (?,?,1,?)",
                                 (case.MEMORY, label, json.dumps([reason]))).lastrowid
                info = {"Plugin": name, "Capture SHA-256": digest, "Status": "Failed"}
            else:
                info = {"Plugin": name, "Capture SHA-256": digest, "Volatility version": version,
                        "Plugin version": revision, "Mode": "Offline"}
                if plugin == "mac.pslist.PsList":
                    info["Worker timezone"] = "UTC requested and checked. Zone-free rows remain undated."
                sid = case.ingest(db, case.MEMORY, label, lambda: case._open_regular(csv), local=True,
                                  progress=progress, provenance=info)
                issues, = db.execute("SELECT issues FROM sources WHERE id=?", (sid,)).fetchone()
                info["Status"] = "Check warnings" if issues else "Parsed"
                if not issues or db.execute("SELECT 1 FROM events WHERE source_id=?", (sid,)).fetchone():
                    success += 1
            db.execute("INSERT INTO memory_runs VALUES (?,?)", (sid, json.dumps(info)))
    # A Unix case still contains the independent native scan and explicit
    # failure reports even if the capture cannot be layered with local symbols.
    if not success and system == "windows":
        raise ValueError("No Volatility plugin completed. Check the capture, installation and offline symbols.")
