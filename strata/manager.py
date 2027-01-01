"""Local case library, image inspection and one cancellable import per window."""
from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import threading
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

from . import case, folder_coverage, jobs, sample
from .images import open_image
from .library import DEFAULT_RECENT_LIMIT, MAX_RECENT_LIMIT

PROJECT = Path(__file__).resolve().parents[1]
MAX_HISTORY_BYTES = 128 * 1024


def default_library():
    if os.environ.get("STRATA_STANDALONE") == "1" or getattr(sys, "frozen", False):
        primary = Path.home() / "STRATA Cases"
        previous = Path.home() / "Filetrail Cases"
        if not primary.exists() and previous.is_dir() and not previous.is_symlink():
            return previous
        return primary
    return PROJECT / "cases"


def picker(mode):
    """Run the native dialog in its own main thread, outside the HTTP worker."""
    if mode not in ("case", "image", "folder", "directory", "memory"):
        raise ValueError("Unknown picker mode")
    app = PROJECT / "STRATA.app/Contents/MacOS/STRATA"
    if sys.platform == "darwin" and app.is_file():
        argv = [str(app), "--pick", mode]
    else:
        flags = ["-I", "-B"] if os.environ.get("STRATA_STANDALONE") == "1" else []
        argv = [sys.executable, *flags, "-m", "strata.dialogs", mode]
    proc = subprocess.run(argv, cwd=PROJECT, stdin=subprocess.DEVNULL, capture_output=True)
    if proc.returncode or not proc.stdout:
        raise ValueError("The native file picker is unavailable. Paste a local path instead.")
    return json.loads(proc.stdout)


def path_from(value):
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError("Choose a local path.")
    p = Path(value).expanduser()
    if not p.is_absolute():
        raise ValueError("Use a full path, including the drive or starting slash.")
    return p


def case_name(title):
    if not isinstance(title, str):
        raise ValueError("Enter a case name.")
    title = title.strip()
    if (not title or len(title) > 100 or title.startswith(".") or title.endswith(".")
            or re.search(r'[\x00-\x1f<>:"/\\|?*]', title)
            or re.fullmatch(r"CON|AUX|PRN|NUL|(?:COM|LPT)[1-9]", title.split(".")[0], re.I)):
        raise ValueError("Use a valid case name of 1–100 characters without path separators or reserved symbols.")
    return title


def readonly(path):
    # CLI case arguments can be relative. Path.as_uri needs an absolute path
    # and escapes filename characters that would change the SQLite URI.
    db = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    return db


def _stamp(parts):
    result = []
    for p in parts:
        st = p.lstat()
        result.append((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
    return result


def _registry_stamp(hives):
    """Check the names and metadata of adjacent logs, including additions after inspection."""
    logs = sorted(p for folder in {folder for folder, _ in hives} for p in folder.iterdir()
                  if (folder, case.HIVE_LOGS.get(p.name.casefold())) in hives
                  and not case._link(p) and p.is_file())
    return list(zip(logs, _stamp(logs)))


def _history_stamp(folders):
    """Remember exact sibling names, including case variants and newly ambiguous pairs."""
    entries = {}
    for folder, main in folders:
        if case._link(folder):
            raise ValueError("History folder changed. Inspect the evidence again.")
        entries[folder, main] = case._history_inventory(folder, main)
    return entries


class Manager:
    def __init__(self, library=None, *, recent_limit=DEFAULT_RECENT_LIMIT):
        if type(recent_limit) is not int or not 0 <= recent_limit <= MAX_RECENT_LIMIT:
            raise ValueError(f"Recent case limit must be an integer from 0 to {MAX_RECENT_LIMIT}.")
        self.recent_limit = recent_limit
        self.library = Path(library or default_library()).absolute()
        self.history_file = self.library / ".recent.json"
        self.lock = threading.RLock()
        self.views = {}
        self.selections = {}
        self.memory_choices = {}
        self.temp = TemporaryDirectory(prefix="strata-demo-")
        self.job = None
        self.worker = None
        self.stop = threading.Event()
        self.closing = False
        self.notice = ""

    def close(self):
        with self.lock:
            self.closing = True
            self.stop.set()
            worker = self.worker
        if worker:
            worker.join()
        self.temp.cleanup()

    def _history(self):
        if not self.recent_limit:
            return []
        try:
            info = self.history_file.lstat()
        except FileNotFoundError:
            return []
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_HISTORY_BYTES:
            raise ValueError("Invalid recent case file.")
        entries = json.loads(self.history_file.read_text(encoding="utf-8"))
        if not isinstance(entries, list):
            raise ValueError("Invalid recent case list.")
        return [e for e in entries if isinstance(e, dict) and
                all(isinstance(e.get(k), str) for k in ("path", "title"))][:MAX_RECENT_LIMIT]

    def recent(self):
        try:
            return self._history()[:self.recent_limit]
        except (OSError, ValueError, RecursionError):
            return []

    def _remember(self, path, title=None):
        if not self.recent_limit:
            return
        try:
            # Forget only the requested case, even if a prior launch showed more.
            entries = [e for e in self._history() if e["path"] != str(path)]
            if title:
                entries.insert(0, {"path": str(path), "title": title})
                entries = entries[:self.recent_limit]
            text = json.dumps(entries)
            if len(text) > MAX_HISTORY_BYTES:
                raise ValueError("Recent case list too large.")
            self.library.mkdir(mode=0o700, parents=True, exist_ok=True)
            with NamedTemporaryFile("w", dir=self.library, encoding="utf-8", delete=False) as f:
                f.write(text)
            os.replace(f.name, self.history_file)
        except (OSError, ValueError, RecursionError):
            self.notice = "Recent cases could not be saved. Your case database is unaffected."

    def state(self):
        with self.lock:
            return {"library": str(self.library), "recent": self.recent(), "notice": self.notice,
                    "job": dict(self.job) if self.job else None}

    def inspect(self, source, kind):
        path = path_from(source)
        if kind == "memory":
            case.memory_layout.check_local(path)
        hives, logs = set(), []
        history_files = {}
        if case._link(path):
            raise ValueError("Choose the original file or directory instead of a symlink.")
        if kind == "folder":
            if not path.is_dir():
                raise ValueError("Select a directory containing extracted artifacts.")
            counts = folder_coverage.start()
            inputs = case.collect(path, counts=counts)
            notes = folder_coverage.describe(counts)
            if not inputs:
                raise ValueError("No supported artifacts found. Preserve the extracted directory structure. "
                                 + " ".join(notes))
            parts = list(dict.fromkeys(p for _, p, _ in inputs))
            hives = {(p.parent, p.name.casefold()) for k, p, _ in inputs if k in case.HIVES}
            logs = _registry_stamp(hives)
            histories = [p for k, p, _ in inputs if k in case.HISTORY_INPUTS]
            history_files = _history_stamp({(p.parent, p.name.casefold()) for p in histories})
            sidecars = [name.casefold() for (_, main), files in history_files.items() for name in files
                        if name.casefold() in case.HISTORY_FAMILIES[main]]
            data = {"format": "Folder", "count": len(parts), "registry_logs": len(logs), "volumes": [],
                    "folder_coverage": counts, "folder_summary": notes[0],
                    "warnings": notes[1:] if counts["unrecognized"] or counts["skipped"] or counts["pruned_dirs"] else [],
                    "history_mains": len(histories), "history_sidecars": len(sidecars),
                    "history_journals": sum(name.endswith("-journal") for name in sidecars)}
        elif kind == "memory":
            if not path.is_file() or not path.stat().st_size:
                raise ValueError("Choose one nonempty memory capture or firewall log.")
            parts = [path]
            data = {"format": "Memory capture", "size": path.stat().st_size, "count": 1, "volumes": []}
            with case._open_regular(path) as stream:
                layout = case.memory_layout.inspect(stream)
            if layout:
                data["layout"] = dict(layout.summary(), system=layout.system)
        elif kind == "image":
            with open_image(path) as image:
                parts = image.parts
                data = {"format": image.format, "size": image.size, "count": len(parts),
                        "volumes": [asdict(v) for v in image.volumes], "warnings": list(image.warnings)}
                if image.gpt:
                    data["gpt"] = image.gpt
                if image.member_name:
                    data["member"] = image.member_name
                from .images import RangeStream
                for volume, entry in zip(image.volumes, data["volumes"]):
                    if volume.filesystem != "NTFS":
                        continue
                    try:
                        catalog = case.ntfs_history.shadow_data(
                            RangeStream(image.stream, volume.offset, volume.size), lambda: None)
                        if catalog:
                            stores = []

                            def add_store(name, action, locator, details, *, time=None):
                                stores.append({"id": name, "created": time})

                            case.ntfs_history.shadows(catalog, add_store, data["warnings"].append)
                            if 0 < len(stores) <= 512:
                                entry["stores"] = stores
                            elif stores:
                                data["warnings"].append("Store selection unavailable above 512 entries.")
                    except (ValueError, OSError, EOFError):
                        data["warnings"].append("Unable to inspect the shadow catalog. Check the current volume.")
        else:
            raise ValueError("Select a disk image or an artifact folder.")
        key = secrets.token_urlsafe(18)
        checked = (path, data, parts, _stamp(parts), hives, logs, history_files)
        with self.lock:
            if len(self.selections) >= 8:
                self.selections.pop(next(iter(self.selections)))
            self.selections[key] = checked
        result = dict(data, key=key)
        if kind != "memory":
            result["transcript_zones"] = case.transcripts.zone_names()
        return result

    def inspect_memory(self, key, directory):
        folder = path_from(directory)
        with self.lock:
            if key not in self.selections or not self.selections[key][0].is_file():
                raise ValueError("Inspect a disk image or memory capture before adding memory exports.")
        files = case.inspect_memory(folder)
        token = secrets.token_urlsafe(18)
        with self.lock:
            if len(self.memory_choices) >= 8:
                self.memory_choices.pop(next(iter(self.memory_choices)))
            self.memory_choices[token] = (key, folder, files)
        return {"memory_key": token, "files": list(files)}

    def register(self, path, remember=True):
        if path.is_symlink() or not path.is_file():
            raise ValueError("Case unavailable. Locate the original STRATA database.")
        try:
            with closing(readonly(path)) as db:
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
                if not {"info", "files", "sources", "events"} <= tables:
                    raise ValueError("Choose a STRATA case database.")
                for sql in ("SELECT entity, name, last FROM files", "SELECT kind, warnings FROM sources",
                            "SELECT entity, details, time FROM events"):
                    db.execute(sql + " LIMIT 0")
                row = db.execute("SELECT title, demo FROM info LIMIT 1").fetchone()
                if not row or not isinstance(row[0], str):
                    raise ValueError("The case has no title.")
        except sqlite3.Error as error:
            raise ValueError("Unable to read this file as a STRATA case.") from error
        with self.lock:
            key = secrets.token_urlsafe(16)
            self.views[key] = path
            if remember:
                self._remember(path, row[0])
            return f"view/{key}/"

    def demo(self):
        with self.lock:
            folder = Path(self.temp.name)
            output = folder / "demo.sqlite"
            if not output.exists():
                with TemporaryDirectory(dir=folder) as temp:
                    root = Path(temp) / "artifacts"
                    sample.generate(root)
                    case.build(root, output, demo=True)
            return self.register(output, remember=False)

    def start(self, key, title, directory, volume=None, memory_key=None, memory_files=None, *,
              registry_replay=True, history_mode="wal", command_lines=False, firewall_offset=None,
              transcript_offset=None, transcript_zone=None, volatility=False, shadow=None, memory_os=None,
              hash_disk_range=False):
        if type(command_lines) is not bool:
            raise ValueError("command_lines must be true or false.")
        if type(registry_replay) is not bool:
            raise ValueError("registry_replay must be true or false.")
        if history_mode not in ("wal", "both", "main"):
            raise ValueError("history_mode must be wal, both or main.")
        title = case_name(title)
        directory = path_from(directory)
        with self.lock:
            if self.closing or (self.worker and self.worker.is_alive()):
                raise ValueError("Wait for the current import to finish.")
            if key not in self.selections:
                raise ValueError("Inspect the source again before importing.")
            path, data, parts, stamp, hives, logs, history_files = self.selections[key]
            capture = data["format"] == "Memory capture"
            if type(hash_disk_range) is not bool or hash_disk_range and (capture or data["format"] == "Folder"):
                raise ValueError("Range hashing requires a disk image and a boolean option.")
            case.raw_memory.validate(memory_os, capture, firewall_offset)
            if capture and data.get("layout"):
                if (memory_os or "windows") != data["layout"]["system"]:
                    raise ValueError("Choose the matching capture platform for this segmented file.")
                if firewall_offset is not None:
                    raise ValueError("A firewall offset does not apply to segmented memory.")
                if volatility:
                    raise ValueError("Disable Volatility for segmented memory.")
            case.transcripts.validate_clock(transcript_offset, transcript_zone)
            if type(volatility) is not bool or (volatility and (not capture or memory_key is not None)):
                raise ValueError("Run Volatility on a capture without attaching CSV exports.")
            if volatility:
                from .volatility import interpreter
                interpreter()
            if capture:
                if transcript_offset is not None or transcript_zone is not None:
                    raise ValueError("A transcript offset or zone only applies to disk images or artifact folders.")
                case.firewall.validate_offset(firewall_offset)
            elif firewall_offset is not None:
                raise ValueError("Only memory captures and firewall logs take a firewall offset.")
            allowed = [v["number"] for v in data["volumes"]]
            if (allowed and (type(volume) is not int or volume not in allowed)) or (not allowed and volume is not None):
                raise ValueError("Select one of the inspected volumes.")
            if shadow is not None:
                shadow = case.ntfs_history.store_id(shadow)
                ids = [s["id"] for v in data["volumes"] if v["number"] == volume for s in v.get("stores", [])]
                if ids.count(shadow) != 1 or memory_key is not None:
                    raise ValueError("Choose one inspected shadow store without attached memory.")
            if directory.resolve().is_relative_to(path.resolve()):
                raise ValueError("Save the case outside the evidence folder.")
            memory_input = None
            if memory_key is not None or memory_files is not None:
                candidate = self.memory_choices.get(memory_key)
                if not candidate or candidate[0] != key or not memory_files:
                    raise ValueError("Inspect and select memory exports for this evidence source.")
                _, folder, inspected = candidate
                if any(p.resolve().is_relative_to(folder.resolve()) for p in (directory, self.library)):
                    raise ValueError("Keep the case and its library outside the memory evidence folder.")
                selected = case.inspect_memory(folder, memory_files)
                if any(inspected.get(name) != stamp for name, stamp in selected.items()):
                    raise ValueError("Memory CSV evidence changed after inspection. Inspect it again.")
                memory_input = (folder, selected)
            if directory == self.library:
                directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not directory.is_dir():
                raise ValueError("Choose an existing folder to save the case.")
            output = directory / (title + ".sqlite")
            if output.exists() or output.is_symlink():
                raise ValueError("A case with this name already exists here. Choose a different name or folder.")
            self.stop = threading.Event()
            job = {"id": secrets.token_urlsafe(12), "title": title, "path": str(output),
                   "state": "running", "message": "Checking source files"}
            worker = jobs.start_worker(
                target=self._run, args=(path, output, parts, stamp, volume, title, memory_input),
                kwargs={"hash_disk_range": hash_disk_range, "capture": capture, "volatility": volatility, "memory_os": memory_os,
                        "folder_import": data["format"] == "Folder", "shadow": shadow,
                        "firewall_offset": firewall_offset, "transcript_offset": transcript_offset,
                        "transcript_zone": transcript_zone, "command_lines": command_lines,
                        "registry_replay": registry_replay, "hives": hives, "logs": logs,
                        "history_mode": history_mode, "history_files": history_files},
                name="strata-import", daemon=False)
            self.worker, self.job = worker, job
            return dict(job)

    def _run(self, path, output, parts, stamp, volume, title, memory_input, *,
             registry_replay, hives, logs, history_mode, history_files, command_lines=False,
             capture=False, volatility=False, shadow=None, firewall_offset=None, transcript_offset=None, transcript_zone=None,
             memory_os=None, folder_import=False, hash_disk_range=False):
        def progress(message):
            with self.lock:
                self.job["message"] = message

        try:
            if _stamp(parts) != stamp:
                raise ValueError("The evidence changed after inspection. Inspect it again.")
            if registry_replay and hives and _registry_stamp(hives) != logs:
                raise ValueError("Registry logs changed after inspection. Inspect the evidence again.")
            if history_mode != "main" and history_files and _history_stamp(history_files.keys()) != history_files:
                raise ValueError("History files changed after inspection. Inspect the evidence again.")
            options = {"registry_replay": registry_replay, "history_mode": history_mode}
            if hash_disk_range:
                options["hash_disk_range"] = True
            if folder_import:
                options["expected_primary"] = parts
            if shadow:
                options["shadow"] = shadow
            if capture:
                options.update(fmt="memory", firewall_offset=firewall_offset)
                if memory_os:
                    options["memory_os"] = memory_os
                if volatility:
                    options["volatility"] = True
            if transcript_offset is not None:
                options["transcript_offset"] = transcript_offset
            if transcript_zone is not None:
                options["transcript_zone"] = transcript_zone
            if command_lines:
                options["command_lines"] = True
            if memory_input:
                folder, files = memory_input
                options.update(memory_dir=folder, memory_files=list(files), expected_memory=files)
            result = case.build(path, output, volume=volume, title=title, cancel=self.stop, progress=progress, **options)
            target = self.register(output)
            outcome = {"state": "done", "url": target,
                       "issues": sum(s["issues"] for s in result["sources"]),
                       "records": sum(s["n"] for s in result["sources"])}
            if counts := result.get("folder_coverage"):
                outcome["outside"] = counts["skipped"] + counts["unrecognized"]
                outcome["pruned"] = counts["pruned_dirs"]
            for source in result["sources"]:
                if segments := source.get("memory_run", {}).get("Segments"):
                    outcome["segments"] = segments
                    report = source["memory_run"]
                    if "Bitmap bits" in report:
                        outcome["stored_pages"] = report["Stored pages"]
                        outcome["omitted_pages"] = report["Omitted pages"]
        except case.ImportCancelled:
            outcome = {"state": "cancelled", "message": "Import cancelled."}
        except Exception as exc:
            outcome = {"state": "failed", "message": str(exc)[:512] or type(exc).__name__}
        with self.lock:
            self.job.update(outcome)

    def action(self, name, data):
        if name == "pick":
            return {"path": picker(data["mode"])}
        if name == "inspect":
            return self.inspect(data["path"], data["kind"])
        if name == "inspect-memory":
            return self.inspect_memory(data["key"], data["directory"])
        if name == "create":
            if "memory_dir" in data:
                raise ValueError("Inspect and select the memory folder before creating this case.")
            return self.start(data["key"], data["title"], data["directory"], data.get("volume"),
                              data.get("memory_key"), data.get("memory_files"),
                              firewall_offset=data.get("firewall_offset"),
                              volatility=data.get("volatility", False), memory_os=data.get("memory_os"), shadow=data.get("shadow"),
                              transcript_offset=data.get("transcript_offset"),
                              transcript_zone=data.get("transcript_zone"),
                              command_lines=data.get("command_lines", False),
                              hash_disk_range=data.get("hash_disk_range", False),
                              registry_replay=data.get("registry_replay", True),
                              history_mode=data.get("history_mode", "wal"))
        if name in ("open", "peer"):
            return {"url": self.register(path_from(data["path"]), remember=name == "open")}
        if name == "demo":
            return {"url": self.demo()}
        with self.lock:
            if name == "forget":
                self._remember(path_from(data["path"]))
                return self.state()
            if name in ("cancel", "dismiss") and self.job and data["id"] == self.job["id"]:
                if name == "cancel" and self.job["state"] == "running":
                    self.stop.set()
                if name == "dismiss" and self.job["state"] != "running":
                    self.job = None
                return self.state()
        raise ValueError("This action is no longer available.")
