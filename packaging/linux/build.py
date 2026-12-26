"""Cross-build an offline STRATA distribution from pinned Linux wheels and CPython."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CACHE = ROOT / "build" / "linux"
DIST = ROOT / "dist"
LOCK = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
SITE = "runtime/lib/python3.13/site-packages"
ELF = {"x86_64": 62, "aarch64": 183}


def sha(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def fetch(spec, offline):
    file = CACHE / spec["name"]
    if not file.is_file():
        if offline:
            raise FileNotFoundError(f"Not cached: {file}")
        print("Downloading", file.name, flush=True)
        with tempfile.TemporaryDirectory(dir=CACHE) as temp:
            pending = Path(temp) / file.name
            with urllib.request.urlopen(spec["url"], timeout=120) as src, pending.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            if sha(pending) != spec["sha256"]:
                raise ValueError(f"Bad digest: {file}")
            pending.replace(file)
    elif sha(file) != spec["sha256"]:
        raise ValueError(f"Bad digest: {file}")
    return file


def compile_launcher(arch, zig_python):
    cc = [zig_python, "-m", "ziglang"]
    if subprocess.check_output([*cc, "version"], text=True).strip() != "0.14.1":
        raise RuntimeError("Install ziglang==0.14.1 in the build environment")
    launcher = CACHE / ("STRATA-" + arch)
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(CACHE / "zcache"),
               ZIG_LOCAL_CACHE_DIR=str(CACHE / "zlocal"))
    subprocess.run([*cc, "cc", "-target", arch + "-linux-musl", "-std=c11", "-Wall",
                    "-Oz", "-s", "-static", "packaging/linux/launcher.c", "-o", str(launcher)],
                   cwd=ROOT, env=env, check=True)
    zig_root = subprocess.check_output(
        [zig_python, "-c", "import pathlib, ziglang; print(pathlib.Path(ziglang.__file__).resolve().parent)"],
        text=True,
    ).strip()
    return launcher, Path(zig_root)


def bundle(output, launcher, zig_root, runtime, wheels, notices):
    # Copy allowed files directly into the target tar. This preserves Linux case
    # sensitivity on other build hosts and excludes personal artifacts and caches.
    with output.open("wb") as file, gzip.GzipFile(fileobj=file, filename="", mode="wb", mtime=0,
                                                 compresslevel=4) as gz, tarfile.open(fileobj=gz, mode="w|") as tar:
        seen = set()

        def put(name, data, executable=False):
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts or name in seen or "\\" in name:
                raise ValueError(f"Unexpected archive member: {name}")
            seen.add(name)
            record = tarfile.TarInfo("STRATA/" + name)
            record.mode = 0o755 if executable else 0o644
            record.size = len(data)
            record.mtime = 0
            tar.addfile(record, io.BytesIO(data))

        put("STRATA", launcher.read_bytes(), True)
        put("licenses/launcher/zig-LICENSE", (zig_root / "LICENSE").read_bytes())
        put("licenses/launcher/musl-COPYRIGHT", (zig_root / "lib/libc/musl/COPYRIGHT").read_bytes())
        put("LICENSE", (ROOT / "LICENSE").read_bytes())
        put("README.txt", (HERE / "README.txt").read_bytes())
        put("requirements.txt", (ROOT / "requirements.txt").read_bytes())
        for name in ["build.py", "launcher.c", "manifest.json", "README.txt"]:
            put("packaging/linux/" + name, (HERE / name).read_bytes())
        with tarfile.open(runtime, "r:gz") as source:
            for member in source:
                name = member.name.removeprefix("python/")
                if not member.isfile() or (name != "bin/python3.13" and not name.startswith("lib/")):
                    continue
                if "__pycache__" in name or name.endswith(".pyc"):
                    continue
                if name.startswith(("lib/pkgconfig/", "lib/python3.13/site-packages/", "lib/python3.13/ensurepip/")):
                    continue
                put("runtime/" + name, source.extractfile(member).read(), name == "bin/python3.13")
        with tarfile.open(notices, "r:gz") as source:
            for member in source:
                name = PurePosixPath(member.name)
                if member.isfile() and len(name.parts) == 2 and name.name.startswith("LICENSE"):
                    put("licenses/runtime/" + name.name, source.extractfile(member).read())
        for wheel in wheels:
            with zipfile.ZipFile(wheel) as source:
                for item in source.infolist():
                    if item.is_dir():
                        continue
                    name = item.filename
                    if ".data/" in name:
                        raise ValueError(f"Unsupported wheel layout: {name}")
                    data = source.read(item)
                    put(f"{SITE}/{name}", data)
                    if ".dist-info/" in name and PurePosixPath(name).name.startswith(("LICENSE", "COPYRIGHT")):
                        put("licenses/packages/" + name, data)
        package = ROOT / "strata"
        # Keep the same shallow application file list as the source archive.
        files = sorted(package.glob("*.py")) + sorted((package / "static").glob("*"))
        for file in files:
            path = file.relative_to(package)
            if path.parent.name == "static" and file.suffix not in {".css", ".js", ".html", ".svg"}:
                continue
            if not file.is_file() or file.resolve() != file:
                raise ValueError(f"Unexpected application file or symbolic link: {file}")
            put(f"{SITE}/strata/{path.as_posix()}", file.read_bytes())


def verify(archive, arch):
    expected = {"STRATA", "runtime/bin/python3.13", "runtime/lib/tcl9.0/init.tcl",
                "licenses/launcher/zig-LICENSE", "licenses/launcher/musl-COPYRIGHT",
                "runtime/lib/tk9.0/tk.tcl", "runtime/lib/python3.13/LICENSE.txt",
                "licenses/runtime/LICENSE.cpython.txt", "licenses/runtime/LICENSE.tcl.txt",
                f"{SITE}/dissect/esedb/tools/sru.py", f"{SITE}/dissect/eventlog/evtx.py",
                f"{SITE}/strata/__main__.py", f"{SITE}/strata/dialogs.py",
                f"{SITE}/tzdata/zones", f"{SITE}/tzdata/zoneinfo/America/New_York",
                f"{SITE}/strata/selftest.py", f"{SITE}/strata/static/manager.html",
                f"{SITE}/strata/static/timeline.js", f"{SITE}/strata/static/timeline.css"}
    native, tkinter = False, False
    with tarfile.open(archive, "r:gz") as tar:
        for record in tar:
            name = record.name.removeprefix("STRATA/")
            expected.discard(name)
            if not record.isfile() or name.endswith((".sqlite", ".pyc", ".dylib")):
                raise ValueError(f"Unexpected data in archive: {name}")
            if name in ("STRATA", "runtime/bin/python3.13") and not record.mode & 0o111:
                raise ValueError(f"Not executable: {name}")
            if name in ("STRATA", "runtime/bin/python3.13") or ".so" in PurePosixPath(name).suffixes:
                header = tar.extractfile(record).read(20)
                if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != ELF[arch]:
                    raise ValueError(f"Wrong ELF architecture for {arch}: {name}")
                native |= "/dissect/" in name
                tkinter |= "_tkinter." in name
    if expected or not native or not tkinter:
        raise ValueError(f"Missing assets for {arch}: {expected}, native={native}, tkinter={tkinter}")


def build(arch, args):
    print("Building Linux", arch, flush=True)
    dependencies = {**LOCK["wheels"], **LOCK[arch]["wheel"]}
    pins = {line.strip() for line in (ROOT / "requirements.txt").read_text().splitlines()
            if line.strip() and not line.startswith("#")}
    if dependencies.keys() != pins:
        raise ValueError("Update the Linux wheel lock to match requirements.txt")
    launcher, zig_root = compile_launcher(arch, args.zig_python)
    runtime = fetch(LOCK[arch]["runtime"], args.offline)
    wheels = [fetch(m, args.offline) for m in dependencies.values()]
    notices = fetch(LOCK["licenses"], args.offline)
    dest = DIST / f"STRATA-Linux-{arch}.tar.gz"
    with tempfile.TemporaryDirectory(dir=CACHE) as temp:
        archive = Path(temp) / dest.name
        bundle(archive, launcher, zig_root, runtime, wheels, notices)
        verify(archive, arch)
        archive.replace(dest)
    print(sha(dest), dest.name, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=list(ELF), help="Default builds both CPUs")
    parser.add_argument("--offline", action="store_true", help="Use only cached, checksum-verified inputs")
    parser.add_argument("--zig-python", default=sys.executable, help="Python with ziglang==0.14.1 installed")
    args = parser.parse_args()
    CACHE.mkdir(parents=True, exist_ok=True)
    DIST.mkdir(exist_ok=True)
    for arch in [args.arch] if args.arch else ELF:
        build(arch, args)
