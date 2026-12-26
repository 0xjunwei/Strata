"""Build a portable Windows x86-64 ZIP from verified runtime and wheel archives."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import urlopen
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

import pefile
import ziglang

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILD = ROOT / "build" / "windows"
OUTPUT = ROOT / "dist" / "STRATA-Windows-x64.zip"
RUNTIME = ("https://github.com/astral-sh/python-build-standalone/releases/download/20261215/"
           "cpython-3.13.18%2B20261215-x86_64-pc-windows-msvc-install_only_stripped.tar.gz")
SHA256 = "8eeb270d51cc9cd544cb6c314719f170b251859b61016ec7915494d016ef5932"
NOTICES = "https://codeload.github.com/astral-sh/python-build-standalone/tar.gz/refs/tags/20261215"
NOTICES_SHA256 = "05b0f102c23732e11ebeab2a65e5e16c378cd786eaf59c4337772ec15f023fb0"


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def fetch(name, url, expected, offline):
    path = BUILD / name
    if not path.is_file() and not offline:
        with TemporaryDirectory(dir=BUILD) as directory:
            pending = Path(directory) / name
            with urlopen(url, timeout=180) as response, pending.open("xb") as out:
                shutil.copyfileobj(response, out)
            if digest(pending) != expected:
                raise RuntimeError(f"SHA-256 mismatch for {name}")
            pending.replace(path)
    elif not path.is_file() or digest(path) != expected:
        raise RuntimeError(f"Unverified or missing file in {path}")
    return path


def downloads(offline):
    python = fetch("python.tar.gz", RUNTIME, SHA256, offline)
    notices = fetch("pbs-licenses.tar.gz", NOTICES, NOTICES_SHA256, offline)
    lock = HERE / "windows.lock"
    entries = [line.split() for line in lock.read_text().splitlines() if line and not line.startswith("#")]
    pinned = {line[0] for line in entries}
    requirements = {line.strip() for line in (ROOT / "requirements.txt").read_text().splitlines()
                    if line.strip() and not line.startswith("#")}
    if pinned != requirements:
        raise RuntimeError("Windows dependency lock differs from requirements.txt")
    wheels = BUILD / "wheels"
    expected = [line[1].removeprefix("--hash=sha256:") for line in entries]
    have = {digest(f): f for f in wheels.glob("*.whl")}
    if not offline and not set(expected) <= have.keys():
        subprocess.run([sys.executable, "-m", "pip", "download", "--disable-pip-version-check", "-q",
                        "--require-hashes", "--no-deps", "--platform", "win_amd64", "--python-version", "3.13",
                        "--implementation", "cp", "--abi", "cp313", "--only-binary=:all:", "-r", str(lock),
                        "-d", str(wheels)], check=True)
        have = {digest(f): f for f in wheels.glob("*.whl")}
    if not set(expected) <= have.keys():
        raise RuntimeError("Verified Windows wheels missing. Run once without --offline.")
    return python, notices, [have[key] for key in expected]


def compile_launcher():
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(BUILD / "zcache"), ZIG_LOCAL_CACHE_DIR=str(BUILD / "zlocal"))
    zig = [sys.executable, "-m", "ziglang"]
    if subprocess.check_output(zig + ["version"], text=True).strip() != "0.14.1":
        raise RuntimeError("Install ziglang==0.14.1 in the build environment")
    subprocess.run(zig + ["rc", "/fo", "../../build/windows/STRATA.res", "STRATA.rc"],
                   check=True, cwd=HERE, env=env)
    subprocess.run(zig + ["cc", "-target", "x86_64-windows-gnu", "-Os", "-s", "-Wl,--subsystem,windows",
                          "-municode", "-o", "../../build/windows/STRATA.exe",
                          "launcher.c", "../../build/windows/STRATA.res"], check=True, cwd=HERE, env=env)


def safe(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
        raise RuntimeError(f"Unexpected archive path: {name}")
    return path


def pack(temp, python, notices, wheels):
    with ZipFile(temp, "w", compression=ZIP_DEFLATED) as out:
        def add(name, payload):
            info = ZipInfo("STRATA/" + safe(name).as_posix(), (2026, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.create_system = 0
            info.external_attr = 0x20
            out.writestr(info, payload)

        def project(name, path):
            # Keep the project's UTF-8 sources identical across Git checkout
            # line-ending settings. Never alter the pinned wheels or runtime.
            data = path.read_bytes()
            if path.suffix not in {".png", ".ico"}:
                data = data.replace(b"\r\n", b"\n")
            add(name, data)

        add("STRATA.exe", (BUILD / "STRATA.exe").read_bytes())
        for name in ("LICENSE", "README.md", "requirements.txt", "docs/workbench.png", "docs/relationships.png",
                     "docs/registry.png", "docs/programs.png", "docs/tasks.png", "docs/log-coverage.png",
                     "docs/clock.png", "docs/hosts.png", "docs/boots.png", "docs/sessions.png", "docs/pids.png",
                     "docs/visits.png", "docs/history-recovery.png", "docs/origins.png", "docs/related-streams.png", "docs/combined.png", "docs/links.png", "docs/firewall.png"):
            project(name, ROOT / name)
        project("Start here.txt", HERE / "Start here.txt")
        for name in ("launcher.c", "STRATA.rc", "STRATA.ico", "build.py", "check_ui.py", "Start here.txt",
                     "build-requirements.txt", "windows.lock", "README.md"):
            project("packaging/windows/" + name, HERE / name)
        zig_root = Path(ziglang.__file__).parent
        add("licenses/launcher/zig-LICENSE", (zig_root / "LICENSE").read_bytes())
        add("licenses/launcher/mingw-COPYING", (zig_root / "lib/libc/mingw/COPYING").read_bytes())
        with tarfile.open(notices, "r|gz") as archive:
            for entry in archive:
                path = safe(entry.name)
                if entry.isfile() and len(path.parts) == 2 and path.name.startswith("LICENSE"):
                    add("licenses/runtime/" + path.name, archive.extractfile(entry).read())
        with tarfile.open(python, "r|gz") as archive:
            for entry in archive:
                if entry.isdir():
                    continue
                if not entry.isfile():
                    raise RuntimeError("Unexpected link or special file in runtime")
                item = safe(entry.name).relative_to("python").as_posix()
                if item.startswith(("include/", "libs/", "Scripts/", "Lib/site-packages/pip",
                                    "Lib/test/", "Lib/ensurepip/")) or item.endswith(".pyc"):
                    continue
                add("runtime/" + item, archive.extractfile(entry).read())
        # Bind imports to the adjacent runtime. No user site, registry or PATH setup.
        add("runtime/python313._pth", b"Lib\r\nDLLs\r\n.\r\nLib/site-packages\r\n")
        site = "runtime/Lib/site-packages/"
        for wheel in wheels:
            with ZipFile(wheel) as archive:
                for entry in archive.infolist():
                    if not entry.is_dir():
                        add(site + entry.filename, archive.read(entry))
        # Never copy cases, recents, interpreter caches or local evidence into a release.
        app = ROOT / "strata"
        if not app.is_dir():
            app = ROOT / site / "strata"  # rebuilding inside a previously extracted bundle
        allowed = sorted(app.glob("*.py")) + sorted((app / "static").glob("*"))
        for path in allowed:
            if path.parent.name == "static" and path.suffix not in {".css", ".js", ".html", ".svg"}:
                continue
            if not path.is_file() or path.resolve() != path:
                raise ValueError(f"Unexpected application file or symbolic link: {path}")
            project(site + path.relative_to(app.parent).as_posix(), path)


def contents_digest(z):
    """Hash names and uncompressed bytes, independent of the builder's zlib."""
    result = hashlib.sha256()
    for name in sorted(z.namelist()):
        result.update(name.encode("utf-8") + b"\0")
        with z.open(name) as stream:
            result.update(hashlib.file_digest(stream, "sha256").digest())
    return result.hexdigest()


def verify(archive):
    runtime = "STRATA/runtime/"
    site = runtime + "Lib/site-packages/"
    required = {"STRATA/STRATA.exe", "STRATA/LICENSE", "STRATA/README.md", runtime + "LICENSE.txt",
                "STRATA/packaging/windows/launcher.c", "STRATA/packaging/windows/windows.lock",
                "STRATA/licenses/launcher/zig-LICENSE", "STRATA/licenses/launcher/mingw-COPYING",
                "STRATA/licenses/runtime/LICENSE.tcl.txt", "STRATA/licenses/runtime/LICENSE.openssl-3.txt",
                runtime + "python.exe", runtime + "pythonw.exe", runtime + "python313.dll",
                runtime + "python313._pth", runtime + "Lib/tkinter/__init__.py",
                runtime + "tcl/tcl8.6/init.tcl", runtime + "tcl/tk8.6/tk.tcl",
                runtime + "DLLs/sqlite3.dll", runtime + "DLLs/_tkinter.pyd", runtime + "DLLs/tk86t.dll",
                site + "dissect/util/_native.pyd", site + "dissect/eventlog/evtx.py",
                site + "dissect/esedb/tools/sru.py",
                site + "strata/__main__.py",
                site + "tzdata/zones", site + "tzdata/zoneinfo/America/New_York",
                site + "strata/selftest.py", site + "strata/dialogs.py",
                "STRATA/packaging/windows/check_ui.py", site + "strata/static/sessions.js",
                site + "strata/static/sessions.css", site + "strata/static/pids.js",
                site + "strata/static/pids.css", site + "strata/static/navigation.js",
                site + "strata/static/navigation.css", site + "strata/static/manager.html", site + "strata/static/index.html"}
    with ZipFile(archive) as z:
        names = z.namelist()
        if len(set(n.casefold() for n in names)) != len(names) or z.testzip():
            raise RuntimeError("ZIP contains duplicate or damaged entries")
        readme = "STRATA/README.md"
        if readme in names:
            # References are checks only. Never use a Markdown path to select
            # files for inclusion from the host.
            links = re.findall(r"!\[[^\]]*\]\((docs/[^)]+)\)", z.read(readme).decode("utf-8"))
            required.update("STRATA/" + link for link in links)
        if required - set(names):
            raise RuntimeError("Bundle is incomplete: " + repr(required - set(names)))
        native = {PurePosixPath(n).name.lower(): n for n in names if n.endswith((".exe", ".pyd", ".dll"))}
        imported = set()
        for basename, path in native.items():
            binary = pefile.PE(data=z.read(path), fast_load=True)
            if binary.FILE_HEADER.Machine != 0x8664 or binary.OPTIONAL_HEADER.Magic != 0x20B:
                raise RuntimeError("Not a Windows x64 module: " + path)
            if basename in ("strata.exe", "pythonw.exe") and binary.OPTIONAL_HEADER.Subsystem != 2:
                raise RuntimeError("Expected GUI subsystem: " + path)
            binary.parse_data_directories(directories=[1])
            imported.update(d.dll.decode().lower() for d in getattr(binary, "DIRECTORY_ENTRY_IMPORT", []))
        windows = {n + ".dll" for n in ("advapi32 bcrypt comctl32 comdlg32 crypt32 gdi32 imm32 iphlpapi "
                                       "kernel32 msvcrt netapi32 ntdll ole32 oleaut32 propsys rpcrt4 shell32 "
                                       "shlwapi user32 userenv version winmm ws2_32").split()}
        unresolved = {n for n in imported - native.keys() - windows if not n.startswith("api-ms-")}
        if unresolved:
            raise RuntimeError(f"Unexpected imports: {sorted(unresolved)}")
        print(f"Verified {len(names)} ZIP entries and {len(native)} x64 PE modules")
        payload = contents_digest(z)
        print("Contents SHA-256", payload)
        return payload


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true", help="Use only cached verified wheels and runtime")
    parser.add_argument("--verify-only", action="store_true", help="Check the existing ZIP without building")
    args = parser.parse_args()
    if args.verify_only:
        verify(OUTPUT)
        return
    BUILD.mkdir(parents=True, exist_ok=True)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    python, notices, wheels = downloads(args.offline)
    compile_launcher()
    with TemporaryDirectory(dir=BUILD) as folder:
        temp = Path(folder) / OUTPUT.name
        pack(temp, python, notices, wheels)
        payload = verify(temp)
        temp.replace(OUTPUT)
    sha = digest(OUTPUT)
    print(f"{OUTPUT.name}: {OUTPUT.stat().st_size:,} bytes, SHA-256 {sha}")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::notice file=packaging/windows/build.py,title=Windows SHA-256::ZIP {sha} contents {payload}")


if __name__ == "__main__":
    main()
