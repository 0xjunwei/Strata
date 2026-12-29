"""Assemble STRATA's source ZIP and check all available standalone builds."""
import ast
import hashlib
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
SOURCE = "STRATA-source.zip"
PACKAGES = {
    "STRATA-Windows-x64.zip": "STRATA/runtime/Lib/site-packages/",
    "STRATA-Linux-x86_64.tar.gz": "STRATA/runtime/lib/python3.13/site-packages/",
    "STRATA-Linux-aarch64.tar.gz": "STRATA/runtime/lib/python3.13/site-packages/",
    "STRATA-macOS-arm64.zip": "STRATA.app/Contents/Resources/Source/",
}
# No recursive checkout copy. In particular, never walk a library or a build cache.
PATTERNS = (
    "docs/workbench.png", "docs/relationships.png", "docs/registry.png", "docs/programs.png", "docs/tasks.png", "docs/log-coverage.png", "docs/clock.png", "docs/hosts.png", "docs/boots.png", "docs/sessions.png", "docs/pids.png", "docs/visits.png", "docs/history-recovery.png", "docs/origins.png", "docs/related-streams.png", "docs/combined.png", "docs/links.png", "docs/firewall.png",
    "LICENSE", "README.md", ".gitignore", "requirements.txt", ".github/workflows/release-checks.yml",
    "strata/*.py", "strata/static/*.svg", "strata/static/*.html", "strata/static/*.css", "strata/static/*.js",
    "tests/*.py", "tests/*.test.js", "macos/*.m", "macos/*.h", "macos/*.py", "macos/*.plist", "macos/*.sh", "macos/*.md",
    "macos/requirements-build.txt", "packaging/source.py", "packaging/linux/*.py",
    "packaging/linux/launcher.c", "packaging/linux/manifest.json", "packaging/linux/README.txt",
    "packaging/windows/*.py", "packaging/windows/launcher.c", "packaging/windows/STRATA.ico",
    "packaging/windows/STRATA.rc", "packaging/windows/windows.lock", "packaging/windows/*.txt",
    "packaging/windows/README.md",
)


def sources():
    files = {}
    for pattern in PATTERNS:
        for path in ROOT.glob(pattern):
            if not path.is_file() or path.resolve() != path:
                raise ValueError(f"Unexpected source file or symbolic link: {path}")
            files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    return files


def check_archive(path, files):
    prefix = PACKAGES[path.name]
    wanted = {prefix + name: data for name, data in files.items() if name.startswith("strata/")}
    if path.name.startswith(("STRATA-macOS", "STRATA-Windows")):
        windows = path.name.startswith("STRATA-Windows")
        root = "STRATA/" if windows else prefix
        for name, data in files.items():
            if name == "README.md" or name.startswith("docs/"):
                wanted[root + name] = data
        if windows:
            wanted.update({"STRATA/" + name: data for name, data in files.items()
                           if name.startswith("packaging/windows/")})
            for name in wanted:
                if not name.endswith((".png", ".ico")):
                    wanted[name] = wanted[name].replace(b"\r\n", b"\n")
    if path.name.startswith("STRATA-macOS"):
        for name, data in files.items():
            if name.startswith("macos/") and name.endswith((".m", ".h")):
                wanted[prefix + name] = data
        static = "STRATA.app/Contents/Resources/engine/_internal/"
        wanted.update({static + name: data for name, data in files.items() if name.startswith("strata/static/")})

    def check(name, read):
        p = PurePosixPath(name)
        if (p.is_absolute() or ".." in p.parts or "\\" in name or p.name == ".recent.json"
                or p.suffix.lower() in {".sqlite", ".sqlite3", ".e01", ".vmdk", ".raw", ".img", ".dd"}
                or set(p.parts).intersection({"cases", ".venv", "demo-data"})
                or ("evidence" in p.parts and "/dissect/evidence/" not in name)):
            raise ValueError(f"Unexpected content in {path.name}: {name}")
        if name in wanted:
            if wanted.pop(name) != read():
                raise ValueError(f"Stale {name} in {path.name}. Rebuild the package.")
        elif name.startswith(prefix + "strata/"):
            raise ValueError(f"Unexpected app file in {path.name}: {name}")

    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                if not entry.is_dir():
                    check(entry.filename, lambda: archive.read(entry))
            bad = archive.testzip()
            if bad:
                raise ValueError(f"Corrupt ZIP member in {path.name}: {bad}")
    else:
        with tarfile.open(path, "r|gz") as archive:
            for entry in archive:
                if entry.isfile():
                    check(entry.name, lambda: archive.extractfile(entry).read())
    if wanted:
        raise ValueError(f"Missing {next(iter(wanted))} in {path.name}")


def build():
    files = sources()
    version = ast.literal_eval(files["strata/__init__.py"].decode().split("__version__ = ")[1].strip())
    DIST.mkdir(exist_ok=True)
    packages = [DIST / name for name in PACKAGES if (DIST / name).is_file()]
    for package in packages:
        check_archive(package, files)
    with tempfile.TemporaryDirectory(dir=DIST) as stage:
        source = Path(stage) / SOURCE
        with zipfile.ZipFile(source, "w") as archive:
            for name, data in sorted(files.items()):
                info = zipfile.ZipInfo(f"STRATA-{version}/{name}", (2026, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
                archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
        lines = []
        for path in sorted([source, *packages], key=lambda file: file.name):
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            lines.append(f"{digest}  {path.name}\n")
        hashes = Path(stage) / "SHA256SUMS.txt"
        hashes.write_text("".join(lines), encoding="ascii", newline="\n")
        source.replace(DIST / source.name)
        hashes.replace(DIST / hashes.name)
    print(f"Packed {len(files)} source files and checked {len(packages)} standalone archives.")
    print("".join(lines), end="")


if __name__ == "__main__":
    build()
