"""Build, locally sign and smoke-test the standalone Apple Silicon application."""
import ast
import hashlib
import importlib.metadata
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
DIST = ROOT / "dist"
PYTHON = sys.executable
APP_ID = "org.strata.workbench"
ZIP_NAME = "STRATA-macOS-arm64.zip"
MIN_MACOS = "11.3"


def run(*cmd, cwd=ROOT, env=None):
    """Capture a bounded diagnostic tail, including when a build command fails."""
    with tempfile.TemporaryFile(dir=BUILD) as log:
        result = subprocess.run(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
        size = log.tell()
        log.seek(max(0, size - 3200))
        output = log.read(3200).decode("utf-8", "replace").strip()
    if result.returncode:
        raise SystemExit(f"{Path(cmd[0]).name} failed ({result.returncode})\n{output}")
    return output


def copy_sources(resources):
    # Do not package a checkout recursively. Case files and local settings must stay local.
    source = resources / "Source"
    files = [ROOT / s for s in ("LICENSE", "README.md", "requirements.txt", "docs/workbench.png", "docs/relationships.png", "docs/registry.png", "docs/programs.png", "docs/tasks.png", "docs/log-coverage.png", "docs/clock.png", "docs/hosts.png", "docs/boots.png", "docs/sessions.png", "docs/pids.png", "docs/visits.png", "docs/history-recovery.png", "docs/origins.png", "docs/related-streams.png", "docs/combined.png", "docs/links.png", "docs/firewall.png")]
    for folder, patterns in {
        "strata": ["*.py"], "strata/static": ["*.html", "*.css", "*.js", "*.svg"],
        "macos": ["*.m", "*.h", "*.sh", "*.py", "*.txt", "*.plist", "*.md"],
        "tests": ["*.py"],
    }.items():
        for pattern in patterns:
            files.extend((ROOT / folder).glob(pattern))
    for f in files:
        if not f.is_file() or f.resolve() != f:
            raise SystemExit(f"Not a regular source file: {f}")
        dest = source / f.relative_to(ROOT)
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(f, dest)
    notices = resources / "Notices"
    notices.mkdir()
    manifest = [f"CPython {platform.python_version()}"]
    shutil.copyfile(Path(sysconfig.get_path("stdlib")) / "LICENSE.txt", notices / "Python.txt")
    dependencies = (ROOT / "requirements.txt").read_text().splitlines()
    for requirement in [*dependencies, "pyinstaller", "setuptools", "packaging"]:
        if not requirement.strip() or requirement.startswith("#"):
            continue
        name, _, pin = requirement.partition("==")
        dist = importlib.metadata.distribution(name)
        if pin and pin != dist.version:
            raise SystemExit(f"Install {requirement} before building")
        manifest.append(f"{name} {dist.version}")
        for entry in dist.files or []:
            if (".dist-info/" in str(entry) and
                    entry.name.lower().split(".")[0] in ("license", "copyright", "copying", "notice")):
                label = next(part.removesuffix(".dist-info") for part in entry.parts
                             if part.endswith(".dist-info"))
                suffix = "" if entry.name.lower().endswith(".txt") else ".txt"
                shutil.copyfile(dist.locate_file(entry), notices / f"{label}-{entry.name}{suffix}")
    (notices / "Versions.txt").write_text("\n".join(manifest) + "\n")


def check_runtime(app):
    """Catch accidental links to a build machine or a newer deployment target."""
    minimum = tuple(map(int, MIN_MACOS.split(".")))
    for path in app.rglob("*"):
        if path.is_symlink() and not path.resolve(strict=True).is_relative_to(app):
            raise SystemExit(f"External symlink in app: {path}")
        if not path.is_file() or not (os.access(path, os.X_OK) or path.suffix in {".so", ".dylib"}):
            continue
        dependencies = run("otool", "-L", path).splitlines()[1:]
        for line in dependencies:
            if not line.strip().startswith(("/System/Library/", "/usr/lib/", "@rpath/",
                                            "@loader_path/", "@executable_path/")):
                raise SystemExit(f"External runtime dependency in {path.name}: {line.strip()}")
        match = re.search(r"\bminos (\d+)\.(\d+)", run("xcrun", "vtool", "-show-build", path))
        if match and tuple(map(int, match.groups())) > minimum:
            raise SystemExit(f"{path.name} requires macOS {match[1]}.{match[2]}. "
                             f"Use a Python distribution compatible with macOS {MIN_MACOS}.")


def build(stage):
    version = ast.literal_eval((ROOT / "strata/__init__.py").read_text().split("__version__ = ")[1].strip())
    app = stage / "STRATA.app"
    resources = app / "Contents" / "Resources"
    executable = app / "Contents" / "MacOS" / "STRATA"
    resources.mkdir(parents=True)
    executable.parent.mkdir()
    info = plistlib.loads((ROOT / "macos/Info.plist").read_bytes())
    info.update(CFBundleIdentifier=APP_ID, LSMinimumSystemVersion=MIN_MACOS,
                CFBundleShortVersionString=version, CFBundleVersion=version)
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    compile_args = ["xcrun", "clang", "-arch", "arm64", f"-mmacosx-version-min={MIN_MACOS}",
                    "-Wall", "-Wextra", "-O2", "-fobjc-arc"]
    run(*compile_args, "macos/Icon.m", "-framework", "Foundation", "-framework", "CoreGraphics",
        "-framework", "ImageIO", "-o", stage / "make-icon")
    run(stage / "make-icon", resources / "STRATA.icns")
    run(*compile_args, "-DSTRATA_BUNDLED=1", "macos/STRATA.m", "-framework", "AppKit",
        "-framework", "WebKit", "-o", executable)

    # Keep the backend in its own directory. PyInstaller relocates extension dependencies
    # and signs the embedded runtime. The native parent then signs the sealed resources.
    copy_sources(resources)
    env = {**os.environ, "PYINSTALLER_CONFIG_DIR": str(BUILD / "mac-cache"),
           "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1"}
    run(PYTHON, "-m", "PyInstaller", "--log-level", "WARN", "--onedir", "--console",
        "--name", "strata-engine", "--target-arch", "arm64", "--paths", ROOT,
        "--distpath", stage / "bundle", "--workpath", stage / "pyi", "--specpath", stage,
        "--exclude-module", "tkinter", "--exclude-module", "test", "--exclude-module", "unittest",
        "--collect-data", "tzdata",
        "--add-data", str(resources / "Source/strata/static") + ":strata/static",
        ROOT / "macos/engine.py", env=env)
    (stage / "bundle/strata-engine").rename(resources / "engine")
    check_runtime(app)
    run("codesign", "--force", "--sign", "-", "--timestamp=none", app)
    run("codesign", "--verify", "--deep", "--strict", app)
    return app


def package():
    if sys.platform != "darwin" or platform.machine() != "arm64":
        raise SystemExit("Build the standalone macOS app on Apple Silicon.")
    BUILD.mkdir(exist_ok=True)
    (DIST / "macos").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BUILD, prefix="mac-standalone-") as tmp:
        stage = Path(tmp)
        print("Building the app and embedding its Python runtime", flush=True)
        app = build(stage)
        archive = stage / ZIP_NAME
        run("ditto", "-c", "-k", "--norsrc", "--keepParent", app, archive)
        unpacked = stage / "Relocated App"
        run("ditto", "-x", "-k", archive, unpacked)
        test_app = unpacked / app.name
        run("codesign", "--verify", "--deep", "--strict", test_app)
        engine = test_app / "Contents/Resources/engine/strata-engine"
        env = {"PATH": "/usr/bin:/bin", "HOME": str(unpacked), "LC_ALL": "en_US.UTF-8"}
        print(run(engine, "selftest", cwd=unpacked, env=env))
        destination = DIST / "macos" / app.name
        if destination.exists():
            if (destination.is_symlink() or
                    plistlib.loads((destination / "Contents/Info.plist").read_bytes())["CFBundleIdentifier"] != APP_ID):
                raise SystemExit(f"Refusing to replace an unrelated app at {destination}")
            destination.rename(stage / "prior.app")
        app.rename(destination)
        archive.replace(DIST / ZIP_NAME)
    digest = hashlib.sha256((DIST / ZIP_NAME).read_bytes()).hexdigest()
    print(f"{digest}  {ZIP_NAME}")


if __name__ == "__main__":
    package()
