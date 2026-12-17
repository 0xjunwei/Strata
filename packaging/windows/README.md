# STRATA · Digital Forensics Workbench

## Windows x64

The portable ZIP contains STRATA.exe, a private CPython runtime with Tk and
SQLite, and Windows wheels for the forensic readers. Extract the entire ZIP
and open STRATA.exe. No installation, elevation or system Python is needed.
The launcher opens the local case manager in your default browser. Choose
**Quit STRATA** to stop the server.

## Build

Use a development environment with Python 3.11 or newer and pip. Run these
commands from the project root or the extracted STRATA directory. The
bundled runtime is for running the app and does not include pip.

```sh
python -m pip install -r packaging/windows/build-requirements.txt
python packaging/windows/build.py
```

Zig targets x86-64 Windows from macOS, Linux or Windows. The build verifies
the SHA-256 hashes of the [Astral CPython runtime and license archive](https://github.com/astral-sh/python-build-standalone/releases/tag/20261215)
and each wheel in `windows.lock`. Sources are cached in `build/windows`.
After one complete build, repeat with `--offline` to require those cached
inputs. When updating dependencies, review the corresponding Windows x64
CPython 3.13 wheels, check their hashes against the published PyPI files
and update `windows.lock` alongside the project requirements.

The output is `dist/STRATA-Windows-x64.zip`. The build calculates its
SHA-256 digest and checks ZIP entries, key runtime files, PE architecture,
GUI subsystem and DLL imports. Repeat those checks without rebuilding with
`python packaging/windows/build.py --verify-only`. Compare the digest with
your trusted release checksum. This build does not apply a code signature.

## Windows smoke check

Run in PowerShell from the project root using a new temporary
extraction folder. The first check runs against synthetic data. The second
exercises the GUI launcher without opening a browser.

```powershell
$folder = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
Expand-Archive dist/STRATA-Windows-x64.zip -DestinationPath $folder
& "$folder\STRATA\runtime\python.exe" -I -B -m strata selftest
if ($LASTEXITCODE -ne 0) { throw "Packaged self-test failed" }
$process = Start-Process -FilePath "$folder\STRATA\STRATA.exe" -ArgumentList '--smoke-test' -Wait -PassThru
if ($process.ExitCode -ne 0) { throw "Native launcher check failed" }
```

To render the packaged demo in a temporary headless Edge or Chrome profile
and verify the record inspector, session export, PID comparison and browser history, use the same extracted folder.
The release workflow runs this check on Windows x64.

```powershell
& "$folder\STRATA\runtime\python.exe" -I -B "$folder\STRATA\packaging\windows\check_ui.py"
if ($LASTEXITCODE -ne 0) { throw "Packaged browser check failed" }
```

For an interactive check, open STRATA.exe from the extracted folder,
try the file and folder choosers, load the example and quit STRATA.
