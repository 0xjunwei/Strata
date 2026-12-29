# STRATA · Digital Forensics Workbench

Extract `STRATA-macOS-arm64.zip` with Archive Utility. Move the whole
`STRATA.app` to the desired location and double-click it. The app targets
Apple Silicon on macOS 11.3 or newer and includes its own Python runtime,
parsers and web interface.

The default library for a new installation is `~/STRATA Cases`. If that folder
does not exist and `~/Filetrail Cases` is already present, STRATA continues
using the existing folder without moving or renaming any cases. Keep cases
outside the app so they survive upgrades.

The Mac window connects to a temporary loopback server in the app. Native
file dialogs handle case and evidence selection. CSV, HTML and JSON exports use
the system save panel. Choose a fresh filename to preserve existing files.
Selected memory ranges and time comparisons go directly from the view to the
native save panel. These two exports are limited to 16 MiB each. Review source
citations before sharing. A cancelled or failed save leaves the selection open.

This is an ad hoc signed build for local testing. It has no Developer ID
signature or Apple notarization. Gatekeeper may block copies downloaded
from the internet. Public distribution requires a separate release signing
and notarization step for normal Gatekeeper acceptance.

## Build from source

Use an Apple Silicon Mac, Xcode Command Line Tools and an arm64 CPython
build compatible with the deployment target. The tested interpreter was
CPython 3.13.18 from the Python standalone distribution managed by uv.
From the project root, run the following commands.

```sh
python3.13 -m venv build/mac-pack
build/mac-pack/bin/python -m pip install -r macos/requirements-build.txt
build/mac-pack/bin/python macos/package.py
```

The build writes `dist/macos/STRATA.app` and
`dist/STRATA-macOS-arm64.zip`. It checks linked libraries and deployment
targets, signs the bundle, extracts the ZIP into a fresh directory, verifies
the signature and runs the embedded engine's synthetic self-test with a
minimal environment. The last line contains the ZIP's SHA-256 digest.
The package includes project sources in `Contents/Resources/Source` and
dependency notices in `Contents/Resources/Notices`.

To rerun the engine test and verify the application signature locally, run
these commands from the project root.

```sh
codesign --verify --deep --strict dist/macos/STRATA.app
dist/macos/STRATA.app/Contents/Resources/engine/strata-engine selftest
```

The separate `macos/build.sh` script rebuilds the development launcher at
the project root. That launcher needs the adjacent checkout and `.venv`.
