STRATA · Digital Forensics Workbench
Linux x86-64 and ARM64

Extract the whole archive on a local filesystem that allows executable files.
Open STRATA inside the extracted folder. If your file manager requires it,
choose Run or Launch for the executable. It opens the case manager in the
default browser. Keep the runtime folder alongside STRATA.

Cases are saved in the STRATA Cases folder under your home directory by
default. Choose Quit STRATA in the case manager to stop the local server
before closing the browser tab.

The bundle includes Python, Tk and the pinned forensic readers. It targets
glibc-based Linux distributions (glibc 2.28 or newer) on the CPU listed in
the archive name. The graphical picker needs a desktop with X11 or XWayland.
Use Enter path in the manager if the picker is unavailable.

AI review starts disconnected. Verify your authorization and Zero Data
Retention requirements before connecting a model or sharing the private
agent link. Choose how long it lasts and how many tool requests to allow.
STRATA cannot check client or provider retention.
If you need to work offline, keep the link off and do not send prompts.
Findings are stored in a separate plaintext .findings.sqlite in the case
library. Back it up separately from the case database.

Run these optional commands from the extracted STRATA folder.

    ./STRATA --selftest
    ./STRATA --version
    ./STRATA gui --no-browser
    ./STRATA --help

Source and notices
The application source is in runtime/lib/python3.13/site-packages/strata.
See LICENSE and licenses/ for license notices. The launcher source, build script
and pinned upstream download URLs are in packaging/linux/. To rebuild with the
project checkout, use a Python 3.11 or newer build environment with
ziglang==0.14.1 installed and run python packaging/linux/build.py.
The default build writes dist/STRATA-Linux-x86_64.tar.gz and
dist/STRATA-Linux-aarch64.tar.gz. Use --arch x86_64 or --arch aarch64 to
select one target. Use --offline to build from the verified inputs in
build/linux after the first build.
