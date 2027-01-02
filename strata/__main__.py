"""Case manager, read-only local case viewer and CLI."""
import argparse
from contextlib import closing
import json
import signal
import sqlite3
import sys
import webbrowser
from pathlib import Path
from tempfile import TemporaryDirectory

from . import __version__, case, dump_file, elf_file, lime_file, mach_file, minidump_file, sample
from .images import open_image
from .library import DEFAULT_RECENT_LIMIT, MAX_RECENT_LIMIT
from .manager import Manager
from .web import query, server


def gui(port=0, no_browser=False, library=None, recent_limit=DEFAULT_RECENT_LIMIT):
    manager = Manager(library, recent_limit=recent_limit)
    def stop(*_):
        raise KeyboardInterrupt
    previous = signal.signal(signal.SIGTERM, stop)
    try:
        http, url = server(port=port, manager=manager)
        with http:
            if sys.stdout is not None:
                print(url, flush=True)
            if not no_browser:
                opened = webbrowser.open(url)
                if not opened and sys.platform == "win32" and sys.stdout is None:
                    # pythonw has no console for the URL. Avoid leaving an invisible server.
                    from tkinter import messagebox
                    messagebox.showerror("STRATA", "Choose a default web browser in Windows Settings, "
                                         "then launch STRATA again.")
                    return
            http.serve_forever()
    finally:
        signal.signal(signal.SIGTERM, previous)
        manager.close()


def main():
    parser = argparse.ArgumentParser(prog="python -m strata")
    parser.add_argument("--version", action="version", version=f"STRATA {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("selftest", help="Verify the bundled runtime using synthetic evidence")
    launch = commands.add_parser("gui", help="Open the local case manager")
    launch.add_argument("--port", type=int, default=0)
    launch.add_argument("--no-browser", action="store_true")
    launch.add_argument("--library", type=Path, help="Default directory for cases and recent case paths")
    launch.add_argument("--recent-limit", type=int, default=DEFAULT_RECENT_LIMIT, metavar="N",
                        help=f"Show and remember up to N recent cases (0–{MAX_RECENT_LIMIT}, default "
                             "%(default)s). Use 0 to leave history unread and unchanged for this launch.")
    inspect = commands.add_parser("inspect", help="List supported volumes in an image without importing it")
    ingest = commands.add_parser("ingest", help="Index an artifact directory or a raw, E01, VMDK or ZIP disk, or a memory capture")
    for cmd in (inspect, ingest):
        cmd.add_argument("source", type=Path)
        formats = ("auto", "raw", "e01", "vmdk", "zip")
        cmd.add_argument("--format", choices=formats + (("memory",) if cmd is ingest else ()), default="auto",
                         help="ZIP supports one stored or deflated raw image or *-flat.vmdk")
    ingest.add_argument("case", type=Path)
    ingest.add_argument("--volume", type=int, help="Volume number shown by inspect")
    ingest.add_argument("--no-registry-replay", dest="registry_replay", action="store_false",
                        help="Read only the main Registry hives and skip adjacent .LOG1 and .LOG2 files")
    ingest.add_argument("--firewall-offset", metavar="±HH:MM",
                        help="Fixed offset for firewall records only, e.g. --firewall-offset=-03:00. "
                             "Use with --format memory. Leave unset for undated records.")
    clock = ingest.add_mutually_exclusive_group()
    clock.add_argument("--transcript-offset", metavar="±HH:MM",
                       help="Fixed UTC offset for all transcript markers, e.g. --transcript-offset=-03:00.")
    clock.add_argument("--transcript-zone", metavar="AREA/CITY",
                       help="IANA zone for transcript wall times, e.g. America/New_York. "
                            "Omit both clock options to keep markers undated.")
    ingest.add_argument("--command-lines", action="store_true",
                        help="retain sensitive process command lines from supported EVTX events")
    ingest.add_argument("--history-mode", choices=("wal", "both", "main"), default="wal",
                        help="Chromium, Safari, macOS quarantine or Linux lastlog2 database view. Use validated WAL commits by default (wal), "
                             "also consider a pre-transaction rollback journal view (both), or "
                             "read only the main database (main). Recovery uses private copies.")
    ingest.add_argument("--hash-disk-range", action="store_true",
                        help="Also hash the selected base disk range (entire APFS container, before shadow replay)")
    ingest.add_argument("--shadow", help="Import one in-volume shadow store by UUID using libvshadow-python")
    ingest.add_argument("--memory-os", choices=("windows", "linux", "macos"),
                        help="Capture platform for --format memory. Windows (default) maps minidumps and x64 complete or bitmap dumps "
                             "or scans flat RAM and logs for firewall text. "
                             "Scan flat RAM, Linux LiME v1, ELF32 or ELF64 cores or macOS Mach-O cores for kernel banners.")
    ingest.add_argument("--volatility", action="store_true",
                        help="Run offline Volatility 3 via STRATA_VOL_PYTHON with --format memory")
    ingest.add_argument("--memory-dir", type=Path,
                        help="Include same-host Volatility CSVs from this folder with a disk image")
    ingest.add_argument("--memory-file", action="append", metavar="NAME",
                        help="Include only this CSV basename from --memory-dir (repeat for multiple exports)")
    clocks = commands.add_parser("clocks", help="Review recorded clock evidence without changing case times")
    clocks.add_argument("case", type=Path)
    clocks.add_argument("--scope", choices=("windows", "wtmp", "journal", "journal-source"), required=True)
    clocks.add_argument("--source", help="Linux source path contains")
    clocks.add_argument("--host", help="Windows computer name contains")
    clocks.add_argument("--boot", help="Exact journal boot ID")
    clocks.add_argument("--direction", help="Journal: negative, positive, equal or unknown. "
                        "Windows and wtmp: backward, forward, unchanged or unknown.")
    clocks.add_argument("--minimum", help="Minimum absolute difference in seconds")
    clocks.add_argument("--order", choices=("largest", "time"))
    clocks.add_argument("--format", choices=("csv", "json"), default="json")
    trace = commands.add_parser("trace", help="Review selected values, file history or activity across cases")
    trace.add_argument("case", type=Path, nargs="+")
    trace.add_argument("--mode", required=True)
    trace.add_argument("--value", default="")
    trace.add_argument("--start", default="", help="First UTC second, YYYY-MM-DDTHH:MM:SS")
    trace.add_argument("--end", default="", help="Last UTC second, YYYY-MM-DDTHH:MM:SS")
    trace.add_argument("--format", choices=("csv", "json", "spans-csv"), default="json",
                       help="Use spans-csv for changes in file backing across memory-ranges cases.")
    compare = commands.add_parser("compare-disks", help="Compare saved disk inventories across two to eight cases")
    compare.add_argument("cases", nargs="+", type=Path, help="Closed STRATA cases in A to H order")
    compare.add_argument("--format", choices=("json", "csv"), default="json")
    disk = commands.add_parser("verify-disk", help="Compare one local file with a saved disk input SHA-256")
    disk.add_argument("case", type=Path)
    disk.add_argument("file", help="Local copy of the physical input, ZIP member or raw disk range")
    pick = disk.add_mutually_exclusive_group(required=True)
    pick.add_argument("--part", type=int, help="Physical input number in import order, starting at 1")
    pick.add_argument("--range", action="store_true", help="Compare a raw copy of the selected disk range")
    pick.add_argument("--member", action="store_true", help="Compare the extracted disk with its ZIP member hash")
    disk.add_argument("--format", choices=("csv", "json"), default="json")
    recover = commands.add_parser("recover-bin", help="Copy an independently verified Recycle Bin companion")
    recover.add_argument("case", type=Path)
    recover.add_argument("id", type=int, help="Case record number of the $I observation")
    recover.add_argument("source", type=Path, help="Original disk image or extracted $R file")
    recover.add_argument("output", type=Path, help="A new .bin file in a private output directory")
    view = commands.add_parser("view", help="Open a local read-only case server")
    view.add_argument("case", type=Path)
    compare = commands.add_parser("compare", help="Correlate RDP and WinRM from a client case to a server case")
    compare.add_argument("client", type=Path)
    compare.add_argument("server", type=Path)
    compare.add_argument("--window", type=int, default=3, help="Time tolerance in seconds (1–60, default 3)")
    compare.add_argument("--format", choices=("json", "html"), default="json", help="Report format on stdout")
    sweep = commands.add_parser("indicators", help="Check local cases against an indicator list")
    sweep.add_argument("case", type=Path)
    sweep.add_argument("list", type=Path, help="UTF-8 CSV or plain text, up to 128 indicators")
    sweep.add_argument("--peer", type=Path, help="Optional second case")
    sweep.add_argument("--format", choices=("json", "html"), default="json")
    review = commands.add_parser("leads", help="Review a case for evidence-backed leads")
    review.add_argument("case", type=Path)
    review.add_argument("--format", choices=("json", "html"), default="json")
    demo = commands.add_parser("demo", help="Parse synthetic raw artifacts and view the result")
    for cmd in (demo, view):
        cmd.add_argument("--port", type=int, default=0, help="Loopback port (default automatic)")
    verify = commands.add_parser("verify-memory", help="Check a local memory input against its saved hash and any segment map")
    verify.add_argument("case", type=Path)
    verify.add_argument("capture", help="Explicit path to the local capture to read and hash")
    verify.add_argument("--format", choices=("csv", "json"), default="json")
    axis = verify.add_mutually_exclusive_group()
    axis.add_argument("--address", help="Hash mapped parts from this declared address")
    axis.add_argument("--file-offset", help="Hash mapped parts from this capture file offset")
    verify.add_argument("--length", help="Byte count for range hashes, decimal or 0x hexadecimal (up to 64 MiB)")
    verify.add_argument("--elf-signal", action="store_true",
                        help="Review a Linux CORE/NT_SIGINFO note after capture and map verification")
    verify.add_argument("--elf-mapping", metavar="ADDRESS",
                        help="Check Linux NT_FILE for an address, 'entry' (AT_ENTRY), or 'fault' with --elf-signal")
    verify.add_argument("--elf-process", action="store_true",
                        help="Review Linux CORE/NT_PRPSINFO numeric IDs after capture and map verification")
    verify.add_argument("--elf-threads", action="store_true",
                        help="Review Linux CORE/NT_PRSTATUS IDs and signals on a verified process core")
    verify.add_argument("--minidump-region", metavar="ADDRESS",
                        help="Compare a virtual address or 'exception' with verified minidump region and module ranges")
    verify.add_argument("--minidump-threads", action="store_true",
                        help="Compare Windows minidump thread IDs and stack descriptors with the verified map")
    verify.add_argument("--mach-threads", action="store_true",
                        help="Check Mach-O thread command framing after capture verification")
    verify.add_argument("--whole-range", action="store_true",
                        help="Also hash all selected bytes in increasing address or file offset order. "
                             "Requires a range with complete file backing.")
    ranges = commands.add_parser("memory-map", help="List declared capture ranges and file coverage")
    ranges.add_argument("case", type=Path)
    ranges.add_argument("--format", choices=("csv", "json"), default="json",
                        help="Export the complete map or a selected range. Single-byte lookups without --length use JSON only.")
    target = ranges.add_mutually_exclusive_group()
    target.add_argument("--minidump-file", choices=minidump_file.SCOPES,
                        help="Account for Windows minidump directory entries, streams, memory and unclassified bytes.")
    target.add_argument("--mach-file", choices=mach_file.SCOPES,
                        help="Review Mach-O commands, segment data, note locations and unclassified bytes.")
    target.add_argument("--dump-file", choices=dump_file.SCOPES,
                        help="Account for Windows x64 complete and bitmap dump metadata and stored pages.")
    target.add_argument("--lime-file", choices=lime_file.SCOPES,
                        help="Account for Linux LiME v1 headers and physical range data.")
    target.add_argument("--elf-file", choices=elf_file.SCOPES,
                        help="Account for ELF file bytes by header, note, load or unclassified region.")
    target.add_argument("--gaps", choices=case.memory_layout.GAP_SCOPES,
                        help="Review internal address gaps and unbacked parts of declared segments.")
    target.add_argument("--address", help="Declared address in decimal or 0x hexadecimal")
    target.add_argument("--file-offset", help="Capture file offset in decimal or 0x hexadecimal")
    ranges.add_argument("--length", help="Check a range starting at --address or --file-offset. "
                        "Enter a positive decimal or 0x hexadecimal byte count.")
    args = parser.parse_args()
    if args.command == "clocks":
        from . import clock as review_clock
        from .manager import readonly
        filters = {k: v for k, v in vars(args).items() if k not in ("case", "format", "command") and v is not None}
        with closing(readonly(args.case)) as db:
            for chunk in review_clock.export(db, filters, args.format):
                sys.stdout.buffer.write(chunk)
        return
    if args.command == "verify-memory":
        from . import capture_check
        selection = {k: v for k, v in (("address", args.address), ("file_offset", args.file_offset),
                                       ("length", args.length)) if v is not None}
        if args.whole_range:
            selection["whole_range"] = True
        if selection:
            capture_check.validate_selection(selection)
        result = capture_check.verify(args.case, args.capture, selection or None, review_signal=args.elf_signal,
                                      review_threads=args.elf_threads, review_minidump_threads=args.minidump_threads,
                                      review_mach_threads=args.mach_threads, mapping=args.elf_mapping,
                                      region=args.minidump_region, review_process=args.elf_process)
        sys.stdout.buffer.write(capture_check.export(result, args.format))
        if result["result"] != "Matched":
            raise SystemExit(1)
        if selection and result["range"]["coverage"] != "Complete":
            raise SystemExit(2)
        return
    if args.command == "compare-disks":
        from . import disk_compare
        sys.stdout.buffer.write(disk_compare.export(disk_compare.compare(args.cases), args.format))
        return
    if args.command == "verify-disk":
        from . import disk_check
        try:
            target = "range" if args.range else "member" if args.member else args.part
            result = disk_check.verify(args.case, args.file, target)
            sys.stdout.buffer.write(disk_check.export(result, args.format))
        except KeyboardInterrupt:
            raise SystemExit(130) from None
        if result["result"] != "Matched":
            raise SystemExit(3)
        return
    if args.command == "memory-map":
        from .manager import readonly
        with closing(readonly(args.case)) as db:
            for scope, reader in ((args.elf_file, elf_file), (args.mach_file, mach_file),
                                  (args.minidump_file, minidump_file), (args.lime_file, lime_file),
                                  (args.dump_file, dump_file)):
                if scope is None:
                    continue
                if args.length is not None:
                    raise ValueError("Use --length only with --address or --file-offset.")
                sys.stdout.buffer.write(reader.export(db, {"scope": scope}, args.format))
                return
            if args.gaps is not None:
                if args.length is not None:
                    raise ValueError("Use --length only with --address or --file-offset.")
                sys.stdout.buffer.write(case.memory_layout.export_gaps(db, {"scope": args.gaps}, args.format))
                return
            if args.length is not None:
                result = case.memory_layout.lookup(db, address=args.address, file_offset=args.file_offset,
                                                   length=args.length)
                sys.stdout.buffer.write(case.memory_layout.export_range(result, args.format))
                return
            if args.address is None and args.file_offset is None:
                sys.stdout.buffer.write(case.memory_layout.export(db, args.format))
                return
            if args.format != "json":
                raise ValueError("Use JSON for byte lookups. CSV is for the complete map.")
            result = case.memory_layout.lookup(db, address=args.address, file_offset=args.file_offset)
            print(json.dumps(result, indent=2))
        return
    if args.command == "selftest":
        from .selftest import run
        return run()
    if args.command == "gui":
        if not 0 <= args.recent_limit <= MAX_RECENT_LIMIT:
            launch.error(f"--recent-limit must be between 0 and {MAX_RECENT_LIMIT}.")
        return gui(args.port, args.no_browser, args.library, args.recent_limit)
    if args.command == "trace":
        from . import capture_ranges, investigation
        if args.format == "spans-csv" and args.mode != capture_ranges.MODE:
            trace.error("Use spans-csv only with --mode memory-ranges.")
        data = investigation.scan(args.case, args.mode, args.value, args.start, args.end)
        if args.format == "spans-csv":
            sys.stdout.buffer.write(capture_ranges.export_spans(data))
        elif args.format == "csv":
            sys.stdout.buffer.write(investigation.export_csv(data))
        else:
            print(json.dumps(data, indent=2))
        return
    if args.command == "recover-bin":
        from .recycle import recover
        print(json.dumps(recover(args.case, args.id, args.source, args.output), indent=2))
        return
    if args.command == "leads":
        from . import leads, lead_report
        result = leads.scan(args.case)
        if args.format == "html":
            sys.stdout.buffer.write(lead_report.render(result).encode("utf-8"))
        else:
            print(json.dumps(result, indent=2))
        return
    if args.command == "indicators":
        from . import indicator_report, indicators, observables
        with args.list.open("rb") as stream:
            entries = observables.parse(stream.read(observables.MAX_BYTES + 1).decode("utf-8"))
        result = indicators.scan([args.case] + ([args.peer] if args.peer else []), entries)
        if args.format == "html":
            sys.stdout.buffer.write(indicator_report.render(result).encode("utf-8"))
        else:
            print(json.dumps(result, indent=2))
        return
    if args.command == "compare":
        from . import connections
        data = connections.compare(args.client, args.server, args.window)
        if args.format == "html":
            from . import connection_report
            sys.stdout.buffer.write(connection_report.render(data))
        else:
            print(json.dumps(data, indent=2))
        return
    if args.command == "inspect":
        with open_image(args.source, args.format) as image:
            print(f"{image.format} · {image.size:,} bytes · {len(image.parts)} component(s)")
            if image.member_name:
                print(f"ZIP disk member {image.member_name!r} · Import checks CRC-32 and computes SHA-256")
            if image.gpt:
                from . import gpt
                for line in gpt.lines(image.gpt):
                    print(line)
            for warning in image.warnings:
                print(f"Warning · {warning}")
            for volume in image.volumes:
                print(f"Volume {volume.number} · {volume.scheme} · {volume.filesystem} {volume.serial} · "
                      f"offset {volume.offset:,} · {volume.size:,} bytes")
        return
    with TemporaryDirectory() as temp:
        if args.command == "demo":
            args.source, args.case = Path(temp) / "demo", Path(temp) / "demo.sqlite"
            args.format, args.volume = "auto", None
            args.memory_dir, args.memory_file = None, None
            args.firewall_offset = args.transcript_offset = args.transcript_zone = None
            args.command_lines = args.volatility = args.hash_disk_range = False
            args.memory_os = None
            args.shadow = None
            args.registry_replay = True
            args.history_mode = "wal"
            sample.generate(args.source)
        if args.command != "view":
            summary = case.build(args.source, args.case, args.command == "demo", fmt=args.format,
                                 volume=args.volume, shadow=args.shadow, volatility=args.volatility, memory_dir=args.memory_dir, memory_files=args.memory_file,
                                 memory_os=args.memory_os, firewall_offset=args.firewall_offset, command_lines=args.command_lines,
                                 transcript_offset=args.transcript_offset, transcript_zone=args.transcript_zone,
                                 hash_disk_range=args.hash_disk_range,
                                 registry_replay=args.registry_replay, history_mode=args.history_mode,
                                 progress=lambda msg: print(msg, flush=True))
            disk = summary.get("image") or {}
            if disk.get("gpt"):
                print("GPT · " + disk["gpt"]["status"])
                for warning in disk["warnings"]:
                    print("Warning · " + warning)
            for line in summary.get("folder_notes", ()):
                print("Folder scan · " + line)
            if summary["path_counts"]:
                print("Paths · " + " · ".join(f"{n:,} {k}" for k, n in summary["path_counts"].items()))
            for kind in summary["kinds"]:
                sources = [s for s in summary["sources"] if s["kind"] == kind]
                print(f"{kind:14} {len(sources)} inputs, {sum(s['n'] for s in sources)} records, "
                      f"{sum(s['issues'] for s in sources)} issues")
                for source in sources:
                    if segments := source.get("memory_run", {}).get("Segments"):
                        print(f"Memory map · {segments} segments. Use memory-map to review ranges.")
            if args.command == "ingest":
                print(f"View with {sys.executable} -m strata view {str(args.case)!r}")
                return
        http, url = server(args.case, args.port)
        with http:
            print(f"STRATA  ·  {url}\nPress Ctrl+C to stop.", flush=True)
            http.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, sqlite3.Error) as exc:
        sys.exit(f"STRATA: {exc}")
