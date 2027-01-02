"""Loopback HTTP transport shared by the read-only viewer and the GUI."""
import json
import re
import secrets
import socket
import sqlite3
import time
from contextlib import closing
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import bridge, case, connections, indicators, jobs, leads, lineage, notebook, relationships, timeline
from .assistant import Assistant
from . import dump_file, elf_file, finding_export, lime_file, mach_file, minidump_file, programs, tasks
from .manager import readonly

STATIC = Path(__file__).with_name("static")
FILE_READERS = {"dump-file": dump_file, "lime-file": lime_file, "mach-file": mach_file, "elf-file": elf_file, "minidump-file": minidump_file}
FILE_EXPORTS = {name + "." + fmt: reader for name, reader in FILE_READERS.items() for fmt in ("csv", "json")}
STRICT_REVIEW_ROUTES = (*FILE_READERS, *FILE_EXPORTS,
                        "window-coverage", "window-coverage.csv", "window-coverage.json",
                        "memory-gaps", "memory-gaps.csv", "memory-gaps.json",
                        "boots", "boots.csv", "boots.json",
                        "sessions", "sessions.csv", "sessions.json",
                        "pids", "pids.csv", "pids.json", "navigation", "origins", "zone-groups", "link-groups")
VIEW = {"strata.svg": ("strata.svg", "image/svg+xml"),
        "": ("index.html", "text/html"), "app.js": ("app.js", "text/javascript"),
        "disk-check.js": ("disk-check.js", "text/javascript"),
        "memory-map.js": ("memory-map.js", "text/javascript"),
        "capture-check.js": ("capture-check.js", "text/javascript"),
        "activity.js": ("activity.js", "text/javascript"),
        "bench.css": ("bench.css", "text/css"), "gpt.js": ("gpt.js", "text/javascript"),
        "choices.js": ("choices.js", "text/javascript"),
        "choices.css": ("choices.css", "text/css"),
        "workspace.js": ("workspace.js", "text/javascript"),
        "workspace.css": ("workspace.css", "text/css"),
        "lineage.js": ("lineage.js", "text/javascript"),
        "registry.js": ("registry.js", "text/javascript"),
        "registry.css": ("registry.css", "text/css"),
        "programs.js": ("programs.js", "text/javascript"),
        "programs.css": ("programs.css", "text/css"),
        "tasks.js": ("tasks.js", "text/javascript"),
        "tasks.css": ("tasks.css", "text/css"),
        "log-coverage.js": ("log-coverage.js", "text/javascript"),
        "log-coverage.css": ("log-coverage.css", "text/css"),
        "clock.js": ("clock.js", "text/javascript"),
        "clock.css": ("clock.css", "text/css"),
        "hosts.js": ("hosts.js", "text/javascript"),
        "hosts.css": ("hosts.css", "text/css"),
        "boots.js": ("boots.js", "text/javascript"),
        "boots.css": ("boots.css", "text/css"),
        "sessions.js": ("sessions.js", "text/javascript"),
        "sessions.css": ("sessions.css", "text/css"),
        "navigation.js": ("navigation.js", "text/javascript"),
        "navigation.css": ("navigation.css", "text/css"),
        "pids.js": ("pids.js", "text/javascript"),
        "pids.css": ("pids.css", "text/css"),
        "lineage.css": ("lineage.css", "text/css"),
        "connections.js": ("connections.js", "text/javascript"),
        "connections.css": ("connections.css", "text/css"),
        "leads.js": ("leads.js", "text/javascript"),
        "leads.css": ("leads.css", "text/css"),
        "indicators.js": ("indicators.js", "text/javascript"),
        "indicators.css": ("indicators.css", "text/css"),
        "relationships.js": ("relationships.js", "text/javascript"),
        "relationships.css": ("relationships.css", "text/css"),
        "investigation.js": ("investigation.js", "text/javascript"),
        "time-comparison.js": ("time-comparison.js", "text/javascript"),
        "combined.js": ("combined.js", "text/javascript"),
        "combined.css": ("combined.css", "text/css"),
        "timeline.js": ("timeline.js", "text/javascript"),
        "window-coverage.js": ("window-coverage.js", "text/javascript"),
        "timeline.css": ("timeline.css", "text/css"),
        "findings.js": ("findings.js", "text/javascript"),
        "findings.css": ("findings.css", "text/css"),
        "assistant.js": ("assistant.js", "text/javascript"),
        "assistant.css": ("assistant.css", "text/css"),
        "style.css": ("style.css", "text/css")}
HOME = {"strata.svg": VIEW["strata.svg"],
        "": ("manager.html", "text/html"), "manager.js": ("manager.js", "text/javascript"),
        "gpt.js": VIEW["gpt.js"], "library.js": ("library.js", "text/javascript"), "bench.css": VIEW["bench.css"],
        "workspace.js": VIEW["workspace.js"], "workspace.css": VIEW["workspace.css"],
        "manager.css": ("manager.css", "text/css"), "style.css": VIEW["style.css"]}


def query(db, route, args):
    offset = max(0, int(args.get("offset", 0)))
    if route in FILE_READERS:
        return FILE_READERS[route].review(db, args)
    if route == "memory-gaps":
        return case.memory_layout.gaps(db, args)
    if route == "memory-map":
        if args.get("all") == "1":
            return case.memory_layout.page(db, limit=case.memory_layout.LIMIT, file_regions=True)
        return case.memory_layout.page(db, offset)
    if route == "summary":
        data = case.summary(db)
        for source in data["sources"]:
            # Match timeline IDs without rounding SQLite integers in a browser.
            if type(source["id"]) is int and source["id"] >= 2**53:
                source["id"] = str(source["id"])
        return data
    if route == "files":
        return case.search(db, args.get("q", ""), offset)
    if route == "window-coverage":
        from . import window_coverage
        return window_coverage.review(db, args)
    if route == "histogram":
        return timeline.histogram(db, args)
    if route == "timeline":
        return timeline.page(db, args)
    if route == "programs":
        return programs.page(db, args)
    if route == "tasks":
        return tasks.page(db, args)
    if route == "task-process":
        from . import task_process
        return task_process.page(db, args)
    if route == "log-coverage":
        from . import log_coverage
        return log_coverage.page(db, args)
    if route == "clock":
        from . import clock
        return clock.page(db, args)
    if route == "hosts":
        from . import hosts
        return hosts.page(db, args)
    if route == "boots":
        from . import boots
        return boots.page(db, args)
    if route == "sessions":
        from . import sessions
        return sessions.page(db, args)
    if route == "pids":
        from . import pids
        return pids.page(db, args)
    if route == "link-groups":
        from . import link_groups
        return link_groups.page(db, args)
    if route == "zone-groups":
        from . import zone_groups
        return zone_groups.page(db, args)
    if route == "origins":
        from . import origins
        return origins.page(db, args)
    if route == "navigation":
        from . import navigation
        return navigation.page(db, args)
    if route == "lineage":
        return lineage.page(db, args)
    if route == "record":
        records = notebook.records(db, [int(args["id"])])
        if not records:
            raise KeyError("record")
        record = records[0]
        return dict(record, details=json.dumps(record["details"]))
    if route == "file":
        return case.rows(db, "SELECT * FROM files WHERE entity=(SELECT entity FROM events WHERE id=?)",
                         (int(args["id"]),))
    if route in ("history", "related"):
        return case.history(db, int(args["id"]), route == "related", offset)
    raise KeyError(route)


def server(path=None, port=0, *, manager=None):
    """In viewer-only mode the manager routes and all POSTs are disabled."""
    token = "/" + secrets.token_urlsafe(24) + "/"
    if manager:
        assistant = Assistant()
        explorer = relationships.Explorer()
        reviews = {name: jobs.Searches() for name in ("indicators", "leads", "investigation", "capture-check", "disk-check")}
        library = notebook.Notebook(manager.library)
        demo = notebook.Notebook(Path(manager.temp.name))

    def book(source):
        return demo if source.parent == Path(manager.temp.name) else library

    if manager is None:
        path = Path(path).resolve()
        with closing(readonly(path)) as db:
            db.execute("SELECT title FROM info").fetchone()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def finish_rejection(self):
            # A close with unread POST data can reset a loopback connection on Windows
            # before the caller sees the refusal. Send the response first, then use a
            # bounded staged close (RFC 9112 section 9.6). Never parse rejected data.
            self.close_connection = True
            lengths = self.headers.get_all("Content-Length", [])
            if (self.headers.get("Transfer-Encoding") is not None or len(lengths) != 1
                    or not re.fullmatch("[0-9]{1,5}", lengths[0]) or not 1 <= int(lengths[0]) <= 32768):
                return
            remaining = int(lengths[0])
            deadline = time.monotonic() + 0.1
            try:
                self.wfile.flush()
                self.connection.shutdown(socket.SHUT_WR)
                while remaining:
                    wait = deadline - time.monotonic()
                    if wait <= 0:
                        break
                    self.connection.settimeout(wait)
                    count = len(self.rfile.read1(min(8192, remaining)))
                    if not count:
                        break
                    remaining -= count
            except OSError:
                pass  # The peer closed or stopped sending. The response is final.

        def respond(self, data, mime="application/json", status=200, *, allow=None):
            body = data if isinstance(data, bytes) else json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if allow:
                self.send_header("Allow", allow)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'")
            reject = status >= 400 and self.command == "POST" and not self.body_started
            if reject:
                self.send_header("Connection", "close")
            try:
                self.end_headers()
                self.wfile.write(body)
            except ConnectionError:
                return
            if reject:
                self.finish_rejection()

        def route(self):
            address = f"127.0.0.1:{self.server.server_port}"
            url = urlsplit(self.path)
            if (self.headers.get("Host") != address or not url.path.startswith(token)
                    or self.headers.get("Origin", "http://" + address) != "http://" + address):
                raise PermissionError
            return url.path[len(token):]

        def mcp(self):
            # The shared URL grants access only to a short-lived frozen selection.
            # It contains neither the manager token nor the case's view token.
            address = f"127.0.0.1:{self.server.server_port}"
            match = re.fullmatch(r"/mcp/([A-Za-z0-9_-]{43})/?", self.path)
            if not manager or not match or self.headers.get_all("Host") != [address]:
                return self.respond({}, status=404)
            if self.headers.get_all("Origin", []) not in ([], ["http://" + address]):
                return self.respond({}, status=403)
            try:
                key = match[1]
                assistant.access(key)
                if self.command != "POST":
                    return self.respond({}, status=405, allow="POST")
                if self.headers.get_content_type() != "application/json":
                    return self.respond({}, status=415)
                size = int(self.headers.get("Content-Length", 0))
                if not 1 <= size <= 32768:
                    raise ValueError
                self.body_started = True
                payload = json.loads(self.rfile.read(size))
                called = isinstance(payload, dict) and payload.get("method") == "tools/call"
                snapshot = assistant.access(key, called=called)
                status, result = bridge.dispatch(payload, snapshot, headers=self.headers)
                return self.respond(result if result is not None else b"", status=status)
            except PermissionError:
                return self.respond({}, status=404)
            except (KeyError, TypeError, ValueError, RecursionError, OverflowError):
                return self.respond({"jsonrpc": "2.0", "id": None, "error":
                                     {"code": -32700, "message": "Invalid request"}}, status=400)

        def do_DELETE(self):
            self.mcp()

        def download(self, chunks, filename):
            # Distinguish successful completion from a truncated export, even if
            # the app is closed while a large query is still being streamed.
            chunked = self.request_version == "HTTP/1.1"
            if chunked:
                self.protocol_version = "HTTP/1.1"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="STRATA-{filename}"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            if chunked:
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for chunk in chunks:
                    if chunk:
                        self.wfile.write((b"%x\r\n" % len(chunk) + chunk + b"\r\n") if chunked else chunk)
                if chunked:
                    self.wfile.write(b"0\r\n\r\n")
            except (OSError, sqlite3.Error, ValueError):
                # Headers are already sent. Never append an error response to evidence.
                self.close_connection = True

        def do_GET(self):
            if self.path.startswith("/mcp/"):
                return self.mcp()
            try:
                route = self.route()
                assets = VIEW
                source = path
                if manager:
                    match = re.fullmatch(r"view/([A-Za-z0-9_-]+)/(.*)", route)
                    if match:
                        with manager.lock:
                            source = manager.views[match[1]]
                        route = match[2]
                    elif route == "library":
                        from .library import browser_inventory
                        return self.respond(browser_inventory(manager.library, manager.recent()))
                    elif route == "state":
                        return self.respond(manager.state())
                    else:
                        assets = HOME
                if route in assets:
                    filename, mime = assets[route]
                    return self.respond((STATIC / filename).read_bytes(), mime)
                if manager and source and route == "findings":
                    return self.respond(finding_export.reviewed(book(source).list(source)))
                if manager and source and route == "partners":
                    return self.respond([r for r in manager.recent() if r["path"] != str(source)])
                if manager and source and route in ("relationships.json", "relationships.html"):
                    params = parse_qs(urlsplit(self.path).query, max_num_fields=1)
                    try:
                        data = explorer.report(match[1], params["reviewed"][0])
                    except ValueError as error:
                        return self.respond({"error": str(error)}, status=409)
                    if route.endswith(".html"):
                        from . import relationship_report
                        body = relationship_report.render(data).encode("utf-8")
                    else:
                        body = json.dumps(data, indent=2).encode("utf-8")
                    return self.download((body,), route)
                if manager and source and route in ("indicators.json", "indicators.html", "leads.json", "leads.html",
                                                       "investigation.json", "investigation.csv", "investigation.spans.csv",
                                                       "capture-check.json", "capture-check.csv",
                                                       "disk-check.json", "disk-check.csv"):

                    kind = route.split(".")[0]
                    params = parse_qs(urlsplit(self.path).query, max_num_fields=1)
                    try:
                        data = reviews[kind].report(match[1], params["job"][0])
                    except ValueError as error:
                        return self.respond({"error": str(error)}, status=409)
                    if kind == "capture-check":
                        from . import capture_check
                        return self.download((capture_check.export(data, route.split(".")[1]),), route)
                    if kind == "disk-check":
                        from . import disk_check
                        return self.download((disk_check.export(data, route.split(".")[1]),), route)
                    if route == "investigation.spans.csv":
                        from .capture_ranges import export_spans
                        return self.download((export_spans(data),), route)
                    if route == "investigation.csv":
                        from .investigation import export_csv
                        return self.download((export_csv(data),), route)
                    if route.endswith(".html"):
                        from . import indicator_report, lead_report
                        renderer = indicator_report if kind == "indicators" else lead_report
                        body = renderer.render(data).encode("utf-8")
                    else:
                        body = json.dumps(data, indent=2).encode("utf-8")
                    return self.download((body,), route)
                if manager and source and route in ("combined", "combined.csv", "combined.json",
                                                     "combined-counts", "combined-counts.csv", "combined-counts.json",
                                                     "disk-comparison", "disk-comparison.csv", "disk-comparison.json"):
                    from . import combined
                    try:
                        # Count exports bind both the reviewed selection and its all-page summary.
                        fields = 30 if route.startswith("combined-counts") else 28
                        params = parse_qs(urlsplit(self.path).query, max_num_fields=fields,
                                          keep_blank_values=True, strict_parsing=True, errors="strict")
                        tokens = params.pop("peer", [])
                        if (not 1 <= len(tokens) <= 7 or any(not t.strip() for t in tokens)
                                or any(len(v) != 1 or not v[0].strip() for v in params.values())):
                            raise ValueError("Choose additional cases and supply each filter once.")
                        with manager.lock:
                            paths = [source] + [manager.views[token] for token in tokens]
                        args = {k: v[0] for k, v in params.items()}
                        if route.startswith("disk-comparison"):
                            from . import disk_compare
                            preview = route == "disk-comparison"
                            if set(args) != (set() if preview else {"reviewed"}):
                                raise ValueError("Compare the selected disk inventories before exporting.")
                            result = disk_compare.compare(paths)
                            if preview:
                                return self.respond(result)
                            if args["reviewed"] != result["fingerprint"]:
                                raise ValueError("Case selection changed. Compare the inputs again.")
                            return self.download((disk_compare.export(result, route.split(".")[1]),), route)
                        if route.startswith("combined-counts"):
                            from . import combined_counts
                            if route == "combined-counts":
                                return self.respond(combined_counts.review(paths, args, book))
                            data = combined_counts.export(paths, args, book, route.split(".")[1])
                            return self.download((data,), route)
                        if route == "combined":
                            return self.respond(combined.page(paths, args, book))
                        fingerprint = args.pop("reviewed", None)
                        data = combined.export(paths, args, book, route.split(".")[1], fingerprint)
                        return self.download(data, route)
                    except ValueError as error:
                        return self.respond({"error": str(error)[:300]}, status=400)
                if manager and source and route in ("connections", "connections.json", "connections.html"):
                    # Accept a previously registered local view only. Never interpret
                    # an arbitrary filename or SQL fragment from a query string.
                    params = parse_qs(urlsplit(self.path).query, max_num_fields=3)
                    with manager.lock:
                        peer = manager.views[params["peer"][0]]
                    try:
                        data = connections.compare(source, peer, int(params.get("window", ["3"])[0]))
                    except ValueError as error:
                        return self.respond({"error": str(error)[:300]}, status=400)
                    fingerprint = connections.fingerprint(data)
                    if route == "connections":
                        return self.respond(dict(data, fingerprint=fingerprint))
                    if params.get("reviewed") != [fingerprint]:
                        return self.respond({"error": "Run the comparison again before exporting."}, status=409)
                    if route.endswith(".html"):
                        from . import connection_report
                        body = connection_report.render(data)
                    else:
                        body = json.dumps(data, indent=2).encode()
                    return self.download((body,), route)
                if not source or route not in ("summary", "memory-map", "files", "history", "related", "timeline", "lineage", "file", "record",
                                               "folder-coverage.csv", "folder-coverage.json",
                                               "memory-map.csv", "memory-map.json", "timeline.csv", "timeline.json", "histogram",
                                               "programs", "programs.csv", "programs.json",
                                               "tasks", "tasks.csv", "tasks.json", "task-process",
                                               "clock", "clock.csv", "clock.json",
                                               "hosts", "hosts.csv", "hosts.json",
                                               *STRICT_REVIEW_ROUTES,
                                               "log-coverage", "log-coverage.csv", "log-coverage.json"):
                    raise KeyError(route)
                # Dropping an explicit blank anchor, PID, computer or group could
                # silently expand the review or its export to the entire case.
                strict = route in STRICT_REVIEW_ROUTES
                values = parse_qs(urlsplit(self.path).query, max_num_fields=24, keep_blank_values=True,
                                  strict_parsing=strict, errors="strict" if strict else "replace")
                if any(len(v) != 1 for v in values.values()):
                    raise ValueError("Duplicate query parameters")
                if strict and any(not v[0].strip() for v in values.values()):
                    raise ValueError("Empty review filter")
                args = {k: v[0] for k, v in values.items()
                        if v[0] or k in ("source_id", "memory_source", "memory_clock", "log_source", "history_source", "history_change", "zone_id",
                                        "zone_key", "zone_anchor", "link_key", "link_anchor", "provider", "computer", "host_label", "layout")}
                with closing(readonly(source)) as db:
                    if route in FILE_EXPORTS:
                        reader = FILE_EXPORTS[route]
                        payload = reader.export(db, args, route.split(".")[1])
                        return self.download((payload,), route)
                    if route in ("memory-gaps.csv", "memory-gaps.json"):
                        payload = case.memory_layout.export_gaps(db, args, route.split(".")[1])
                        return self.download((payload,), route)
                    if route in ("window-coverage.csv", "window-coverage.json"):
                        from . import window_coverage
                        return self.download((window_coverage.export(db, args, route.split(".")[1]),), route)
                    if route in ("folder-coverage.csv", "folder-coverage.json"):
                        from . import folder_coverage
                        if values:
                            raise ValueError("Folder totals cover the whole scan. Remove filters.")
                        return self.download((folder_coverage.export(db, route.split(".")[1]),), route)
                    if route in ("memory-map.csv", "memory-map.json"):
                        if values:
                            raise ValueError("Memory map exports include all segments. Remove filters.")
                        return self.download((case.memory_layout.export(db, route.split(".")[1]),), route)
                    if route in ("pids.csv", "pids.json"):
                        from . import pids
                        return self.download(pids.export(db, args, route.split(".")[1]), route)
                    if route in ("sessions.csv", "sessions.json"):
                        from . import sessions
                        return self.download(sessions.export(db, args, route.split(".")[1]), route)
                    if route in ("boots.csv", "boots.json"):
                        from . import boots
                        return self.download(boots.export(db, args, route.split(".")[1]), route)
                    if route in ("hosts.csv", "hosts.json"):
                        from . import hosts
                        return self.download(hosts.export(db, args, route.split(".")[1]), route)
                    if route in ("clock.csv", "clock.json"):
                        from . import clock
                        return self.download(clock.export(db, args, route.split(".")[1]), route)
                    if route in ("log-coverage.csv", "log-coverage.json"):
                        from . import log_coverage
                        return self.download(log_coverage.export(db, args, route.split(".")[1]), route)
                    if route in ("tasks.csv", "tasks.json"):
                        return self.download(tasks.export(db, args, route.split(".")[1]), route)
                    if route in ("programs.csv", "programs.json"):
                        return self.download(programs.export(db, args, route.split(".")[1]), route)
                    if route in ("timeline.csv", "timeline.json"):
                        return self.download(timeline.export(db, args, route.split(".")[1]), route)
                    return self.respond(query(db, route, args))
            except (PermissionError, KeyError):
                self.respond({}, status=404)
            except (ValueError, OverflowError):
                self.respond({}, status=400)
            except (OSError, sqlite3.Error):
                self.respond({"error": "Unable to read this case."}, status=500)

        def do_POST(self):
            self.body_started = False
            if self.path.startswith("/mcp/"):
                return self.mcp()
            try:
                route = self.route()
                match = re.fullmatch(r"view/([A-Za-z0-9_-]+)/(findings|indicators|leads|investigation|capture-check|disk-check|relationships|assistant/[a-z]+)", route)
                if not manager or not (match or route.startswith("api/")):
                    raise PermissionError
                # JSON + a custom header disallow cross-site form submissions.
                if (self.headers.get("X-STRATA") != "1" or
                        self.headers.get_content_type() != "application/json"):
                    raise PermissionError
                size = int(self.headers.get("Content-Length", 0))
                # Pasted CSV is limited to 128 KiB after JSON unescaping.
                maximum = 800000 if match and match[2] == "indicators" else 32768
                if not 1 <= size <= maximum:
                    raise ValueError("Invalid request size.")
                self.body_started = True
                args = json.loads(self.rfile.read(size))
                if not isinstance(args, dict):
                    raise TypeError
                if match:
                    view, operation = match.groups()
                    with manager.lock:
                        source = manager.views[view]
                    if operation == "relationships":
                        peer = None
                        if args["action"] == "attach":
                            with manager.lock:
                                peer = manager.views[args["peer"]]
                        return self.respond(explorer.action(view, source, args, peer))
                    if operation in reviews:
                        searches = reviews[operation]
                        if args["action"] != "start":
                            return self.respond(searches.action(view, args["job"], args["action"]))
                        if operation == "capture-check":
                            from . import capture_check
                            options = ("elf_signal", "elf_threads", "elf_process", "minidump_threads", "mach_threads")
                            required = set(args) - set(options) - {"selection", "elf_mapping", "minidump_region"}
                            if (required != {"action", "capture"}
                                    or any(type(args.get(k, False)) is not bool for k in options)
                                    or not isinstance(args["capture"], str)
                                    or not Path(args["capture"]).is_absolute()):
                                raise ValueError("Choose a local capture with a full path.")
                            if "minidump_region" in args:
                                capture_check.validate_region(args["minidump_region"])
                            if "elf_mapping" in args:
                                capture_check.validate_mapping(args["elf_mapping"], args.get("elf_signal", False))
                            if "selection" in args:
                                capture_check.validate_selection(args["selection"])
                            verify = partial(capture_check.verify,
                                             review_signal=args.get("elf_signal", False),
                                             review_threads=args.get("elf_threads", False),
                                             review_process=args.get("elf_process", False),
                                             review_minidump_threads=args.get("minidump_threads", False),
                                             review_mach_threads=args.get("mach_threads", False),
                                             mapping=args.get("elf_mapping"), region=args.get("minidump_region"))
                            return self.respond(searches.start(view, verify, source, args["capture"], args.get("selection")))
                        if operation == "disk-check":
                            from . import disk_check
                            if (set(args) != {"action", "file", "part", "expected"}
                                    or not isinstance(args["file"], str) or not Path(args["file"]).is_absolute()
                                    or not isinstance(args["expected"], str)):
                                raise ValueError("Select a disk input and a local file.")
                            return self.respond(searches.start(view, disk_check.verify, source, args["file"],
                                                              args["part"], args["expected"]))
                        if operation == "investigation":
                            from . import investigation
                            peers = args.get("peers", [])
                            if not isinstance(peers, list) or len(peers) > 7:
                                raise ValueError("Choose up to seven other cases.")
                            with manager.lock:
                                paths = [source] + [manager.views[token] for token in peers]
                            return self.respond(searches.start(view, investigation.scan, paths, args["mode"],
                                                              args.get("value", ""), args.get("start", ""),
                                                              args.get("end", ""), cases=len(paths)))
                        if operation == "leads":
                            return self.respond(searches.start(view, leads.scan, source))
                        from .observables import parse
                        paths = [source]
                        if args.get("peer"):
                            with manager.lock:
                                paths.append(manager.views[args["peer"]])
                        return self.respond(searches.start(view, indicators.scan, paths, parse(args["text"]),
                                                          cases=len(paths)))
                    if operation == "findings":
                        notes = book(source)
                        if args["action"] == "export":
                            try:
                                body = finding_export.export(notes, source, args)
                            except finding_export.StaleFindings as exc:
                                return self.respond({"error": str(exc)}, status=409)
                            return self.download((body,), "findings." + args["format"])
                        if args["action"] == "save":
                            data = notes.save(source, args["id"], args["note"])
                        elif args["action"] == "remove":
                            data = notes.remove(source, args["id"])
                        else:
                            raise ValueError("Unknown findings action.")
                        return self.respond(finding_export.reviewed(data))
                    if operation == "assistant/combined":
                        from .assistant import combined_preview
                        peers = args.get("peers")
                        if (not isinstance(peers, list) or not 1 <= len(peers) <= 7
                                or not all(isinstance(t, str) and t for t in peers)):
                            raise ValueError("Choose one to seven additional cases.")
                        with manager.lock:
                            paths = [source] + [manager.views[token] for token in peers]
                        return self.respond(assistant.remember(view, combined_preview(paths, book, args)))
                    result = assistant.action(view, source, book(source), operation.split("/")[1], args)
                    if "token" in result:
                        result["url"] = f"http://127.0.0.1:{self.server.server_port}/mcp/" + result.pop("token")
                    return self.respond(result)
                if route in ("api/assistant-status", "api/assistant-disconnect"):
                    return self.respond(assistant.action(None, None, None, route.split("-")[1], {}))
                if route == "api/quit":
                    with manager.lock:
                        if manager.worker and manager.worker.is_alive():
                            raise ValueError("Finish or cancel the active import before quitting.")
                        manager.closing = True
                    for review in reviews.values():
                        review.stop.set()
                    explorer.searches.stop.set()
                    self.respond({"closed": True})
                    self.server.shutdown()
                    return
                self.respond(manager.action(route[4:], args))
            except PermissionError as error:
                if error.filename:
                    self.respond({"error": f"Access denied for {error.filename}"}, status=403)
                else:
                    self.respond({}, status=403)
            except (KeyError, TypeError, RecursionError):
                self.respond({"error": "Invalid request."}, status=400)
            except jobs.WorkerUnavailable as error:
                self.respond({"error": str(error), "code": "worker_unavailable"}, status=503)
            except (OSError, sqlite3.Error, ValueError, OverflowError) as error:
                self.respond({"error": str(error)[:512]}, status=400)

    http = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return http, f"http://127.0.0.1:{http.server_port}{token}"
