"""Ephemeral per-view reports. Publish only complete results, including on cancellation."""
import secrets
import sqlite3
import threading
from pathlib import Path


class Cancelled(Exception):
    """A cancelled search never publishes a partial negative result."""


class WorkerUnavailable(Exception):
    """The operating system could not start the requested background work."""


def start_worker(*, target, args, daemon, kwargs=None, name=None):
    """Start under the caller's lock. Only publish a job after this returns."""
    try:
        worker = threading.Thread(target=target, args=args, kwargs=kwargs, name=name, daemon=daemon)
        worker.start()
    except (RuntimeError, OSError):
        raise WorkerUnavailable("STRATA could not start the task. Close unused applications and try again.") from None
    return worker


def identity(path):
    if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        raise ValueError("Use a closed STRATA case without pending SQLite sidecars.")
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns


class Searches:
    """One bounded background search per application, scoped to its starting view."""

    def __init__(self):
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.view = self.job = self.state = self.result = None

    def _check(self, view, job):
        if not self.job or self.view != view or self.job != job:
            raise ValueError("These results expired. Run the search again.")

    def start(self, view, function, *args, cases=1):
        with self.lock:
            if self.state and self.state["status"] in ("running", "cancelling"):
                raise ValueError("Another review of this type is active. Finish or cancel it first.")
            state = dict(job=secrets.token_urlsafe(18), status="running", case=1, cases=cases,
                         phase="Opening case", candidates=0)
            self.stop.clear()
            start_worker(target=self._run, args=(function, args), daemon=True)
            # Progress and completion also take this lock, even for an instant result.
            self.view, self.job, self.state, self.result = view, state["job"], state, None
            return state.copy()

    def _run(self, function, args):
        def update(number, phase, rows):
            with self.lock:
                self.state.update(case=number, phase=phase, candidates=rows)

        result = None
        try:
            result = function(*args, progress=update, stopped=self.stop.is_set)
            state = {"status": "complete"}
        except Cancelled:
            state = {"status": "cancelled"}
        except (ValueError, OSError, sqlite3.Error) as exc:
            state = {"status": "error", "error": str(exc)[:300]}
        except Exception:
            state = {"status": "error", "error": "Could not search this case. Check its format and try again."}
        with self.lock:
            if self.stop.is_set():
                self.state = {"status": "cancelled"}
            else:
                self.state, self.result = state, result

    def action(self, view, job, action, *, include_result=True):
        with self.lock:
            self._check(view, job)
            if action in ("cancel", "clear"):
                if self.state["status"] in ("running", "cancelling"):
                    self.stop.set()
                    self.state["status"] = "cancelling"
                else:
                    self.job = self.view = self.state = self.result = None
                    return {"status": "cleared"}
            elif action != "status":
                raise ValueError("Unknown indicator search action.")
            return dict(self.state, result=self.result) if include_result else dict(self.state)

    def report(self, view, job):
        with self.lock:
            self._check(view, job)
            if self.result is None:
                raise ValueError("Wait for the search to finish.")
            return self.result
