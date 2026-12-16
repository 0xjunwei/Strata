"""Entry point frozen as a separate, read-only local backend for STRATA.app."""

import os
import sqlite3
import sys
from pathlib import Path

from strata.__main__ import main


if __name__ == "__main__":
    os.environ["STRATA_STANDALONE"] = "1"
    # The desktop app normally presents its native picker over the WebKit bridge.
    # Also handle browser mode without importing Tk or relaunching the backend.
    if sys.argv[1:-1] == ["-I", "-B", "-m", "strata.dialogs"]:
        app = Path(sys.executable).resolve().parents[2] / "MacOS" / "STRATA"
        os.execv(app, [str(app), "--pick", sys.argv[-1]])
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, sqlite3.Error) as error:
        sys.exit(f"STRATA: {error}")
