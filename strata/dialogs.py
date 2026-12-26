"""Optional native dialogs for browser sessions with Tk installed."""
import json
import sys


def choose(mode):
    from tkinter import Tk, filedialog
    root = Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        if mode in ("directory", "folder"):
            title = "Save cases in" if mode == "directory" else "Choose an extracted evidence directory"
            return filedialog.askdirectory(parent=root, title=title, mustexist=True)
        if mode == "memory":
            return filedialog.askopenfilename(parent=root, title="Choose a flat memory capture or firewall log")
        if mode == "case":
            return filedialog.askopenfilename(parent=root, title="Open STRATA case",
                    filetypes=[("Case database", "*.sqlite *.sqlite3 *.db"), ("All files", "*")])
        return filedialog.askopenfilename(parent=root, title="Choose an E01, raw, VMDK or ZIP disk image")
    finally:
        root.destroy()


if __name__ == "__main__":
    print(json.dumps(choose(sys.argv[1]) or ""))
