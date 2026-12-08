"""Exercise the real app.main entry point with a hidden root and isolated DB."""
import dataclasses
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
import tkinter as tk
import config.settings as configuration

output = ROOT / ".local/startup_check"
configuration.settings = dataclasses.replace(configuration.settings, db_path=output / "startup.db", logs_dir=output / "logs")
import app

original = tk.Tk.__init__


def hidden(self, *args, **kwargs):
    original(self, *args, **kwargs)
    self.withdraw()


def one_iteration(self):
    self.update_idletasks()
    self.update()
    self.destroy()


with patch.object(tk.Tk, "__init__", hidden), patch.object(tk.Tk, "mainloop", one_iteration), patch("subprocess.run", side_effect=AssertionError("Startup must not scan or probe")):
    status = app.main()
print("Real app.main hidden startup exit:", status)
raise SystemExit(status)
