"""Run upstream tests and a GUI startup smoke with an isolated local database."""
from __future__ import annotations

import dataclasses
import json
import platform
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))


def main() -> None:
    output = ROOT / ".local" / "audit"
    output.mkdir(parents=True, exist_ok=True)
    result = subprocess.run([sys.executable, "-m", "pytest", "-q", "--junitxml=" + str(output / "baseline.xml")],
                            cwd=ROOT, capture_output=True, text=True, timeout=120)
    (output / "pytest.txt").write_text(result.stdout + result.stderr, encoding="utf-8")
    print(result.stdout)
    import tkinter as tk
    import config.settings as configuration
    original = configuration.settings
    configuration.settings = dataclasses.replace(original, db_path=output / "smoke.db", logs_dir=output / "logs")
    from database.database import get_database
    from gui.main_window import MainWindow, NAV_ITEMS
    from app import verify_environment
    import logging
    warnings = verify_environment(logging.getLogger("baseline"))
    original_init = tk.Tk.__init__

    def hidden_init(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        self.withdraw()

    pages = []
    # Startup must not scan/probe or send network data during this audit.
    with patch.object(tk.Tk, "__init__", hidden_init), patch("subprocess.run", side_effect=AssertionError("unexpected subprocess during GUI startup")):
        window = MainWindow()
        try:
            for name in NAV_ITEMS:
                window.show_page(name)
                window.update_idletasks()
                window.update()
                pages.append(name)
        finally:
            window.destroy()
            get_database().close()
    summary = {"python": sys.version, "platform": platform.platform(), "test_exit_code": result.returncode,
               "gui_smoke": "passed: constructed all six pages with hidden root; no user interaction tested",
               "pages": pages, "optional_dependency_warnings": warnings, "database": "isolated .local/audit/smoke.db",
               "network_scan_executed": False}
    (output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
