"""Open a local folder using the platform's file manager."""
import os
import platform
import subprocess
from pathlib import Path


def open_folder(folder):
    folder = Path(folder).resolve(strict=True)
    if not folder.is_dir():
        raise NotADirectoryError(folder)
    system = platform.system()
    if system == "Windows":
        os.startfile(str(folder))
    else:
        subprocess.Popen(["open" if system == "Darwin" else "xdg-open", str(folder)])
