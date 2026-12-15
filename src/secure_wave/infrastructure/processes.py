"""Bounded subprocess execution without a shell or an interactive console."""
from __future__ import annotations

import ctypes
import importlib.util
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def execute(args: list[str], timeout: float = 20, limit: int = 8_000_000) -> str:
    # A temporary output file bounds Python memory even for malformed captures.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                                timeout=timeout, shell=False,
                                creationflags=0x08000000 if os.name == "nt" else 0)
        if output.tell() > limit or errors.tell() > limit:
            raise ValueError("Tool output exceeds the configured limit.")
        errors.seek(0)
        if result.returncode:
            # Do not expose command contents or potentially sensitive tool output.
            raise RuntimeError(f"{Path(args[0]).name} failed (exit {result.returncode}).")
        output.seek(0)
        raw = output.read(limit + 1)
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        encoding = f"cp{ctypes.windll.kernel32.GetOEMCP()}" if os.name == "nt" else "utf-8"
        return raw.decode(encoding, errors="replace")


def dependency_status() -> dict:
    return {"Native Wi-Fi": os.name == "nt", "Netsh": bool(shutil.which("netsh")),
            "Scapy": importlib.util.find_spec("scapy") is not None,
            "Npcap": os.name == "nt" and Path(os.environ.get("SystemRoot", "C:/Windows"),
                                                "System32/Npcap/wpcap.dll").exists(),
            "TShark": bool(tool_path("tshark")), "Nmap": bool(tool_path("nmap"))}


def tool_path(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    if os.name != "nt":
        return None
    folders = {"tshark": "Wireshark", "nmap": "Nmap"}
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        candidate = Path(os.environ.get(env, "C:/Program Files"), folders[name], name + ".exe")
        if candidate.is_file():
            return str(candidate)
    return None
