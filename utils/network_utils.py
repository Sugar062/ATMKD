"""
Cross-platform helpers for discovering local network context (host IP,
subnet, gateway) needed for authorized local device discovery.
"""

from __future__ import annotations

import ipaddress
import platform
import socket
import subprocess

from utils.logger import get_logger

logger = get_logger(__name__)


def get_local_ip() -> str | None:
    """Best-effort discovery of this machine's primary local IPv4 address."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError as exc:
        logger.warning("Could not determine local IP: %s", exc)
        return None


def guess_subnet_cidr(local_ip: str | None, prefix_len: int = 24) -> str | None:
    """Guess a /24 (by default) CIDR range for the local network."""
    if not local_ip:
        return None
    try:
        network = ipaddress.ip_network(f"{local_ip}/{prefix_len}", strict=False)
        return str(network)
    except ValueError as exc:
        logger.warning("Could not derive subnet for %s: %s", local_ip, exc)
        return None


def run_command(command: list[str], timeout: int = 10) -> str:
    """
    Run a system command and return its stdout, or an empty string on any
    failure. Never raises — callers should treat empty output as 'no data'.
    """
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return result.stdout or ""
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        logger.debug("Command %s failed: %s", command, exc)
        return ""


def current_platform() -> str:
    """Return 'windows', 'linux', 'darwin', or the raw system name."""
    return platform.system().lower()
