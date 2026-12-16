#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ $(uname -s) != Linux || ! -f /etc/debian_version ]]; then
    echo 'This setup targets native Ubuntu/Debian Linux.' >&2
    exit 1
fi
if [[ ${EUID} == 0 ]]; then
    echo 'Run as your desktop user; setup uses sudo only for packages and the monitor helper.' >&2
    exit 1
fi
if [[ ${1:-} != --check ]]; then
    sudo apt-get update
    sudo apt-get install -y python3 python3-venv python3-tk python3-gi gir1.2-glib-2.0 tshark iw iproute2 usbutils network-manager policykit-1
    # No policy granting passwordless elevation is installed.
    sudo install -d -o root -g root -m 0755 /usr/local/lib/secure-wave
    sudo install -o root -g root -m 0644 scripts/linux_monitor_helper.py /usr/local/lib/secure-wave/linux_monitor_helper.py
    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else "Python >= 3.11 required; use Ubuntu 24.04 LTS or newer. Setup does not install third-party Python repositories.")'
for command in python3 tshark dumpcap iw ip lsusb nmcli pkexec; do
    command -v "$command" || { echo "Missing dependency: $command" >&2; exit 1; }
done
python3 -c 'import tkinter, sqlite3'
/usr/bin/python3 -c 'from gi.repository import Gio, GLib'
.venv/bin/python -c 'import jsonschema; import tkinter'
if [[ ! -f /usr/local/lib/secure-wave/linux_monitor_helper.py ]]; then
    echo 'Monitor helper missing; run setup without --check.' >&2
    exit 1
fi
if dumpcap -D >/dev/null; then
    echo 'Non-root dumpcap check: PASS (monitor hardware still needs testing).'
else
    echo 'Non-root dumpcap permission is not ready.' >&2
    echo 'Use sudo dpkg-reconfigure wireshark-common, enable non-root capture, then:' >&2
    echo 'sudo usermod -aG wireshark "$USER"' >&2
    echo 'Log out/in, run setup_ubuntu.sh --check again. GUI must not run as root.' >&2
    exit 1
fi
echo 'Setup checks passed. Run: bash scripts/run_ubuntu.sh'
