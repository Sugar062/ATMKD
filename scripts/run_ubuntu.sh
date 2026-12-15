#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ${EUID} == 0 ]]; then
    echo 'Run the GUI as your normal desktop user, not root.' >&2
    exit 1
fi
if [[ ! -x .venv/bin/python ]]; then
    echo 'Run bash scripts/setup_ubuntu.sh first.' >&2
    exit 1
fi
exec .venv/bin/python app.py
