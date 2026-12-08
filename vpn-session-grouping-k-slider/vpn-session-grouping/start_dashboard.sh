#!/usr/bin/env sh
# Launch the interactive dashboard (macOS/Linux).
cd "$(dirname "$0")"
python3 -m pip install -q -r requirements.txt
PYTHONUTF8=1 python3 server.py
