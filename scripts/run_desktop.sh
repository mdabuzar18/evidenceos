#!/usr/bin/env bash
# EVIDENCEOS Native Desktop Application Launcher
set -e

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." && pwd )"
cd "$DIR"

echo "============================================================"
echo " Launching EVIDENCEOS Native Forensic Desktop GUI"
echo " (PySide6 / Cross-Platform Native Window)"
echo "============================================================"

export PYTHONPATH="$DIR:$DIR/backend:$PYTHONPATH"
exec "$DIR/backend/.venv/bin/python3" "$DIR/desktop/main.py" "$@"
