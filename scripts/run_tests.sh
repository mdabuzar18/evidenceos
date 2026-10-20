#!/usr/bin/env bash
set -e
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "Executing Pytest Backend Test Suite..."
PYTHONPATH="$ROOT_DIR/backend" "$ROOT_DIR/backend/.venv/bin/pytest" "$ROOT_DIR/backend/tests" -v
