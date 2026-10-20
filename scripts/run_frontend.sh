#!/usr/bin/env bash
set -e
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR/frontend"

echo "Starting Explainable IDS React SOC Frontend on http://localhost:5173 ..."
npm run dev
