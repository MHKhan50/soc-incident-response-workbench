#!/bin/bash
# Double-click this file on a Mac (or run: bash start.command). The first time it sets things up, which takes a
# minute or two; after that it opens straight away. Keep the window open while you use the page.
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is needed: install it from https://www.python.org/downloads/ and double-click this file again."
  read -r -p "Press Enter to close." _; exit 1
fi
[ -d .venv ] || { echo "First start: setting up..."; python3 -m venv .venv || exit 1; }
. .venv/bin/activate
pip install -q --disable-pip-version-check -e . || { read -r -p "Setup failed. Press Enter to close." _; exit 1; }
(socsentry seed >/dev/null 2>&1; sleep 3; open "http://127.0.0.1:8000" 2>/dev/null || xdg-open "http://127.0.0.1:8000" 2>/dev/null) &
socsentry serve
