#!/bin/bash
# Double-click this file in Finder. Keep the window open while using the demo.
cd -- "$(dirname -- "$0")/AiDemo" || exit 1
if [ ! -x .venv/bin/python ]; then
  echo "The demo's Python environment is missing. See README.md for setup instructions."
  read -r -p "Press Return to close. "
  exit 1
fi
.venv/bin/python launch_dashboard.py
result=$?
if [ "$result" -ne 0 ]; then
  read -r -p "Press Return to close. "
fi
exit "$result"
