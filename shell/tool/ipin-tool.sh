#!/bin/sh
# IPIN unified tool (Linux/macOS): no args = menu, args = subcommands.
# Prefer the bundled single-file pyz; a fresh source clone has no
# pyz (binaries are not in git), so fall back to the source entry
# instead of dying with "can't open file ipin-tool.pyz".
dir=$(dirname "$0")
if [ -f "$dir/ipin-tool.pyz" ]; then
  exec python3 "$dir/ipin-tool.pyz" "$@"
fi
exec python3 "$dir/ipin_tool.py" "$@"
