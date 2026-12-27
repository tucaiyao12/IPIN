#!/bin/sh
# IPIN unified tool (Linux/macOS): no args = menu, args = subcommands.
exec python3 "$(dirname "$0")/ipin-tool.pyz" "$@"
