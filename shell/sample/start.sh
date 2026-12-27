#!/bin/sh
# IPIN system sample: one command starts HQ + mid-layer + gateway
# (MCP/API) + dual DB and generates AI-client MCP configs.
# 一条命令启动全部样板并生成 AI 接入配置。PARTIAL, not released.
exec python3 "$(dirname "$0")/ipin_sample.py" start "$@"
