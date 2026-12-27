#!/bin/sh
# IPIN HTTP API examples with curl. No token = level 1 presence
# only (private search 403); set IPIN_TOKEN to a level-2 token.
#   IPIN_BASE=http://127.0.0.1:18443 IPIN_TOKEN=<level2> sh curl.sh keyword
BASE="${IPIN_BASE:-http://127.0.0.1:18443}"
Q="${1:-sample}"
AUTH=""
[ -n "$IPIN_TOKEN" ] && AUTH="-H Authorization:Bearer\ $IPIN_TOKEN"
# shellcheck disable=SC2086
curl -s $AUTH "$BASE/health"; echo
# shellcheck disable=SC2086
curl -s $AUTH "$BASE/devices"; echo
# shellcheck disable=SC2086
curl -s $AUTH "$BASE/search?q=$Q"; echo
curl -s "$BASE/public/search?q=$Q"; echo   # public pool: no token
