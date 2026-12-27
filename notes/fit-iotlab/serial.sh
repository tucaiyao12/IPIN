#!/bin/bash
# usage: serial.sh m3-100 [seconds]
NODE=${1:-m3-100}; SEC=${2:-20}
timeout "$SEC" bash -c "exec 3<>/dev/tcp/$NODE/20000; cat <&3"
echo "--- serial end rc=$? node=$NODE"
