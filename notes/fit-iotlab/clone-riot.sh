#!/bin/bash
set -x
cd ~
if [ ! -d RIOT ]; then
  timeout 240 git clone --depth 1 https://github.com/RIOT-OS/RIOT.git RIOT 2>&1 | tail -5
fi
ls RIOT/boards/iotlab-m3 2>/dev/null && echo RIOT_OK
cat RIOT/boards/iotlab-m3/Makefile.features 2>/dev/null
grep -rn "iotlab-m3" RIOT/boards/iotlab-m3/Makefile.include 2>/dev/null | head
