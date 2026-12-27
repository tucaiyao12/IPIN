#!/bin/bash
ls /opt/riot.source | head -n 30
/opt/gcc-arm-none-eabi-9-2020-q2-update/bin/arm-none-eabi-gcc --version | head -1
getent hosts m3-100 m3-101
ls ~/ipin-mini/shell/mini ~/ipin-mini/core
iotlab-node --help 2>&1 | head -n 60
