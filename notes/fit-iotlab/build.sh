#!/bin/bash
export PATH=/opt/gcc-arm-none-eabi-9-2020-q2-update/bin:$PATH
mkdir -p ~/ipin-riot-app
cd ~/ipin-riot-app
make BOARD=iotlab-m3 -j8 2>&1 | tail -n 40
echo BUILD_RC=${PIPESTATUS[0]}
ls -la bin/iotlab-m3/ 2>/dev/null
arm-none-eabi-size bin/iotlab-m3/ipin-mini-m3.elf 2>/dev/null
