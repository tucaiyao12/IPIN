#!/bin/bash
iotlab-node -i 466926 --flash ~/ipin-riot-app/bin/iotlab-m3/ipin-mini-m3.elf -l grenoble,m3,100+101 2>&1
echo FLASH_RC=$?
