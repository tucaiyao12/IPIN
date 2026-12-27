#!/bin/bash
for node in m3-100 m3-101; do
  for p in 22 23 80 443 3333 4444 6666 8080 10000 20000 20001 30000 30001; do
    if timeout 2 bash -c "exec 3<>/dev/tcp/$node/$p" 2>/dev/null; then echo "$node:$p OPEN"; else echo "$node:$p closed"; fi
  done
done
which openocd iotlab-node iotlab-experiment serial_aggregator nc socat python3
iotlab-node --help 2>&1 | head -50
ls -la ~/.iotlabrc 2>&1
python3 -c "import iotlabcli; print(iotlabcli.__file__)" 2>&1
pip3 list 2>/dev/null | grep -i iotlab
