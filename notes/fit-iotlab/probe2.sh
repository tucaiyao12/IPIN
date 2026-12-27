#!/bin/bash
file /opt/riot.source; ls -la /opt/ | head -n 30
ls -la ~/.iotlabrc ~/.senslab/ 2>&1
timeout 6 bash -c 'exec 3<>/dev/tcp/m3-100/20000; cat <&3' ; echo serial_rc=$?
ls /opt/riot* 2>/dev/null; find /opt -maxdepth 2 -iname "*riot*" 2>/dev/null
git --version; python3 --version
