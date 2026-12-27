#!/bin/bash
ls /usr/local/bin/ | grep -i iot
python3 - <<'PY'
import iotlabcli, pkgutil, os
print(os.path.dirname(iotlabcli.__file__))
for m in pkgutil.iter_modules([os.path.dirname(iotlabcli.__file__)]):
    print(m.name)
PY
grep -rn "iotlabrc\|api.iot-lab\|https://" /usr/local/lib/python3.13/dist-packages/iotlabcli/ | head -60
