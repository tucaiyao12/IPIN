#!/bin/bash
python3 - <<'PY'
import iotlabsshcli, os, pkgutil
d=os.path.dirname(iotlabsshcli.__file__); print(d)
for m in pkgutil.iter_modules([d]): print(m.name)
PY
grep -rn "password\|iotlabrc\|ssh\|api" /usr/local/lib/python3.13/dist-packages/iotlabsshcli/*.py | head -80
sed -n 1,120p /usr/local/lib/python3.13/dist-packages/iotlabcli/auth.py
