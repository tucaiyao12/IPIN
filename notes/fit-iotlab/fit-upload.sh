#!/bin/bash
# usage: fit-upload.sh localfile remotepath
eval $(ssh-agent -s) >/dev/null
ssh-add ~/workspace/device-server/notes/fit-iotlab/id_ed25519 2>/dev/null
ssh -A -i ~/.ssh/id_ed25519 -p 12222 -o BatchMode=yes -o StrictHostKeyChecking=accept-new root@127.0.0.1 "ssh -o StrictHostKeyChecking=accept-new catu@grenoble.iot-lab.info 'cat > $2'" < "$1"
rc=$?
ssh-agent -k >/dev/null 2>&1
exit $rc
