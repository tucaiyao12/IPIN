#!/bin/bash
base64 ~/ipin-riot-app/bin/iotlab-m3/ipin-mini-m3.bin > ~/m3bin.b64
split -b 12000 ~/m3bin.b64 ~/m3chunk_
ls ~/m3chunk_* | wc -l
