@echo off
cd /d E:\yaoyao-work\ipin-commoncall128\shell
set NS=256
set LIVE=2
set AI_CONNS=128
set MEM_GUARD_MB=1024
set TIMEOUT_S=1800
set IPIN_MID_CACHE_KB=512
set IPIN_MID_DISPATCH_WORKERS=4
set IPIN_MID_MAX_CONNS=64
python -u test_256_common.py > E:\yaoyao-work\ipin-commoncall128\run256.log 2>&1
echo EXIT=%ERRORLEVEL% >> E:\yaoyao-work\ipin-commoncall128\run256.log
