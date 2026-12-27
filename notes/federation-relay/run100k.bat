@echo off
cd /d E:\yaoyao-work\ipin-fed100k
set PYTHONDONTWRITEBYTECODE=1
set IPIN_SHELL=E:\yaoyao-work\ipin-integrated128-a\shell
set IPIN128_TMP=E:\yaoyao-work\ipin-fed100k\tmp
set HIGH_SEED=E:\yaoyao-work\ipin-fed\high.seed
set AI_SEED=E:\yaoyao-work\ipin-fed\ai.seed
set OWNER_SEED=E:\yaoyao-work\ipin-fed\owner.seed
set SHARD_SECRET_FILE=E:\yaoyao-work\ipin-fed\shard-secret.txt
set RELAY_TOKEN_FILE=E:\yaoyao-work\ipin-fed\relay-token.txt
set TIMEOUT_S=3600
set GH_WAIT_S=1800
python -u test_100k_computer.py > run100k.log 2> run100k.err
echo EXIT=%ERRORLEVEL% >> run100k.log
