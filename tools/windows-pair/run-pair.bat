@echo off
cd /d %~dp0
python -m pip install cryptography bleak pywin32 https://github.com/gwangyi/pysetupdi/archive/refs/heads/master.zip
python -m pip install --no-deps bless==0.3.0
python muse_pair_windows.py --token-file sdk-token.txt --out muse-pairing.json
pause
