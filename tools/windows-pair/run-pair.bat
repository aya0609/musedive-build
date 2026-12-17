@echo off
cd /d %~dp0
py -3 -m pip install -r requirements.txt
py -3 muse_pair_windows.py --token-file sdk-token.txt --out muse-pairing.json
pause
