@echo off
chcp 65001 >nul
echo === KHOI DONG OGK-SERVER (HTTPS TLS 1.2+) ===
python server\run.py --port 8443
pause
