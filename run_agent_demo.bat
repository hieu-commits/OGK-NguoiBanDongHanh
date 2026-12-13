@echo off
chcp 65001 >nul
echo === KHOI DONG OGK-AGENT (CONSOLE DEMO + TRAY UI) ===
echo Luu y: Neu muon mo cong DNS 53, hay chay file nay bang quyen Administrator!
start "OGK Tray UI" python agent\tray_ui.py
python -m agent.service --console --dns-port 5353 --dry-run
pause
