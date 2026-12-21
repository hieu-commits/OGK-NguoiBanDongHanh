@echo off
cd /d "D:\HCMUS-2024-2028\MANG MAY TINH\DO AN\OGK_NguoiBanDongHanh"
set OGK_SERVER_URL=https://ogk-nguoibandonghanh.onrender.com
set OGK_SERVER_CERT_PIN=

start "OGK Agent" cmd /k ".\.venv\Scripts\python.exe -m agent.service --console --server https://ogk-nguoibandonghanh.onrender.com --dns-port 15353"
timeout /t 2 /nobreak >nul
start "OGK Tray" .\.venv\Scripts\python.exe -m agent.tray_ui
