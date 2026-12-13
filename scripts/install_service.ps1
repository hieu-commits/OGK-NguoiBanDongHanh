# Chay PowerShell voi quyen Administrator (tren may ao Windows 10/11 lab)
# 1. Tao thu muc C:\ProgramData\OGK va dat ACL chi SYSTEM + Administrators duoc ghi (F5)
# 2. Cai dat OGKAgentService chay duoi LocalSystem va cau hinh Service Recovery Options

$ErrorActionPreference = "Stop"
$DataDir = "C:\ProgramData\OGK"

Write-Host "[1/4] Tao thu muc du lieu cuc bo: $DataDir" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

Write-Host "[2/4] Thiet lap NTFS ACL (chi SYSTEM va Administrators duoc ghi; Users chi doc ipc_token)..." -ForegroundColor Cyan
icacls $DataDir /inheritance:r | Out-Null
icacls $DataDir /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null

Write-Host "[3/4] Cai dat Windows Service OGKAgentService (pywin32)..." -ForegroundColor Cyan
python -m agent.service --startup=auto install

Write-Host "[4/4] Cau hinh Service Recovery Options (tu khoi dong lai sau 5s neu gap loi)..." -ForegroundColor Cyan
sc.exe failure OGKAgentService reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

Write-Host "[OK] Hoan tat! Dung lenh sau de khoi dong dich vu:" -ForegroundColor Green
Write-Host "     net start OGKAgentService" -ForegroundColor Yellow
