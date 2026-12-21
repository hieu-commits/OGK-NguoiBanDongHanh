$env:OGK_SERVER_URL = "https://ogk-nguoibandonghanh.onrender.com"
Remove-Item Env:OGK_SERVER_CERT_PIN -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe -m agent.service --console --server https://ogk-nguoibandonghanh.onrender.com --dns-port 15353
