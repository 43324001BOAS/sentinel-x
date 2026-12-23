$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path ".venv\Scripts\python.exe")) { throw "Jalankan .\setup.ps1 terlebih dahulu." }
if (-not (Test-Path "frontend\node_modules")) { throw "Dependensi frontend belum terpasang. Jalankan .\setup.ps1." }
$backend = Start-Process powershell -PassThru -ArgumentList "-NoExit", "-Command", "Set-Location '$PSScriptRoot'; & '.\.venv\Scripts\Activate.ps1'; uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload"
Start-Sleep -Seconds 2
Set-Location frontend
npm run dev
