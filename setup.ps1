$ErrorActionPreference = "Stop"
Write-Host "=== SENTINEL-X setup ===" -ForegroundColor Cyan
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw "Python 3.11+ belum ditemukan." }
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw "Node.js 20+ belum ditemukan." }

Set-Location $PSScriptRoot
if (-not (Test-Path ".venv")) { python -m venv .venv }
& ".\.venv\Scripts\python.exe" -m pip install --upgrade pip
& ".\.venv\Scripts\python.exe" -m pip install -r backend\requirements.txt
if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env" }
New-Item -ItemType Directory -Force backend\uploads, backend\quarantine, backend\reports | Out-Null
Set-Location frontend
npm install
Set-Location ..
Write-Host "Setup selesai. Jalankan .\start.ps1" -ForegroundColor Green
