<#
.SYNOPSIS
    Launches the CyberTrace 3-service local development stack in separate PowerShell windows.
.DESCRIPTION
    Verifies Python .venv and Node dependencies exist, seeds .env from .env.example if missing,
    and starts recon-python (127.0.0.1:8000), gateway-node (4000), and frontend (5173).
#>

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot

$PyExe = Join-Path $Root "recon-python\.venv\Scripts\python.exe"
$GatewayModules = Join-Path $Root "gateway-node\node_modules"
$FrontendModules = Join-Path $Root "frontend\node_modules"

$Missing = $false

if (-not (Test-Path $PyExe)) {
    Write-Host "[MISSING] Python virtualenv not found at: $PyExe" -ForegroundColor Red
    Write-Host "  Run: cd recon-python; python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements.txt" -ForegroundColor Yellow
    $Missing = $true
}

if (-not (Test-Path $GatewayModules)) {
    Write-Host "[MISSING] gateway-node dependencies not found at: $GatewayModules" -ForegroundColor Red
    Write-Host "  Run: cd gateway-node; npm install" -ForegroundColor Yellow
    $Missing = $true
}

if (-not (Test-Path $FrontendModules)) {
    Write-Host "[MISSING] frontend dependencies not found at: $FrontendModules" -ForegroundColor Red
    Write-Host "  Run: cd frontend; npm install" -ForegroundColor Yellow
    $Missing = $true
}

if ($Missing) {
    Write-Host "`nSetup incomplete. Install the missing dependencies above and re-run .\start-dev.ps1." -ForegroundColor Red
    exit 1
}

$EnvFile = Join-Path $Root ".env"
$EnvExample = Join-Path $Root ".env.example"
if (-not (Test-Path $EnvFile) -and (Test-Path $EnvExample)) {
    Copy-Item -Path $EnvExample -Destination $EnvFile
    Write-Host "[INFO] Created .env from .env.example" -ForegroundColor Cyan
}

$PyDir = Join-Path $Root "recon-python"
$GatewayDir = Join-Path $Root "gateway-node"
$FrontendDir = Join-Path $Root "frontend"

$PyCmd = "`$Host.UI.RawUI.WindowTitle = 'CyberTrace - Python Recon (8000)'; Set-Location '$PyDir'; .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
$GwCmd = "`$Host.UI.RawUI.WindowTitle = 'CyberTrace - Node Gateway (4000)'; Set-Location '$GatewayDir'; npm run dev"
$FeCmd = "`$Host.UI.RawUI.WindowTitle = 'CyberTrace - React UI (5173)'; Set-Location '$FrontendDir'; npm run dev"

Write-Host "Starting CyberTrace services..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", $PyCmd
Start-Process powershell -ArgumentList "-NoExit", "-Command", $GwCmd
Start-Process powershell -ArgumentList "-NoExit", "-Command", $FeCmd

Write-Host "`nCyberTrace dev stack launched:" -ForegroundColor Cyan
Write-Host "  Frontend UI:    http://localhost:5173" -ForegroundColor White
Write-Host "  Node Gateway:   http://localhost:4000/health" -ForegroundColor Gray
Write-Host "  Python Recon:   http://127.0.0.1:8000/health" -ForegroundColor Gray
