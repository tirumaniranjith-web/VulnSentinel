<#
.SYNOPSIS
    Windows installation and bootstrap script for VulnSentinel.
.DESCRIPTION
    Creates a Python virtual environment, installs VulnSentinel and dependencies,
    prepares .env, and installs frontend Node dependencies if npm is available.
#>

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $ProjectRoot

Write-Host "[VulnSentinel] Project root: $ProjectRoot" -ForegroundColor Cyan

$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")

# Check Python (avoid WindowsApps Store stub)
$PythonCmd = Get-Command python -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike "*WindowsApps*" }
if (-not $PythonCmd) {
    $CandidatePy = Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"
    if (Test-Path $CandidatePy) { $PythonCmd = Get-Command $CandidatePy }
}
if (-not $PythonCmd) {
    $PythonCmd = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $PythonCmd) {
    Write-Error "Python 3.11+ is required. Run: winget install Python.Python.3.12"
}

if (-not (Test-Path ".venv")) {
    Write-Host "[VulnSentinel] Creating Python virtual environment (.venv)..." -ForegroundColor Yellow
    & $PythonCmd.Source -m venv .venv
}

$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$VenvPip = Join-Path $ProjectRoot ".venv\Scripts\pip.exe"

Write-Host "[VulnSentinel] Upgrading pip and installing backend/CLI dependencies..." -ForegroundColor Yellow
& $VenvPython -m pip install --upgrade pip
& $VenvPip install -e ".[dev]"

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "[VulnSentinel] Created .env from .env.example. Update SECRET_KEY and DATABASE_URL before production use." -ForegroundColor Green
}

New-Item -ItemType Directory -Force -Path "data\artifacts", "data\workspaces" | Out-Null

# Check Node / npm.cmd for frontend (use npm.cmd to avoid PowerShell ExecutionPolicy errors)
$NpmCmd = Get-Command npm.cmd -ErrorAction SilentlyContinue
if (-not $NpmCmd -and (Test-Path "C:\Program Files\nodejs\npm.cmd")) {
    $NpmCmd = Get-Command "C:\Program Files\nodejs\npm.cmd"
}
if ($NpmCmd) {
    Write-Host "[VulnSentinel] Installing and building frontend..." -ForegroundColor Yellow
    Push-Location "frontend"
    & $NpmCmd.Source install
    & $NpmCmd.Source run build
    Pop-Location
} else {
    Write-Warning "npm not found on PATH. Install Node.js 20+ to build/run the React frontend locally."
}

Write-Host "[VulnSentinel] Setup complete. Start locally without Docker:" -ForegroundColor Green
Write-Host "  .\.venv\Scripts\python.exe run.py"
