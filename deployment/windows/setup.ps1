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

# Check Python
$PythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PythonCmd) {
    $PythonCmd = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $PythonCmd) {
    Write-Error "Python 3.11+ is required but was not found on PATH. Install Python 3.11+ and rerun."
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

# Check Node / npm for frontend
$NpmCmd = Get-Command npm -ErrorAction SilentlyContinue
if ($NpmCmd) {
    Write-Host "[VulnSentinel] Installing frontend dependencies..." -ForegroundColor Yellow
    Push-Location "frontend"
    & $NpmCmd.Source install
    Pop-Location
} else {
    Write-Warning "npm not found on PATH. Install Node.js 20+ to build/run the React frontend locally."
}

Write-Host "[VulnSentinel] Setup complete. Next steps:" -ForegroundColor Green
Write-Host "  1. Ensure PostgreSQL and Redis are running (or start via: docker compose -f deployment/docker-compose.yml up -d postgres redis)"
Write-Host "  2. Initialize DB: .\.venv\Scripts\vulnsentinel.exe db init"
Write-Host "  3. Check health: .\.venv\Scripts\vulnsentinel.exe system health"
Write-Host "  4. Start API:    .\.venv\Scripts\uvicorn.exe core.app:app --reload"
