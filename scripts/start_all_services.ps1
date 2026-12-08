<#
.SYNOPSIS
    ARGUS AI -- All-in-One Multi-Service Startup Script
.DESCRIPTION
    Launches all 5 ARGUS AI services in separate titled terminal windows
    and performs automatic health-check verification.
#>

$ErrorActionPreference = "Stop"

# Resolve Workspace Root dynamically
$WorkspaceRoot = $PSScriptRoot | Split-Path -Parent
if (-not $WorkspaceRoot -or -not (Test-Path $WorkspaceRoot)) {
    $WorkspaceRoot = "D:\ARGUS AI"
}

# Set platform environment variables inherited by all child processes
$env:ARGUS_DATABASE_URL = "sqlite:///./data/argus_audit.db"
$env:ARGUS_API_KEY = "argus-demo-secret-key-2026"
$env:ARGUS_ADMIN_API_KEY = "argus-admin-placeholder-token-5678"
$env:ARGUS_DESTINATION_PORT = "8080"
$env:ARGUS_ANALYSIS_API_PORT = "8000"
$env:ARGUS_PROXY_PORT = "8082"
$env:ARGUS_ANALYSIS_API_ENABLED = "true"
$env:ARGUS_FAILURE_POLICY = "fail_closed"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "          ARGUS AI -- Multi-Service Platform Launcher       " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Start Destination Simulator (:8080)
Write-Host "[1/5] Launching Destination Simulator on port 8080..." -ForegroundColor Yellow
Start-Process powershell -WorkingDirectory $WorkspaceRoot -ArgumentList @(
    "-NoExit",
    "-Command",
    "`$host.UI.RawUI.WindowTitle = '[1] ARGUS Destination Simulator (:8080)'; `$env:ARGUS_ENVIRONMENT='development'; .venv\Scripts\python -m uvicorn argus_ai.destination_simulator.app:create_app --factory --host 127.0.0.1 --port 8080 --log-level warning"
)

# 2. Start Analysis API (:8000)
Write-Host "[2/5] Launching Shared Analysis API on port 8000..." -ForegroundColor Yellow
Start-Process powershell -WorkingDirectory $WorkspaceRoot -ArgumentList @(
    "-NoExit",
    "-Command",
    "`$host.UI.RawUI.WindowTitle = '[2] ARGUS Analysis API (:8000)'; `$env:ARGUS_DATABASE_URL='sqlite:///./data/argus_audit.db'; `$env:ARGUS_API_KEY='argus-demo-secret-key-2026'; `$env:ARGUS_ADMIN_API_KEY='argus-admin-placeholder-token-5678'; `$env:ARGUS_DESTINATION_PORT='8080'; `$env:ARGUS_PROXY_PORT='8082'; `$env:ARGUS_ANALYSIS_API_PORT='8000'; .venv\Scripts\python -m uvicorn argus_ai.api.app:create_analysis_app --factory --host 127.0.0.1 --port 8000 --log-level warning"
)

# 3. Start mitmproxy Security Gateway (:8082)
Write-Host "[3/5] Launching mitmproxy Security Gateway on port 8082..." -ForegroundColor Yellow
Start-Process powershell -WorkingDirectory $WorkspaceRoot -ArgumentList @(
    "-NoExit",
    "-Command",
    "`$host.UI.RawUI.WindowTitle = '[3] ARGUS mitmproxy Gateway (:8082)'; `$env:ARGUS_DATABASE_URL='sqlite:///./data/argus_audit.db'; `$env:ARGUS_API_KEY='argus-demo-secret-key-2026'; `$env:ARGUS_PROXY_PORT='8082'; `$env:ARGUS_DESTINATION_PORT='8080'; `$env:ARGUS_ANALYSIS_API_PORT='8000'; `$env:ARGUS_ANALYSIS_API_ENABLED='true'; `$env:ARGUS_FAILURE_POLICY='fail_closed'; .venv\Scripts\mitmdump -s scripts/mitm_addon.py --listen-host 127.0.0.1 --listen-port 8082"
)

# 4. Start Administrator Dashboard (:5173)
Write-Host "[4/5] Launching Administrator Dashboard on port 5173..." -ForegroundColor Yellow
Start-Process powershell -WorkingDirectory "$WorkspaceRoot\frontend" -ArgumentList @(
    "-NoExit",
    "-Command",
    "`$host.UI.RawUI.WindowTitle = '[4] ARGUS Dashboard (:5173)'; npm run dev"
)

# 5. Start Agent Workflow Showcase (:5174)
Write-Host "[5/5] Launching Agent Workflow Showcase on port 5174..." -ForegroundColor Yellow
Start-Process powershell -WorkingDirectory "$WorkspaceRoot\argus-ai-agent-showcase" -ArgumentList @(
    "-NoExit",
    "-Command",
    "`$host.UI.RawUI.WindowTitle = '[5] ARGUS Workflow Showcase (:5174)'; & '$WorkspaceRoot\.venv\Scripts\python.exe' -m http.server 5174 --bind 127.0.0.1"
)

function Wait-HttpReady {
    param([string]$Url, [string]$Label, [int]$TimeoutSec = 15)
    $Deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $Deadline) {
        try {
            $Resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2
            if ($Resp.StatusCode -eq 200) {
                Write-Host "  [READY] $Label -> $Url" -ForegroundColor Green
                return $true
            }
        } catch {
            Start-Sleep -Milliseconds 400
        }
    }
    Write-Host "  [UNAVAILABLE] $Label -> $Url did not respond within ${TimeoutSec}s" -ForegroundColor Red
    return $false
}

Write-Host "`nVerifying live service readiness..." -ForegroundColor Gray
$OkDest = Wait-HttpReady -Url "http://127.0.0.1:8080/destination/health" -Label "Destination Simulator"
$OkApi  = Wait-HttpReady -Url "http://127.0.0.1:8000/health" -Label "Shared Analysis API"
$OkGw   = Wait-HttpReady -Url "http://127.0.0.1:8082/gateway/health" -Label "mitmproxy Gateway"
$OkUi   = Wait-HttpReady -Url "http://localhost:5173" -Label "Admin Dashboard UI"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  1. Destination Simulator : http://127.0.0.1:8080/destination/health"
Write-Host "  2. Shared Analysis API   : http://127.0.0.1:8000/health"
Write-Host "  3. mitmproxy Gateway     : http://127.0.0.1:8082/gateway/health"
Write-Host "  4. Admin Dashboard & UI  : http://localhost:5173"
Write-Host "  5. Employee Portal (GW)  : http://127.0.0.1:8082/portal"
Write-Host "  6. Agent Showcase        : http://127.0.0.1:5174"
Write-Host "----------------------------------------------------------"
Write-Host "To shut down all services, run: .\scripts\stop_all_services.ps1" -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Cyan
