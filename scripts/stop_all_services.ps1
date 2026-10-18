<#
.SYNOPSIS
    ARGUS AI -- Clean Shutdown Script
.DESCRIPTION
    Terminates all ARGUS AI background processes and frees ports 8080, 8000, 8082, 5173, and 5174.
#>

$Ports = @(8080, 8000, 8082, 5173, 5174)

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "         ARGUS AI -- Terminating Platform Services         " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

foreach ($Port in $Ports) {
    try {
        $Connections = Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue
        if ($Connections) {
            foreach ($Conn in $Connections) {
                $ProcId = $Conn.OwningProcess
                if ($ProcId -gt 0) {
                    $ProcName = (Get-Process -Id $ProcId -ErrorAction SilentlyContinue).ProcessName
                    Write-Host "Stopping process $ProcName (PID $ProcId) on port $Port..." -ForegroundColor Yellow
                    Stop-Process -Id $ProcId -Force -ErrorAction SilentlyContinue
                }
            }
        } else {
            Write-Host "Port $Port is clean (no active process)." -ForegroundColor Gray
        }
    } catch {
        Write-Warning "Failed checking port ${Port}: $_"
    }
}

Write-Host "==========================================================" -ForegroundColor Green
Write-Host "All ARGUS AI services stopped. All ports are freed." -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
