$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$activateScript = Join-Path $PSScriptRoot ".venv\Scripts\Activate.ps1"
$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$webDir = Join-Path $PSScriptRoot "web"
$webModules = Join-Path $webDir "node_modules"

if (-not (Test-Path $venvPython)) {
    Write-Error "Virtual environment not found at .venv. Create it and install requirements.txt first."
    exit 1
}

if (-not (Test-Path $webModules)) {
    Write-Error "Frontend dependencies not found at web\node_modules. Run 'npm install' inside web\ first."
    exit 1
}

if (Test-Path $activateScript) {
    . $activateScript
}

$envFile = Join-Path $PSScriptRoot ".env"
if (Test-Path $envFile) {
    Get-Content $envFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith("#") -and $line.Contains("=")) {
            $parts = $line.Split("=", 2)
            $key = $parts[0].Trim()
            $val = $parts[1].Trim().Trim('"').Trim("'")
            if ($key -and $val -and -not [Environment]::GetEnvironmentVariable($key, "Process")) {
                [Environment]::SetEnvironmentVariable($key, $val, "Process")
            }
        }
    }
}

$keySource = "configured"
if (-not $env:CYBERSENTINEL_OPERATOR_API_KEYS) {
    $env:CYBERSENTINEL_OPERATOR_API_KEYS = [guid]::NewGuid().ToString("N")
    $keySource = "ephemeral session key"
}
if (-not $env:CYBERSENTINEL_READER_API_KEYS) {
    $env:CYBERSENTINEL_READER_API_KEYS = [guid]::NewGuid().ToString("N")
}

$operatorKey = ($env:CYBERSENTINEL_OPERATOR_API_KEYS -split ",")[0].Trim()
$env:VITE_API_URL = "http://127.0.0.1:8000"

Write-Host ""
Write-Host "Starting CyberSentinel Local Demo..." -ForegroundColor Cyan
Write-Host "  FastAPI Backend : http://127.0.0.1:8000" -ForegroundColor Green
Write-Host "  React Console   : http://127.0.0.1:5173" -ForegroundColor Green
Write-Host "  Operator Key    : $operatorKey ($keySource)" -ForegroundColor Yellow
Write-Host "  Paste the Operator Key into 'API Connection' in the sidebar to run scenarios and approve plans." -ForegroundColor Gray
Write-Host "Press Ctrl+C to stop both services." -ForegroundColor Yellow
Write-Host ""

$apiProc = Start-Process -FilePath $venvPython -ArgumentList @(
    "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"
) -PassThru -NoNewWindow

$webProc = Start-Process -FilePath "npm.cmd" -ArgumentList @(
    "run", "dev"
) -WorkingDirectory $webDir -PassThru -NoNewWindow

try {
    while (-not $apiProc.HasExited -and -not $webProc.HasExited) {
        Start-Sleep -Milliseconds 500
    }
}
finally {
    Write-Host "`nShutting down CyberSentinel services..." -ForegroundColor Yellow
    foreach ($proc in @($webProc, $apiProc)) {
        if ($proc -and -not $proc.HasExited) {
            cmd /c "taskkill /PID $($proc.Id) /T /F >nul 2>&1"
        }
    }
}
