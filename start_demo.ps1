$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$activateScript = Join-Path $PSScriptRoot ".venv\Scripts\Activate.ps1"
$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $venvPython)) {
    Write-Error "Virtual environment not found at .venv. Create it and install requirements.txt and frontend/requirements.txt first."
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

if (-not $env:CYBERSENTINEL_OPERATOR_API_KEYS) {
    $sessionOpKey = [guid]::NewGuid().ToString("N")
    $env:CYBERSENTINEL_OPERATOR_API_KEYS = $sessionOpKey
}
if (-not $env:CYBERSENTINEL_READER_API_KEYS) {
    $env:CYBERSENTINEL_READER_API_KEYS = [guid]::NewGuid().ToString("N")
}
if (-not $env:CYBERSENTINEL_DEMO_API_KEY) {
    $env:CYBERSENTINEL_DEMO_API_KEY = ($env:CYBERSENTINEL_OPERATOR_API_KEYS -split ",")[0].Trim()
}
$env:CYBERSENTINEL_API_URL = "http://127.0.0.1:8000"

Write-Host ""
Write-Host "Starting CyberSentinel Local Demo..." -ForegroundColor Cyan
Write-Host "  FastAPI Backend : http://127.0.0.1:8000" -ForegroundColor Green
Write-Host "  Streamlit UI    : http://127.0.0.1:8501" -ForegroundColor Green
Write-Host "Press Ctrl+C to stop both services." -ForegroundColor Yellow
Write-Host ""

$apiProc = Start-Process -FilePath $venvPython -ArgumentList @(
    "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"
) -PassThru -NoNewWindow

$uiProc = Start-Process -FilePath $venvPython -ArgumentList @(
    "-m", "streamlit", "run", "frontend/app.py",
    "--server.address", "127.0.0.1",
    "--server.port", "8501",
    "--server.headless", "true"
) -PassThru -NoNewWindow

try {
    while (-not $apiProc.HasExited -and -not $uiProc.HasExited) {
        Start-Sleep -Milliseconds 500
    }
}
finally {
    Write-Host "`nShutting down CyberSentinel services..." -ForegroundColor Yellow
    foreach ($proc in @($uiProc, $apiProc)) {
        if ($proc -and -not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
