param(
    [switch]$Start
)

$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectDir

Write-Host "NET.LIDAR // Windows Setup Check" -ForegroundColor White

# 1. Check Python 3.10+
$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    $pythonCmd = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $pythonCmd) {
    Write-Error "Python 3.10+ not found. Install Python from https://www.python.org/downloads/ and tick 'Add Python to PATH'."
    exit 1
}

$pyVersion = & $pythonCmd.Source -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
Write-Host "[OK] Python $pyVersion ($($pythonCmd.Source))"
$parts = $pyVersion.Split(".")
if ([int]$parts[0] -lt 3 -or ([int]$parts[0] -eq 3 -and [int]$parts[1] -lt 10)) {
    Write-Error "Python 3.10 or newer is required (found $pyVersion)."
    exit 1
}

# 2. Check Wireshark / TShark
$tsharkPath = $null
if ($env:TSHARK_PATH -and (Test-Path $env:TSHARK_PATH)) {
    $tsharkPath = $env:TSHARK_PATH
} elseif (Test-Path "C:\Program Files\Wireshark\tshark.exe") {
    $tsharkPath = "C:\Program Files\Wireshark\tshark.exe"
} else {
    $tsharkCmd = Get-Command tshark -ErrorAction SilentlyContinue
    if ($tsharkCmd) { $tsharkPath = $tsharkCmd.Source }
}

if ($tsharkPath) {
    Write-Host "[OK] TShark found: $tsharkPath"
} else {
    Write-Warning "TShark not found. Install Wireshark (https://www.wireshark.org/) and keep 'TShark' and 'Npcap' ticked."
    Write-Warning "You can still preview the dashboard using SIM mode."
}

# 3. Ensure captures folder exists
$capturesDir = Join-Path $ProjectDir "captures"
if (-not (Test-Path $capturesDir)) {
    New-Item -ItemType Directory -Path $capturesDir | Out-Null
}
Write-Host "[OK] Ready: $capturesDir (ignored by Git except .gitkeep)"
Write-Host "[OK] No pip install needed — server.py uses Python standard library only."

# 4. Optional launch
if ($Start) {
    Write-Host "`nStarting NET.LIDAR at http://127.0.0.1:8000 (Ctrl+C to stop)..."
    & $pythonCmd.Source "$ProjectDir\server.py"
} else {
    Write-Host "`nTo run:"
    Write-Host "  .\setup.ps1 -Start"
    Write-Host "  # or: python server.py"
    Write-Host "Then open http://127.0.0.1:8000"
}
