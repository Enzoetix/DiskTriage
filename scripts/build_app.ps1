param([string]$DistPath = 'output/app', [string]$BuildPath = 'output/app-build')
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Run scripts\setup.ps1 first.' }
& $python -m pip install 'pyinstaller>=6.16,<7'
if ($LASTEXITCODE -ne 0) { throw 'Could not install the application packager.' }
$tskRoot = Join-Path $projectRoot '.tools\sleuthkit-4.15.0-win32'
$iconPath = Join-Path $projectRoot 'disktriage\assets\app.ico'
if (-not (Test-Path -LiteralPath (Join-Path $tskRoot 'bin\fls.exe'))) { throw 'Run scripts\setup.ps1 to install Sleuth Kit first.' }
& $python scripts/create_app_icon.py
if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the app icon.' }
& $python -m PyInstaller --noconfirm --clean --windowed --onedir --name DiskTriage --icon "$iconPath" --distpath "$DistPath" --workpath "$BuildPath" --specpath "$BuildPath" --collect-data disktriage --exclude-module sklearn --exclude-module scipy --exclude-module numpy --exclude-module pytest --exclude-module matplotlib --exclude-module pandas --add-data "$tskRoot;.tools/sleuthkit-4.15.0-win32" scripts/desktop_entry.py
if ($LASTEXITCODE -ne 0) { throw 'Application build failed.' }
& $python scripts/package_notices.py (Join-Path $DistPath 'DiskTriage')
if ($LASTEXITCODE -ne 0) { throw 'Could not prepare distribution notices.' }
Write-Host "Portable app: $DistPath\DiskTriage\DiskTriage.exe"
Write-Host 'Distribute the entire DiskTriage folder, including _internal. Python is not required on the target Windows computer.'
