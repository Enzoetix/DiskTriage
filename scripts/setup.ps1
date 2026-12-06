$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot
if (-not (Test-Path -LiteralPath '.venv\Scripts\python.exe')) {
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create Python environment' }
}
& '.\.venv\Scripts\python.exe' -m pip install -e '.[test,ml]'
if ($LASTEXITCODE -ne 0) { throw 'Python dependency installation failed' }
$version = '4.15.0'
$toolsRoot = Join-Path $projectRoot '.tools'
$binary = Join-Path $toolsRoot "sleuthkit-$version-win32\bin\fls.exe"
if (-not (Test-Path -LiteralPath $binary)) {
    New-Item -ItemType Directory -Force -Path $toolsRoot | Out-Null
    $archive = Join-Path $toolsRoot "sleuthkit-$version-win32.zip"
    Invoke-WebRequest -Uri "https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-$version/sleuthkit-$version-win32.zip" -OutFile $archive
    Expand-Archive -LiteralPath $archive -DestinationPath $toolsRoot -Force
}
& '.\.venv\Scripts\python.exe' -m disktriage doctor
if ($LASTEXITCODE -ne 0) { throw 'Sleuth Kit check failed' }
Write-Host 'Ready. Run: .\.venv\Scripts\python.exe -m disktriage analyze IMAGE.img --out cases\case-001'
