$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir = Split-Path -Parent $ScriptDir
$Cli = Join-Path $RepoDir ".venv\Scripts\dns-flightcheck.exe"
if (-not (Test-Path $Cli)) {
    $Cli = "dns-flightcheck"
}

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("dns-flightcheck-demo-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

try {
    Write-Host "Running dns-flightcheck demo in $WorkDir..."
    & $Cli spf example.com
    Write-Host ""
    & $Cli cutover example.com `
        --plan (Join-Path $ScriptDir "sample_cutover_plan.json") `
        --md (Join-Path $WorkDir "cutover-report.md")

    Write-Host ""
    Write-Host "Generated report: $(Join-Path $WorkDir 'cutover-report.md')"
} finally {
    Remove-Item -Path $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
