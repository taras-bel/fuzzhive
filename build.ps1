$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot
if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $PSScriptRoot 'target' }

Write-Host '--- cargo test ---'
& cargo test --release 2>&1 | Select-String -Pattern 'running|test result|error|FAILED' | Select-Object -Last 8

Write-Host ''
Write-Host '--- cargo build ---'
& cargo build --release 2>&1 | Select-Object -Last 25
Write-Host ("exit: " + $LASTEXITCODE)

foreach ($n in @('fuzzhive.exe')) {
  $src = "$env:CARGO_TARGET_DIR\release\$n"
  if (Test-Path $src) {
    Copy-Item $src ".\$n" -Force
    Get-Item ".\$n" | Select-Object Name, Length
  }
}
