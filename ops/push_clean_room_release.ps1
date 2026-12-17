<#
.SYNOPSIS
  Clean-room release preparation script for Integrity Harness v1.0.0.
  Runs fail-closed OPSEC scan, full unit tests, wheel/sdist build, twine check,
  and initializes a clean UTC orphan Git repository ready for push.
#>
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "[1/5] Running fail-closed OPSEC scan..." -ForegroundColor Cyan
python "$Root\ops\clean_room_export.py" "$Root"

Write-Host "[2/5] Running unit tests..." -ForegroundColor Cyan
$env:PYTHONPATH = "$Root\waveproof\src"
python -m unittest discover -s "$Root\waveproof\tests" -v

Write-Host "[3/5] Building wheel & sdist via uv..." -ForegroundColor Cyan
Push-Location "$Root\waveproof"
try {
    if (Test-Path dist) { Remove-Item -Recurse -Force dist }
    uv build
    twine check dist\*
} finally {
    Pop-Location
}

Write-Host "[4/5] Verifying built wheel via uvx --from..." -ForegroundColor Cyan
$Whl = (Get-ChildItem "$Root\waveproof\dist\*.whl" | Select-Object -First 1).FullName
uvx --from "$Whl" waveproof --replay --k 10

Write-Host "[5/5] Ready for clean-room git init & push:" -ForegroundColor Green
Write-Host "  cd `"$Root`""
Write-Host "  `$env:GIT_AUTHOR_DATE='2026-12-12T00:00:00Z'; `$env:GIT_COMMITTER_DATE='2026-12-12T00:00:00Z'"
Write-Host "  git init -b main && git add . && git commit -m 'Release integrity-harness v1.0.0'"
Write-Host "  git tag v1.0.0"
Write-Host "  gh repo create integrity-harness --public --source=. --remote=origin --push"
Write-Host "  git push origin v1.0.0"
