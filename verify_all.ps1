# verify_all.ps1 - Verification reproductible Supela AIMS Audit (0$ PMU)
param(
    [string]$PythonExe = "python",
    [string]$HumanPublicChain = ""
)

$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    & $PythonExe -m compileall -q .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $PythonExe aims_iso_validator.py --strict
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $PythonExe seal_aims_manifest.py --verify
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $PythonExe rfc3161_anchor.py verify
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $PythonExe -m unittest discover -s . -p "test_*.py" -v
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $PythonExe tpm_silicon_anchor.py probe
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if ($HumanPublicChain -and (Test-Path $HumanPublicChain)) {
        & $PythonExe audit_integrity_gate.py --human-public-chain $HumanPublicChain
        Write-Host "audit_integrity_gate exit=$LASTEXITCODE"
    }
} finally {
    Pop-Location
}
