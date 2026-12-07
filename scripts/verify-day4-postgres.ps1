# Existing Windows entry point; private test credentials load automatically.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
function Invoke-Checked {
    param([string]$Command, [string[]]$Arguments)
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command failed (exit $LASTEXITCODE)." }
}
Invoke-Checked node @('scripts/prepare-test-db.mjs')
Invoke-Checked pnpm.cmd @('test:environment')
Invoke-Checked pnpm.cmd @('test')
Invoke-Checked pnpm.cmd @('test:coverage')
Invoke-Checked pnpm.cmd @('typecheck')
Invoke-Checked pnpm.cmd @('build')
Invoke-Checked pnpm.cmd @('--filter', '@bugsnap/dashboard', 'test')
Invoke-Checked pnpm.cmd @('--filter', '@bugsnap/dashboard', 'test:ui')
# Leave the dedicated test service running for subsequent terminals.
