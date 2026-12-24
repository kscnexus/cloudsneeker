[CmdletBinding()]
param([switch]$DryRun, [switch]$NonInteractive)
& (Join-Path $PSScriptRoot 'setup.ps1') -Doctor -DryRun -NonInteractive:$NonInteractive
exit $LASTEXITCODE
