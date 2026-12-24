[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$before = git -C $root status --porcelain --untracked-files=all
if ($LASTEXITCODE -ne 0) { throw 'Expected a Git checkout' }
foreach ($file in @('setup.ps1','doctor.ps1')) {
    $prior = $null
    foreach ($run in 1,2) {
        $result = & powershell.exe -NoProfile -File (Join-Path $PSScriptRoot $file) -DryRun -NonInteractive
        $code = $LASTEXITCODE
        if ($code -notin @(0,2)) { throw "$file failed with code $code" }
        $events = @($result | ForEach-Object { $_ | ConvertFrom-Json })
        if ($events[-1].status -ne 'summary' -or !($events | Where-Object { $_.step -eq 'Skills' -and $_.status -eq 'ok' })) {
            throw "$file produced incomplete readiness evidence"
        }
        $states = ($events | ForEach-Object { "$($_.step) $($_.status)" }) -join '|'
        if ($run -gt 1 -and $states -ne $prior) { throw "$file plan changed on repeat" }
        $prior = $states
        Write-Output "$file run $run exit $code. $($events[-1].detail)"
    }
}
$after = git -C $root status --porcelain --untracked-files=all
if ($LASTEXITCODE -ne 0 -or ($before -join '|') -ne ($after -join '|')) { throw 'Worktree status changed' }
