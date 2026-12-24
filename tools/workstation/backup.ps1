& powershell.exe -NoProfile -File (Join-Path $PSScriptRoot "bootstrap.ps1") -Mode backup @args
exit $LASTEXITCODE
