& powershell.exe -NoProfile -File (Join-Path $PSScriptRoot "bootstrap.ps1") -Mode verify @args
exit $LASTEXITCODE
