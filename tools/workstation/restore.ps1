& powershell.exe -NoProfile -File (Join-Path $PSScriptRoot "bootstrap.ps1") -Mode restore @args
exit $LASTEXITCODE
