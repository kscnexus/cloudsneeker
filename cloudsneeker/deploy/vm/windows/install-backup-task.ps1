# Install the daily "Cloudsneeker DB backup" task for the current Windows user.
#
#   powershell -ExecutionPolicy Bypass -File install-backup-task.ps1
#
# Copies pull-backup.ps1 to $Dest\scripts and runs it every day at $At (local
# time; 13:00 IST is after the VM starts at 12:00). The task runs only while
# the user is signed in, so no password is stored; if the PC is off or signed
# out at that time, it runs at the next chance.
param(
    [string]$Dest = "D:\cloudsneeker-db-backups",
    [string]$At = "13:00",
    [int]$Keep = 3
)
$ErrorActionPreference = "Stop"
$scripts = Join-Path $Dest "scripts"
New-Item -ItemType Directory -Force $scripts | Out-Null
Copy-Item -Force (Join-Path $PSScriptRoot "pull-backup.ps1") $scripts
$script = Join-Path $scripts "pull-backup.ps1"

$action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$script`" -Dest `"$Dest`" -Keep $Keep"
$trigger = New-ScheduledTaskTrigger -Daily -At $At
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 30)
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName "Cloudsneeker DB backup" -Action $action -Trigger $trigger `
    -Settings $settings -Principal $principal -Force | Out-Null
Get-ScheduledTask -TaskName "Cloudsneeker DB backup" | Select-Object TaskName, State
