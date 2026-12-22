# Copy the newest nightly PostgreSQL dump from the Cloudsneeker VM to this PC.
#
# The VM's cloudsneeker-backup.timer writes /var/backups/cloudsneeker/
# cloudsneeker-<UTC time>.dump at 20:00 UTC (01:30 IST). This script copies
# the newest one over SSH, checks its SHA-256 against the VM, and keeps the
# newest $Keep copies in $Dest. Other files there (such as premigration-*.dump)
# are never touched. Each run appends one line to pull-backup.log in $Dest.
#
# The VM is paused 02:00-12:00 IST, so schedule it after 12:00 IST.
# Install the daily task with install-backup-task.ps1 next to this file.
param(
    [string]$HostName = "cloudsneeker-api.southindia.cloudapp.azure.com",
    [string]$User = "azureuser",
    [string]$Key = "$env:USERPROFILE\.ssh\cloudsneeker_azure",
    [string]$Dest = "D:\cloudsneeker-db-backups",
    [int]$Keep = 3
)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Dest | Out-Null
$log = Join-Path $Dest "pull-backup.log"
function Write-Log([string]$Message) {
    "$(Get-Date -Format s) $Message" | Add-Content -Encoding utf8 $log
}

$ssh = "$env:WINDIR\System32\OpenSSH\ssh.exe"
$scp = "$env:WINDIR\System32\OpenSSH\scp.exe"
$opts = @("-i", $Key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=30")
$remote = "$User@$HostName"

try {
    $latest = & $ssh @opts $remote "ls -1t /var/backups/cloudsneeker/cloudsneeker-*.dump | head -1"
    if ($LASTEXITCODE -ne 0 -or -not $latest) { throw "could not list dumps on the VM (is it running?)" }
    $latest = $latest.Trim()
    $name = ($latest -split "/")[-1]
    $target = Join-Path $Dest $name

    if (Test-Path $target) {
        Write-Log "ok $name (already here)"
    } else {
        $partial = "$target.partial"
        & $scp @opts "${remote}:$latest" $partial
        if ($LASTEXITCODE -ne 0) { throw "scp failed with exit code $LASTEXITCODE" }
        $remoteHash = (& $ssh @opts $remote "sha256sum '$latest'") -split "\s+" | Select-Object -First 1
        $localHash = (Get-FileHash -Algorithm SHA256 $partial).Hash
        if ($localHash -ne $remoteHash.ToUpper()) {
            Remove-Item $partial
            throw "checksum mismatch for $name"
        }
        Move-Item -Force $partial $target
        Write-Log "ok $name $((Get-Item $target).Length) bytes sha256 $localHash"
    }

    Get-ChildItem $Dest -Filter "cloudsneeker-*.dump" |
        Sort-Object Name -Descending |
        Select-Object -Skip $Keep |
        ForEach-Object { Remove-Item $_.FullName; Write-Log "pruned $($_.Name)" }
} catch {
    Write-Log "FAILED $_"
    exit 1
}
