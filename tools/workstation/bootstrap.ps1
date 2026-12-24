[CmdletBinding()]
param(
    [ValidateSet('Setup','Doctor','Backup','Restore','Verify')][string]$Mode='Setup',
    [string]$Archive, [string]$Destination,
    [switch]$DryRun, [switch]$NonInteractive, [switch]$Full,
    [switch]$StartLocal, [string]$EnvironmentFile, [string]$ComposeFile,
    [string]$Repository
)
$ErrorActionPreference='Stop'
$state=Join-Path $env:LOCALAPPDATA 'CloudSneeker\Workstation'
if (!$Repository) { $Repository=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path }
$flags=@()
if ($DryRun) {$flags+='-DryRun'}
if ($NonInteractive) {$flags+='-NonInteractive'}
function Write-RunEvent([string]$Status,[int]$Code) {
    $event=[ordered]@{utc=[datetime]::UtcNow.ToString('o'); mode=$Mode; status=$Status; exitCode=$Code; dryRun=[bool]$DryRun}
    if (!$DryRun) {
        New-Item -ItemType Directory -Force -Path $state | Out-Null
        Add-Content -LiteralPath (Join-Path $state 'workstation.jsonl') -Value ($event|ConvertTo-Json -Compress) -Encoding utf8
    }
}
function New-PrivateParent([string]$Path) {
    if (![IO.Path]::IsPathRooted($Path)) {throw 'Use an absolute archive or destination path.'}
    if (Test-Path -LiteralPath $Path) {throw 'Use an unused destination. Existing data will not be overwritten.'}
    $parent=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path))
    $folder=Join-Path $parent ('.cs-stage-'+[guid]::NewGuid().ToString('N'))
    if (!(Test-Path -LiteralPath $parent -PathType Container)) {throw 'Create the private parent directory first.'}
    $id=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @($id,[Security.Principal.SecurityIdentifier]'S-1-5-18')){
        $rule=New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    [IO.Directory]::CreateDirectory($folder) | Out-Null
    Set-Acl -LiteralPath $folder -AclObject $acl
    return $folder
}
try {
    Write-RunEvent 'start' 0
    if ($Mode -in 'Setup','Doctor') {
        $script=Join-Path $PSScriptRoot ($Mode.ToLowerInvariant()+'.ps1')
        if ($StartLocal) {
            if ($Mode -ne 'Setup' -or !$EnvironmentFile -or !$ComposeFile) {throw 'Use Setup with -EnvironmentFile and -ComposeFile for local startup.'}
            $flags+=@('-StartLocal','-EnvironmentFile',$EnvironmentFile,'-ComposeFile',$ComposeFile)
        }
        & powershell.exe -NoProfile -File $script @flags
        $code=$LASTEXITCODE
    } else {
        if (!$Archive) {throw 'Supply -Archive with a private backup directory path outside the source tree.'}
        if ($Mode -eq 'Restore' -and !$Destination) {throw 'Restore requires a new -Destination outside the archive.'}
        if ($DryRun) { Write-Output "Dry run. $Mode uses Git and Python 3.11+ in a private directory.";exit 0 }
        $python=(Get-Command python.exe -ErrorAction Stop).Source
        & $python -I -B -c 'import sys;sys.exit(sys.version_info < (3,11))'
        if ($LASTEXITCODE) {throw 'Python 3.11 or newer required.'}
        $file=Join-Path $PSScriptRoot 'checkpoint.py'
        if ($Mode -eq 'Verify') {
            & $python -I -B $file verify $Archive
            $code=$LASTEXITCODE
        } else {
            $target=if ($Mode -eq 'Backup') {$Archive} else {$Destination}
            $check=@()
            if ($Mode -eq 'Restore') { $check+=@('--destination',$Destination) }
            & $python -I -B $file preflight $Archive --repo $Repository @check
            if ($LASTEXITCODE) {throw 'Destination preflight failed.'}
            $stage=New-PrivateParent $target
            if ($Mode -eq 'Backup') {
                $partial=Join-Path $stage 'archive'
                & $python -I -B $file backup $partial --repo $Repository
                $code=$LASTEXITCODE
                if (!$code) {
                    & $python -I -B $file verify $partial
                    $code=$LASTEXITCODE
                    if (!$code) {[IO.Directory]::Move($partial,$target)}
                }
            } else {
                # Linked worktree metadata uses absolute paths. Restore in its final location.
                [IO.Directory]::Move($stage,$target)
                $more=@()
                if ($Full) {$more+='--full'}
                & $python -I -B $file restore $Archive --destination (Join-Path $target 'workspace') @more
                $code=$LASTEXITCODE
            }
        }
    }
    if ($code -eq 0) {Write-RunEvent 'passed' 0} else {Write-RunEvent 'incomplete' $code}
    exit $code
} catch {
    Write-RunEvent 'error' 1
    throw
}
