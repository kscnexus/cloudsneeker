[CmdletBinding()]
param([switch]$DryRun, [switch]$NonInteractive, [switch]$Doctor, [switch]$StartLocal, [string]$EnvironmentFile, [string]$ComposeFile)
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$apply = !$DryRun -and !$Doctor
$script:issues = 0
$script:failures = 0
if ($NonInteractive) {
    $env:GIT_TERMINAL_PROMPT = '0'
    $env:UV_NO_PROGRESS = '1'
    $env:COREPACK_ENABLE_DOWNLOAD_PROMPT = '0'
    $env:CI = 'true'
}
if (!$apply) {
    $env:COREPACK_ENABLE_NETWORK = '0'
    $env:UV_OFFLINE = '1'
}

function Write-WorkstationEvent([string]$Step, [string]$Status, [string]$Detail = '') {
    if ($Status -eq 'required') { $script:issues++ }
    if ($Status -eq 'failed') { $script:failures++ }
    [ordered]@{time=[datetime]::UtcNow.ToString('o');step=$Step;status=$Status;detail=$Detail} |
        ConvertTo-Json -Compress | Write-Output
}

function Read-WorkstationManifest([string]$Name) {
    Get-Content -LiteralPath (Join-Path $PSScriptRoot "$Name.json") -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Find-WorkstationCommand([string]$Name) {
    $cmd = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { $cmd.Source }
}

function Get-WorkstationOutput([string]$Name, [string[]]$Arguments) {
    $bin = Find-WorkstationCommand $Name
    if (!$bin) { return '' }
    $ErrorActionPreference = 'Continue'
    $result = & $bin @Arguments 2>$null
    if ($LASTEXITCODE -eq 0) { return ($result -join "`n") }
    return ''
}

# Never echo native command output, which can contain private registry or service URLs.
function Invoke-WorkstationStep([string]$Step, [string]$Name, [string[]]$Arguments) {
    if (!$apply) { Write-WorkstationEvent $Step 'required' 'Planned, no change made'; return }
    $bin = Find-WorkstationCommand $Name
    if (!$bin) { Write-WorkstationEvent $Step 'required' "Missing $Name"; return }
    $ErrorActionPreference = 'Continue'
    & $bin @Arguments *> $null
    $result = $LASTEXITCODE
    if ($result -eq 0) { Write-WorkstationEvent $Step 'ok' }
    elseif ($result -in @(1641,3010)) { Write-WorkstationEvent $Step 'required' 'Reboot and rerun Setup' }
    else { Write-WorkstationEvent $Step 'failed' "Exit $result. Check user permissions, package availability and network." }
}

function Test-WorkstationTool([string]$Tool) {
    $bin = if ($Tool -eq 'code') {'code.cmd'} else {"$Tool.exe"}
    $reported = Get-WorkstationOutput $bin @('--version')
    $version = [regex]::Match($reported, '\d+\.\d+(?:\.\d+){0,2}').Value
    if ($version) {
        if ($Tool -eq 'node' -and ([version]$version -lt [version]'22.13' -or ([version]$version).Major -notin @(22,24))) {
            Write-WorkstationEvent $Tool 'required' "$version detected. Select compatible Node 22.13+ or 24."
        } else { Write-WorkstationEvent $Tool 'ok' $version }
        return
    }
    $pkg = $tools.packages.$Tool
    if (!$pkg -or (Find-WorkstationCommand $bin)) {
        Write-WorkstationEvent $Tool 'required' 'Install or repair this tool manually'
        return
    }
    $options = @('install','--exact','--source','winget','--id',$pkg[0],'--version',$pkg[1],'--scope','user','--no-upgrade')
    if ($NonInteractive) { $options += @('--disable-interactivity','--silent') }
    Invoke-WorkstationStep "Install $($pkg[0]) $($pkg[1])" 'winget.exe' $options
    if ($apply -and !(Find-WorkstationCommand $bin)) {
        Write-WorkstationEvent $Tool 'required' 'Open a new terminal after installation. A system installer may need an administrator.'
    }
}

function Set-WorkstationSkills([string]$Agent) {
    $parent = Join-Path $root $Agent
    $link = Join-Path $parent 'skills'
    $source = Join-Path $root 'skills'
    $dir = Get-Item -LiteralPath $parent -Force -ErrorAction SilentlyContinue
    if ($dir -and ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Write-WorkstationEvent $Agent 'required' 'Review existing redirected directory'; return
    }
    $current = Get-Item -LiteralPath $link -Force -ErrorAction SilentlyContinue
    if ($current) {
        if ($current.Target -contains $source) { Write-WorkstationEvent $Agent 'ok' 'Local skills linked' }
        else { Write-WorkstationEvent $Agent 'required' 'Review existing skills directory. Left untouched.' }
    } elseif ($apply) {
        [IO.Directory]::CreateDirectory($parent) | Out-Null
        New-Item -Path $link -ItemType Junction -Target $source | Out-Null
        Write-WorkstationEvent $Agent 'ok' 'Local junction created'
    } else { Write-WorkstationEvent $Agent 'required' 'Missing local skill junction' }
}

Push-Location -LiteralPath $root
try {
    Write-WorkstationEvent 'Windows' 'ok' ([Environment]::OSVersion.Version.ToString())
    $tools = Read-WorkstationManifest 'tools-manifest'
    $skills = Read-WorkstationManifest 'skills-manifest'
    $environment = Read-WorkstationManifest 'environment-manifest'
    $extensions = Read-WorkstationManifest 'vscode-extensions'
    $package = Get-Content 'ui/package.json' -Raw -Encoding UTF8 | ConvertFrom-Json
    $mode = if ($Doctor) {'Doctor'} elseif ($DryRun) {'Plan'} else {'Setup'}
    Write-WorkstationEvent $mode 'start' "PowerShell $($PSVersionTable.PSVersion)"
    foreach ($tool in @('git','gh','uv','node','code','docker')) { Test-WorkstationTool $tool }
    $manager = ($package.packageManager -split '\+')[0]
    if ($manager -ne $tools.requirements.'ui/package.json'.packageManager) { throw 'packageManager drift' }
    $pythonVersion = $tools.python
    $uvPython = Get-WorkstationOutput 'uv.exe' @('python','find','--no-python-downloads',$pythonVersion)
    if (!$uvPython) { Invoke-WorkstationStep 'Managed Python 3.12' 'uv.exe' @('python','install',$pythonVersion,'--no-bin') }
    else { Write-WorkstationEvent 'Managed Python' 'ok' $pythonVersion }
    $python = Find-WorkstationCommand 'python.exe'
    if ($uvPython) { $python = $uvPython.Trim() }
    $verified = ''
    if ($python) { $verified = Get-WorkstationOutput $python @('-B',"$PSScriptRoot\check-skills.py") }
    if ($verified -match '^Verified \d+ tracked skill directories and \d+ files$') {
        Write-WorkstationEvent 'Skills' 'ok' "$verified. $($skills.external.Count) external references."
        foreach ($agent in @('.codex','.claude','.gemini')) { Set-WorkstationSkills $agent }
    } else { Write-WorkstationEvent 'Skills' 'required' 'Run check-skills.py with Python 3.10 or newer before linking.' }

    foreach ($folder in @('.','api','mcp_server')) {
        $cfg = Join-Path $folder '.venv\pyvenv.cfg'
        if (!(Test-Path (Join-Path $folder 'uv.lock'))) { Write-WorkstationEvent $folder 'failed' 'uv.lock missing'; continue }
        if ((Test-Path $cfg) -and !(Select-String -LiteralPath $cfg -Pattern '^version(_info)?\s*=\s*3\.12(?:\.|$)' -Quiet)) {
            Write-WorkstationEvent $folder 'required' 'Review incompatible existing virtual environment. Left untouched.'
            continue
        }
        if (!$apply -and (Test-Path (Join-Path $folder '.venv\Scripts\python.exe'))) {
            Write-WorkstationEvent $folder 'ok' 'Python environment present. Package synchronization not checked.'
        } else {
            $syncArgs = @('sync','--locked','--inexact','--project',$folder,'--python',$pythonVersion)
            if ($folder -eq 'api' -and $env:OS -eq 'Windows_NT') {
                $syncArgs += @('--no-install-package','uvloop')
                Write-WorkstationEvent 'Windows API tooling' 'manual' 'uvloop requires Linux. Use the full locked API image for application execution.'
            }
            Invoke-WorkstationStep "Locked dependencies $folder" 'uv.exe' $syncArgs
        }
    }
    $hooks = Get-WorkstationOutput 'git.exe' @('rev-parse','--git-path','hooks/pre-commit')
    if ($hooks -and (Test-Path -LiteralPath $hooks)) { Write-WorkstationEvent 'Git hook' 'ok' 'Existing hook retained' }
    elseif ($hooks -and !(Get-WorkstationOutput 'git.exe' @('config','--get','core.hooksPath'))) {
        Invoke-WorkstationStep 'Git hook' 'uv.exe' @('run','--no-sync','prek','install')
    } else { Write-WorkstationEvent 'Git hook' 'required' 'Review repository hook configuration' }

    Push-Location 'ui'
    try {
        $node = Get-WorkstationOutput 'node.exe' @('--version')
        $direct = Get-WorkstationOutput 'pnpm.cmd' @('--version')
        if ($node -notmatch '^v(22\.(1[3-9]|[2-9]\d)|24\.\d+)\.') {
            Write-WorkstationEvent 'UI' 'required' 'Compatible Node runtime required'
        } elseif (!$apply) {
            if ("pnpm@$direct" -eq $manager) { Write-WorkstationEvent 'pnpm' 'ok' $direct }
            else { Write-WorkstationEvent 'pnpm' 'required' "Resolve $manager via Corepack" }
            if (!(Test-Path 'node_modules\.bin\playwright.cmd')) { Write-WorkstationEvent 'UI' 'required' 'Restore frozen dependencies and Chromium' }
        } else {
            $runner = 'corepack.cmd'
            $prefix = @('pnpm')
            if ("pnpm@$direct" -eq $manager) { $runner = 'pnpm.cmd'; $prefix = @() }
            $resolved = Get-WorkstationOutput $runner ($prefix + @('--version'))
            if ("pnpm@$resolved" -ne $manager) { Write-WorkstationEvent 'pnpm' 'required' "Provide Corepack or $manager" }
            else {
                Invoke-WorkstationStep 'UI dependencies' $runner ($prefix + @('install','--frozen-lockfile'))
                Invoke-WorkstationStep 'Chromium' $runner ($prefix + @('exec','playwright','install','chromium'))
            }
        }
    } finally { Pop-Location }

    if (Find-WorkstationCommand 'code.cmd') {
        $extensionOutput = Get-WorkstationOutput 'code.cmd' @('--list-extensions','--show-versions')
        $installed = $extensionOutput -split "`r?`n"
        foreach ($entry in $extensions.extensions) {
            $extensionId = ($entry -split '@')[0]
            $present = $installed | Where-Object { $_ -like "$extensionId@*" } | Select-Object -First 1
            if ($present) { Write-WorkstationEvent $extensionId 'ok' $present }
            else { Invoke-WorkstationStep $entry 'code.cmd' @('--install-extension',$entry) }
        }
    }
    $config = Join-Path $env:LOCALAPPDATA 'Cloudsneeker\workstation'
    $template = Join-Path $config 'environment.example'
    if ($apply -and !(Test-Path -LiteralPath $template)) {
        [IO.Directory]::CreateDirectory($config) | Out-Null
        $environment.variables | ForEach-Object { "$($_.name)=" } | Out-File -LiteralPath $template -Encoding Ascii -NoClobber
    }
    Write-WorkstationEvent 'Environment' 'manual' "$($environment.variables.Count) names. Provision privately. See environment-manifest.json."
    foreach ($client in @('codex','claude')) {
        $v = Get-WorkstationOutput "$client.exe" @('--version')
        if ($v -match '\d+\.\d+\.\d+') { Write-WorkstationEvent $client 'ok' $Matches[0] }
        else { Write-WorkstationEvent $client 'manual' 'CLI unavailable. Verify the editor integration and sign in.' }
    }
    $plugin = 'claude_plugins\prowler\.mcp.json'
    if (Test-Path -LiteralPath $plugin) { Write-WorkstationEvent 'MCP' 'manual' 'Claude plugin configuration present. Authorize privately and test in the client.' }
    else { Write-WorkstationEvent 'MCP' 'required' 'Restore plugin configuration' }
    $compose = Get-WorkstationOutput 'docker.exe' @('compose','version','--short')
    if ($compose -match '^v?[2-9]\.\d+\.\d+') { Write-WorkstationEvent 'Docker Compose' 'ok' $Matches[0] }
    else { Write-WorkstationEvent 'Docker Compose' 'required' 'Docker Desktop with Compose v2 or newer' }
    $context = Get-WorkstationOutput 'docker.exe' @('context','show')
    $localEngine = !$env:DOCKER_HOST -and $context -in @('default','desktop-linux')
    if ($localEngine -and (Get-WorkstationOutput 'docker.exe' @('version','--format','{{.Server.Version}}')) -match '^\d+\.\d+\.\d+') {
        Write-WorkstationEvent 'Docker engine' 'ok' $Matches[0]
    } else { Write-WorkstationEvent 'Docker engine' 'required' 'Start Docker Desktop and rerun' }
    if ($StartLocal -and $apply) {
        if (!$EnvironmentFile -or !(Test-Path -LiteralPath $EnvironmentFile -PathType Leaf)) { throw 'Missing environment file' }
        if (!$ComposeFile -or !(Test-Path -LiteralPath $ComposeFile -PathType Leaf)) { throw 'Provide a reviewed local compose stack' }
        $privateFile = (Resolve-Path -LiteralPath $EnvironmentFile).Path
        $localFile = (Resolve-Path -LiteralPath $ComposeFile).Path
        if ($privateFile.StartsWith("$root\",[StringComparison]::OrdinalIgnoreCase) -or !$localEngine) { throw 'Private local configuration required' }
        if ($script:issues + $script:failures -gt 0) { throw 'Resolve prerequisites before startup' }
        Invoke-WorkstationStep 'Local services' 'docker.exe' @('compose','--project-name','cloudsneeker-workstation','--file',$localFile,'--env-file',$privateFile,'up','--detach','--wait','--wait-timeout','180')
    }
    Write-WorkstationEvent 'Authentication' 'manual' 'GitHub CLI, Codex and Claude require user sign-in. MCP connectivity and application readiness unverified.'
    if (!$StartLocal) { Write-WorkstationEvent 'Application' 'manual' 'No services started. Provide local Compose and private environment to opt in.' }
    Write-WorkstationEvent 'Report' 'summary' "$script:issues required actions. $script:failures failures."
} catch {
    Write-WorkstationEvent 'Setup' 'failed' "Check inputs and permissions at line $($_.InvocationInfo.ScriptLineNumber)."
} finally { Pop-Location }
if ($script:failures) { exit 1 }
if ($script:issues) { exit 2 }
exit 0
