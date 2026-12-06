#requires -Version 5.1
<#
Explicitly opt-in dedicated Windows PowerShell executor for authenticated
Fortis Owner Portal. This exposes arbitrary commands under this Windows user.
DO NOT run elevated or expose without TLS mutual authentication and firewall review.
The ordinary Script Center launcher supplies no machine options; machine ASK is disabled by default.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Bind,
    [Parameter(Mandatory=$true)][ValidateRange(1024,65535)][int]$Port,
    [Parameter(Mandatory=$true)][string]$ServerCert,
    [Parameter(Mandatory=$true)][string]$ServerKey,
    [Parameter(Mandatory=$true)][string]$ClientCA,
    [Parameter(Mandatory=$true)][string]$SecretFile,
    [Parameter(Mandatory=$true)][string]$ReceiptDb,
    [Parameter()][string]$MachineBearerFile,
    [Parameter()][string]$MachineProofFile,
    [Parameter()][string]$MachineActor,
    [Parameter()][string]$MachineTarget,
    [switch]$ReleaseHandoff,
    [string]$ResumeOriginal
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'WINDOWS_REQUIRED' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'OWNER_SHELL_REQUIRES_NON_ADMIN_USER'
}
foreach ($path in @($ServerCert,$ServerKey,$ClientCA,$SecretFile)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "OWNER_SHELL_FILE_MISSING: $path" }
}
if (Test-Path -LiteralPath $ReceiptDb -PathType Container) { throw 'OWNER_SHELL_RECEIPT_PATH_INVALID' }
# Opt-in machine credentials are distinct from the owner-only secret. The
# existing Script Center launcher supplies NONE of these four optional flags;
# its installed owner-only behaviour is unchanged.
$machineValues = @($MachineBearerFile,$MachineProofFile,$MachineActor,$MachineTarget)
$machineSelected = @($machineValues | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
if ($machineSelected.Count -gt 0 -and $machineSelected.Count -ne 4) {
    throw 'MACHINE_SHELL_OPT_IN_INCOMPLETE'
}
$machineArgs = @()
if ($machineSelected.Count -eq 4) {
    if ($MachineActor -cnotmatch '^[a-z][a-z0-9-]{0,63}$' -or
        $MachineTarget -cnotmatch '^[a-z][a-z0-9-]{0,63}$') {
        throw 'MACHINE_SHELL_ACTOR_TARGET_INVALID'
    }
    $source = Split-Path -Parent $MyInvocation.MyCommand.Path
    . (Join-Path $source 'scripts\Assert-MachineSecretPaths.ps1')
    $machinePathArgs = @{
        OwnerShellRoot = (Join-Path $env:LOCALAPPDATA 'Fortis\OwnerShell')
        OwnerSecret = $SecretFile
        MachineBearer = $MachineBearerFile
        MachineProof = $MachineProofFile
    }
    Assert-FortisMachineSecretFiles @machinePathArgs
    $machineArgs = @('--machine-bearer-file',$MachineBearerFile,
        '--machine-proof-file',$MachineProofFile,
        '--machine-actor',$MachineActor,'--machine-target',$MachineTarget)
}
function Select-FortisOwnerReleaseSession {
    param([bool]$ProtectedRootPresent,[bool]$Explicit,[bool]$ResumeRequested,[bool]$Redirected)
    if($Explicit){return 'protected'}
    if(-not $ProtectedRootPresent){
        if($ResumeRequested){throw 'RELEASE_RESUME_INVALID'}
        return 'legacy'
    }
    # The existing Script Center entry supplies no new flags. Presence
    # of provisioned material is not permission to activate it.
    if($ResumeRequested -or $Redirected){throw 'RELEASE_PROTECTED_MODE_CONFIRMATION_REQUIRED'}
    Write-Host 'Protected CHECK session: generic shell writes are paused, receipt reads remain available.'
    Write-Host 'Cancelling starts neither listener. An enrolled profile never silently falls back to legacy writes.'
    $Selection=Read-Host 'Type START PROTECTED CHECK to start this session'
    if($Selection -cne 'START PROTECTED CHECK'){return 'cancel'}
    return 'protected'
}
$releaseArgs=@()
$protectedRoot=Join-Path $env:LOCALAPPDATA 'Fortis\OwnerShell\release-handoff'
$sessionMode=Select-FortisOwnerReleaseSession -ProtectedRootPresent (Test-Path -LiteralPath $protectedRoot) `
    -Explicit ([bool]$ReleaseHandoff) -ResumeRequested ([bool]$ResumeOriginal) -Redirected ([Console]::IsInputRedirected)
if($sessionMode -ceq 'cancel'){Write-Host 'RELEASE_PROTECTED_SESSION_CANCELLED';return}
if($sessionMode -ceq 'protected'){$ReleaseHandoff=[switch]$true;$releaseArgs=@('--release-handoff')}
if($ResumeOriginal){
    if(-not $ReleaseHandoff -or ($ResumeOriginal -cnotin @('current','preparation') -and $ResumeOriginal -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')){throw 'RELEASE_RESUME_INVALID'}
    $releaseArgs+=@('--resume-original',$ResumeOriginal)
}
$source = Split-Path -Parent $MyInvocation.MyCommand.Path
$py = (Get-Command py.exe -CommandType Application -ErrorAction Stop).Source
Push-Location -LiteralPath $source
try {
    & $py -3 -m fortis_powershell_executor.owner_shell --bind $Bind --port ([string]$Port) `
        --cert $ServerCert --key $ServerKey --client-ca $ClientCA `
        --secret-file $SecretFile --receipt-db $ReceiptDb @machineArgs @releaseArgs
    if ($LASTEXITCODE -ne 0) { throw 'OWNER_SHELL_EXIT_FAILED' }
}
finally { Pop-Location }
