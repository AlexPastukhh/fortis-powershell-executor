#requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# Extract only the real session-selection function. Never start the listener,
# invoke PowerShell commands on the owner host or manufacture activation.
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path (Split-Path -Parent $PSScriptRoot) 'Start-OwnerPowerShellExecutor.ps1'),
    [ref]$tokens,[ref]$errors)
if(@($errors).Count -ne 0){throw 'LAUNCHER_PARSE_FAILED'}
$definitions=@($ast.FindAll({param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $n.Name -ceq 'Select-FortisOwnerReleaseSession'},$true))
if($definitions.Count -ne 1){throw 'LAUNCHER_SELECTION_MISSING'}
. ([scriptblock]::Create($definitions[0].Extent.Text))
$script:answers=0
$script:answer=''
function Read-Host {param([string]$Prompt) $script:answers++;return $script:answer}
if((Select-FortisOwnerReleaseSession $false $false $false $true) -cne 'legacy'){throw 'LEGACY_DEFAULT_CHANGED'}
if((Select-FortisOwnerReleaseSession $true $true $false $true) -cne 'protected'){throw 'EXPLICIT_MODE_LOST'}
if($script:answers -ne 0){throw 'UNEXPECTED_PROMPT'}
try {
    $null=Select-FortisOwnerReleaseSession $true $false $false $true
    throw 'REDIRECTED_INPUT_ACCEPTED'
}catch {if($_.Exception.Message -cne 'RELEASE_PROTECTED_MODE_CONFIRMATION_REQUIRED'){throw}}
if((Select-FortisOwnerReleaseSession $true $false $false $false) -cne 'cancel'){throw 'SILENT_ACTIVATION'}
$script:answer='start protected check'
if((Select-FortisOwnerReleaseSession $true $false $false $false) -cne 'cancel'){throw 'NONEXACT_CONFIRMATION'}
$script:answer='START PROTECTED CHECK'
if((Select-FortisOwnerReleaseSession $true $false $false $false) -cne 'protected'){throw 'EXACT_CONFIRMATION_NOT_ACCEPTED'}
if($script:answers -ne 3){throw 'PROMPT_COUNT_CHANGED'}
Write-Host 'FORTIS_RELEASE_LAUNCHER_EXPLICIT_SELECTION_PASS'
