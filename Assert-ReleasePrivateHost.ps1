#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Path)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($env:OS -cne 'Windows_NT'){throw 'WINDOWS_REQUIRED'}
. (Join-Path $PSScriptRoot 'scripts\Assert-MachineSecretPaths.ps1')
$Sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$Allowed=@($Sid,'S-1-5-18','S-1-5-32-544')
$Full=[IO.Path]::GetFullPath($Path)
$Item=Get-Item -LiteralPath $Full -Force
if($Item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'RELEASE_REPARSE_POINT_DENIED'}
Assert-FortisMachinePrivateAcl -Path $Full -AllowedSids $Allowed
if((Get-Acl -LiteralPath $Full).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $Sid){
    throw 'RELEASE_PRIVATE_OWNER_REQUIRED'
}
# Every ancestor is checked for reparse points, not only the leaf.
$Parent=if($Item -is [IO.DirectoryInfo]){$Item.Parent}else{$Item.Directory}
while($Parent){
    if($Parent.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'RELEASE_REPARSE_POINT_DENIED'}
    $Parent=$Parent.Parent
}
Write-Output 'FORTIS_RELEASE_PRIVATE_HOST_PASS'
