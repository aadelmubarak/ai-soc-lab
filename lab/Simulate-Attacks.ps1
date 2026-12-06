#Requires -RunAsAdministrator
<# Harmless simulations for the lab VM ONLY. Take a checkpoint first: it clears the Security log.
   Refuses to run unless this is a Hyper-V virtual machine named SOCLAB-WIN. #>
param([switch]$IAmInTheLabVM)
$ErrorActionPreference = 'Stop'
$pc = Get-CimInstance Win32_ComputerSystem
if (-not $IAmInTheLabVM -or $env:COMPUTERNAME -ne 'SOCLAB-WIN' -or $pc.Model -ne 'Virtual Machine') {
    throw 'Refusing to run: this is not the SOCLAB-WIN lab VM, or -IAmInTheLabVM was not given.'
}
$user = 'soclab_test'; $svc = 'SocLabTest'
if ((Get-LocalUser | Where-Object Name -eq $user) -or (Get-Service | Where-Object Name -eq $svc)) {
    throw 'Leftovers from an earlier run exist. Restore the checkpoint.'
}
try {
    Write-Host '1. Clear the Security log (first, so later evidence survives)'
    wevtutil cl Security
    Write-Host '2. Failed logons to an account that does not exist'
    1..6 | ForEach-Object { cmd /c "net use \\localhost\IPC$ /user:soclab_nobody wrong >nul 2>&1" }
    Write-Host '3. Temporary administrator (disabled, then removed)'
    $pw = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid()) -AsPlainText -Force
    New-LocalUser -Name $user -Password $pw | Out-Null
    Disable-LocalUser -Name $user
    Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user
    Write-Host '4. Encoded PowerShell that only prints text'
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'lab test'"))
    powershell.exe -NoProfile -enc $enc
    Write-Host '5. Service that is created but never started'
    New-Service -Name $svc -BinaryPathName 'cmd.exe /c echo lab' -StartupType Disabled | Out-Null
} finally {
    if (Get-Service | Where-Object Name -eq $svc) { sc.exe delete $svc | Out-Null }
    Get-LocalUser | Where-Object Name -eq $user | Remove-LocalUser
}
Write-Host 'Finished and cleaned up.'
