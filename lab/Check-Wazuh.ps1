<# Copies logs from the Wazuh VM into private\ (ignored by Git) and analyzes them. Start the VM first.
   Example with the local AI: .\lab\Check-Wazuh.ps1 -Model llama3.2:3b #>
param([string]$SshConfig = "$HOME\SOCLab\keys\ssh_config", [string]$Model)
$root = Split-Path $PSScriptRoot
New-Item -ItemType Directory -Force "$root\private" | Out-Null
# cmd keeps the file as plain UTF-8; PowerShell's own redirection would not
cmd /c "ssh -F `"$SshConfig`" wazuh `"sudo cat /var/ossec/logs/archives/archives.json`" > `"$root\private\wazuh.json`""
if ($LASTEXITCODE -ne 0) { Write-Host 'Could not reach the Wazuh VM. Is soclab-wazuh running?'; exit 1 }
Push-Location $root
$extra = @()
if ($Model) { $extra = '--model', $Model }
python -m soclab analyze private/wazuh.json @extra
Pop-Location
