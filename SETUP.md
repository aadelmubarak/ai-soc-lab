# Optional: Wazuh lab

The project works without this. It adds a full SIEM and a safe place to simulate attacks.

**Status: not yet tested on live VMs.** Check each step as you go.

## 1. Local AI
Install Ollama from https://ollama.com and download a small model, for example
`ollama pull llama3.2:3b`. Then run `python -m soclab evaluate --model llama3.2:3b`.
That makes about 200 AI calls, so it may take a long time on a laptop.

## 2. Hyper-V
In an administrator PowerShell, run the command below, then restart.

    Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All

## 3. Two virtual machines
- **SOCLAB-WIN**: Windows 11 Enterprise evaluation, 4 GB RAM. Use that exact computer name.
- **soclab-wazuh**: Ubuntu Server, 8 GB RAM, 4 CPUs, 50 GB disk.

Use a Hyper-V switch that only these VMs need. Never expose Wazuh to the internet.

## 4. Wazuh
1. On the Ubuntu VM, follow https://documentation.wazuh.com/current/quickstart.html
2. In `/var/ossec/etc/ossec.conf`, set `<logall_json>yes</logall_json>`.
3. Add `wazuh/local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml`.
4. Restart: `sudo systemctl restart wazuh-manager`

## 5. Windows VM
1. Install the Wazuh agent (the Wazuh dashboard gives you the command) and Microsoft Sysmon.
2. In the agent's `ossec.conf`, add this and restart the agent:

       <localfile>
         <location>Microsoft-Windows-Sysmon/Operational</location>
         <log_format>eventchannel</log_format>
       </localfile>

## 6. Test
1. Take a checkpoint of SOCLAB-WIN.
2. **Inside that VM**, in an administrator PowerShell: `.\Simulate-Attacks.ps1 -IAmInTheLabVM`
3. Copy `/var/ossec/logs/archives/archives.json` from the Wazuh VM into `private/`.
4. Run `python -m soclab analyze private/archives.json --model llama3.2:3b`
5. Restore the checkpoint.

Real logs and reports stay in `private/`, which Git ignores. Do not publish them.
