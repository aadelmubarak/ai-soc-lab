# Wazuh connection

**Tested:** Wazuh manager 4.14 on an Ubuntu 24.04 Hyper-V VM, with the Wazuh agent on Windows 11.
Six failed logons to an account that does not exist triggered rule 100101 in Wazuh and the matching
alert in this project. The other four rules load in Wazuh but have not been triggered there yet.

## Wazuh server (Ubuntu VM)

1. Install `wazuh-manager` from Wazuh's official package repository. This project does not need
   Wazuh's own dashboard.
2. In `/var/ossec/etc/ossec.conf`, set `<logall_json>yes</logall_json>`.
3. Append `wazuh/local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml`.
4. Check the rules with `sudo /var/ossec/bin/wazuh-analysisd -t`, then run
   `sudo systemctl restart wazuh-manager`.

Connect the VM and the PC through a private Hyper-V switch. Never expose Wazuh to the internet.

## Windows

1. Install the Wazuh agent with the VM's private address as its manager.
2. Set up an SSH config with a host called `wazuh`.
3. With the VM running, use:

       powershell -ExecutionPolicy Bypass -File lab/Check-Wazuh.ps1

To trigger the PowerShell rule, also install Microsoft Sysmon and add its event channel to the agent.

`lab/Simulate-Attacks.ps1` is optional, untested, and only runs in a Windows VM named SOCLAB-WIN.
