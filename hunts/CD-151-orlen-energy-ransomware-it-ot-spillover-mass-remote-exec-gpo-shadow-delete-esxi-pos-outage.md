# CD-151 · Orlen Ransomware Attack (Dec 17): Energy-Group Ransomware With IT-to-Operations Spillover — Mass Remote Execution (PsExec / WMI / GPO / Scheduled Tasks), Shadow-Copy and Backup Deletion, ESXi Encryption, Service Stops and IT-to-OT Boundary Crossings
| | |
|---|---|
| **Hunts for** | The behaviours that turn a corporate-IT ransomware intrusion into an operational outage at an oil, gas, power or mining group. On Dec 17, 2026 Poland's Orlen was hit by an attack that Poland's digital affairs minister confirmed on Dec 18 involved ransomware. Orlen disconnected its Płock refinery from group IT ("island mode"), suspended gas trading on the Polish Power Exchange, lost card payments at some Polish stations, closed all 30 stations in Lithuania and about 100 in Slovakia, and its Czech unit Orlen Unipetrol temporarily limited wholesale fuel orders. Refineries and power plants kept running. Tauron disclosed a separate customer-data incident the same day. No entry vector, group or indicators have been published; Orlen said the attack was "likely from the East" and no formal attribution has been made. This hunt looks for the deployment and impact stage in any environment: one account or host pushing executables to many machines, recovery inhibition, hypervisor encryption, mass service stops, and new connections from IT into OT / plant networks that could carry the outage across the boundary. |
| **Threat / CVE** | No CVE or IOCs published. Victim: Orlen group (Poland, Czechia, Lithuania, Slovakia). Related: Tauron customer-data incident (Dec 17). Context: Dec 2025 destructive DynoWiper attacks on Polish energy (ESET / CERT Polska, attributed to Sandworm); FSB Centre 16 named for UK energy attack (Dec 14). Sources: Reuters via CNA, BreachNews, IntelliNews, CyberDefence24, Polskie Radio (Dec 17–18). |
| **MITRE ATT&CK** | T1021.002 SMB/Windows Admin Shares, T1569.002 Service Execution, T1047 Windows Management Instrumentation, T1053.005 Scheduled Task, T1484.001 Group Policy Modification, T1570 Lateral Tool Transfer, T1490 Inhibit System Recovery, T1489 Service Stop, T1486 Data Encrypted for Impact, T1562.001 Disable or Modify Tools |
| **Category** | Impact (Ransomware) / Lateral Movement (Energy IT-OT) |
| **First published** | 2026-12-18 |

> No indicators were published for this incident, so the queries are behaviour-based. Replace `<OT_SUBNETS>` and `<JUMP_HOSTS>` with your own values.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1a. One account installing services or scheduled tasks on many devices within an hour (ransomware deployment)
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType in ("ServiceInstalled", "ScheduledTaskCreated")
| summarize Devices=dcount(DeviceName), DeviceSample=make_set(DeviceName, 15), Items=make_set(tostring(AdditionalFields), 10)
    by InitiatingProcessAccountName, ActionType, bin(Timestamp, 1h)
| where Devices >= 10
| order by Devices desc
```

```kql
// 1b. Remote execution tooling used to push payloads (PsExec / WMI / remote schtasks / GPO cmdlets)
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("psexec.exe", "psexec64.exe", "paexec.exe")
     or ProcessCommandLine has_any ("\\admin$", "-accepteula -s", "process call create", "Invoke-GPUpdate", "New-GPO", "New-GPLink")
     or (FileName =~ "schtasks.exe" and ProcessCommandLine has " /s ")
| summarize Cmds=make_set(ProcessCommandLine, 20), Count=count() by DeviceName, AccountName, bin(Timestamp, 1h)
| order by Count desc
```

```kql
// 2. Recovery inhibition and mass service stops (shadow copies, backups, databases, security tools)
DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_all ("delete","shadows"))
     or (FileName =~ "wmic.exe" and ProcessCommandLine has_all ("shadowcopy","delete"))
     or (FileName =~ "wbadmin.exe" and ProcessCommandLine has_any ("delete catalog","delete systemstatebackup"))
     or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no","ignoreallfailures"))
     or (FileName in~ ("net.exe","net1.exe","sc.exe","taskkill.exe") and ProcessCommandLine has_any ("veeam","backup","sql","oracle","sap","historian","pi archive","wincc","sophos","defend","sense"))
| summarize Cmds=make_set(ProcessCommandLine, 20), Hosts=dcount(DeviceName) by AccountName, bin(Timestamp, 1h)
| order by Hosts desc
```

```kql
// 3. New or unusual connections from IT hosts into OT / plant networks (replace <OT_SUBNETS> and <JUMP_HOSTS>)
let OT = dynamic(["<OT_SUBNETS>"]);           // e.g. "10.50.0.0/16"
let Jump = dynamic(["<JUMP_HOSTS>"]);         // approved IT-to-OT jump servers
let baseline = DeviceNetworkEvents
  | where Timestamp between (ago(30d) .. ago(1d))
  | where ipv4_is_in_any_range(RemoteIP, OT)
  | distinct DeviceName, RemotePort;
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where ipv4_is_in_any_range(RemoteIP, OT) and DeviceName !in~ (Jump)
| where RemotePort in (445, 135, 3389, 5985, 5986, 22, 102, 502, 44818, 20000, 4840)
| join kind=leftanti baseline on DeviceName, RemotePort
| summarize Conns=count(), Targets=make_set(RemoteIP, 20), Procs=make_set(InitiatingProcessFileName) by DeviceName, RemotePort
```

```kql
// 4. ESXi / vCenter encryption and VM shutdown commands seen through SSH or shell sessions (Syslog from hypervisors)
Syslog
| where TimeGenerated > ago(7d)
| where SyslogMessage has_any ("vim-cmd vmsvc/power.off", "esxcli vm process kill", "snapshot.removeall", "esxcli system settings encryption", ".vmdk.", "How To Restore", "README")
| project TimeGenerated, HostName, ProcessName, SyslogMessage
```

## CrowdStrike Falcon (CQL)

```
// Remote execution tools and mass task / service creation
#event_simpleName=ProcessRollup2
| (FileName=/^(psexec|psexec64|paexec)\.exe$/i) or CommandLine=/(\\\\[^\\]+\\admin\$|process call create|schtasks.+\/create.+\/s |New-GPO|Invoke-GPUpdate)/i
| groupBy([UserName], function=[dcount(ComputerName, as=Hosts), collect([ComputerName, CommandLine], limit=20)])
| Hosts >= 5
```

```
// Recovery inhibition and service stops for backup / database / historian / security
#event_simpleName=ProcessRollup2
| CommandLine=/(vssadmin.+delete.+shadows|shadowcopy.+delete|wbadmin.+delete|bcdedit.+(recoveryenabled no|ignoreallfailures)|(net|sc|taskkill).+(veeam|backup|sql|oracle|sap|historian|wincc|sophos|defend))/i
| groupBy([UserName, ComputerName], function=collect([CommandLine], limit=20))
```

```
// IT hosts connecting to OT subnets on admin / industrial ports (replace the CIDR)
#event_simpleName=NetworkConnectIP4
| cidr(RemoteAddressIP4, subnet=["<OT_SUBNETS>"])
| RemotePort=/^(445|135|3389|5985|5986|22|102|502|44818|20000|4840)$/
| groupBy([ComputerName, RemotePort], function=[count(), collect([RemoteAddressIP4], limit=20)])
```

## Notes

Orlen kept its refinery running because it could run "in island mode" when cut off from group IT. Test that you can do the same: list which plant, trading, dispatch, ordering and payment functions stop when the corporate network or identity platform is down, and confirm manual / offline fallbacks. Pair with CD-008 (ransomware precursors), CD-146 (The Gentlemen deployment) and CD-136 (extortion data theft). Test in your environment first.
