# CD-146 · The Gentlemen RaaS Claims Two Miners (Vale, Brazil and Trevali, Canada, Dec 17): Edge-VPN Initial Access, NETLOGON / GPO Mass Deployment (deploy_gpo.ps1), BYOVD and Defender Tampering, SOCKS Scheduled Tasks and Known C2
| | |
|---|---|
| **Hunts for** | The intrusion chain that The Gentlemen ransomware-as-a-service affiliates use, after the group listed Brazilian miner Vale (vale.com, claims 671,938 files / 1.1 TB, estimated attack Dec 15) and Canadian zinc company Trevali Mining (claims 2.7 million files / 1.2 TB, estimated attack Dec 14) on its leak site on Dec 17, 2026. Both claims are unverified; neither company had commented when this was written and no intrusion vector has been published. Public research on the group (Group-IB, Check Point, Sophos, Securelist, Huntress) shows a consistent chain: VPN / firewall access (FortiGate CVE-2024-55591, Cisco ASA / AnyConnect, brute-forced or infostealer VPN credentials), AD reconnaissance, Defender tampering and BYOVD driver loads, payload staging in NETLOGON and domain-wide launch through Group Policy (deploy_gpo.ps1), a SOCKS proxy scheduled task, log clearing and shadow-copy deletion. |
| **Threat / CVE** | The Gentlemen RaaS (Microsoft Storm-2697, Secureworks GOLD SHERWOOD). Initial-access CVEs referenced by the group: CVE-2024-55591 (FortiOS / FortiProxy auth bypass, 9.6, EPSS 0.959, KEV, known ransomware use), CVE-2025-32433 (Erlang/OTP SSH, Cisco, 10.0, KEV). Today's edge KEV that fits the same pattern: CVE-2026-131524 (Cisco ASA / FTD VPN web server RCE, 10.0, KEV Dec 16) — see CD-147. Vendor IOCs: C2 193[.]233[.]202[.]17:44729 and 77[.]110[.]122[.]137:37182 (Huntress, May 2026), 81[.]177[.]215[.]15:9443 Yamux backdoor sihost.exe (Securelist, June 2026); encryptor SHA-256 f918535f974591ef031bd0f30a8171e3da27a6754e6426a8ba095f83195661c8 (Huntress). Sources: ransomware.live (Vale and Trevali listings, Dec 17), Huntress (May 21, 2026), Securelist (Jun 29, 2026), Sophos CTU, Group-IB, Check Point Research. |
| **MITRE ATT&CK** | T1133 External Remote Services, T1190 Exploit Public-Facing Application, T1078 Valid Accounts, T1484.001 Group Policy Modification, T1021.002 SMB / Admin Shares, T1569.002 Service Execution (PsExec), T1562.001 Disable or Modify Tools, T1068 (BYOVD), T1053.005 Scheduled Task, T1090 Proxy, T1070.001 Clear Windows Event Logs, T1490 Inhibit System Recovery, T1486 Data Encrypted for Impact, T1567 Exfiltration Over Web Service |
| **Category** | Impact (Ransomware) / Initial Access (Edge VPN) — Mining |
| **First published** | 2026-12-17 |

> **Defanged IOCs:** every IP address and domain in this file, including inside the KQL and CQL queries, is defanged (`[.]`). Replace `[.]` with `.` before running the searches. Hashes and file paths are not defanged.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Known The Gentlemen infrastructure and encryptor (Huntress, Securelist)
let C2 = dynamic(["193[.]233[.]202[.]17", "77[.]110[.]122[.]137", "81[.]177[.]215[.]15"]);
let Hashes = dynamic(["f918535f974591ef031bd0f30a8171e3da27a6754e6426a8ba095f83195661c8"]);
union
 (DeviceNetworkEvents | where Timestamp > ago(30d) | where RemoteIP in (C2) | project Timestamp, DeviceName, Evidence=strcat(RemoteIP, ":", RemotePort), InitiatingProcessFileName, InitiatingProcessCommandLine),
 (DeviceFileEvents | where Timestamp > ago(30d) | where SHA256 in (Hashes) or FileName in~ ("README-GENTLEMEN.txt", "!-READ-ME--GEN-TLE-MEN-!.txt", "deploy_gpo.ps1", "svchost32.exe") | project Timestamp, DeviceName, Evidence=FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine)
| order by Timestamp desc
```

```kql
// 2. Executables or scripts written to NETLOGON / SYSVOL on domain controllers (payload staging for GPO launch)
DeviceFileEvents
| where Timestamp > ago(14d)
| where FolderPath has_any (@"\NETLOGON\", @"\SYSVOL\", @"C:\Netlogon", @"C:\Sharing")
| where FileName endswith_cs ".exe" or FileName has_any (".ps1", ".bat", ".dll") or FolderPath has @"\Machine\Preferences\ScheduledTasks"
| project Timestamp, DeviceName, ActionType, FolderPath, FileName, SHA256, InitiatingProcessAccountName, InitiatingProcessCommandLine
```

```kql
// 3. Defender tampering, log clearing, shadow-copy deletion and Hyper-V shutdown in one host-hour
DeviceProcessEvents
| where Timestamp > ago(14d)
| where ProcessCommandLine has_any ("Set-MpPreference", "Add-MpPreference -ExclusionPath", "DisableRealtimeMonitoring", "Stop-Service WinDefend", "EnableControlledFolderAccess Disabled",
                                    "vssadmin delete shadows", "shadowcopy delete", "wevtutil cl", "Stop-VM -Force", "deploy_gpo", "--superfast", "--password")
| summarize Hits=dcount(ProcessCommandLine), Cmds=make_set(ProcessCommandLine, 15) by DeviceName, AccountName, bin(Timestamp, 1h)
| where Hits >= 2
```

```kql
// 4. SOCKS proxy scheduled task (WindowsConnSvc / UpdateUser / TaskSystem) and vulnerable drivers seen in Gentlemen intrusions
union
 (DeviceProcessEvents | where Timestamp > ago(30d) | where FileName =~ "schtasks.exe" and ProcessCommandLine has_any ("WindowsConnSvc", "UpdateUser", "TaskSystem", "socks") | project Timestamp, DeviceName, Evidence=ProcessCommandLine),
 (DeviceEvents | where Timestamp > ago(30d) | where ActionType == "DriverLoad" and FileName in~ ("ProcessMonitorDriver.sys","wamsdk.sys","gamedriverx64.sys","biontdrv.sys","inpoutx64.sys","wsftprm.sys","wsddprm.sys","Havoc.sys","ThrottleStop.sys") | project Timestamp, DeviceName, Evidence=FolderPath),
 (DeviceRegistryEvents | where Timestamp > ago(30d) | where RegistryKey has @"\CurrentVersion\Run" and RegistryValueName =~ "GupdateS" | project Timestamp, DeviceName, Evidence=RegistryValueData)
```

```kql
// 5. VPN sign-ins from the workstation name Huntress tied to Gentlemen access, and new-country VPN / ADFS / OWA logons
union
 (DeviceLogonEvents | where Timestamp > ago(30d) | where RemoteDeviceName =~ "WIN-8OA3CCQAE4D" | project Timestamp, DeviceName, AccountName, RemoteIP, Evidence="Known actor hostname"),
 (SigninLogs | where TimeGenerated > ago(14d) | where AppDisplayName has_any ("VPN", "AnyConnect", "Fortinet", "ADFS", "Outlook Web") and ResultType == 0
  | summarize Countries=make_set(tostring(LocationDetails.countryOrRegion)), IPs=dcount(IPAddress) by AccountName=UserPrincipalName, AppDisplayName
  | where array_length(Countries) > 1 | extend Timestamp=now(), Evidence="Multi-country edge logon")
```

## CrowdStrike Falcon (CQL)

```
// Known C2 / encryptor hash
(#event_simpleName=NetworkConnectIP4 RemoteAddressIP4=/^(193\[.]233\[.]202\[.]17|77\[.]110\[.]122\[.]137|81\[.]177\[.]215\[.]15)$/)
or (#event_simpleName=ProcessRollup2 SHA256HashData=f918535f974591ef031bd0f30a8171e3da27a6754e6426a8ba095f83195661c8)
| table([@timestamp, ComputerName, #event_simpleName, RemoteAddressIP4, RemotePort, FileName, CommandLine])
```

```
// GPO / NETLOGON staging and pre-encryption commands
#event_simpleName=ProcessRollup2
| CommandLine=/(deploy_gpo|\\NETLOGON\\.*\.exe|Set-MpPreference|ExclusionPath|vssadmin.*delete shadows|shadowcopy delete|wevtutil(\.exe)? cl|Stop-VM -Force|--superfast|schtasks.*(WindowsConnSvc|UpdateUser|TaskSystem|socks))/i
| groupBy([ComputerName, UserName], function=[count(), collect([CommandLine], limit=20)])
```

```
// Vulnerable driver loads tied to The Gentlemen BYOVD
#event_simpleName=DriverLoad
| ImageFileName=/(ProcessMonitorDriver|wamsdk|gamedriverx64|biontdrv|inpoutx64|wsftprm|wsddprm|Havoc|ThrottleStop)\.sys$/i
| table([@timestamp, ComputerName, ImageFileName, SHA256HashData])
```

## Notes

The leak-site listings are criminal claims and unverified. Treat this hunt as preparation, not evidence of compromise. Pair with CD-147 (Cisco ASA / FTD RCE, KEV Dec 16), CD-071 (FortiGate credential reuse), CD-008 (ransomware precursors) and CD-136 (extortion data theft). Reset VPN credentials that appear in infostealer logs and require phishing-resistant MFA on VPN, ADFS and OWA. Test in your environment first.
