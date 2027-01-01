# CD-210 · OT Edge and SCADA Criticals Disclosed Dec 30-31: COPA-DATA zenon STRATONRT TCP 1200 Path Traversal (CVE-2026-162484) and Default zenOnSrv SQL Credentials (CVE-2026-162487), ICP DAS UA-5200 / UA-2200 Root Command Injection With Public PoCs (CVE-2026-162740, CVE-2026-162739), Robustel M1200 /weblogin Root Injection (CVE-2026-71999)
| | |
|---|---|
| **Hunts for** | First-touch access to OT systems common in power generation, substations, pipelines, water and mine-site automation through four groups of critical flaws published Dec 30-31 (none in KEV, no exploitation reported yet). **COPA-DATA zenon 16** (SCADA / HMI, energy and utility automation; Tenable TRA-2026-80): unauthenticated path traversal in `STRATONRT.EXE` on **TCP 1200** that reads, deletes and writes files including executables (CVE-2026-162484, 9.8), default credentials for the built-in **zenOnSrv** login on the **ZENON_2022** SQL Server instance (CVE-2026-162487, 9.8), plus DoS in `zrsLicSrv.exe` (TCP 50779) and `zenDBSrv.exe` (TCP 1103) (CVE-2026-162485 / -162486, 7.5). **ICP DAS UA-5200 / UA-2200** IIoT communication servers (Modbus / OPC UA / MQTT gateways): unauthenticated OS command injection as root through `/app/Web/Server/ArmAngstromInstructionSet.js` (CVSS 10.0, public GitHub PoCs). **Robustel M1200** industrial cellular router: root command injection through the username field of `/weblogin` (CVE-2026-71999, 9.8, fixed 5.3.7). Hunt for access to these services from outside engineering networks, zenOnSrv logins, new executables in zenon / straton folders, and gateway web access with shell characters. |
| **Threat / CVE** | CVE-2026-162484 (9.8 / v4 9.3, EPSS 0.020), CVE-2026-162487 (9.8 / v4 9.3, EPSS 0.009) - fixed zenon 16 build 714421; CVE-2026-162740 (10.0 / v4 9.3, EPSS 0.037, 1 PoC) UA-5200 1.5.6.5 / 1.5.8.7; CVE-2026-162739 (10.0 / v4 9.3, EPSS 0.037, 1 PoC) UA-2200 1.5.6.5 / 1.5.9.2 - no fix listed; CVE-2026-71999 (9.8 / v4 9.3, EPSS 0.032) Robustel M1200 before 5.3.7. None in KEV. Source: Intel MCP cve_lookup_bulk / cve_triage_bulk / cve_exploit (Jan 1); Tenable TRA-2026-80; Robustel advisory 2026-12-31; VulDB; CVE Brief Dec 31. |
| **MITRE ATT&CK** | T1190 Exploit Public-Facing Application, T1078.001 Default Accounts, T1133 External Remote Services, T1059.004 Unix Shell, T1105 Ingress Tool Transfer; ATT&CK for ICS T0819 Exploit Public-Facing Application, T0812 Default Credentials, T0866 Exploitation of Remote Services |
| **Category** | Initial Access (OT / SCADA and Industrial Edge) |
| **First published** | 2027-01-01 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Firewall / OT sensor logs: zenon, straton and license-service ports reached from outside engineering networks
let Eng = dynamic(["<ENGINEERING_SUBNETS>","<OT_JUMP_HOSTS>"]);
CommonSecurityLog
| where TimeGenerated > datetime(2026-12-15)
| where DestinationPort in (1200, 1103, 50779, 1433) and DestinationIP in (dynamic(["<ZENON_SERVER_IPS>"]))
| where not(ipv4_is_in_any_range(SourceIP, Eng))
| summarize Conns=count(), First=min(TimeGenerated), Ports=make_set(DestinationPort), Actions=make_set(DeviceAction) by SourceIP, DestinationIP
| order by Conns desc
```

```kql
// 2. zenon servers with Defender: executables written by STRATONRT, SQL logins as zenOnSrv, children of straton / zenon services
union
( DeviceFileEvents
  | where Timestamp > datetime(2026-12-15)
  | where InitiatingProcessFileName in~ ("STRATONRT.EXE","zenDBSrv.exe","zrsLicSrv.exe","zenAdminSrv.exe")
  | where FileName endswith ".exe" or FileName endswith ".dll" or FileName endswith ".bat" or FileName endswith ".ps1" or ActionType == "FileDeleted"
  | project Timestamp, DeviceName, ActionType, InitiatingProcessFileName, FolderPath, FileName, SHA256 ),
( DeviceProcessEvents
  | where Timestamp > datetime(2026-12-15)
  | where InitiatingProcessFileName in~ ("STRATONRT.EXE","zenDBSrv.exe","zrsLicSrv.exe","sqlservr.exe")
  | where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","certutil.exe","bitsadmin.exe","rundll32.exe","whoami.exe")
  | project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine )
```

```kql
// 3. SQL Server audit / Windows event log: zenOnSrv logins to the ZENON_2022 instance from anywhere but the zenon host itself
Event
| where TimeGenerated > datetime(2026-12-15)
| where Source has "MSSQL" and EventID in (18453, 18454, 18456, 33205)
| where RenderedDescription has "zenOnSrv"
| extend Client = extract(@"CLIENT: ([0-9\.]+)", 1, RenderedDescription)
| summarize Logins=count(), Failures=countif(EventID == 18456), Clients=make_set(Client) by Computer
```

```kql
// 4. ICP DAS UA gateways and Robustel routers: web requests with shell metacharacters (WAF / reverse proxy / NDR logs)
CommonSecurityLog
| where TimeGenerated > datetime(2026-12-20)
| where DestinationIP in (dynamic(["<UA_GATEWAY_IPS>","<ROBUSTEL_IPS>"]))
| where RequestURL has_any ("ArmAngstromInstructionSet","GetWebAllLink","Lan1_SetIpv4StaticIp","Lan2_SetIpv4StaticIp","/weblogin")
| where RequestURL has_any (";","|","`","$(","%3B","%7C","%60","wget","curl","busybox","/bin/sh")
| project TimeGenerated, SourceIP, DestinationIP, RequestURL, DeviceAction
```

## CrowdStrike Falcon (CQL)

```
// zenon / straton processes writing executables or spawning shells
#event_simpleName=/^(NewExecutableWritten|PeFileWritten|ProcessRollup2)$/
| ContextBaseFileName=/^(STRATONRT|zenDBSrv|zrsLicSrv)\.exe$/i or ParentBaseFileName=/^(STRATONRT|zenDBSrv|zrsLicSrv|sqlservr)\.exe$/i
| FileName=/\.(exe|dll|bat|ps1)$|^(cmd|powershell|pwsh|certutil|rundll32|whoami)\.exe$/i or TargetFileName=/\.(exe|dll|bat|ps1)$/i
| table([@timestamp, ComputerName, ContextBaseFileName, ParentBaseFileName, FileName, TargetFileName, CommandLine])
```

```
// Inbound connections to zenon service ports on hosts with Falcon
#event_simpleName=NetworkReceiveAcceptIP4 LocalPort=/^(1200|1103|50779)$/
| !cidr(RemoteAddressIP4, subnet=["<ENGINEERING_SUBNETS>"])
| groupBy([ComputerName, LocalPort, RemoteAddressIP4], function=[count(as=conns), min(@timestamp, as=first)])
```

## Notes

Upgrade zenon 16 to build 714421 or later, change the zenOnSrv password and block TCP 1200 / 1103 / 50779 / 1433 at the OT boundary; ICP DAS has not listed a fix, so remove UA-5200 / UA-2200 web interfaces from any routed network and restrict them to a management VLAN; upgrade Robustel M1200 to 5.3.7 and take its WebUI off the WAN. Replace placeholders before running. Test in your environment first, and run OT-network queries with your OT team.
