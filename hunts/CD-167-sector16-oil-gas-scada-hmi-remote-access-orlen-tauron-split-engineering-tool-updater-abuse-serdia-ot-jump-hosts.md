# CD-167 · Oil and Gas SCADA / HMI Remote Access (Sector16 Sentencing, Dec 17) and Orlen / Tauron Split Assessment (Dec 20): Internet-Reachable HMI and Engineering Sessions, Remote-Access Tools on OT Jump Hosts, Engineering-Tool Updater Abuse (DEUTZ SerDia Pattern), Off-Hours OT Logons During the Holiday Freeze
| | |
|---|---|
| **Hunts for** | Remote access into oil, gas, mining and utility control environments. On Dec 17 Russian access broker Artem Revenskii was sentenced in the US to 100 months; prosecutors called him a "cybercriminal proxy" of the Russian government. His group, Sector16, compromised four to seven US SCADA systems between March and October 2025 (including a North Dakota oil and gas site), posted video of access to a Texas oil-pump and tank-farm SCADA system, and targeted oil and gas facilities in Ukraine, Latvia, France and Germany; the access method was not disclosed. On Dec 20 Poland's deputy digital minister said the Orlen and Tauron attacks were not linked: Orlen was precise and disguised and could point to Russian services; Tauron involved encryption and a ransom demand (financial motive). Engineering laptops are a second path in: the DEUTZ SerDia diagnostic-tool updater pushed an infostealer to more than 1,000 devices in December. Italy's cyber agency (Dec 22) and others warn that holiday staffing gaps raise risk. This hunt looks for internet or unexpected sources reaching HMI / engineering ports, remote-access tools on OT jump hosts and engineering workstations, engineering-tool updaters spawning script or network tools, and off-hours OT logons. |
| **Threat / CVE** | No CVE. Sources: CyberScoop, Help Net Security, SecurityWeek, The Record (Revenskii / Sector16); xyz.pl / TVN24 (Standerski, Dec 20); echo24 / Rzeczpospolita (Tauron ransom demand); BleepingComputer, SecurityWeek, CSA research note (DEUTZ SerDia); CP24 / Reuters (Italy ACN, Dec 22). |
| **MITRE ATT&CK** | T1133 External Remote Services, T1219 Remote Access Software, T1078 Valid Accounts, T1195.002 Compromise Software Supply Chain, T1555.003 Credentials from Web Browsers; ICS: T0822 External Remote Services, T0883 Internet Accessible Device, T0886 Remote Services |
| **Category** | Initial Access / Lateral Movement (OT / ICS, Oil and Gas) |
| **First published** | 2026-12-22 |

> Replace `<OT_SUBNETS>` with your control-network CIDRs, `<OT_HOST_PATTERN>` with a regex for HMI / engineering workstation / historian / jump-host names, and `<APPROVED_OT_SOURCES>` with jump-host and vendor-gateway IPs.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Inbound connections to HMI / engineering / ICS ports from outside approved sources
let ot_ports = dynamic([502, 102, 20000, 44818, 2222, 4840, 47808, 1911, 5900, 5800, 3389, 5938, 7070, 8080, 9600, 18245]);
let approved = dynamic(["<APPROVED_OT_SOURCES>"]);
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where ActionType in ("InboundConnectionAccepted", "ConnectionSuccess") and LocalPort in (ot_ports)
| where DeviceName matches regex @"(?i)<OT_HOST_PATTERN>"
| where RemoteIP !in (approved) and not(ipv4_is_in_any_range(RemoteIP, dynamic(["<OT_SUBNETS>"])))
| extend Source = iff(ipv4_is_private(RemoteIP), "Internal non-OT", "Internet")
| summarize Connections=count(), Ports=make_set(LocalPort), First=min(Timestamp), Last=max(Timestamp) by DeviceName, RemoteIP, Source
| order by Source asc, Connections desc
```

```kql
// 2. Remote-access tools installed or run on OT jump hosts and engineering workstations
DeviceProcessEvents
| where Timestamp > ago(30d)
| where DeviceName matches regex @"(?i)<OT_HOST_PATTERN>"
| where FileName in~ ("AnyDesk.exe","TeamViewer.exe","TeamViewer_Service.exe","ScreenConnect.ClientService.exe","rustdesk.exe",
        "tvnserver.exe","winvnc.exe","vncserver.exe","LogMeIn.exe","RemotePC.exe","Splashtop.exe","SRService.exe","AteraAgent.exe",
        "MeshAgent.exe","ngrok.exe","cloudflared.exe","chisel.exe","plink.exe")
| summarize First=min(Timestamp), Last=max(Timestamp), Cmd=any(ProcessCommandLine), Parent=any(InitiatingProcessFileName) by DeviceName, FileName, AccountName
```

```kql
// 3. Engineering / diagnostic tool updaters spawning script engines or network tools (SerDia-style updater hijack)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName has_any ("serdia","updater","update","diag","liveupdate","autoupdate")
      and InitiatingProcessFolderPath has_any ("DEUTZ","SerDia","Diagnostic","Program Files")
| where FileName in~ ("powershell.exe","pwsh.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe","curl.exe","bitsadmin.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFolderPath, InitiatingProcessFileName, FileName, ProcessCommandLine
```

```kql
// 4. Off-hours interactive / RDP logons on OT hosts during the holiday freeze (Dec 22 – Jan 4)
DeviceLogonEvents
| where Timestamp between (datetime(2026-12-22) .. datetime(2027-01-05))
| where DeviceName matches regex @"(?i)<OT_HOST_PATTERN>"
| where LogonType in ("RemoteInteractive","Interactive","Network") and ActionType == "LogonSuccess"
| extend Hour = hourofday(Timestamp), Day = dayofweek(Timestamp)
| where Hour < 6 or Hour > 19 or Day in (0d, 6d)
| summarize Logons=count(), Sources=make_set(RemoteIP, 10) by DeviceName, AccountName, LogonType
```

## CrowdStrike Falcon (CQL)

```
// Remote-access tools on OT jump hosts / engineering workstations
#event_simpleName=ProcessRollup2
| ComputerName=/<OT_HOST_PATTERN>/i
| FileName=/^(anydesk|teamviewer(_service)?|screenconnect\.clientservice|rustdesk|tvnserver|winvnc|vncserver|logmein|remotepc|splashtop|srservice|ateraagent|meshagent|ngrok|cloudflared|chisel|plink)\.exe$/i
| groupBy([ComputerName, FileName, UserName], function=[min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
```

```
// Inbound connections to ICS / HMI ports on OT hosts
#event_simpleName=NetworkReceiveAcceptIP4
| ComputerName=/<OT_HOST_PATTERN>/i
| in(field="LocalPort", values=["502","102","20000","44818","2222","4840","47808","1911","5900","5800","3389","5938","7070","9600","18245"])
| groupBy([ComputerName, RemoteAddressIP4, LocalPort], function=count())
```

```
// Diagnostic-tool updaters spawning script engines (SerDia pattern)
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/(serdia|updater|autoupdate|liveupdate)/i
| FileName=/^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|curl|bitsadmin)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
```

## Notes

Sector16's access method was never published; assume exposed HMIs, reused vendor passwords and remote-access tools. Confirm no HMI or engineering port is reachable from the internet (Shodan / Censys check of your own ranges), require MFA on every OT remote-access path, and disable vendor accounts not needed over the holidays. Treat field-service and engine-diagnostic laptops as untrusted until checked. Pair with CD-159 / CD-151 (Orlen / Tauron impact) and CD-161 (contractor access). Test in your environment first.
