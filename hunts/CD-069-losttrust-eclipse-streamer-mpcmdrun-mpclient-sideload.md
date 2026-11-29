# CD-069 · LostTrust / Eclipse "Streamer": MpCmdRun.exe Side-Loading MpClient.dll, TmAsEngine.exe Masquerade, HTSOCKS Tunnel and OneDrive C2
| | |
|---|---|
| **Hunts for** | The LostTrust (MetaEncryptor) revival linked to the Eclipse ransomware affiliate program: the Rust "Streamer" implant side-loaded as `MpClient.dll` by a copied, signed `MpCmdRun.exe`; a build renamed `TmAsEngine.exe` running from a user profile; a side-loaded `msedge.dll`; ETW/AMSI tampering; the HTSOCKS tunnelling DLL; a OneDrive backdoor over Microsoft Graph; a preconfigured ScreenConnect client; password spraying; ZeroLogon; and the published C2 IPs, domains and hashes. |
| **Threat / CVE** | LostTrust / Eclipse (Russian-speaking crew). SOCRadar (2026-11-26), relayed by GBHackers, Threadlinqs and Mallory (2026-11-27). Operator records list 17 organizations in four countries, including three US energy cooperatives (root and database access, customer records), an electrical contractor, a federal agency and healthcare. Records are not confirmed breaches. CVEs cited: CVE-2020-1472 (ZeroLogon, KEV), CVE-2024-47769 (IDURAR), ProxyLogon / ProxyShell. |
| **MITRE ATT&CK** | T1190 Exploit Public-Facing Application, T1110.003 Password Spraying, T1574.002 DLL Side-Loading, T1036.005 Match Legitimate Name or Location, T1562.001 Disable or Modify Tools (ETW/AMSI), T1102.002 Bidirectional Communication (OneDrive), T1572 Protocol Tunneling, T1219 Remote Access Software, T1552.004 Private Keys, T1213.003 Code Repositories, T1486 Data Encrypted for Impact |
| **Category** | Defense Evasion / Command and Control |
| **First published** | 2026-11-29 (Daily Threat Review: Energy and Mining) |

## Microsoft Defender XDR (KQL)

```kql
// 1. Defender binaries running or loading MpClient.dll outside the Defender install folders
let defender = dynamic([@"\Windows Defender\", @"\Microsoft\Windows Defender\Platform\", @"\Microsoft\Windows Defender Advanced Threat Protection\"]);
union
 (DeviceImageLoadEvents | where Timestamp > ago(30d)
   | where FileName =~ "MpClient.dll" and not(FolderPath has_any (defender))
   | project Timestamp, DeviceName, Evidence=FolderPath, Loader=InitiatingProcessFolderPath, SHA256),
 (DeviceProcessEvents | where Timestamp > ago(30d)
   | where FileName =~ "MpCmdRun.exe" and not(FolderPath has_any (defender))
   | project Timestamp, DeviceName, Evidence=FolderPath, Loader=InitiatingProcessFileName, SHA256),
 (DeviceProcessEvents | where Timestamp > ago(30d)
   | where FileName =~ "TmAsEngine.exe" and FolderPath has @"\Users\"
   | project Timestamp, DeviceName, Evidence=FolderPath, Loader=InitiatingProcessFileName, SHA256),
 // msedge.dll loaded by something that is not Edge from an Edge folder
 (DeviceImageLoadEvents | where Timestamp > ago(30d)
   | where FileName =~ "msedge.dll" and not(FolderPath has @"\Microsoft\Edge")
   | project Timestamp, DeviceName, Evidence=FolderPath, Loader=InitiatingProcessFolderPath, SHA256)
| order by Timestamp desc
```

```kql
// 2. Published IOCs (SOCRadar via GBHackers and Threadlinqs). Hashes are unverified against the primary report.
let ips = dynamic(["146.70.101.162","151.236.22.111","104.238.140.55","149.28.253.84","151.236.19.63","95.179.140.183"]);
let domains = dynamic(["clubown.com","sunnygardendz.com","lojo2.com","customerlop.top"]);
let hashes = dynamic([
 "020db89d41e277f9e3825d71fe61dda6473d62eca1bc8b019c2cfe5c49412fc3",
 "8d7613ff3552619aa18e0e6ab5d35cbc12abb425b24e1f4a18d0bbc606e0c845",
 "2b3cd56181e1e6b6b2f11155bb9d28d988171137ee61d94910316119ba8f3291",
 "982cc14b38f939e40cf4968965803a269a7e9fa82d9a7d4d7fc001cbda3c6faf",
 "ab9c907819a629a8506c87beaf99c88a4cca2dd74f031e12f274f4a1f2bf44b9",
 "422893c72755d769b499f4e677221cfbe4209edc8768526a6bba8c118c0151f8",
 "f2d86abbb8f49cf19be5d910e87bfce5e1f62525a46a2da833e7daf04809a13b"]);
union
 (DeviceNetworkEvents | where Timestamp > ago(30d)
   | where RemoteIP in (ips) or RemoteUrl has_any (domains)
   | project Timestamp, DeviceName, Hit=strcat(RemoteIP, " ", RemoteUrl), Proc=InitiatingProcessFileName),
 (DeviceFileEvents | where Timestamp > ago(30d) | where SHA256 in (hashes)
   | project Timestamp, DeviceName, Hit=strcat(FileName, " ", SHA256), Proc=InitiatingProcessFileName),
 (DeviceProcessEvents | where Timestamp > ago(30d) | where SHA256 in (hashes)
   | project Timestamp, DeviceName, Hit=strcat(FileName, " ", SHA256), Proc=InitiatingProcessFileName)
```

```kql
// 3. OneDrive / Graph API traffic from processes that should not talk to it, and new ScreenConnect installs
union
 (DeviceNetworkEvents | where Timestamp > ago(14d)
   | where RemoteUrl has_any ("graph.microsoft.com","api.onedrive.com","onedrive.live.com")
   | where InitiatingProcessFileName !in~ ("OneDrive.exe","msedge.exe","chrome.exe","firefox.exe","OUTLOOK.EXE","WINWORD.EXE","EXCEL.EXE","POWERPNT.EXE","Teams.exe","ms-teams.exe","svchost.exe")
   | summarize Conns=count(), Urls=make_set(RemoteUrl, 5) by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath),
 (DeviceProcessEvents | where Timestamp > ago(14d)
   | where FileName has "ScreenConnect" and ProcessCommandLine has_any ("h=", "e=Access", "y=Guest")
   | summarize Conns=count(), Urls=make_set(ProcessCommandLine, 3) by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath=FolderPath)
```

```kql
// 4. ZeroLogon attempts against domain controllers (Defender for Identity)
IdentityDirectoryEvents
| where Timestamp > ago(30d)
| where ActionType has "Netlogon" or AdditionalFields has "CVE-2020-1472"
| project Timestamp, ActionType, TargetDeviceName, DeviceName, IPAddress, AdditionalFields
```

## CrowdStrike Falcon (CQL)

```
// Defender utilities or the TmAsEngine masquerade outside their normal folders
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(MpCmdRun|TmAsEngine)\.exe$/i
| ImageFileName!=/\\(Windows Defender|Microsoft\\Windows Defender\\Platform|Trend Micro)\\/i
| groupBy([ComputerName, UserName, ImageFileName, CommandLine, SHA256HashData], function=count())
```

```
// Side-loaded MpClient.dll / msedge.dll
#event_simpleName=ClassifiedModuleLoad OR #event_simpleName=ImageHash
| FileName=/^(MpClient|msedge)\.dll$/i
| ImageFileName!=/\\(Windows Defender|Microsoft\\Windows Defender\\Platform|Microsoft\\Edge)\\/i
| groupBy([ComputerName, FileName, ImageFileName, SHA256HashData], function=count())
```

```
// Published network IOCs
#event_simpleName=/^(NetworkConnectIP4|DnsRequest)$/
| RemoteAddressIP4=/^(146\.70\.101\.162|151\.236\.22\.111|104\.238\.140\.55|149\.28\.253\.84|151\.236\.19\.63|95\.179\.140\.183)$/
    or DomainName=/(^|\.)(clubown\.com|sunnygardendz\.com|lojo2\.com|customerlop\.top)$/i
| groupBy([ComputerName, ContextBaseFileName, RemoteAddressIP4, DomainName], function=count())
```

```
// Published hashes (unverified against the primary report)
#event_simpleName=ProcessRollup2
| SHA256HashData=/^(020db89d41e277f9e3825d71fe61dda6473d62eca1bc8b019c2cfe5c49412fc3|8d7613ff3552619aa18e0e6ab5d35cbc12abb425b24e1f4a18d0bbc606e0c845|2b3cd56181e1e6b6b2f11155bb9d28d988171137ee61d94910316119ba8f3291|982cc14b38f939e40cf4968965803a269a7e9fa82d9a7d4d7fc001cbda3c6faf|ab9c907819a629a8506c87beaf99c88a4cca2dd74f031e12f274f4a1f2bf44b9|422893c72755d769b499f4e677221cfbe4209edc8768526a6bba8c118c0151f8|f2d86abbb8f49cf19be5d910e87bfce5e1f62525a46a2da833e7daf04809a13b)$/
| groupBy([ComputerName, FileName, ImageFileName, SHA256HashData], function=count())
```

## Notes

The crew tested builds until Defender for Endpoint raised no alert, so do not rely on built-in detections; the path-based checks above are the main signal. `MpCmdRun.exe` legitimately runs from `C:\Program Files\Windows Defender\` and `C:\ProgramData\Microsoft\Windows Defender\Platform\<version>\`; anything else is worth a look. sunnygardendz.com still resolved to 151.236.19.63 on 2026-11-29 (Intel MCP), matching the report. The seven hashes come from Threadlinqs' free rule and were not checked against SOCRadar's report. Energy co-ops: check that ZeroLogon enforcement mode is on (FullSecureChannelProtection = 1) and review ScreenConnect instances you did not deploy.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
