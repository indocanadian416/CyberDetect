# CD-067 · BravoX Ransomware: Tor Onion-Service RDP, dmw.exe SSH/SOCKS Tunnel, Warsaw_PM EDR Killer, Rclone and .bx-0000 Encryption
| | |
|---|---|
| **Hunts for** | The BravoX intrusion chain documented by InfoGuard Labs: SSL VPN logon without MFA, SoftPerfect / Advanced IP Scanner, LSASS dump, RDP to domain controllers, scheduled task `\Windows Timer` running `C:\Windows\wintne\fk\tor\tor.exe -f C:\Windows\wintne\torrc.txt` (RDP exposed as a Tor v3 onion service), task `\WindowsUpdateZ` running `C:\Windows\dmw.exe` (outbound SSH on 22, local SOCKS5 on 56555), Killer.exe with the vulnerable `wsftprm.sys` driver (`\\.\Warsaw_PM`) against Defender and Sophos, Rclone exfiltration, VMDK and win.exe encryption with `.bx-0000` and `00_Recovery_Notes.txt`. |
| **Threat / CVE** | BravoX ransomware (double extortion, active since January 2026). New leak-site victim 2026-11-27: Elektro-Ruppen (Switzerland; electrical installation and renewables contractor, per ransomware.live). The victim is a claim, not confirmed. TTPs and IOCs from InfoGuard Labs (2026-04-17); infrastructure may have changed. No CVE. |
| **MITRE ATT&CK** | T1133 External Remote Services, T1078 Valid Accounts, T1046 Network Service Discovery, T1003.001 LSASS Memory, T1021.001 Remote Desktop Protocol, T1053.005 Scheduled Task, T1090.003 Multi-hop Proxy (Tor), T1572 Protocol Tunneling, T1068 / T1562.001 BYOVD to impair defenses, T1567.002 Exfiltration to Cloud Storage, T1486 Data Encrypted for Impact |
| **Category** | Impact / Command and Control |
| **First published** | 2026-11-28 (Daily Threat Review: Energy and Mining) |

## Microsoft Defender XDR (KQL)

```kql
// 1. Persistence: Tor under C:\Windows\wintne and the dmw.exe tunnel, plus the two task names
union
 (DeviceProcessEvents | where Timestamp > ago(30d)
   | where FolderPath has @"\Windows\wintne\" or (FileName =~ "dmw.exe" and FolderPath startswith @"C:\Windows\")
        or ProcessCommandLine has_any ("torrc.txt", @"\wintne\", "56555")
   | project Timestamp, DeviceName, Evidence=ProcessCommandLine, Proc=FileName, Parent=InitiatingProcessFileName),
 (DeviceEvents | where Timestamp > ago(30d) | where ActionType in ("ScheduledTaskCreated","ScheduledTaskUpdated")
   | extend Task = tostring(parse_json(AdditionalFields).TaskName)
   | where Task in~ (@"\Windows Timer", @"\WindowsUpdateZ") or AdditionalFields has_any ("wintne","dmw.exe","tor.exe")
   | project Timestamp, DeviceName, Evidence=Task, Proc=InitiatingProcessFileName, Parent=InitiatingProcessParentFileName)
| order by Timestamp desc
```

```kql
// 2. BYOVD EDR killer: wsftprm.sys driver load or Killer.exe
union
 (DeviceEvents | where Timestamp > ago(30d) | where ActionType == "DriverLoad"
   | where FileName in~ ("wsftprm.sys","vulndriver.sys") or SHA256 == "ff5dbdcf6d7ae5d97b6f3ef412df0b977ba4a844c45b30ca78c0eeb2653d69a8"
   | project Timestamp, DeviceName, FileName, FolderPath, SHA256),
 (DeviceProcessEvents | where Timestamp > ago(30d) | where FileName =~ "Killer.exe" or ProcessCommandLine has "Warsaw_PM"
   | project Timestamp, DeviceName, FileName, FolderPath, SHA256)
```

```kql
// 3. Published IOCs (InfoGuard Labs): IPs and SHA-256
let ips = dynamic(["91.222.174.96","91.222.174.120","64.94.85.76","45.61.136.225"]);
let hashes = dynamic([
 "26d5748ffe6bd95e3fee6ce184d388a1a681006dc23a0f08d53c083c593c193b", // Advanced_IP_Scanner_2.5.4594.1.exe
 "718843e370a54fb55002def4f5f9e5b2cd85074f43c2bb52195f889371c0fb2f", // dmw.exe
 "fd7752ec39f9c73bf330cfdb53691cf89f3e316c81c7102566df51430e1bfed5", // Killer.exe
 "16cbe40fb24ce2d422afddb5a90a5801ced32ef52c22c2fc77b25a90837f28ad", // putty.exe
 "aaa647327ba5b855bedea8e889b3fafdc05a6ca75d1cfd98869432006d6fecc9", // rclone.exe
 "6c176e9c2a7eaf4eb26ee08deadba88ba39a14cba064f946d2722718ac1b57f8", // System.exe
 "fa3b6b5ed9ea44aa91e7904081745b4af63a8e322e8090eaa7e303ce68247e9c", // tor.exe
 "f6a96e19344b3f9bd2ac9c47737552243b43bd11663cf308c04b03a6510bbc10", // win.exe (encryptor)
 "ff5dbdcf6d7ae5d97b6f3ef412df0b977ba4a844c45b30ca78c0eeb2653d69a8"  // vulndriver.sys (wsftprm.sys)
]);
union
 (DeviceNetworkEvents | where Timestamp > ago(30d) | where RemoteIP in (ips) | project Timestamp, DeviceName, Hit=RemoteIP, Proc=InitiatingProcessFileName),
 (DeviceFileEvents | where Timestamp > ago(30d) | where SHA256 in (hashes) | project Timestamp, DeviceName, Hit=strcat(FileName, " ", SHA256), Proc=InitiatingProcessFileName),
 (DeviceProcessEvents | where Timestamp > ago(30d) | where SHA256 in (hashes) | project Timestamp, DeviceName, Hit=strcat(FileName, " ", SHA256), Proc=InitiatingProcessFileName),
 (DeviceInfo | where Timestamp > ago(30d) | where DeviceName in~ ("WIN-3P5JQGGAS0L","69810693C1FBFF7") | project Timestamp, DeviceName, Hit="BravoX operator hostname", Proc="")
```

```kql
// 4. Impact: .bx-0000 files or the ransom note
DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName endswith ".bx-0000" or FileName =~ "00_Recovery_Notes.txt"
| summarize Files=count(), First=min(Timestamp) by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName
```

## Microsoft Sentinel (KQL)

```kql
// 5. Operator workstation names in Windows logon events (VPN to RDP path)
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID in (4624, 4625, 4776)
| where WorkstationName in~ ("WIN-3P5JQGGAS0L","69810693C1FBFF7") or IpAddress in ("91.222.174.96","91.222.174.120","64.94.85.76","45.61.136.225")
| project TimeGenerated, Computer, EventID, Account, WorkstationName, IpAddress, LogonType
```

## CrowdStrike Falcon (CQL)

```
// Tor in C:\Windows\wintne, dmw.exe tunnel, Killer.exe
#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/\\Windows\\wintne\\|\\Windows\\dmw\.exe$|\\Killer\.exe$/i or CommandLine=/torrc\.txt|56555|Warsaw_PM/i
| groupBy([ComputerName, UserName, ImageFileName, CommandLine, SHA256HashData], function=count())
```

```
// Vulnerable driver load
#event_simpleName=DriverLoad
| ImageFileName=/wsftprm\.sys$|vulndriver\.sys$/i or SHA256HashData="ff5dbdcf6d7ae5d97b6f3ef412df0b977ba4a844c45b30ca78c0eeb2653d69a8"
| groupBy([aid, ImageFileName, SHA256HashData], function=count())
```

```
// Published IPs and hashes
#event_simpleName=/^(NetworkConnectIP4|ProcessRollup2)$/
| in(field="RemoteAddressIP4", values=["91.222.174.96","91.222.174.120","64.94.85.76","45.61.136.225"])
  or in(field="SHA256HashData", values=["26d5748ffe6bd95e3fee6ce184d388a1a681006dc23a0f08d53c083c593c193b","718843e370a54fb55002def4f5f9e5b2cd85074f43c2bb52195f889371c0fb2f","fd7752ec39f9c73bf330cfdb53691cf89f3e316c81c7102566df51430e1bfed5","16cbe40fb24ce2d422afddb5a90a5801ced32ef52c22c2fc77b25a90837f28ad","aaa647327ba5b855bedea8e889b3fafdc05a6ca75d1cfd98869432006d6fecc9","6c176e9c2a7eaf4eb26ee08deadba88ba39a14cba064f946d2722718ac1b57f8","fa3b6b5ed9ea44aa91e7904081745b4af63a8e322e8090eaa7e303ce68247e9c","f6a96e19344b3f9bd2ac9c47737552243b43bd11663cf308c04b03a6510bbc10","ff5dbdcf6d7ae5d97b6f3ef412df0b977ba4a844c45b30ca78c0eeb2653d69a8"])
| groupBy([aid, ComputerName, RemoteAddressIP4, FileName, SHA256HashData], function=count())
```

```
// Encrypted files / ransom note
#event_simpleName=/.*FileWritten$/
| TargetFileName=/\.bx-0000$|00_Recovery_Notes\.txt$/i
| groupBy([ComputerName, ContextBaseFileName], function=count())
```

## Notes

Intel MCP (2026-11-28): 91.222.174.96 is AS43180 Trunk Networks (SC registration, geolocated CA), PTR mx1.mailer.achievedreamteam.com (not forward-confirmed); 64.94.85.76 and 45.61.136.225 are AS399629 BL Networks (US). None is DROP-listed or a Tor exit. No AbuseIPDB / OTX results were found by web search, and the IPs date from InfoGuard's April 2026 case, so treat them as suspicious and short-lived. Rclone, PuTTY, Tor and IP scanners are legitimate tools; the behaviour and paths matter more than the hashes. Pair with CD-058 (VPN to cloud exfil) and CD-008 (ransomware precursors). The first fix is MFA on every SSL VPN account.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
