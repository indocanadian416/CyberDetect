# CD-102 · Play Ransomware Against Electric Utilities (Jasper County REMC Leak-Site Claim, Dec 4): Edge / RMM Initial Access, Grixba and AdFind Discovery, AV Tampering, WinRAR + WinSCP Exfiltration and PlayCrypt Encryption
| | |
|---|---|
| **Hunts for** | Play (PlayCrypt) ransomware tradecraft against utilities. On Dec 4, 2026 Play listed Jasper County REMC, an Indiana rural electric membership cooperative that also runs a fibre ISP, on its leak site (unverified criminal claim; no public confirmation by the co-op). Play affiliates are known (CISA AA23-352A, updated 2025) for initial access through valid accounts and unpatched edge devices or RMM (FortiOS, Exchange ProxyNotShell, SimpleHelp), discovery with AdFind and the custom Grixba .NET tool, disabling security tools with GMER / IOBit / PowerTool, credential theft with Mimikatz, lateral movement with PsExec, data staging with WinRAR and exfiltration with WinSCP, then intermittent encryption that appends `.PLAY` (or random extensions) and drops `ReadMe.txt`, often under `C:\Users\Public\Music`. Small utilities and co-ops often share billing, SCADA support and ISP operations with few staff, so a single foothold can reach both IT and grid-adjacent systems. |
| **Threat / CVE** | No new CVE. Play ransomware (MITRE S1162 Playcrypt, G1040 Play). Historic access CVEs: CVE-2018-13379, CVE-2020-12812 (FortiOS), CVE-2022-41040 / CVE-2022-41082 (Exchange), CVE-2024-57727 (SimpleHelp). |
| **MITRE ATT&CK** | T1078 Valid Accounts, T1190 Exploit Public-Facing Application, T1087.002 Domain Account Discovery, T1562.001 Disable or Modify Tools, T1003 OS Credential Dumping, T1570 Lateral Tool Transfer, T1560.001 Archive via Utility, T1048 Exfiltration Over Alternative Protocol, T1486 Data Encrypted for Impact |
| **Category** | Ransomware / Utilities |
| **First published** | 2026-12-06 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Play discovery and defence-evasion tooling (AdFind, Grixba, GMER / IOBit / PowerTool, NetScan)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("adfind.exe","gmer.exe","powertool.exe","powertool64.exe","iobitunlocker.exe","netscan.exe","grixba.exe")
   or ProcessCommandLine has_any ("adfind","-f objectcategory=computer","-sc trustdmp","Grixba","IObitUnlocker")
   or (ProcessVersionInfoOriginalFileName in~ ("AdFind.exe","GMER.exe","PowerTool.exe"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, SHA256, InitiatingProcessFileName
```

```kql
// 2. Staging and exfiltration: WinRAR archives with passwords / splitting, then WinSCP or rclone to the internet
let Stage = DeviceProcessEvents
| where Timestamp > ago(14d)
| where (FileName in~ ("rar.exe","winrar.exe","7z.exe") and ProcessCommandLine has_any (" -hp"," -p"," -v","a -r"))
| project StageTime=Timestamp, DeviceName, StageCmd=ProcessCommandLine;
let Exfil = DeviceNetworkEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ ("winscp.exe","winscp.com","rclone.exe","pscp.exe","filezilla.exe")
| where RemoteIPType == "Public"
| summarize ExfilStart=min(Timestamp), Dest=make_set(RemoteIP, 10), Ports=make_set(RemotePort) by DeviceName, InitiatingProcessFileName;
Stage | join kind=inner Exfil on DeviceName
| where ExfilStart between (StageTime .. StageTime + 12h)
```

```kql
// 3. Ransom note / extension and intermittent encryption burst
DeviceFileEvents
| where Timestamp > ago(7d)
| where (FileName =~ "ReadMe.txt" and FolderPath has_any (@"\Users\Public\Music", @"\Users\Public\"))
   or FileName endswith ".PLAY"
| summarize Files=count(), Folders=dcount(FolderPath), First=min(Timestamp) by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Files desc
```

## CrowdStrike Falcon (CQL)

```
// Discovery / AV-tamper tools used by Play
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(adfind|gmer|powertool(64)?|iobitunlocker|netscan|grixba)\.exe$/i
  or CommandLine=/adfind|objectcategory=computer|trustdmp|grixba|iobitunlocker/i
| groupBy([ComputerName, UserName, FileName, CommandLine], function=[count(), min(@timestamp, as=First)])
```

```
// WinRAR password archives and WinSCP / rclone outbound
#event_simpleName=ProcessRollup2 event_platform=Win
| (FileName=/^(rar|winrar|7z)\.exe$/i CommandLine=/\s-hp|\s-p\S|\s-v\d|a\s+-r/i)
  or FileName=/^(winscp(\.com)?|rclone|pscp|filezilla)(\.exe)?$/i
| groupBy([ComputerName, UserName, FileName], function=[count(), collect([CommandLine]), min(@timestamp, as=First)])
```

```
// Ransom note / .PLAY extension writes
#event_simpleName=/GenericFileWritten|NewFileWritten/ (TargetFileName=/\\Users\\Public\\(Music\\)?ReadMe\.txt$/i or TargetFileName=/\.PLAY$/i)
| groupBy([ComputerName, ContextBaseFileName], function=[count(), min(@timestamp, as=First)])
```

## Notes

For utilities and co-ops: check FortiGate / SSL VPN and RMM (SimpleHelp, ScreenConnect) versions and MFA, look for new local admin accounts on billing and outage-management servers, and confirm that SCADA and AMI head-end networks cannot be reached directly from the corporate domain. The Jasper County REMC listing is a criminal claim; no data sample or confirmation has been published. Pair with CD-008 (ransomware precursors) and CD-101 (mass deployment and recovery destruction).

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
