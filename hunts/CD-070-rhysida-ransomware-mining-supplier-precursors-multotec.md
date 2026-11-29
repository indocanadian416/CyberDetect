# CD-070 · Rhysida Ransomware Precursors at Mining Suppliers and Sites: PsExec, AnyDesk, NTDS Dump, Log Clearing, Shadow-Copy Deletion and .rhysida Impact
| | |
|---|---|
| **Hunts for** | The Rhysida chain documented by CISA (AA23-319A): remote access via VPN or phishing, PsExec and AnyDesk for lateral movement, PowerShell, `ntdsutil` IFM dumps of NTDS.dit, `wevtutil cl` log clearing, shadow-copy deletion, wallpaper changes, `.rhysida` encrypted files and the `CriticalBreachDetected.pdf` ransom note. Scores hosts where two or more precursors appear within two hours. |
| **Threat / CVE** | Rhysida ransomware. New leak-site listing 2026-11-28: Multotec (South Africa; mineral-processing equipment and services supplier to mines), per ransomware.live. The listing is a criminal claim; no company statement found. No CVE. |
| **MITRE ATT&CK** | T1133 External Remote Services, T1566 Phishing, T1021.002 SMB/Windows Admin Shares (PsExec), T1219 Remote Access Software, T1059.001 PowerShell, T1003.003 NTDS, T1070.001 Clear Windows Event Logs, T1490 Inhibit System Recovery, T1491.001 Internal Defacement, T1486 Data Encrypted for Impact |
| **Category** | Impact / Lateral Movement |
| **First published** | 2026-11-29 (Daily Threat Review: Energy and Mining) |

## Microsoft Defender XDR (KQL)

```kql
// 1. Two or more Rhysida precursors on one host within two hours
DeviceProcessEvents
| where Timestamp > ago(14d)
| extend Kind = case(
    FileName in~ ("vssadmin.exe","wmic.exe") and ProcessCommandLine has "shadow" and ProcessCommandLine has "delete", "shadow_delete",
    FileName =~ "wevtutil.exe" and ProcessCommandLine has " cl ", "log_clear",
    FileName =~ "powershell.exe" and ProcessCommandLine has_any ("Clear-EventLog","wevtutil"), "log_clear",
    FileName =~ "ntdsutil.exe" and ProcessCommandLine has "ifm", "ntds_dump",
    FileName =~ "reg.exe" and ProcessCommandLine has "Wallpaper", "wallpaper_change",
    FileName in~ ("PsExec.exe","PsExec64.exe","PSEXESVC.exe"), "psexec",
    FileName =~ "AnyDesk.exe", "anydesk", "")
| where Kind != ""
| summarize Kinds=make_set(Kind), Cmds=make_set(ProcessCommandLine, 5), Users=make_set(AccountName, 5) by DeviceName, bin(Timestamp, 2h)
| where array_length(Kinds) >= 2
| order by Timestamp desc
```

```kql
// 2. Impact: ransom note or encrypted files
DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName =~ "CriticalBreachDetected.pdf" or FileName endswith ".rhysida"
| summarize Files=count(), First=min(Timestamp), Proc=make_set(InitiatingProcessFileName, 5) by DeviceName
```

```kql
// 3. PsExec service installs and AnyDesk from non-standard paths
union
 (DeviceEvents | where Timestamp > ago(14d) | where ActionType == "ServiceInstalled"
   | where tostring(parse_json(AdditionalFields).ServiceName) in~ ("PSEXESVC") or FileName =~ "PSEXESVC.exe"
   | project Timestamp, DeviceName, Evidence=tostring(AdditionalFields), Proc=InitiatingProcessFileName),
 (DeviceProcessEvents | where Timestamp > ago(14d) | where FileName =~ "AnyDesk.exe"
   | where not(FolderPath has_any (@"\Program Files\AnyDesk", @"\Program Files (x86)\AnyDesk"))
   | project Timestamp, DeviceName, Evidence=FolderPath, Proc=InitiatingProcessFileName)
```

## CrowdStrike Falcon (CQL)

```
// Precursor command lines
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/shadowcopy\s+delete|delete\s+shadows|wevtutil(\.exe)?\s+cl\s|Clear-EventLog|ntdsutil.*ifm|Control Panel\\Desktop.*Wallpaper/i
| groupBy([ComputerName, UserName, FileName, CommandLine], function=count())
```

```
// PsExec and AnyDesk usage
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(psexec(64)?|psexesvc|anydesk)\.exe$/i
| groupBy([ComputerName, UserName, FileName, ImageFileName, ParentBaseFileName], function=count())
```

```
// Impact files
#event_simpleName=/^(NewExecutableWritten|PdfFileWritten|GenericFileWritten)$/ OR #event_simpleName=FileOpenInfo
| TargetFileName=/CriticalBreachDetected\.pdf$|\.rhysida$/i
| groupBy([ComputerName, TargetFileName], function=count())
```

## Notes

Rhysida's TTPs come from CISA AA23-319A and are stable but not specific to the Multotec incident; no victim-specific IOCs were published. Mines and processing plants that use Multotec equipment or services should expect phishing that cites real orders and should review any vendor remote-access accounts. Legitimate IT teams use PsExec and AnyDesk; the two-precursor threshold reduces noise.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
