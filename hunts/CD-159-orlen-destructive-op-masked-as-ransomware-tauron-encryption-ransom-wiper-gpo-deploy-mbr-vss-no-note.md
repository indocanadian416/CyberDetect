# CD-159 · Polish Energy Attacks Reassessed (Dec 19): Orlen Intrusion Called a Targeted Destructive Operation Masked as Ransomware, Tauron Confirmed as Encryption-Plus-Ransom: Wiper-Style Destruction, GPO / Remote-Exec Mass Deployment, Disk and Boot Tampering, Encryption Without a Ransom Note
| | |
|---|---|
| **Hunts for** | The two patterns Poland's Deputy Digital Affairs Minister Dariusz Standerski described on Dec 19. Orlen (Dec 17): a carefully masked, precisely targeted intrusion aimed at maximum disruption rather than payment; ransomware was used, no ransom demand has been reported and officials compared it to earlier Russian state-linked attacks (the Dec 2025 wiper attacks on Polish wind, solar and heat plants). Tauron (Dec 17): financially motivated, with data encryption and a ransom demand at its two retail units. This hunt looks for destructive activity dressed up as ransomware: mass file overwrite or deletion, raw-disk / boot-record writes, shadow-copy and backup removal, deployment by Group Policy or remote execution to many hosts at once, and encryption activity with no ransom note dropped. It also keeps the classic encrypt-and-extort precursors for the Tauron pattern. |
| **Threat / CVE** | No CVEs, malware family or IOCs published for either incident. Sources: Standerski via PAP / PortalSpozywczy and TVN24 (Dec 19), CyberPulse analysis (Dec 20), BleepingComputer, Dark Reading and The Record (Dec 18), Radio ZET (unconfirmed: entry via a smaller site; security services reportedly suspect Akira). |
| **MITRE ATT&CK** | T1485 Data Destruction, T1561.001 Disk Content Wipe, T1561.002 Disk Structure Wipe, T1490 Inhibit System Recovery, T1486 Data Encrypted for Impact, T1484.001 Group Policy Modification, T1569.002 Service Execution, T1657 Financial Theft |
| **Category** | Impact (Destructive / Ransomware, Energy) |
| **First published** | 2026-12-20 |

> No placeholders. Tune the thresholds (files per minute, hosts per hour) to your environment.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Wiper-style mass overwrite / delete: one process touching many files fast, with NO ransom note created on that host
let window = 10m;
let noteNames = dynamic(["readme", "restore", "decrypt", "how_to", "recover", "!!!", "ransom"]);
let notes = DeviceFileEvents
| where Timestamp > ago(1d) and ActionType == "FileCreated"
| where FileName has_any (noteNames) and (FileName endswith ".txt" or FileName endswith ".hta" or FileName endswith ".html")
| distinct DeviceId;
DeviceFileEvents
| where Timestamp > ago(1d) and ActionType in ("FileModified", "FileDeleted", "FileRenamed")
| summarize Files=dcount(FolderPath), Folders=dcount(tostring(split(FolderPath, "\\")[1])), First=min(Timestamp)
    by DeviceId, DeviceName, InitiatingProcessFileName, InitiatingProcessSHA256, bin(Timestamp, window)
| where Files > 500
| extend RansomNoteSeen = DeviceId in (notes)
| order by RansomNoteSeen asc, Files desc
```

```kql
// 2. Raw disk / boot-record access and recovery removal (wiper and ransomware alike)
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine has_any (@"\\.\PhysicalDrive", @"\\.\C:", "bootrec", "bcdedit", "cipher /w", "sdelete", "format ")
     or (FileName in~ ("vssadmin.exe", "wmic.exe") and ProcessCommandLine has_any ("delete shadows", "shadowcopy delete", "resize shadowstorage"))
     or (FileName =~ "wbadmin.exe" and ProcessCommandLine has_any ("delete catalog", "delete systemstatebackup", "delete backup"))
     or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no", "bootstatuspolicy ignoreallfailures"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

```kql
// 3. Mass deployment: a new or changed GPO scheduled task / startup script, or one source running the same binary on many hosts within an hour
union isfuzzy=true
  (DeviceFileEvents | where Timestamp > ago(7d)
     | where FolderPath has @"\SYSVOL\" and FolderPath has @"\Policies\" and (FileName in~ ("ScheduledTasks.xml", "scripts.ini", "psscripts.ini") or FileName endswith ".bat" or FileName endswith ".ps1" or FileName endswith ".exe")
     | project Timestamp, DeviceName, ActionType, FolderPath, FileName, InitiatingProcessAccountName),
  (DeviceProcessEvents | where Timestamp > ago(7d)
     | where InitiatingProcessFileName in~ ("services.exe", "wmiprvse.exe", "taskeng.exe", "svchost.exe") and FolderPath !startswith @"C:\Windows\" and FolderPath !startswith @"C:\Program Files"
     | summarize Hosts=dcount(DeviceName), Sample=make_set(DeviceName, 10) by SHA256, FileName, bin(Timestamp, 1h)
     | where Hosts >= 10)
```

```kql
// 4. Domain-wide changes before impact: new Domain Admins members, GPO edits and DC-side service creation (Security events)
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID in (4728, 4732, 4756, 5136, 7045, 4697)
| where EventID != 5136 or ObjectClass == "groupPolicyContainer"
| project TimeGenerated, Computer, EventID, Activity, SubjectUserName, TargetUserName, ObjectDN, ServiceName, ServiceFileName
```

## CrowdStrike Falcon (CQL)

```
// Recovery inhibition and raw-disk / boot-record tampering
#event_simpleName=ProcessRollup2 event_platform=Win
| (FileName=/^(vssadmin|wmic|wbadmin|bcdedit|cipher|sdelete|format)\.(exe|com)$/i
   CommandLine=/(delete shadows|shadowcopy delete|resize shadowstorage|delete catalog|delete systemstatebackup|recoveryenabled no|ignoreallfailures|cipher \/w|\\\\\.\\PhysicalDrive)/i)
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
```

```
// Same new binary started by services / WMI on many hosts within an hour (GPO, PsExec or SCCM-style push)
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^(services|wmiprvse|svchost)\.exe$/i
| ImageFileName!=/\\Windows\\|\\Program Files/i
| bucket(span=1h, field=[SHA256HashData, FileName], function=dcount(ComputerName, as=hosts))
| hosts >= 10
```

```
// Bulk file writes by one process (wiper or encryptor); compare with ransom-note creation on the same host
#event_simpleName=/^(FileWritten|NewExecutableWritten|GenericFileWritten)$/ event_platform=Win
| groupBy([ComputerName, ContextProcessId, ContextBaseFileName], function=count(as=writes))
| writes > 1000
```

## Notes

Officials' Dec 19 view: Orlen = disruption, Tauron = extortion; formal attribution is for the intelligence services and no group, malware or entry vector is public. Treat "ransomware with no demand" as a possible wiper: isolate quickly, keep offline backups out of the domain, and preserve disk images before rebuilding. Energy groups should test running payments, depot dispatch and trading in degraded mode while central IT is cut off. Pair with CD-151 (Orlen ransomware spillover) and CD-008 (ransomware precursors). Test in your environment first.
