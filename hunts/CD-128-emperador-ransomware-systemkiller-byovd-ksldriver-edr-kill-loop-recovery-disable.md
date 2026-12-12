# CD-128 · Emperador Ransomware "SystemKiller" EDR Killer (Symantec, Dec 9): Microsoft-Signed KSLDriver.sys Loads, New Kernel-Driver Services From Writable Paths, Security Agents Killed in a Five-Second Loop, Task Manager / Registry Editor / Safe Mode Disabled and Mass Service Stops Before Encryption
| | |
|---|---|
| **Hunts for** | The pre-encryption stage of Emperador ransomware intrusions. Symantec's Threat Hunter Team reported a new BYOVD tool, SystemKiller, an extended DefenderKiller build that carries an encoded Microsoft-signed kernel driver (KSLDriver.sys), holds 1,210 hashed process names (138 identified across 30+ vendors, including Microsoft Defender, CrowdStrike, SentinelOne, Sophos, ESET, Kaspersky, Trend Micro and Bitdefender) and kills them again every five seconds so they cannot restart. Emperador then disables backups, shadow copies, Safe Mode, Task Manager and Registry Editor, stops database, backup and Exchange services, and encrypts local and network shares with a Rust encryptor (Windows and Linux). In one case the actors breached a financial-services firm and pivoted to a high-tech manufacturer in the same corporate group; the leak site lists 63 victims since about August, and the group claims Nestlé (unconfirmed). The hunt looks for KSLDriver.sys and other kernel drivers loaded from user-writable paths, new driver services, repeated security-agent restarts and tamper alerts, the recovery- and tool-disabling commands and registry values, and bulk service stops. |
| **Threat / CVE** | No CVE (BYOVD with a signed driver). Symantec published IOCs (not reproduced in the press coverage; add hashes from the Symantec bulletin when available). Excludes 12 CIS countries. Sources: BleepingComputer (Dec 9), CyberScoop (Dec 9), Dark Reading (Dec 10), Symantec Threat Hunter Team. Related: Acronis saw BYOVD EDR killers after NemesIIS exploitation (CD-127). |
| **MITRE ATT&CK** | T1068 Exploitation for Privilege Escalation (BYOVD), T1543.003 Windows Service, T1562 Impair Defenses, T1489 Service Stop, T1490 Inhibit System Recovery, T1112 Modify Registry, T1486 Data Encrypted for Impact |
| **Category** | Defense Evasion / Impact (Ransomware) |
| **First published** | 2026-12-12 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. KSLDriver.sys, or any kernel driver loaded from a user-writable path
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "DriverLoad"
| where FileName =~ "KSLDriver.sys"
   or FolderPath has_any (@"\Users\", @"\ProgramData\", @"\Windows\Temp\", @"\AppData\", @"\PerfLogs\", @"\Users\Public\")
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

```kql
// 2. New kernel-driver services pointing at .sys files outside System32\drivers
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey has @"\SYSTEM\CurrentControlSet\Services\" and RegistryValueName =~ "ImagePath"
| where RegistryValueData has ".sys" and RegistryValueData !has @"\System32\drivers\" and RegistryValueData !has @"\SysWOW64\drivers\"
| project Timestamp, DeviceName, RegistryKey, RegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine
```

```kql
// 3. Security-agent kill loop: the same security process starting again and again in a short window, plus tamper alerts
let SecProcs = dynamic(["MsMpEng.exe","MsSense.exe","SenseIR.exe","CSFalconService.exe","SentinelAgent.exe","SophosHealth.exe","ekrn.exe","avp.exe","coreServiceShell.exe","bdservicehost.exe","mcshield.exe"]);
let Restarts = DeviceProcessEvents
    | where Timestamp > ago(7d)
    | where FileName in~ (SecProcs)
    | summarize Starts=count(), First=min(Timestamp), Last=max(Timestamp) by DeviceName, FileName, bin(Timestamp, 10m)
    | where Starts >= 5;
let Tamper = AlertInfo
    | where Timestamp > ago(7d)
    | where Title has_any ("tamper", "Defender", "security software", "driver", "BYOVD", "EDR")
    | join kind=inner (AlertEvidence | where Timestamp > ago(7d) | where isnotempty(DeviceName) | distinct AlertId, DeviceName) on AlertId
    | project DeviceName, Title, Timestamp;
Restarts
| join kind=leftouter Tamper on DeviceName
| project DeviceName, FileName, Starts, First, Last, TamperAlert=Title
```

```kql
// 4. Recovery and admin-tool disabling, plus bulk service stops (Emperador pre-encryption)
union isfuzzy=true
  (DeviceProcessEvents | where Timestamp > ago(14d)
     | where (FileName =~ "vssadmin.exe" and ProcessCommandLine has "delete shadows")
        or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy" and ProcessCommandLine has "delete")
        or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no", "safeboot", "bootstatuspolicy"))
        or (FileName =~ "wbadmin.exe" and ProcessCommandLine has "delete")
        or (FileName in~ ("sc.exe","net.exe","net1.exe","taskkill.exe") and ProcessCommandLine has_any ("MSSQL","SQLWriter","Veeam","Backup","MSExchange","vss","sql"))
     | project Timestamp, DeviceName, AccountName, Evidence=ProcessCommandLine),
  (DeviceRegistryEvents | where Timestamp > ago(14d)
     | where RegistryValueName in~ ("DisableTaskMgr", "DisableRegistryTools") and RegistryValueData == "1"
     | project Timestamp, DeviceName, AccountName=InitiatingProcessAccountName, Evidence=strcat(RegistryKey, "\\", RegistryValueName, "=", RegistryValueData))
| summarize Events=count(), Evidence=make_set(Evidence, 25), First=min(Timestamp) by DeviceName, AccountName
| order by Events desc
```

## CrowdStrike Falcon (CQL)

```
// KSLDriver.sys or drivers loaded from user-writable paths
#event_simpleName=DriverLoad
| ImageFileName=/\\KSLDriver\.sys$|\\(Users|ProgramData|AppData|PerfLogs)\\|\\Windows\\Temp\\/i
| table([@timestamp, ComputerName, ImageFileName, SHA256HashData])
```

```
// New driver services written to the registry
#event_simpleName=/^(AsepValueUpdate|RegGenericValueUpdate)$/
| RegObjectName=/\\CurrentControlSet\\Services\\/i RegValueName=/^ImagePath$/i
| RegStringValue=/\.sys/i RegStringValue!=/\\System32\\drivers\\/i
| table([@timestamp, ComputerName, RegObjectName, RegStringValue])
```

```
// Recovery disabling, Task Manager / Registry Editor lockout and bulk service stops
#event_simpleName=ProcessRollup2
| CommandLine=/vssadmin.*delete\s+shadows|shadowcopy.*delete|bcdedit.*(recoveryenabled\s+no|safeboot|bootstatuspolicy)|wbadmin.*delete|DisableTaskMgr|DisableRegistryTools|(sc|net1?)\s+stop\s+.*(sql|veeam|backup|msexchange|vss)/i
| groupBy([ComputerName, UserName], function=[count(), collect([FileName, CommandLine]), min(@timestamp, as=First)])
```

## Notes

Turn on the Microsoft vulnerable driver blocklist / HVCI and Defender tamper protection, and alert on sensor heartbeat gaps (an EDR that goes silent on a server is the signal). A Microsoft-signed driver will not be caught by signature checks alone; watch where it loads from and which service installs it. Pair with CD-008 (ransomware precursors) and CD-127 (NemesIIS BYOVD clusters). Test in your environment first.
