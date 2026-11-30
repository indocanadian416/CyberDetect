# CD-073 · Plant and Wellfield Control-System Hosts: Windows OS Integrity Before Re-Commissioning (Peninsula Energy Lance)
| | |
|---|---|
| **Hunts for** | Signs that the Windows operating system on SCADA servers, HMIs, historians and engineering workstations was tampered with, for use before a plant restarts after an incident: new services and drivers, new scheduled tasks and Run keys, executables written into system or vendor folders, unsigned binaries running on control hosts, new local accounts or group changes, cleared logs, and logons to control hosts from corporate IT or the internet. Compares the last 7 days with a 30-day baseline per host. |
| **Threat / CVE** | Peninsula Energy (ASX: PEN) Lance uranium ISR project, Wyoming. Its Nov 29 ASX release ("Peninsula to Commence Re-Commissioning of Lance Operations", relayed by Discovery Alert Nov 30) says the incident was **confined to the operating system software of the plant and wellfield control systems**; local logic controllers were not compromised and their programming is unchanged; corporate systems unaffected; no data theft found; reported to US federal law enforcement. Wellfield and ion-exchange restart expected in 3 to 5 days, full operations in 4 to 6 weeks. No attacker named. No CVE. |
| **MITRE ATT&CK** | ICS: T0886 Remote Services, T0859 Valid Accounts, T0853 Scripting, T0872 Indicator Removal on Host, T0881 Service Stop, T0826 Loss of Availability. Enterprise: T1543.003 Windows Service, T1053.005 Scheduled Task, T1547.001 Run Keys, T1136.001 Local Account, T1070.001 Clear Windows Event Logs, T1021.001 RDP |
| **Category** | OT / ICS |
| **First published** | 2026-11-30 (Daily Threat Review: Energy and Mining) |

## Microsoft Defender XDR (KQL)

```kql
// Replace with your control-system hosts (tag, naming convention or device group)
let OTHosts = DeviceInfo
    | where Timestamp > ago(30d)
    | where DeviceName has_any ("hmi","scada","hist","ews","eng","plc","dcs","wellfield","ix-")   // adjust
        or MachineGroup has_any ("OT","ICS","Plant")
    | distinct DeviceId;
// 1. New persistence on control hosts in the last 7 days vs a 30-day baseline
let Baseline = DeviceRegistryEvents
    | where Timestamp between (ago(30d) .. ago(7d)) and DeviceId in (OTHosts)
    | where RegistryKey has_any (@"\CurrentVersion\Run", @"\Services\")
    | distinct DeviceId, RegistryKey, RegistryValueName;
union
 (DeviceEvents | where Timestamp > ago(7d) and DeviceId in (OTHosts)
   | where ActionType in ("ServiceInstalled","ScheduledTaskCreated","DriverLoad","UserAccountCreated","UserAccountAddedToLocalGroup","SecurityLogCleared")
   | project Timestamp, DeviceName, Kind=ActionType, Evidence=coalesce(FileName, tostring(AdditionalFields)), Actor=InitiatingProcessAccountName),
 (DeviceRegistryEvents | where Timestamp > ago(7d) and DeviceId in (OTHosts)
   | where RegistryKey has_any (@"\CurrentVersion\Run", @"\Services\") and ActionType == "RegistryValueSet"
   | join kind=leftanti Baseline on DeviceId, RegistryKey, RegistryValueName
   | project Timestamp, DeviceName, Kind="NewRunOrServiceValue", Evidence=strcat(RegistryKey, " = ", RegistryValueData), Actor=InitiatingProcessAccountName)
| order by Timestamp desc
```

```kql
// 2. Executables written to system or vendor folders on control hosts, and unsigned binaries first seen this week
let OTHosts = DeviceInfo | where Timestamp > ago(30d) | where DeviceName has_any ("hmi","scada","hist","ews","eng","wellfield") | distinct DeviceId;
let Seen = DeviceProcessEvents | where Timestamp between (ago(30d) .. ago(7d)) and DeviceId in (OTHosts) | distinct SHA256;
DeviceProcessEvents
| where Timestamp > ago(7d) and DeviceId in (OTHosts)
| where SHA256 !in (Seen)
| join kind=leftouter (DeviceFileCertificateInfo | summarize arg_max(Timestamp, IsSigned, Signer) by SHA1) on SHA1
| where isempty(IsSigned) or IsSigned == false or FolderPath has_any (@"\Users\", @"\ProgramData\", @"\Temp\")
| summarize First=min(Timestamp), Hosts=dcount(DeviceName), Cmd=any(ProcessCommandLine) by FileName, FolderPath, SHA256, Signer
| order by First desc
```

```kql
// 3. Who logged on to control hosts: interactive/RDP logons from outside the OT range
let OTHosts = DeviceInfo | where Timestamp > ago(30d) | where DeviceName has_any ("hmi","scada","hist","ews","eng","wellfield") | distinct DeviceId;
let OTNets = dynamic(["10.50.0.0/16"]);   // replace with OT subnets
DeviceLogonEvents
| where Timestamp > ago(30d) and DeviceId in (OTHosts)
| where LogonType in ("RemoteInteractive","Network","Interactive") and ActionType == "LogonSuccess"
| where isnotempty(RemoteIP) and not(ipv4_is_in_any_range(RemoteIP, OTNets))
| summarize Logons=count(), First=min(Timestamp), Last=max(Timestamp), Accounts=make_set(AccountName, 10) by DeviceName, RemoteIP, LogonType
| order by First desc
```

## CrowdStrike Falcon (CQL)

```
// New services, scheduled tasks and Run keys on control hosts (adjust the host filter)
#event_simpleName=/^(ServiceStarted|ScheduledTaskRegistered|AsepValueUpdate|UserAccountCreated|UserAccountAddedToGroup)$/ event_platform=Win
| ComputerName=/hmi|scada|hist|ews|eng|wellfield/i
| groupBy([ComputerName, #event_simpleName, ServiceDisplayName, TaskName, RegObjectName, UserName], function=[count(), min(@timestamp, as=First)])
| sort(First, order=desc)
```

```
// Executables run from user-writable paths, or first-seen hashes, on control hosts
#event_simpleName=ProcessRollup2 event_platform=Win
| ComputerName=/hmi|scada|hist|ews|eng|wellfield/i
| ImageFileName=/\\(Users|ProgramData|Windows\\Temp|AppData)\\/i
| groupBy([ComputerName, FileName, ImageFileName, SHA256HashData], function=[count(), min(@timestamp, as=First)])
```

```
// RDP / network logons to control hosts from outside OT ranges (replace the subnet regex)
#event_simpleName=UserLogon event_platform=Win LogonType=/^(3|10)$/
| ComputerName=/hmi|scada|hist|ews|eng|wellfield/i
| RemoteAddressIP4!=/^10\.50\./
| groupBy([ComputerName, RemoteAddressIP4, UserName, LogonType], function=count())
```

## Notes

Peninsula has not said how the attacker got in or which software was affected, so this hunt checks general OS integrity rather than a known toolset. Many control hosts run without EDR; where that is true, collect the same evidence from Windows event logs (7045 service installs, 4698 scheduled tasks, 4720/4732 account changes, 1102 log clears, 4624 type 10 logons) through your SIEM or a forensic collector. Compare controller programs against known-good backups separately: an OS-level check does not prove PLC logic is unchanged. Vendor updates and commissioning work create noise; check results against your change records.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
