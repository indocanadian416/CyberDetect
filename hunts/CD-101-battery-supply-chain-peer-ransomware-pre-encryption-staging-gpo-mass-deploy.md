# CD-101 · Supply-Chain Peer Ransomware (LG Energy Solution Global IT Shutdown, Dec 6): Pre-Encryption Staging, GPO / PsExec Mass Deployment, Backup and Shadow-Copy Destruction, and Traffic From a Compromised Partner
| | |
|---|---|
| **Hunts for** | The hours before a ransomware operator encrypts a large manufacturer, and the ways a compromised business partner can reach you. LG Energy Solution (battery maker) said an external cyberattack hit its internal systems early on Dec 6, 2026 (KST) and shut down IT systems in Korea and overseas as a precaution; Korean media describe it as suspected ransomware. No group, vector or indicators are public. This hunt looks for the generic pre-encryption pattern seen in large-enterprise ransomware (domain-wide deployment through Group Policy scheduled tasks, PsExec or WMI; mass service stops; shadow copy, backup catalogue and recovery deletion; ESXi shell enablement) and for unusual inbound activity from a partner's VPN, EDI/SFTP or email domains after the partner reports an incident. |
| **Threat / CVE** | No CVE. LG Energy Solution incident (Dec 6, 2026), suspected ransomware; earlier Nov 27 breach of its virtual account registration (VARS) system exposed some employee email addresses. Use with partner-incident playbooks. |
| **MITRE ATT&CK** | T1484.001 Group Policy Modification, T1053.005 Scheduled Task, T1569.002 Service Execution, T1047 WMI, T1489 Service Stop, T1490 Inhibit System Recovery, T1486 Data Encrypted for Impact, T1199 Trusted Relationship, T1566 Phishing |
| **Category** | Impact / Supply Chain (Ransomware) |
| **First published** | 2026-12-06 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Domain-wide deployment: new GPO scheduled tasks / scripts written to SYSVOL, and one account launching the same binary on many hosts
let Window = 2d;
union isfuzzy=true
 (DeviceFileEvents | where Timestamp > ago(Window)
   | where FolderPath has @"\SYSVOL\" and (FolderPath has @"\Preferences\ScheduledTasks\" or FileName in~ ("ScheduledTasks.xml","scripts.ini","psscripts.ini") or FileName endswith ".bat" or FileName endswith ".ps1")
   | project Timestamp, DeviceName, ActionType, FolderPath, FileName, InitiatingProcessAccountName, InitiatingProcessFileName),
 (SecurityEvent | where TimeGenerated > ago(Window) | where EventID == 5136 and ObjectClass == "groupPolicyContainer"
   | project Timestamp=TimeGenerated, DeviceName=Computer, ActionType="GPO modified", FolderPath=ObjectDN, FileName=AttributeLDAPDisplayName, InitiatingProcessAccountName=SubjectUserName, InitiatingProcessFileName="")
```

```kql
// 2. Fan-out: same account starts PsExec/WMI/remote service execution on 10+ devices within an hour
DeviceProcessEvents
| where Timestamp > ago(2d)
| where (FileName in~ ("psexesvc.exe","paexec.exe") or InitiatingProcessFileName in~ ("wmiprvse.exe","services.exe"))
| where ProcessCommandLine has_any (".exe","powershell","cmd /c","rundll32")
| summarize Devices=dcount(DeviceName), SampleCmd=any(ProcessCommandLine), First=min(Timestamp) by AccountName, bin(Timestamp, 1h), FileName
| where Devices >= 10
| order by Devices desc
```

```kql
// 3. Recovery destruction and mass service stops (backup, database, EDR, hypervisor services)
DeviceProcessEvents
| where Timestamp > ago(2d)
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_any ("delete shadows","resize shadowstorage"))
   or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy" and ProcessCommandLine has "delete")
   or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no","ignoreallfailures"))
   or (FileName =~ "wbadmin.exe" and ProcessCommandLine has_any ("delete catalog","delete systemstatebackup"))
   or (FileName in~ ("net.exe","net1.exe","sc.exe","taskkill.exe") and ProcessCommandLine has_any ("veeam","sql","backup","vss","sophos","msexchange","oracle","sap"))
| summarize Events=count(), Cmds=make_set(ProcessCommandLine, 20), Devices=dcount(DeviceName) by AccountName, bin(Timestamp, 30m)
| where Events >= 5
```

```kql
// 4. Partner traffic after a partner incident: new sign-ins / VPN sessions / mail from the partner's domains and IP space (fill in PartnerDomains and PartnerIPs)
let PartnerDomains = dynamic(["lgensol.com"]);   // replace with the partner's real domains
EmailEvents
| where Timestamp > ago(14d)
| where SenderFromDomain in~ (PartnerDomains) or SenderMailFromDomain in~ (PartnerDomains)
| summarize Mails=count(), WithAttach=countif(AttachmentCount > 0), WithUrls=countif(UrlCount > 0), Subjects=make_set(Subject, 15) by SenderFromAddress, bin(Timestamp, 1d)
| order by Timestamp desc
```

## CrowdStrike Falcon (CQL)

```
// Recovery destruction / service stops in bursts
#event_simpleName=ProcessRollup2 event_platform=Win
| (FileName=/^vssadmin\.exe$/i CommandLine=/delete\s+shadows|resize\s+shadowstorage/i)
  or (FileName=/^wmic\.exe$/i CommandLine=/shadowcopy.*delete/i)
  or (FileName=/^bcdedit\.exe$/i CommandLine=/recoveryenabled\s+no|ignoreallfailures/i)
  or (FileName=/^wbadmin\.exe$/i CommandLine=/delete\s+(catalog|systemstatebackup)/i)
  or (FileName=/^(net1?|sc|taskkill)\.exe$/i CommandLine=/veeam|sql|backup|vss|msexchange|oracle|sap/i)
| bucket(span=30m, field=[UserName], function=[count(), collect([ComputerName, CommandLine])])
| _count >= 5
```

```
// PsExec / remote service fan-out by one account
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(psexesvc|paexec)\.exe$/i or ParentBaseFileName=/^wmiprvse\.exe$/i
| groupBy([UserName], function=[count(distinct=true, field=ComputerName, as=Hosts), collect([CommandLine]), min(@timestamp, as=First)])
| Hosts >= 10
```

```
// SYSVOL scheduled-task / script writes (GPO-based deployment)
#event_simpleName=/NewScriptWritten|NewExecutableWritten|GenericFileWritten/ TargetFileName=/\\SYSVOL\\.*(\\Preferences\\ScheduledTasks\\|scripts\.ini|\.ps1$|\.bat$)/i
| groupBy([ComputerName, UserName, TargetFileName], function=[count(), min(@timestamp, as=First)])
```

## Notes

When a supplier, customer or joint-venture partner reports a cyberattack: confirm with the partner (out of band) which shared connections are affected; temporarily restrict or monitor site-to-site VPNs, B2B guest accounts, EDI/SFTP drop zones and shared portals; treat invoices or bank-detail changes "from" the partner as suspect; and hunt for the partner's domains and IP ranges in mail, proxy and sign-in logs. The partner domain list in query 4 is an example only; replace it. Thresholds (10 hosts, 5 events) need tuning to your estate.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
