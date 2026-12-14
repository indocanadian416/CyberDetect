# CD-136 · Extortion Data Theft Against Energy and Chemicals Firms (Sasol / ScarlettGroup, Direct Energy / LockBit, Valmet / Falcon Claims): Infostealer-Driven Sign-Ins, Bulk HR / Payroll / Medical-Aid Downloads, Mailbox Exports and Uploads to File-Sharing Hosts
| | |
|---|---|
| **Hunts for** | The data-theft-for-extortion pattern behind this week's energy-sector leak-site claims. ScarlettGroup listed Sasol on Dec 13 claiming employee identity documents, medical-aid data and bank records (deadline about Dec 20); Sasol says it has no evidence of a successful attack. ScarlettGroup posts leaks to the qu[.]ax file host, and ransomware.live finds infostealer exposure for about 80% of its victims, so the likely entry is stolen credentials rather than an exploit. LockBit threatens to publish Direct Energy (NRG) data on Dec 15 (NRG's Dec 4 8-K confirms customer data theft), and Falcon gave Valmet a three-day deadline from Dec 12. The hunt looks for sign-ins from unfamiliar infrastructure followed by bulk access to HR, payroll, benefits and medical-aid repositories, mailbox exports, and uploads with rclone, MEGA, curl or browsers to file-sharing hosts. |
| **Threat / CVE** | ScarlettGroup (extortion; first seen Sep / Oct 2026; 25 claimed victims), LockBit 5.0, Falcon. No CVE. All claims unverified unless the company confirms. Watch domain (legitimate service abused for leaks, not an IOC): qu[.]ax. Sources: MyBroadband (Dec 14), ransomware.live, SOCRadar, SecurityWeek (NRG), hookphish (Valmet). |
| **MITRE ATT&CK** | T1078 Valid Accounts, T1213.002 Data from SharePoint, T1114.002 Remote Email Collection, T1567.002 Exfiltration to Cloud Storage, T1048 Exfiltration Over Alternative Protocol, T1657 Financial Theft |
| **Category** | Collection / Exfiltration (Extortion) |
| **First published** | 2026-12-14 |

> **Defanged IOCs:** every domain in this file, including inside the KQL and CQL queries, is defanged (`[.]`). Replace `[.]` with `.` before running the searches.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Risky or unfamiliar sign-ins that are followed by HR / payroll SharePoint access within 24h
let Risky = SigninLogs
| where TimeGenerated > ago(14d) and ResultType == 0
| where RiskLevelDuringSignIn in ("medium", "high") or RiskEventTypes_V2 has_any ("unfamiliarFeatures", "anonymizedIPAddress", "maliciousIPAddress", "leakedCredentials")
| project SignInTime=TimeGenerated, UserPrincipalName, IPAddress, Location=tostring(LocationDetails.countryOrRegion), AppDisplayName;
let HRAccess = OfficeActivity
| where TimeGenerated > ago(14d)
| where Operation in ("FileDownloaded", "FileSyncDownloadedFull", "FileAccessed")
| where Site_Url has_any ("hr", "payroll", "benefit", "people", "medical", "pension", "employee")
| summarize Files=count(), FirstAccess=min(TimeGenerated) by UserId, ClientIP, Site_Url;
Risky
| join kind=inner (HRAccess) on $left.UserPrincipalName == $right.UserId
| where FirstAccess between (SignInTime .. SignInTime + 24h)
| project SignInTime, UserPrincipalName, IPAddress, Location, AppDisplayName, Site_Url, Files, FirstAccess
| order by Files desc
```

```kql
// 2. Bulk downloads from HR / payroll / benefits sites in one day (any account)
CloudAppEvents
| where Timestamp > ago(14d)
| where ActionType in ("FileDownloaded", "FileSyncDownloadedFull")
| extend Site = tostring(RawEventData.SiteUrl)
| where Site has_any ("hr", "payroll", "benefit", "people", "medical", "pension")
| summarize Files=count(), Sites=make_set(Site, 5) by AccountDisplayName, IPAddress, bin(Timestamp, 1d)
| where Files > 200
| order by Files desc
```

```kql
// 3. Upload / sync tools and file-host traffic (defanged - re-fang before running)
union
 (DeviceProcessEvents
  | where Timestamp > ago(14d)
  | where FileName in~ ("rclone.exe", "megacmd.exe", "MEGAsync.exe", "restic.exe") or ProcessCommandLine has_any ("rclone copy", "rclone sync", "mega-put", "--upload-file", "-T ")
  | project Timestamp, DeviceName, AccountName, Detail=ProcessCommandLine),
 (DeviceNetworkEvents
  | where Timestamp > ago(14d)
  | where RemoteUrl has_any ("qu[.]ax", "mega[.]nz", "gofile[.]io", "temp[.]sh", "transfer[.]sh")
  | project Timestamp, DeviceName, AccountName=InitiatingProcessAccountName, Detail=strcat(InitiatingProcessFileName, " -> ", RemoteUrl))
| order by Timestamp desc
```

```kql
// 4. Mailbox exports and inbox rules created by unusual IPs (pre-extortion collection)
OfficeActivity
| where TimeGenerated > ago(14d)
| where Operation in ("New-MailboxExportRequest", "New-ComplianceSearchAction", "New-InboxRule", "Set-InboxRule", "MailItemsAccessed")
| summarize Ops=count(), Operations=make_set(Operation) by UserId, ClientIP, bin(TimeGenerated, 1d)
| order by Ops desc
```

## CrowdStrike Falcon (CQL)

```
// DNS to file hosts used for leaks / exfil (defanged - re-fang before running)
#event_simpleName=DnsRequest
| DomainName=/(^|\.)(qu\[\.\]ax|mega\[\.\]nz|gofile\[\.\]io|temp\[\.\]sh|transfer\[\.\]sh)$/i
| groupBy([ComputerName, ContextBaseFileName, DomainName], function=[count(), min(@timestamp, as=First)])
```

```
// rclone / MEGA / curl uploads
#event_simpleName=ProcessRollup2
| FileName=/^(rclone|megacmd|megasync|restic|curl)\.exe$/i
| CommandLine=/copy|sync|put|--upload-file|-T\s|-F\s/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])
```

```
// Large archives created in user profile or temp just before uploads
#event_simpleName=/^(NewArchiveFileWritten|ZipFileWritten|RarFileWritten|SevenZipFileWritten)$/
| TargetFileName=/\\Users\\|\\Temp\\|\\ProgramData\\/i
| groupBy([ComputerName, ContextBaseFileName], function=[count(), collect([TargetFileName], limit=10)])
```

## Notes

Prioritise HR, payroll, benefits / medical-aid and treasury repositories, which this week's claims target. Reset credentials found in infostealer logs (pair with CD-078) and require phishing-resistant MFA for those groups. Brief HR, procurement and finance on Sasol, Direct Energy and Valmet-themed lures and on fraud using leaked employee data. Blocking qu[.]ax and similar hosts at the proxy is reasonable where there is no business use. Pair with CD-008 (ransomware precursors) and CD-058 (VPN to cloud exfil). Test in your environment first.
