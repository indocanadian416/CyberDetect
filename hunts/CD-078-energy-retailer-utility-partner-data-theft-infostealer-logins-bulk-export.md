# CD-078 · Energy Retailer and Utility Partner-Data Theft: Infostealer-Exposed Account Sign-Ins and Bulk Export From CRM, SharePoint and Partner Portals (LockBit5 Direct Energy Claim, JERA)
| | |
|---|---|
| **Hunts for** | The data-theft stage seen in two Nov 28 to 30 energy cases: (1) sign-ins to Microsoft 365, Salesforce and other SaaS from new countries, hosting ASNs or unfamiliar devices with accounts that also appear in infostealer logs; (2) one account downloading, exporting or syncing unusually large volumes from SharePoint/OneDrive, Salesforce reports or customer/partner portals; and (3) uploads of archives to file-sharing and cloud-storage services from corporate hosts. Energy retailers and generators hold customer, billing and business-partner contact data that extortion crews list without ever touching OT. |
| **Threat / CVE** | No CVE. **LockBit5** listed Direct Energy (US/Canada retail electricity and natural-gas provider, NRG Energy subsidiary) on its leak site on 2026-11-30 (ransomware.live, discovered 13:15 UTC; no data size or deadline shown; claim unverified). Hudson Rock data on the same page shows 17 employees and 1,542 users with infostealer-exposed credentials. **JERA** (Japan's largest power producer) detected unauthorised access to a system on 2026-11-28 and says 400+ records, possibly including e-mail addresses and business-partner data, were taken; generation and supply unaffected; no claimant (SecurityWeek, Dec 1). |
| **MITRE ATT&CK** | T1078 Valid Accounts, T1078.004 Cloud Accounts, T1539 Steal Web Session Cookie, T1213.002 Data from Information Repositories: SharePoint, T1530 Data from Cloud Storage, T1560 Archive Collected Data, T1567 Exfiltration Over Web Service, T1657 Financial Theft (extortion) |
| **Category** | Collection / Exfiltration |
| **First published** | 2026-12-01 (Daily Threat Review: Energy and Mining) |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Successful sign-ins from countries / ASNs not seen for that user in the previous 30 days
let Known = SigninLogs
    | where TimeGenerated between (ago(37d) .. ago(7d)) and ResultType == 0
    | summarize KnownCountries=make_set(Location, 50), KnownAsns=make_set(AutonomousSystemNumber, 50) by UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(7d) and ResultType == 0
| join kind=leftouter Known on UserPrincipalName
| where not(set_has_element(KnownCountries, Location)) and not(set_has_element(KnownAsns, AutonomousSystemNumber))
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, AutonomousSystemNumber,
          DeviceDetail.operatingSystem, DeviceDetail.browser, ConditionalAccessStatus, AuthenticationRequirement
| order by TimeGenerated desc
```

```kql
// 2. Bulk download / sync / export by one account (SharePoint, OneDrive, Salesforce via Defender for Cloud Apps)
CloudAppEvents
| where Timestamp > ago(7d)
| where ActionType in~ ("FileDownloaded","FileSyncDownloadedFull","FileAccessed","Report exported","ReportExported","Export","DataExport")
| summarize Events=count(), Files=dcount(tostring(RawEventData.ObjectId)), Apps=make_set(Application, 5),
            IPs=make_set(IPAddress, 10), Countries=make_set(CountryCode, 5) by AccountDisplayName, bin(Timestamp, 1h)
| where Files > 300 or Events > 1000
| order by Files desc
```

```kql
// 3. Archives uploaded to file-sharing / cloud storage from endpoints
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteUrl has_any ("mega.nz","mega.io","gofile.io","transfer.sh","file.io","anonfiles","temp.sh","catbox.moe","pcloud.com","wetransfer.com","dropboxusercontent.com","put.io")
| summarize Conns=count(), Urls=make_set(RemoteUrl, 10), Procs=make_set(InitiatingProcessFileName, 10), First=min(Timestamp)
    by DeviceName, InitiatingProcessAccountName
| join kind=leftouter (DeviceProcessEvents | where Timestamp > ago(7d)
    | where FileName in~ ("rclone.exe","7z.exe","7za.exe","winrar.exe","rar.exe") or ProcessCommandLine has_any (" a -p", "copy remote:", "--transfers")
    | summarize ArchiveTools=make_set(FileName, 5) by DeviceName) on DeviceName
| order by Conns desc
```

## CrowdStrike Falcon (CQL)

```
// Rclone / archivers and connections to file-sharing services
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(rclone|7za?|winrar|rar)\.exe$/i OR CommandLine=/copy\s+\S+:|--transfers|\sa\s+-p/i
| groupBy([ComputerName, UserName, FileName, CommandLine], function=[count(), min(@timestamp, as=First)])
```

```
// DNS lookups for file-sharing / paste-style storage
#event_simpleName=DnsRequest
| DomainName=/(mega\.(nz|io)|gofile\.io|transfer\.sh|file\.io|temp\.sh|catbox\.moe|pcloud\.com|wetransfer\.com|dropboxusercontent\.com)$/i
| groupBy([ComputerName, ContextBaseFileName, DomainName], function=[count(), min(@timestamp, as=First)])
```

```
// Identity (Falcon Identity / NG-SIEM with Entra ID data): successful logons from a new country per user
#repo=*  #event.module=/entraid|azure/i event.outcome=success
| groupBy([user.email, source.geo.country_name], function=[count(), min(@timestamp, as=First)])
| First > now() - 7d
```

## Notes

Use infostealer exposure as a priority list: reset passwords and revoke sessions for every account named in your threat-intel or Hudson Rock / ParanoidLab-style reports before hunting, since a stolen cookie survives a password change unless sessions are revoked. Requiring phishing-resistant MFA and compliant devices for CRM and SharePoint blunts both cases. The Direct Energy listing is a criminal claim with no published data yet; JERA has not named a vector. Treat both as patterns to hunt for in your own estate, not as evidence about those companies' networks. The NG-SIEM identity query depends on how Entra ID data is ingested; adjust field names to your parser.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
