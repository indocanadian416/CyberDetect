# CD-144 · Energy Retailer and Meter-Data Portal Breaches (Origin Energy Customer Portal Dec 16 and 1Bill Dec 14, Energy Queensland / Yurika InfoDynamics Portal Dec 12): Third-Party-Hosted Customer and Usage Portals, Anomalous Admin Sign-Ins, Bulk Record Exports and Retailer-Themed Phishing
| | |
|---|---|
| **Hunts for** | The pattern behind a cluster of Australian energy-sector intrusions during CI-ISAC's "Elevated" threat level: Energy Queensland took offline the externally hosted InfoDynamics usage portal used by its subsidiary Yurika after unauthorised access (Dec 12); Origin Energy took its 1Bill bill-management app offline after its own security testing found unauthorised access (Dec 14); and on Dec 16 Origin disclosed a separate, unrelated unauthorised access to its online customer portal exposing names, addresses and phone numbers. None affected supply. Many industrial and utility organisations run the same kind of third-party-hosted portals (customer, community, supplier, contractor induction, meter / telemetry dashboards). The hunt looks for unusual admin and service-account sign-ins to those apps, bulk exports and API pulls, and phishing that reuses the breached brands. |
| **Threat / CVE** | No CVE or IOCs disclosed. Access method not stated by any of the three companies. Sources: Origin Energy ASX releases (Dec 14, Dec 16) via Bloomberg / Kalkine, ABC News, Assured breach tracker, ozbreach, Security Boulevard Daily OT News (Dec 15), CI-ISAC Australia (Dec 10). |
| **MITRE ATT&CK** | T1199 Trusted Relationship, T1078.004 Cloud Accounts, T1530 Data from Cloud Storage, T1213 Data from Information Repositories, T1567 Exfiltration Over Web Service, T1566.002 Spearphishing Link |
| **Category** | Collection / Exfiltration (Customer and Third-Party Portals) |
| **First published** | 2026-12-16 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Sign-ins to portal / usage / billing enterprise apps from new countries, anonymising infrastructure or legacy auth
let PortalApps = dynamic(["portal", "customer", "usage", "meter", "billing", "supplier", "contractor", "community"]);   // adjust to your app names
SigninLogs
| where TimeGenerated > ago(14d)
| where AppDisplayName has_any (PortalApps) and ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| summarize Countries=make_set(Country), IPs=dcount(IPAddress), Risk=max(RiskLevelDuringSignIn), ClientApps=make_set(ClientAppUsed) by UserPrincipalName, AppDisplayName
| where array_length(Countries) > 1 or Risk in ("medium", "high") or ClientApps has_any ("Other clients", "IMAP", "POP")
```

```kql
// 2. Bulk exports / downloads from SaaS portals and file stores in a short window
CloudAppEvents
| where Timestamp > ago(14d)
| where ActionType has_any ("Export", "Download", "FileDownloaded", "FileSyncDownloadedFull", "ReportDownloaded", "ListItemsExported")
| summarize Actions=count(), Apps=make_set(Application, 5), Objects=make_set(ObjectName, 10) by AccountDisplayName, IPAddress, bin(Timestamp, 1h)
| where Actions > 200
| order by Actions desc
```

```kql
// 3. Phishing that reuses breached retailer / portal brands (Origin, 1Bill, Energy Queensland, Yurika, InfoDynamics)
EmailEvents
| where Timestamp > ago(14d)
| where Subject has_any ("Origin Energy", "1Bill", "Energy Queensland", "Yurika", "InfoDynamics", "Ergon", "Energex")
     or SenderFromDomain has_any ("origin", "1bill", "energyq", "yurika", "infodynamics")
| join kind=leftouter (EmailUrlInfo | summarize Urls=make_set(Url, 5) by NetworkMessageId) on NetworkMessageId
| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, DeliveryAction, ThreatTypes, Urls
```

## CrowdStrike Falcon (CQL)

```
// Large outbound uploads from servers that host or sync portal data (tune the byte threshold)
#event_simpleName=NetworkConnectIP4 event_platform=/Win|Lin/
| RemotePort=443
| groupBy([ComputerName, RemoteAddressIP4, ContextBaseFileName], function=[count(as=Conns)])
| Conns > 500
```

```
// Scripted API pulls against portal back ends (curl / python / powershell with export or report endpoints)
#event_simpleName=ProcessRollup2
| CommandLine=/(curl|wget|Invoke-WebRequest|Invoke-RestMethod|requests\.get).*(export|report|download|api\/v\d\/(customers|accounts|meters|usage))/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])
```

## Notes

Inventory every externally hosted portal that holds customer, community, employee or meter data, confirm who administers it (supplier or in-house), and require phishing-resistant MFA and IP allow-listing for admin access. Pair with CD-078 and CD-136 for energy retailer and extortion data theft and CD-138 for supplier access. Test in your environment first.
