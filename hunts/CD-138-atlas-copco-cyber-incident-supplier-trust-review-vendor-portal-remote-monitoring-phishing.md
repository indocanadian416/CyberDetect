# CD-138 · Atlas Copco Cyber Incident (Dec 14) as a Supplier Risk to Mines and Plants: Vendor Mail and Lures, Supplier Portal and Remote-Monitoring Traffic, Vendor Accounts and Service-Technician Remote Access
| | |
|---|---|
| **Hunts for** | Spill-over from the "ongoing cyber security incident" that Atlas Copco Group disclosed at 07:00 CET on Dec 14, 2026. The company temporarily disconnected its internet-facing applications, informed authorities and has not disclosed the cause, affected systems, data impact or attribution. Atlas Copco supplies compressors, vacuum, power generators, dewatering pumps and industrial tools to mines, smelters, refineries and energy plants, often with connected-equipment monitoring (for example SmartLink) and field-service technicians who need remote or on-site access. Until the cause is known, treat the supplier relationship as a possible path in (T1199): look for unusual mail from Atlas Copco domains or look-alikes, invoice and bank-change lures that use the incident, outbound traffic from OT / site networks to Atlas Copco connected-equipment services, and activity by vendor or service-technician accounts and remote-access tools. |
| **Threat / CVE** | Atlas Copco Group cyber incident (company press release, Dec 14, 2026); no ransomware claim, no CVE and no indicators published as of Dec 15. This hunt contains no IOCs: Atlas Copco domains are legitimate supplier domains, matched by name only. Sources: Atlas Copco press release, Cision, MarketScreener, CyberSIXT, Security Boulevard Daily OT News (Dec 14). |
| **MITRE ATT&CK** | T1199 Trusted Relationship, T1566.001 / T1566.002 Phishing (attachment / link), T1078 Valid Accounts, T1133 External Remote Services, T1219 Remote Access Software, T1657 Financial Theft |
| **Category** | Supply Chain / Initial Access (Industrial Supplier) |
| **First published** | 2026-12-15 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Mail from Atlas Copco domains and look-alikes since Dec 7: attachments, links, new senders and reply-to mismatches
let Window = ago(14d);
EmailEvents
| where Timestamp > Window
| where SenderFromDomain has "atlascopco" or SenderMailFromDomain has "atlascopco"
     or SenderFromDomain matches regex @"atl[a4]s-?c[o0]pc[o0]"          // look-alikes
| extend LookAlike = not(SenderFromDomain endswith "atlascopco.com" or SenderFromDomain endswith "atlascopcogroup.com")
| join kind=leftouter (EmailAttachmentInfo | summarize Attachments=make_set(FileName, 10), AttTypes=make_set(FileType, 10) by NetworkMessageId) on NetworkMessageId
| join kind=leftouter (EmailUrlInfo | summarize Urls=make_set(UrlDomain, 10) by NetworkMessageId) on NetworkMessageId
| project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderFromDomain, LookAlike, Subject, DeliveryAction, ThreatTypes, Attachments, AttTypes, Urls
| order by LookAlike desc, Timestamp desc
```

```kql
// 2. Incident-themed fraud: invoice / bank-detail change / "new portal" mail that mentions Atlas Copco
EmailEvents
| where Timestamp > ago(14d)
| where Subject has_any ("Atlas Copco", "AtlasCopco") or SenderDisplayName has "Atlas Copco"
| where Subject has_any ("invoice", "payment", "bank", "remittance", "account details", "portal", "password", "security incident", "update your", "statement")
| project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderDisplayName, Subject, DeliveryAction, ThreatTypes
```

```kql
// 3. Hosts in site / OT segments talking to Atlas Copco connected-equipment and portal services (inventory, then watch for change after reconnection)
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteUrl has "atlascopco" or RemoteUrl has "smartlink"
| summarize Conns=count(), First=min(Timestamp), Last=max(Timestamp), Urls=make_set(RemoteUrl, 10), Procs=make_set(InitiatingProcessFileName, 10)
    by DeviceName, RemotePort
| order by Conns desc
```

```kql
// 4. Vendor / service-technician accounts: sign-ins outside the usual pattern since the incident (replace the account filter)
SigninLogs
| where TimeGenerated > ago(14d) and ResultType == 0
| where UserPrincipalName has_any ("atlascopco", "vendor", "svc-tech", "ext_") or UserType == "Guest"
| summarize Signins=count(), IPs=make_set(IPAddress, 20), Countries=make_set(tostring(LocationDetails.countryOrRegion)), Apps=make_set(AppDisplayName, 10),
            First=min(TimeGenerated), Last=max(TimeGenerated) by UserPrincipalName
| order by Last desc
```

```kql
// 5. Remote-access tools launched on site engineering / HMI hosts (technician sessions to review against work orders)
DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName in~ ("TeamViewer.exe", "AnyDesk.exe", "ScreenConnect.ClientService.exe", "rustdesk.exe", "ewon*.exe", "Talk2M*.exe", "SecomeaLinkManager.exe", "SiteManager.exe")
     or ProcessVersionInfoCompanyName has_any ("TeamViewer", "AnyDesk", "ConnectWise", "HMS", "Secomea")
| summarize Starts=count(), First=min(Timestamp), Last=max(Timestamp), Users=make_set(AccountName, 10) by DeviceName, FileName
| order by Last desc
```

## CrowdStrike Falcon (CQL)

```
// DNS to Atlas Copco services and look-alikes from endpoints and site servers
#event_simpleName=DnsRequest
| DomainName=/atl[a4]s-?c[o0]pc[o0]|smartlink/i
| groupBy([ComputerName, ContextBaseFileName, DomainName], function=[count(), min(@timestamp, as=First), max(@timestamp, as=Last)])
```

```
// Remote-access software started on hosts (review technician sessions)
#event_simpleName=ProcessRollup2
| FileName=/^(teamviewer|anydesk|screenconnect\.clientservice|rustdesk|sitemanager|secomealinkmanager)\.exe$/i
| groupBy([ComputerName, FileName, UserName], function=[count(), min(@timestamp, as=First), max(@timestamp, as=Last)])
```

```
// Office documents from mail opened by Atlas Copco-themed attachments spawning script hosts
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(winword|excel|outlook|acrord32|msedge|chrome)\.exe$/i
| FileName=/^(powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$/i
| CommandLine=/atlas|copco|invoice|remittance/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
```

## Notes

Atlas Copco has not said what happened, so these are precautionary hunts, not evidence of compromise. Confirm bank-detail changes with Atlas Copco (and group brands such as Edwards, Leybold and Chicago Pneumatic) by phone on a known number, not by reply. Keep connected-equipment links (compressor and generator monitoring) one-way where possible and review vendor VPN / jump-host accounts and site remote-access tools against open work orders. Re-run after Atlas Copco brings its applications back online and when it publishes indicators. Pair with CD-110 (vendor remote-access tools on OT), CD-070 (mining supplier ransomware precursors) and CD-058 (vendor VPN to cloud exfil). Test in your environment first.
