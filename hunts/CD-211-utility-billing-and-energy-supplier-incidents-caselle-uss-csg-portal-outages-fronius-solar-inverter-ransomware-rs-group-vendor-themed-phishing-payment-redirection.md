# CD-211 · Utility Billing and Energy-Supplier Incidents (Dec 23-31): Caselle, United Systems & Software and CSG Billing / Portal Outages at 18+ Municipal Utilities, Fronius (Solar Inverters, Storage) Ransomware and Extortion, RS Group Industrial-Distribution Incident: Vendor-Themed Phishing, Payment Redirection, Vendor Portal and Remote-Support Access
| | |
|---|---|
| **Hunts for** | Follow-on abuse after a cluster of supplier incidents hitting utilities and energy equipment buyers. **Utility billing vendors:** Caselle took services offline Dec 25 after unauthorised activity (DysruptionHub ties it to at least 18 municipalities and utility districts in nine states; some cities report customer-record access); United Systems & Software (USS) restricted access after incidents from Dec 23 (four western Kentucky water providers; vendor called the attempts "AI-powered"); CSG's bill printing / mailing disruption hit Clarksville Gas and Water. No effect on treatment or supply. **Energy equipment:** Fronius (Austrian maker of solar inverters, battery storage and chargers) says it contained a limited ransomware attack and extortion attempt (Dec 29); products and central services operating, no customer data affected. **Industrial distribution:** RS Group took EMEA / APAC commerce sites offline; contained, revenue hit up to GBP 100 m. Expect phishing that reuses these names ("billing system restored", "new payment portal", "updated bank details", "urgent firmware / Solar.web update"), fraudulent invoice changes, and unusual vendor remote-support or portal sessions. |
| **Threat / CVE** | No CVE or technical indicators published for any of these incidents; no actor named. Sources: Viakoo / Security Boulevard Daily OT Security News (Dec 31); WSMV (Dec 29-30); pv magazine and Fronius statement (Dec 29-30); SC Media; RS Group LSE statement, City AM, Proactive Investors (Dec 30). |
| **MITRE ATT&CK** | T1566.001 / T1566.002 Phishing (attachment / link), T1656 Impersonation, T1199 Trusted Relationship, T1078 Valid Accounts, T1195.002 Compromise Software Supply Chain, T1657 Financial Theft |
| **Category** | Initial Access / Supply Chain (Utility Billing, Energy Equipment Suppliers) |
| **First published** | 2027-01-01 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Inbound mail using the incident vendors' names, or look-alike sender domains, since Dec 20
let Vendors = dynamic(["caselle","united systems","unitedsystems","csg","csgforte","forte","fronius","solar.web","rs group","rs components","rs-online","papercut"]);
let Lures = dynamic(["payment portal","bank details","banking information","remittance","invoice","billing system","service restored","security incident","firmware","update required","reset your password"]);
EmailEvents
| where Timestamp > datetime(2026-12-20)
| where EmailDirection == "Inbound"
| where Subject has_any (Vendors) or SenderDisplayName has_any (Vendors) or SenderFromDomain has_any (Vendors)
| where Subject has_any (Lures) or ThreatTypes != ""
| project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderFromDomain, SenderDisplayName, Subject, DeliveryAction, ThreatTypes
```

```kql
// 2. Vendor-named sender domains you have never received mail from before Dec 20 (look-alikes)
let Known = EmailEvents | where Timestamp between (datetime(2026-09-01) .. datetime(2026-12-20)) | distinct SenderFromDomain;
EmailEvents
| where Timestamp > datetime(2026-12-20)
| where SenderFromDomain matches regex @"(?i)(caselle|unitedsys|csg|forte|fronius|rs-?(online|components|group))"
| join kind=leftanti Known on SenderFromDomain
| summarize Mails=count(), Recipients=dcount(RecipientEmailAddress), Subjects=make_set(Subject, 5) by SenderFromDomain
```

```kql
// 3. Clicks on links in those mails and files opened from them
UrlClickEvents
| where Timestamp > datetime(2026-12-20)
| join kind=inner (EmailEvents | where Timestamp > datetime(2026-12-20) | where SenderFromDomain matches regex @"(?i)(caselle|unitedsys|csg|forte|fronius|rs-?(online|components|group))" | project NetworkMessageId, Subject, SenderFromDomain) on NetworkMessageId
| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, Subject, SenderFromDomain
```

```kql
// 4. Finance mailbox rules and vendor bank-detail change mails (payment redirection)
CloudAppEvents
| where Timestamp > datetime(2026-12-20)
| where ActionType in ("New-InboxRule","Set-InboxRule","UpdateInboxRules")
| where RawEventData has_any ("invoice","payment","remittance","bank","caselle","fronius","csg")
| project Timestamp, AccountDisplayName, ActionType, IPAddress, RawEventData
```

## CrowdStrike Falcon (CQL)

```
// Office / browser children right after vendor-themed attachments (script, LOLBin or archive launch)
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(outlook|winword|excel|acrord32|msedge|chrome)\.exe$/i
| FileName=/^(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec)\.exe$/i
| CommandLine=/caselle|fronius|csg|forte|invoice|remittance|payment|solar/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
```

```
// Remote-support tools started on OT / finance hosts since Dec 20 (supplier access review)
#event_simpleName=ProcessRollup2 FileName=/^(anydesk|teamviewer|screenconnect\.clientservice|rustdesk|splashtop|atera|netsupport|client32)\.exe$/i
| groupBy([ComputerName, FileName], function=[min(@timestamp, as=first), max(@timestamp, as=last), count(as=runs)])
```

## Notes

Confirm any vendor bank-detail or portal change by phone using a number already on file. If you use Fronius Solar.web or Fronius Service Partner access to inverter fleets, review partner accounts and API tokens; Fronius says customers need take no action, so treat unexpected "urgent" Fronius firmware or credential mails as suspect. Utilities that bill through Caselle, USS or CSG should expect customer-facing phishing and call-centre fraud using the outage. Adjust vendor names to your own supplier list. Test in your environment first.
