# CD-197 · Phoenix Contact Cyberattack (Dec 26; Data Stolen, Attack Pattern Points to Ransomware Preparation, IT Offline): Supplier Remote-Support Sessions, Unscheduled Phoenix Contact Software / Firmware Installs, Supplier-Themed Phishing
| | |
|---|---|
| **Hunts for** | Downstream risk from the **Phoenix Contact** intrusion. The German industrial automation supplier (controllers, PLCnext, mGuard security routers, power supplies, PC Worx / PLCnext Engineer software, remote-support services) confirmed on **Dec 28** that a cyberattack on **Dec 26** led to data theft and business disruption; it says the attack pattern **indicates preparations for a ransomware attack**, shut down IT systems as a precaution and expects restrictions through the coming week. Stolen data is not yet identified; no encryption, ransom demand, product / firmware compromise or group claim reported; initial access unknown. Customer-side hunting therefore focuses on the trust relationship: supplier accounts and remote-support sessions, Phoenix Contact software or firmware installed from outside normal change windows or from non-official sources, and phishing or invoice fraud that impersonates the supplier. |
| **Threat / CVE** | No CVE. Sources: Phoenix Contact statement (Dec 28); SecurityWeek (Dec 29); Viakoo / Security Boulevard Daily OT Security News (Dec 29); OT Ecosystem. No IOCs published. |
| **MITRE ATT&CK** | T1199 Trusted Relationship, T1133 External Remote Services, T1078 Valid Accounts, T1195.002 Compromise Software Supply Chain, T1566 Phishing, T1486 Data Encrypted for Impact (supplier side) |
| **Category** | Initial Access / Supply Chain (OT and Industrial Automation Supplier) |
| **First published** | 2026-12-30 |

> No indicators have been published for this incident; these are behavioural hunts. Replace `<SUPPLIER_ACCOUNTS>`, `<OT_ENG_HOSTS>` and similar placeholders with your values. Phoenix Contact's own domains are legitimate vendor infrastructure: do not block them, but review unexpected downloads and look-alike domains.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Supplier / integrator accounts signing in since Dec 20 (remote support, VPN, jump hosts)
let SupplierAccounts = dynamic(["<SUPPLIER_ACCOUNTS>"]);   // e.g. vendor UPNs, "phoenix", "pxc", integrator service accounts
SigninLogs
| where TimeGenerated > datetime(2026-12-20)
| where UserPrincipalName has_any (SupplierAccounts) or UserPrincipalName has_any ("phoenix","pxc")
| summarize Signins=count(), IPs=make_set(IPAddress, 20), Countries=make_set(LocationDetails.countryOrRegion), Apps=make_set(AppDisplayName) by UserPrincipalName, ResultType
| order by Signins desc
```

```kql
// 2. Phoenix Contact engineering software / firmware tools installed or run on new hosts since Dec 20
let pxc = dynamic(["PLCnext","PC Worx","PCWorx","PLCnextEngineer","mGuard","MGUARD","FL Network Manager","PROJECT+","IOL-CONF","Config+","PHOENIX CONTACT"]);
union
 (DeviceProcessEvents | where Timestamp > datetime(2026-12-20) | where ProcessVersionInfoCompanyName has "Phoenix Contact" or FileName has_any (pxc) or FolderPath has "Phoenix Contact"
   | project Timestamp, DeviceName, Source="process", FileName, FolderPath, SHA256, Signer=ProcessVersionInfoCompanyName, Cmd=ProcessCommandLine, Parent=InitiatingProcessFileName),
 (DeviceFileEvents | where Timestamp > datetime(2026-12-20) | where ActionType == "FileCreated" | where FileName endswith_cs ".exe" or FileName endswith ".msi" or FileName endswith ".zip" or FileName endswith ".bin" or FileName endswith ".tgz"
   | where FileName has_any (pxc) or FileOriginUrl has "phoenixcontact" or FileOriginReferrerUrl has "phoenixcontact"
   | project Timestamp, DeviceName, Source="file", FileName, FolderPath, SHA256, Signer="", Cmd=FileOriginUrl, Parent=InitiatingProcessFileName)
| summarize First=min(Timestamp), Hosts=dcount(DeviceName), Devices=make_set(DeviceName, 20) by Source, FileName, SHA256, Signer
| order by First desc
```

```kql
// 3. Unsigned or wrongly signed binaries claiming to be Phoenix Contact software
DeviceFileCertificateInfo
| where Timestamp > ago(30d)
| join kind=inner (DeviceProcessEvents | where Timestamp > ago(30d) | where ProcessVersionInfoCompanyName has "Phoenix Contact" or FolderPath has "Phoenix Contact" | distinct SHA1, FileName, FolderPath, DeviceName) on SHA1
| where IsSigned == false or Signer !has "Phoenix Contact" or IsTrusted == false
| project Timestamp, DeviceName, FileName, FolderPath, Signer, Issuer, IsSigned, IsTrusted
```

```kql
// 4. Supplier-themed phishing and look-alike domains (Phoenix Contact names in sender, subject or URL from non-vendor domains)
EmailEvents
| where Timestamp > datetime(2026-12-26)
| where Subject has_any ("Phoenix Contact","PhoenixContact","PLCnext","mGuard","firmware update","security update") or SenderDisplayName has "Phoenix Contact"
| where SenderFromDomain !endswith "phoenixcontact.com" and SenderFromDomain !endswith "phoenixcontact.de"
| join kind=leftouter (EmailUrlInfo | project NetworkMessageId, Url, UrlDomain) on NetworkMessageId
| project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderFromDomain, Subject, UrlDomain, Url, DeliveryAction, ThreatTypes
```

```kql
// 5. Remote-access tools on OT engineering hosts and jump servers started since Dec 26 (supplier support sessions)
DeviceProcessEvents
| where Timestamp > datetime(2026-12-26)
| where DeviceName has_any ("<OT_ENG_HOSTS>") or DeviceName has_any ("eng","hmi","scada","jump")
| where FileName in~ ("TeamViewer.exe","TeamViewer_Service.exe","AnyDesk.exe","ScreenConnect.ClientService.exe","rustdesk.exe","mstsc.exe","vncviewer.exe","winvnc.exe","tvnserver.exe","SecureLinkClient.exe","Ewon.exe","talk2m.exe")
| summarize Starts=count(), First=min(Timestamp), Users=make_set(AccountName) by DeviceName, FileName
```

## CrowdStrike Falcon (CQL)

```
// Phoenix Contact software executed since Dec 20, with signer status
#event_simpleName=ProcessRollup2 @timestamp > "2026-12-20T00:00:00Z"
| ImageFileName=/Phoenix Contact|PLCnext|PC ?Worx|mGuard|FL Network Manager/i
| groupBy([ComputerName, FileName, SHA256HashData], function=[min(@timestamp, as=first), count(as=runs)])
```

```
// Installers / firmware written by browsers or mail clients with Phoenix Contact product names
#event_simpleName=/^(NewExecutableWritten|PeFileWritten|ZipFileWritten|MsiFileWritten)$/
| TargetFileName=/(PLCnext|PCWorx|PC_Worx|mGuard|MGUARD|FL_?Network|Config\+|PROJECT\+)/i
| ContextBaseFileName=/^(chrome|msedge|firefox|outlook|olk|7zFM|explorer)\.exe$/i
| table([@timestamp, ComputerName, UserName, ContextBaseFileName, TargetFileName])
```

```
// Remote-access tools on OT engineering / jump hosts since Dec 26
#event_simpleName=ProcessRollup2 ComputerName=/<OT_ENG_REGEX>/i
| FileName=/^(TeamViewer(_Service)?|AnyDesk|ScreenConnect\.ClientService|rustdesk|vncviewer|winvnc|tvnserver|SecureLinkClient|talk2m)\.exe$/i
| groupBy([ComputerName, FileName, UserName], function=[min(@timestamp, as=first), count(as=starts)])
```

## Notes

Do not disconnect working Phoenix Contact equipment on current information. Disable supplier remote-support access that is not needed and require approval and monitoring for any session; change passwords and keys for accounts shared with the supplier (portal logins, remote support). Install software and firmware only from the official portal after checking checksums and signatures, and hold unscheduled updates received through new links until Phoenix Contact confirms its build and signing systems are unaffected. Warn procurement and accounts payable about supplier-themed invoice fraud. Test in your environment first.
