# CD-160 · Falcon Claims Offshore Driller Transocean and Oil Producer Hilcorp (Dec 19), Plus Energy-Supplier Listings (Beetmann, Runergy, Banlaw): Stealer-Log VPN / SSO Logins, Remote-Access Tool Installs, Bulk Staging and Rclone / Cloud Exfiltration
| | |
|---|---|
| **Hunts for** | The intrusion path behind this week's oil and gas and energy-supplier extortion listings. On Dec 19 at 09:23–09:24 UTC the Falcon group listed offshore drilling contractor Transocean (NYSE: RIG) and US oil and gas producer Hilcorp Energy, deadline Dec 22, no data samples. Ransomware.live notes infostealer data exists for 100% of Falcon victims with a domain. The same day Metaencryptor listed Mexican energy-management firm Beetmann and Endzone listed Australian mining-fuel technology maker Banlaw; Nightspire listed solar maker Runergy USA on Dec 18. All are unverified claims. This hunt looks for VPN and SSO logins with credentials likely sold from stealer logs, new remote-management tools, data staging with archivers, and exfiltration with rclone, MEGA or file-transfer tools. |
| **Threat / CVE** | No CVEs or IOCs published. Sources: ransomware.live (Transocean, Hilcorp, Falcon group page), Mallory / RansomNews (unverified Falcon claims), RansomLook, cti.fyi. |
| **MITRE ATT&CK** | T1078 Valid Accounts, T1133 External Remote Services, T1219 Remote Access Tools, T1560.001 Archive via Utility, T1567.002 Exfiltration to Cloud Storage, T1048 Exfiltration Over Alternative Protocol, T1657 Financial Theft |
| **Category** | Initial Access / Exfiltration (Extortion, Oil and Gas) |
| **First published** | 2026-12-20 |

> Replace `<VPN_APPS>` with your VPN / remote-access application names in Entra ID (for example, the Cisco or Fortinet SAML app).

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. VPN / remote-access sign-ins from a new country or a hosting ASN for that user (stealer-log credential reuse)
let lookback = 30d;
let known = SigninLogs
| where TimeGenerated between (ago(lookback) .. ago(1d)) and ResultType == 0
| summarize KnownCountries=make_set(tostring(LocationDetails.countryOrRegion)) by UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == 0
| where AppDisplayName has_any (dynamic(["<VPN_APPS>"])) or ClientAppUsed in ("Other clients", "Exchange ActiveSync")
| extend Country=tostring(LocationDetails.countryOrRegion)
| join kind=leftouter known on UserPrincipalName
| where isempty(KnownCountries) or not(set_has_element(KnownCountries, Country))
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Country, AutonomousSystemNumber, AuthenticationRequirement, RiskLevelDuringSignIn
```

```kql
// 2. New remote-management tools on servers and engineering workstations
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("AnyDesk.exe", "ScreenConnect.ClientService.exe", "ScreenConnect.WindowsClient.exe", "atera_agent.exe", "AteraAgent.exe",
                      "rustdesk.exe", "TeamViewer.exe", "Splashtop-streamer.exe", "SRService.exe", "MeshAgent.exe", "tacticalrmm.exe", "NetSupport Client32.exe", "client32.exe")
| summarize First=min(Timestamp), Hosts=dcount(DeviceName), Sample=make_set(DeviceName, 10) by FileName, SHA256, InitiatingProcessFileName
| where First > ago(2d)
```

```kql
// 3. Staging and exfiltration: archivers on file servers, then rclone / MEGA / FTP tooling
DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName in~ ("7z.exe", "7za.exe", "rar.exe", "WinRAR.exe") and ProcessCommandLine has_any (" a ", "-hp", "-v", "-mx"))
     or FileName in~ ("rclone.exe", "megacmd.exe", "MEGAclient.exe", "restic.exe", "winscp.com", "WinSCP.exe", "pscp.exe")
     or ProcessCommandLine has_any ("rclone copy", "rclone sync", "--transfers", "mega:", "s3:", "--config ")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

```kql
// 4. Large outbound transfers to cloud storage / file-sharing hosts from servers
DeviceNetworkEvents
| where Timestamp > ago(7d) and ActionType == "ConnectionSuccess"
| where RemoteUrl has_any ("mega.nz", "mega.io", "transfer.sh", "gofile.io", "anonfiles", "file.io", "temp.sh", "storj", "wasabisys.com", "backblazeb2.com")
| summarize Connections=count(), Urls=make_set(RemoteUrl, 10) by DeviceName, InitiatingProcessFileName
| order by Connections desc
```

## CrowdStrike Falcon (CQL)

```
// Rclone, MEGA and archive staging
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(rclone|megacmd|megaclient|restic|winscp|pscp|7za?|rar|winrar)\.(exe|com)$/i
  or CommandLine=/(rclone (copy|sync)|--transfers|mega:|\s-hp\S*|\s-v\d+[mg])/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
```

```
// First-seen remote-management tools across the estate
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(anydesk|screenconnect\..*|ateraagent|atera_agent|rustdesk|teamviewer|splashtop-streamer|srservice|meshagent|tacticalrmm|client32)\.exe$/i
| groupBy([FileName, SHA256HashData], function=[min(@timestamp, as=first_seen), dcount(ComputerName, as=hosts)])
| first_seen > now()-2d
```

## Notes

If your organisation contracts Transocean, Hilcorp or the listed suppliers, treat shared portals, data rooms and VPN accounts as possibly exposed until the companies comment: reset shared accounts, check stealer-log exposure for your own staff, and watch for invoice or well-data themed phishing. Pair with CD-157 (energy extortion claims and stealer-log sign-ins), CD-136 (energy extortion data theft) and CD-008 (ransomware precursors). Test in your environment first.
