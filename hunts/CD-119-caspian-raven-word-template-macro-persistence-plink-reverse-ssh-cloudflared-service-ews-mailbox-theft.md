# CD-119 · Caspian Raven Espionage (Energy, Gas and Mining Targets): Word Startup-Template Macro Persistence, Plink Reverse SSH Tunnels, cloudflared Installed as a Service, Password Spraying of OWA / VPN and Bulk EWS Mailbox Downloads
| | |
|---|---|
| **Hunts for** | Caspian Raven, a suspected Russian state-aligned espionage group that Check Point Research disclosed on Dec 9, 2026. Between April and November 2026 it targeted 36 organisations in energy, defence, government and aviation, mainly in Kazakhstan and Uzbekistan, where gas and mining companies stood out, plus Armenia, Azerbaijan, Georgia and Türkiye. Initial access was macro-enabled Word spear-phishing and password spraying (Omnispray) against Outlook on the web and internet-facing FortiGate / SSL-VPN gateways. The macro copies the document into Word's startup folder as a template so it re-runs on every Word launch and checks the server reply for an `@--@` marker. Follow-on activity: `C:\ProgramData\plink.exe` reverse SSH tunnels over 443 (SSH user `kfasd`), `cloudflared.exe service install` for persistent Cloudflare Tunnel access, SMB scanning, NTLM pass-the-hash, and a Python EWS downloader (`download.py`, exchangelib) that saves Inbox, Sent, Drafts, Junk and Trash as .eml files under `material/<smtp_address>/`. The goal was mail on contracts, prices and export routes. The phishing technique overlaps with TAG-110 / UAC-0063 (linked by CERT-UA to APT28, medium confidence). |
| **Threat / CVE** | No CVE named. Check Point Research, "Caspian Raven targets energy and defense across the Caucasus" (Dec 9, 2026); The Hacker News; Cyberpress (Dec 10, 2026). IOCs below are as published by Check Point. |
| **MITRE ATT&CK** | T1566.001 Spearphishing Attachment, T1110.003 Password Spraying, T1137.001 Office Template Macros, T1059.005 Visual Basic, T1572 Protocol Tunneling, T1219 Remote Access Tools, T1543.003 Windows Service, T1550.002 Pass the Hash, T1046 Network Service Discovery, T1114.002 Remote Email Collection, T1133 External Remote Services |
| **Category** | Espionage / Collection (Email) |
| **First published** | 2026-12-10 |

> **Defanged IOCs:** every IP and domain in this file, including inside the KQL and CQL queries, is defanged (`[.]`). Replace `[.]` with `.` before running the searches.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Word writing a .dot/.dotm/.docm template into its startup folder (macro persistence)
DeviceFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName =~ "winword.exe"
| where FolderPath has @"\Microsoft\Word\STARTUP\" or FolderPath has @"\Microsoft\Templates\"
| where FileName endswith ".dot" or FileName endswith ".dotm" or FileName endswith ".docm" or FileName endswith ".doc"
| where FileName !~ "Normal.dotm"
| project Timestamp, DeviceName, InitiatingProcessAccountName, FolderPath, FileName, SHA256
```

```kql
// 2. Word spawning a shell; plink reverse tunnels; cloudflared installed as a service
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (InitiatingProcessFileName =~ "winword.exe" and FileName in~ ("cmd.exe","powershell.exe","wscript.exe","cscript.exe"))
   or (FileName in~ ("plink.exe") or ProcessVersionInfoOriginalFileName =~ "plink.exe") and ProcessCommandLine has_any (" -R ", "-pw", "kfasd", ":443")
   or (FileName =~ "cloudflared.exe" or ProcessCommandLine has "cloudflared") and ProcessCommandLine has_any ("service install", "tunnel run", "--token")
   or FolderPath =~ @"C:\ProgramData\plink.exe"
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

```kql
// 3. New services pointing at cloudflared or binaries in ProgramData
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ServiceInstalled"
| extend Svc = tostring(parse_json(AdditionalFields).ServiceName), Path = tostring(parse_json(AdditionalFields).ServiceFileName)
| where Path has_any ("cloudflared", @"\ProgramData\")
| project Timestamp, DeviceName, Svc, Path, InitiatingProcessAccountName
```

```kql
// 4. Password spraying against Exchange / OWA / Entra (many accounts, one source)
SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType in ("50126","50053","50055","50056")
| summarize Accounts=dcount(UserPrincipalName), Attempts=count(), Apps=make_set(AppDisplayName, 5) by IPAddress, Location
| where Accounts > 15
| order by Accounts desc
```

```kql
// 5. Bulk EWS mail access (Python exchangelib) and Check Point IOCs. DEFANGED in the Drive report; real values below.
let CR_IPs = dynamic(["5[.]180[.]20[.]229","45[.]11[.]181[.]125","185[.]32[.]124[.]201","185[.]120[.]78[.]88","143[.]20[.]97[.]146","46[.]30[.]188[.]124"]);
let CR_Domain = "regiontoday[.]com";
let CR_MD5 = dynamic(["5dfa47b84bb4738e7ec7b38c9bf853bb","4cd50ab93b32ec271abf5d7248a31d8f"]);
union
  (OfficeActivity | where TimeGenerated > ago(30d) | where Operation == "MailItemsAccessed" and ClientInfoString has_any ("python","exchangelib") | extend Indicator = ClientIP),
  (OfficeActivity | where TimeGenerated > ago(30d) | where ClientIP has_any (CR_IPs) | extend Indicator = ClientIP),
  (DeviceNetworkEvents | where Timestamp > ago(30d) | where RemoteIP in (CR_IPs) or RemoteUrl has CR_Domain | extend Indicator = coalesce(RemoteUrl, RemoteIP), TimeGenerated = Timestamp),
  (DeviceFileEvents | where Timestamp > ago(30d) | where MD5 in (CR_MD5) or FolderPath has @"\ProgramData\temp\vklkycnz.txt" | extend Indicator = MD5, TimeGenerated = Timestamp)
| project TimeGenerated, Indicator, UserId, Operation, ClientInfoString, DeviceName, FolderPath
```

## CrowdStrike Falcon (CQL)

```
// Word startup-template drop, Word child shells, plink tunnels, cloudflared service install
#event_simpleName=ProcessRollup2 event_platform=Win
| (ParentBaseFileName=/^winword\.exe$/i FileName=/^(cmd|powershell|wscript|cscript)\.exe$/i)
  OR (FileName=/^plink\.exe$/i CommandLine=/\s-R\s|-pw|kfasd|:443/i)
  OR (CommandLine=/cloudflared(\.exe)?"?\s+(service\s+install|tunnel\s+run)|--token/i)
  OR ImageFileName=/\\ProgramData\\plink\.exe$/i
| groupBy([ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], function=[count(), min(@timestamp, as=First)])
```

```
// Template written to Word STARTUP folder
#event_simpleName=/^(GenericFileWritten|OoxmlFileWritten|MSDocxFileWritten|NewScriptWritten)$/
| TargetFileName=/\\Microsoft\\Word\\STARTUP\\.+\.(dot|dotm|docm|doc)$/i
| groupBy([ComputerName, TargetFileName, ContextBaseFileName], function=[count(), min(@timestamp, as=First)])
```

```
// Check Point Caspian Raven IOCs (real values; defanged in the report)
#event_simpleName=/^(NetworkConnectIP4|DnsRequest|ProcessRollup2)$/
| RemoteAddressIP4=/^(5[.]180[.]20[.]229|45[.]11[.]181[.]125|185[.]32[.]124[.]201|185[.]120[.]78[.]88|143[.]20[.]97[.]146|46[.]30[.]188[.]124)$/
  OR DomainName=/(^|\.)regiontoday[.]com$/i
  OR MD5HashData=/^(5dfa47b84bb4738e7ec7b38c9bf853bb|4cd50ab93b32ec271abf5d7248a31d8f)$/i
| groupBy([ComputerName, #event_simpleName, RemoteAddressIP4, DomainName, FileName], function=[count(), min(@timestamp, as=First)])
```

## Notes

Plink and cloudflared are legitimate tools (Check Point lists their hashes as benign), so hunt on how they are launched, not on the hash alone. Check Point also lists 145[.]224[.]109[.]36 (Starlink, Bulgaria) as benign; it is not included as an IOC. Enforce MFA on OWA and VPN, block legacy authentication, restrict EWS to approved clients (EWSApplicationAccessPolicy), and confirm macros from the internet stay blocked. Test in your environment first.
