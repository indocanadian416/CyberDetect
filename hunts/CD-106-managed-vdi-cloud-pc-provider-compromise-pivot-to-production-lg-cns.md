# CD-106 · Managed VDI / Cloud PC Provider Compromise Pivoting to Production (LG CNS → LG Energy Solution): Virtual Desktops Fanning Out to Servers, Admin Tools on VDI Hosts, Provider-Account Sign-In Anomalies and Staging Launched From VDI
| | |
|---|---|
| **Hunts for** | An intrusion that starts in a cloud PC / VDI environment run by a group IT provider or MSP and moves from those virtual desktops into servers and production. LG CNS, LG Group's IT services arm, confirmed signs of a suspected intrusion on Dec 6, 2026 in the cloud PC (VDI) environment it runs for affiliates; LG Energy Solution then halted all 15 battery plants worldwide (suspected ransomware). No group, vector or indicators are public, so this hunt looks for the behaviour: one VDI host or provider account reaching many servers in an hour, discovery / lateral-movement / exfiltration tools run from virtual desktops, provider or shared-services accounts signing in from new places, and staging or mass-deployment commands launched from VDI hosts. |
| **Threat / CVE** | No CVE. LG CNS cloud PC / VDI intrusion and LG Energy Solution global production halt (Dec 6–7, 2026; Korea Herald, Money Today, Seoul Economic Daily, SecurityWeek). Ransomware suspected, not confirmed; no IOCs published. |
| **MITRE ATT&CK** | T1199 Trusted Relationship, T1078 Valid Accounts, T1133 External Remote Services, T1021.001 Remote Desktop Protocol, T1021.002 SMB/Windows Admin Shares, T1087.002 Domain Account Discovery, T1570 Lateral Tool Transfer, T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery |
| **Category** | Initial Access / Lateral Movement (Trusted Relationship, MSP) |
| **First published** | 2026-12-07 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. VDI / cloud PC hosts fanning out to 8+ servers in an hour (adjust VdiPattern to your provider's naming)
let VdiPattern = @"(?i)^(vdi|avd|w365|cpc|cloudpc|wvd)[-_]";
DeviceLogonEvents
| where Timestamp > ago(3d)
| where ActionType == "LogonSuccess" and LogonType in ("Network","RemoteInteractive")
| extend SrcHost = tostring(split(RemoteDeviceName, ".")[0])
| where SrcHost matches regex VdiPattern
| summarize Targets=dcount(DeviceName), TargetList=make_set(DeviceName, 50) by SrcHost, RemoteIP, bin(Timestamp, 1h)
| where Targets >= 8
| order by Targets desc
```

```kql
// 2. Provider / shared-services accounts signing in from a new country, ASN or device (replace the UPN pattern)
let ProviderAccounts = @"(?i)(svc|ext|vendor|msp|provider|cns)[._-]";
let Baseline = SigninLogs
    | where TimeGenerated between (ago(30d) .. ago(2d))
    | where UserPrincipalName matches regex ProviderAccounts and ResultType == 0
    | summarize KnownCountries=make_set(tostring(LocationDetails.countryOrRegion)), KnownIPs=make_set(IPAddress, 200) by UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(2d)
| where UserPrincipalName matches regex ProviderAccounts and ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| join kind=leftouter Baseline on UserPrincipalName
| where not(set_has_element(KnownCountries, Country)) or not(set_has_element(KnownIPs, IPAddress))
| project TimeGenerated, UserPrincipalName, IPAddress, Country, AppDisplayName, ClientAppUsed, DeviceDetail, AuthenticationRequirement
```

```kql
// 3. Staging and mass deployment launched from VDI hosts (PsExec, GPO edits, shadow-copy deletion, archive staging)
let VdiPattern = @"(?i)^(vdi|avd|w365|cpc|cloudpc|wvd)[-_]";
DeviceProcessEvents
| where Timestamp > ago(7d)
| where DeviceName matches regex VdiPattern
| where FileName in~ ("psexec.exe","psexec64.exe","paexec.exe","adfind.exe","nltest.exe","dsquery.exe","netscan.exe","rclone.exe","winscp.exe","anydesk.exe","procdump.exe","procdump64.exe","sharphound.exe","7z.exe","rar.exe","winrar.exe")
   or ProcessCommandLine has_any ("vssadmin delete shadows","wbadmin delete","bcdedit /set","New-GPO","Set-GPRegistryValue","gpupdate /force","Invoke-Command -ComputerName","wmic /node:")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

## CrowdStrike Falcon (CQL)

```
// Admin, discovery and exfiltration tools run on VDI / cloud PC hosts
#event_simpleName=ProcessRollup2 event_platform=Win
| ComputerName=/^(vdi|avd|w365|cpc|cloudpc|wvd)[-_]/i
| FileName=/^(psexec(64)?|paexec|adfind|nltest|dsquery|netscan|rclone|winscp|anydesk|mimikatz|procdump(64)?|sharphound)\.exe$/i
| groupBy([ComputerName, UserName, FileName, CommandLine], function=[count(), min(@timestamp, as=First)])
```

```
// VDI hosts making RDP / SMB / WinRM connections to many internal hosts
#event_simpleName=NetworkConnectIP4 RemotePort=/^(3389|445|5985|5986|135)$/
| join(query={#event_simpleName=AidMaster | ComputerName=/^(vdi|avd|w365|cpc|cloudpc|wvd)[-_]/i}, field=aid, include=[ComputerName])
| bucket(span=1h, field=[ComputerName], function=count(RemoteAddressIP4, distinct=true, as=Targets))
| Targets >= 8
```

## Notes

Ask every IT provider and shared-services team that runs VDI / cloud PCs, jump hosts or remote support for you whether they share tooling with LG CNS and whether they have seen anything since Dec 6. Require phishing-resistant MFA for provider accounts, block VDI-to-server admin protocols except through managed jump hosts, and make sure no VDI path reaches plant or OT networks. Pair with CD-101 (pre-encryption staging) and CD-008 (ransomware precursors).

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
