# CD-164 · Utility Extortion Claims Dec 20 (Qilin / Greater Augusta Utility District, Wallstreet / Nan Jen Natural Gas) and SIG Geneva Customer Data Theft: Single-Factor VPN Logins, PsExec / Remote Service Execution, Veeam Credential Access, ESXi Encryption, Customer Web-Form Scraping
| | |
|---|---|
| **Hunts for** | The intrusion and impact path behind the latest utility extortion listings. On Dec 20 Qilin listed the Greater Augusta Utility District (US, 15:15 UTC, no data details) and Wallstreet listed Taiwanese natural gas distributor Nan Jen Natural Gas (18:29 UTC, deadline Dec 23). Geneva multi-utility SIG confirmed on Dec 17 that private customers' contact and contract data were stolen through an online service, which it disabled and patched. Leak-site claims are unverified. Qilin affiliates commonly enter through VPN or remote access without MFA, move with PsExec and remote services, steal Veeam credentials and encrypt ESXi hosts. This hunt covers those steps plus scraping of customer web forms. |
| **Threat / CVE** | No CVEs or IOCs published. Sources: ransomware.live (Qilin, Wallstreet listings), SIG statement via Swissinfo and Viakoo / Security Boulevard (Dec 20). |
| **MITRE ATT&CK** | T1133 External Remote Services, T1078 Valid Accounts, T1021.002 SMB / Windows Admin Shares, T1569.002 Service Execution, T1003 OS Credential Dumping, T1555 Credentials from Password Stores, T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery, T1530 / T1213 Data from repositories, T1657 Financial Theft |
| **Category** | Initial Access / Impact (Ransomware, Utilities) |
| **First published** | 2026-12-21 |

> Replace `<VPN_APPS>` with your VPN application names in Entra ID and `<CUSTOMER_PORTAL_HOSTS>` with customer self-service host names.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Successful single-factor VPN / remote-access sign-ins (common Qilin entry)
SigninLogs
| where TimeGenerated > ago(7d) and ResultType == 0
| where AppDisplayName has_any (dynamic(["<VPN_APPS>"]))
| where AuthenticationRequirement == "singleFactorAuthentication"
| summarize Logins=count(), IPs=make_set(IPAddress, 10), Countries=make_set(tostring(LocationDetails.countryOrRegion)) by UserPrincipalName, AppDisplayName
```

```kql
// 2. PsExec / remote service execution, Veeam credential access and shadow-copy deletion
DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName in~ ("PsExec.exe", "PsExec64.exe", "paexec.exe") or ProcessCommandLine has_any (@"\\ADMIN$", "-accepteula -s"))
     or (ProcessCommandLine has_any ("Veeam.Backup", "VeeamBackup", "[dbo].[Credentials]", "Veeam-Get-Creds") and FileName in~ ("sqlcmd.exe", "powershell.exe", "pwsh.exe"))
     or (FileName =~ "vssadmin.exe" and ProcessCommandLine has "delete shadows")
     or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy delete")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

```kql
// 3. New services installed remotely across many hosts within an hour (mass deployment)
DeviceEvents
| where Timestamp > ago(7d) and ActionType == "ServiceInstalled"
| extend ServiceName=tostring(AdditionalFields.ServiceName), ImagePath=tostring(AdditionalFields.ServiceAccount)
| summarize Hosts=dcount(DeviceName), Sample=make_set(DeviceName, 10) by ServiceName, bin(Timestamp, 1h)
| where Hosts >= 5
```

```kql
// 4. Customer self-service portal scraping (SIG pattern): many customer or contract IDs from one client
W3CIISLog
| where TimeGenerated > ago(14d) and sHost has_any (dynamic(["<CUSTOMER_PORTAL_HOSTS>"]))
| extend Ref = extract(@"(?i)(customer|contract|account|client)(id|no|number)?=([^&]+)", 3, csUriQuery)
| summarize Requests=count(), DistinctRefs=dcount(Ref) by cIP, bin(TimeGenerated, 1h)
| where DistinctRefs > 100
```

## CrowdStrike Falcon (CQL)

```
// ESXi: VM kills, power-off loops and SSH / kernel changes before encryption
#event_simpleName=ProcessRollup2 event_platform=Lin
| CommandLine=/(esxcli\s+vm\s+process\s+kill|vim-cmd\s+vmsvc\/power\.off|esxcli\s+system\s+settings\s+kernel|vim-cmd\s+hostsvc\/enable_ssh|chmod\s+\+x\s+\/tmp\/)/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])
```

```
// PsExec-style service creation and shadow-copy deletion on Windows
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(psexec(64)?|paexec|psexesvc|vssadmin|wmic)\.exe$/i
| CommandLine=/(accepteula|delete\s+shadows|shadowcopy\s+delete|\\\\.+\\admin\$)/i
| groupBy([ComputerName, FileName], function=[count(as=events), collect([CommandLine])])
```

## Notes

Qilin has repeatedly hit US utilities and electric cooperatives in 2026. If Greater Augusta, Nan Jen, SIG or Falcon's Hilcorp / Transocean listings involve your suppliers or service providers, reset shared accounts and expect invoice and billing-themed phishing to customers. Pair with CD-160 (Falcon oil and gas claims), CD-157 (stealer-log sign-ins), CD-159 (destruction disguised as ransomware) and CD-008 (ransomware precursors). Test in your environment first.
