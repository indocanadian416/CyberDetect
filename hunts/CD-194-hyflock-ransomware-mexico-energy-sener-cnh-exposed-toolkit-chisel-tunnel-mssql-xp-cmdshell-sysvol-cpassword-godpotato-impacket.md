# CD-194 · HYFLOCK Ransomware Toolkit Aimed at Mexico's Energy Sector (SENER Claim; CNH Domain Reached; Exposed Operator Server 46.151.182[.]234:8899): Chisel Tunnels, MSSQL xp_cmdshell, SYSVOL cpassword Probing, GodPotato, Impacket / Pass-the-Hash, Backup Destruction
| | |
|---|---|
| **Hunts for** | The intrusion toolkit VECERT found on an exposed operator directory listing (**46.151.182[.]234:8899**) tied by researchers to the **HYFLOCK** ransomware operation, which claimed Mexico's **Secretaría de Energía (SENER)** on its leak site (Dec 10; ~1 TB claimed, Dec 30 deadline per one tracker). The exposed files reference SENER and the **National Hydrocarbons Commission (CNH)** directory (`ad_sener.tsv`, `ad_cnh.tsv`, `cnh.local`). Tradecraft: SMB share probing and Active Directory enumeration, SYSVOL Group Policy Preferences `cpassword` hunting, **MSSQL `xp_cmdshell`** via SQL injection, encoded PowerShell, **Chisel** tunnelling, Impacket / Pass-the-Hash, **GodPotato / GodPotato-NET4** privilege escalation, Kerberos ticket theft (`Administrador.ccache`), SAM hive dumping, a service named `sc1`, a scheduled task `dd1`, payloads `mn.exe` / `mn64.exe` in `C:\Windows\Temp` and `C:\ProgramData`, BYOVD-style `SysUtil-K7.exe` / `K7RKScan.sys`, and a playbook to destroy backups before encryption. Check Point tracked four Rust-based HYFLOCK builds Apr–Oct 2026. Researchers say no technical link between the exposed server and HYFLOCK is proven, and the SENER claim is unverified. |
| **Threat / CVE** | No CVE. Sources: GBHackers (Dec 28); Cyber Security News (Dec 28); VECERT analysis; Mallory.ai; Check Point (Nov 2026). Intel MCP ip_lookup Dec 29: 46.151.182[.]234 is AS403005 BLATANTHOST, geo DE, and its /24 was **added to Spamhaus DROP on Dec 27** (SBL692140). |
| **MITRE ATT&CK** | T1135 Network Share Discovery, T1087.002 Domain Account, T1552.006 Group Policy Preferences, T1505.001 SQL Stored Procedures, T1059.001 PowerShell, T1572 Protocol Tunneling, T1550.002 Pass the Hash, T1558 Steal or Forge Kerberos Tickets, T1003.002 Security Account Manager, T1068 Exploitation for Privilege Escalation, T1543.003 Windows Service, T1053.005 Scheduled Task, T1490 Inhibit System Recovery, T1486 Data Encrypted for Impact |
| **Category** | Impact (Ransomware) / Credential Access / Lateral Movement (Energy Ministry, Hydrocarbons Regulator) |
| **First published** | 2026-12-29 |

> **Defanged IOCs:** every IP in this file, including inside the KQL and CQL queries, is defanged (`[.]`). Replace `[.]` with `.` before running the searches.
>
> Indicators are from a single researcher's view of an exposed server; treat matches as leads, not proof. The IP's /24 is DROP-listed, so outbound traffic to it is worth investigating on its own.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Network contact with the exposed operator server or its DROP-listed /24 (defanged - re-fang before running)
DeviceNetworkEvents
| where Timestamp > ago(60d)
| where RemoteIP == "46.151.182[.]234" or ipv4_is_in_range(RemoteIP, "46.151.182[.]0/24")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl
```

```kql
// 2. Toolkit artifacts: file names, service sc1, task dd1, Chisel, GodPotato, K7 driver
let names = dynamic(["mn.exe","mn64.exe","cs.exe","SysUtil-K7.exe","K7RKScan.sys","GodPotato.exe","GodPotato-NET4.exe","chisel.exe","share_probe.py","decrypt_dpapi.py","dpdecrypt.py","s67_c2.py","silver_rce.py","t.ps1"]);
union
 (DeviceFileEvents | where Timestamp > ago(60d) | where FileName in~ (names) or (FolderPath has_any (@"C:\Windows\Temp\mn",@"C:\ProgramData\mn64")) | project Timestamp, DeviceName, Source="file", FileName, FolderPath, Cmd=InitiatingProcessCommandLine),
 (DeviceProcessEvents | where Timestamp > ago(60d) | where FileName in~ (names) or ProcessCommandLine has_any ("chisel client","chisel server","GodPotato"," R:socks","schtasks /create /tn dd1","sc create sc1","sc.exe create sc1") | project Timestamp, DeviceName, Source="process", FileName, FolderPath, Cmd=ProcessCommandLine)
| order by Timestamp asc
```

```kql
// 3. MSSQL spawning shells (xp_cmdshell) and encoded PowerShell from SQL / web tiers
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("sqlservr.exe","w3wp.exe") and FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","certutil.exe","bitsadmin.exe","net.exe","nltest.exe","whoami.exe")
| extend Encoded = ProcessCommandLine has_any ("-enc","-EncodedCommand","FromBase64String")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, Encoded, ProcessCommandLine
```

```kql
// 4. SYSVOL Group Policy Preferences reads (cpassword hunting) and SAM / ccache theft
union
 (DeviceFileEvents | where Timestamp > ago(30d) | where FolderPath has @"\SYSVOL\" and FolderPath has @"\Preferences\" and FileName in~ ("Groups.xml","Services.xml","ScheduledTasks.xml","DataSources.xml","Drives.xml","Printers.xml") | project Timestamp, DeviceName, ActionType, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessAccountName),
 (DeviceProcessEvents | where Timestamp > ago(30d) | where ProcessCommandLine has_any ("findstr /S cpassword","cpassword","reg save HKLM\\SAM","reg save hklm\\sam",".ccache","secretsdump","wmiexec","smbexec","psexec.py") | project Timestamp, DeviceName, ActionType="process", FolderPath, FileName, InitiatingProcessFileName=ProcessCommandLine, InitiatingProcessAccountName=AccountName)
```

```kql
// 5. Backup destruction before encryption
DeviceProcessEvents
| where Timestamp > ago(14d)
| where ProcessCommandLine has_any ("vssadmin delete shadows","wmic shadowcopy delete","wbadmin delete","bcdedit /set {default} recoveryenabled no","Remove-VBR","Stop-Service veeam","net stop vss")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

## CrowdStrike Falcon (CQL)

```
// Contact with the exposed server / DROP-listed /24 (defanged - re-fang before running)
#event_simpleName=NetworkConnectIP4
| cidr(RemoteAddressIP4, subnet=["46.151.182[.]0/24"])
| table([@timestamp, ComputerName, UserName, ContextBaseFileName, RemoteAddressIP4, RemotePort])
```

```
// Toolkit file names, Chisel / GodPotato, service sc1, task dd1
#event_simpleName=ProcessRollup2
| FileName=/^(mn|mn64|cs|SysUtil-K7|GodPotato(-NET4)?|chisel)\.exe$/i or CommandLine=/chisel\s+(client|server)|GodPotato|R:socks|\/tn\s+dd1\b|create\s+sc1\b/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
```

```
// SQL Server spawning shells (xp_cmdshell)
#event_simpleName=ProcessRollup2 ParentBaseFileName=sqlservr.exe FileName=/^(cmd|powershell|pwsh|certutil|bitsadmin|net|nltest|whoami)\.exe$/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])
```

## Notes

Disable `xp_cmdshell` and remove sysadmin rights from application SQL logins; remove any Group Policy Preferences passwords from SYSVOL (MS14-025) and rotate the affected accounts; block the DROP-listed /24 at egress; alert on Chisel, Impacket and GodPotato. Keep offline, immutable backups and alert on shadow-copy and backup-job deletion. Energy-ministry and regulator networks connect to operators for reporting and permitting, so watch partner-themed phishing that references SENER or CNH. Test in your environment first.
