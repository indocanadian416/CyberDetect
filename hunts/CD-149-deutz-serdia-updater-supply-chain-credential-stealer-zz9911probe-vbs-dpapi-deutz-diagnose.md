# CD-149 · DEUTZ SerDia Engine-Diagnostic Updater Supply-Chain Attack (Microsoft Dec 14, Field Effect Dec 4): DeutzUpdateTool.exe Dropping zz9911 VBS Credential Stealers, Startup / GPO-Script Persistence, DPAPI and VPN / SSH Credential Theft, Uploads to deutz-diagnose.de
| | |
|---|---|
| **Hunts for** | A software supply-chain attack on the update channel of DEUTZ SerDia, the diagnostic software service technicians use for DEUTZ diesel engines (common in haul, drill and support equipment, generators and pumps). Attackers, likely using an ARTEX-derived agentic framework, compromised the update-hosting domain deutz-diagnose[.]de and pushed VBScript credential stealers through `DeutzUpdateTool.exe` (Sontheim updater) from Dec 2, 2026; Microsoft counts over a thousand devices in hundreds of organisations. Payloads land in `C:\ProgramData\zz9911probe\`, persist via the all-users Startup folder and a GPO startup script, harvest browser, Credential Manager, DPAPI, VPN, PuTTY / WinSCP, SSH, AWS, git and Wi-Fi secrets, and upload them to `/zz9911b/c.php` on the same domain. Field service laptops that run SerDia often also hold site VPN, remote-access and OT credentials. |
| **Threat / CVE** | No CVE. Domain deutz-diagnose[.]de (also serves the legitimate update service — block only the zz9911 paths if SerDia must keep working, or suspend the updater). Historical serving IP 85[.]209[.]49[.]57 (netcup, DE; hosting context, not a standalone indicator). URLs: hxxps://deutz-diagnose[.]de/zz9911b/c.php, /zz9911b/b.php, /zz9911b/p.ps1, /zz9911b/g.php, /Update-Server/Deutz/scripts/GetContentListWildcard.php. SHA-256 below from Microsoft. Sources: Microsoft Threat Intelligence (Dec 14), Field Effect (Dec 4), SecurityWeek (Dec 15). |
| **MITRE ATT&CK** | T1195.002 Compromise Software Supply Chain, T1059.005 Visual Basic, T1059.001 PowerShell, T1547.001 Startup Folder, T1037.001 / T1484.001 Logon Scripts / Group Policy, T1555.003 Credentials from Web Browsers, T1555.004 Windows Credential Manager, T1552.004 Private Keys, T1552.001 Credentials in Files, T1041 Exfiltration Over C2 Channel |
| **Category** | Supply Chain / Credential Access (OEM Diagnostic Software) |
| **First published** | 2026-12-17 |

> **Defanged IOCs:** every IP address and domain in this file, including inside the KQL and CQL queries, is defanged (`[.]`). Replace `[.]` with `.` before running the searches. Hashes and file paths are not defanged.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Known payload hashes, staging folder and SerDia updater writing to Startup or GPO script folders
let Hashes = dynamic([
 "b09ff6356f3c540ab735e25eeae925b02e5ca8acc0e63ac80ab709d6f886d3fb","0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470",
 "07b5af87bb962b204ee92a750e8afce32b7763d22f9d69d2121130c5798c8505","83523ecf05d88e5c61ddd9851e70a0a01c81dfd7f4094adc6dbfa53d7ccdb436",
 "1710288e724fb86719aad4cb9ff17c844151e20bc5acc3c73ad24aa42e530478","b722a866140a2886bf7b4d6e4568d23d73c734146d2501fa38821b587bf5becd",
 "030e9c477dfd2f834e856023af6bd1d7f8485202d1d28fa17ca3ddc3151a9d51","ada106ec13d0225673257fee6691bf2a0250c154453ea42a31d823bdde07b42b",
 "2ef8fead7ea21cd22005c4f952f633c6cc54eac2c972420c8cf89190fc675606","fe7ec093fbfe3d4e5524e90a65d5cb3fe1b0ea0b74a4b3366a116275ad33eedf",
 "9809cdc14163c2de4ed9135aa7846d4a8dcd163ffc8a7289c5e438176069722b","7759df9d7d413610bbc214962fa700ebd6dc614b77920d5582da0890488de905",
 "c0ce01e3a25603c92bfff3f4f55cd9900a44c8041e3e6679f90709624698d389","682fc7554ee24aa375bf3acf358f47dfb81149c291b6c10cdd328153297353ea",
 "847945ee0357ba428a66f3f6d39caa42ae1d326a657998335fd4488de341febf","9585ccea8cdd4782e9a54e549a7b484f5cf9f4e87bf65f9a9e66bf9834481d38",
 "32bc2918b72ffed2c0f9e21680fbeecac3e309185d0a3e7aeed8b0020e7483b3","65faa114fc52ef8ebd0c789f93747e867ec035355cadb6144bbe05c472876715",
 "228a45ba3d3deab12a808e55b7d2d0d09963e822c7ff8babcfc01c8b15dd9f47"]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where SHA256 in (Hashes)
     or FolderPath has @"\ProgramData\zz9911probe\"
     or FileName startswith "zz9911" or FileName in~ ("zzd32.dll", "zzd64.dll")
     or (InitiatingProcessFileName =~ "DeutzUpdateTool.exe" and FolderPath has_any (@"\Start Menu\Programs\Startup\", @"\GroupPolicy\Machine\Scripts\Startup\"))
| project Timestamp, DeviceName, ActionType, FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessFolderPath
```

```kql
// 2. Script hosts / rundll32 launching zz9911 payloads, and hidden PowerShell from script hosts
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (FileName in~ ("wscript.exe", "cscript.exe") and ProcessCommandLine has "zz9911")
     or (FileName =~ "rundll32.exe" and ProcessCommandLine has_any ("zzd32.dll", "zzd64.dll"))
     or (InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe") and FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("-w hidden", "-windowstyle hidden", "zz9911"))
     or (InitiatingProcessFileName =~ "DeutzUpdateTool.exe" and FileName in~ ("wscript.exe", "cscript.exe", "powershell.exe", "cmd.exe"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

```kql
// 3. Credential discovery from script-host lineage (PuTTY / WinSCP registry, cmdkey, browser data)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessParentFileName in~ ("wscript.exe", "cscript.exe") or InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe")
| where (FileName =~ "reg.exe" and ProcessCommandLine has_any ("SimonTatham", "Martin Prikryl", "WinSCP"))
     or (FileName =~ "cmdkey.exe" and ProcessCommandLine has "/list")
     or (FileName =~ "findstr.exe" and ProcessCommandLine has_any ("Login Data", "Local State", "logins.json"))
     or (FileName =~ "netsh.exe" and ProcessCommandLine has "key=clear")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

```kql
// 4. Connections to the collector from script hosts, rundll32 or the updater (the domain also serves legitimate updates)
union DeviceNetworkEvents, (DeviceEvents | where ActionType == "DnsQueryResponse")
| where Timestamp > ago(30d)
| where RemoteUrl has "deutz-diagnose[.]de" or RemoteIP == "85[.]209[.]49[.]57" or AdditionalFields has "deutz-diagnose[.]de"
| summarize Conns=count(), Procs=make_set(InitiatingProcessFileName) by DeviceName
| extend Suspicious = Procs has_any ("wscript.exe", "cscript.exe", "rundll32.exe", "powershell.exe")
| order by Suspicious desc
```

## CrowdStrike Falcon (CQL)

```
// Payload files, staging folder and updater-written Startup / GPO scripts
#event_simpleName=/^(NewScriptWritten|PeFileWritten|GenericFileWritten|NewExecutableWritten)$/
| TargetFileName=/(\\ProgramData\\zz9911probe\\|\\zz9911[^\\]*\.(vbs|ps1|exe|lnk)$|\\zzd(32|64)\.dll$|\\GroupPolicy\\Machine\\Scripts\\Startup\\zz9911)/i
| table([@timestamp, ComputerName, TargetFileName, ContextBaseFileName, SHA256HashData])
```

```
// Script hosts and rundll32 running zz9911 payloads; updater spawning script hosts
#event_simpleName=ProcessRollup2
| (CommandLine=/zz9911|zzd(32|64)\.dll/i) or (ParentBaseFileName=/^DeutzUpdateTool\.exe$/i FileName=/^(wscript|cscript|powershell|cmd)\.exe$/i)
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
```

```
// DNS / network to the collector
(#event_simpleName=DnsRequest DomainName=/deutz-diagnose\[.]de$/i) or (#event_simpleName=NetworkConnectIP4 RemoteAddressIP4=85[.]209[.]49[.]57)
| groupBy([ComputerName, ContextBaseFileName], function=count())
```

## Notes

Find every host with SerDia / DeutzUpdateTool (often on maintenance and contractor laptops), suspend the updater in deployment shares and mirrors until DEUTZ publishes verified recovery guidance, reimage affected endpoints and rotate every credential stored on them (VPN, remote access, SSH keys, Wi-Fi PSKs, cloud and git). Ask equipment dealers and contractors whose laptops connect to site networks to confirm they ran these checks. Test in your environment first.
