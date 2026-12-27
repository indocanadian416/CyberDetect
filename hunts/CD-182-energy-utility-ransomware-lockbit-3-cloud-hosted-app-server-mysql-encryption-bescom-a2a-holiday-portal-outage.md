# CD-182 · Energy Utility Ransomware on Cloud-Hosted Application Servers (BESCOM Azure-Hosted SRTPV Server Encrypted by LockBit 3.0, Dec 24; A2A Multiutility Website, Customer Area and App Down Since Dec 24 After an Attempted Attack): Mass .lockbit Renames and Ransom Notes, Database Files Encrypted Under MySQL Data Directories, Database Service Stops, Shadow-Copy and Backup Deletion, Azure Run Command / NSG Changes Before Encryption
| | |
|---|---|
| **Hunts for** | Ransomware and destructive activity against energy-utility application servers, especially internet-facing customer and programme servers hosted in public cloud by a third-party provider. **BESCOM** (Bengaluru Electricity Supply Company) reported that its SRTPV / DSPV rooftop-solar application server, hosted on **Microsoft Azure through a private service provider**, was hit by **LockBit 3.0** on Dec 24 (detected ~15:30 IST): all files including the **MySQL 8.0 database** were encrypted, extensions changed to `lockbit` and a ransom note left on the desktop; the web application and website went offline; CERT-In and police were notified (Deccan Herald, Dec 26). **A2A**, the Lombardy electricity and gas multiutility, has had its website, customer area, MyA2A app, A2A Emoving (EV charging) app and A2A Energia online desks offline since the evening of Dec 24 after what it calls an "attempted cyberattack"; still down Dec 26, no data-theft or attacker details (Giornale di Brescia, CyberSIXT, Dec 26). Both follow Kelag (Dec 20), PSE and Orlen in the December European energy wave and fit the holiday timing seen this week. Leak-site claims in the window also name energy firms: VantaCore lists Severneftegazprom (Russia, 30 GB, Dec 26-27), Exodus lists MIA AGS (Dec 26), LockBit lists CTRG (Mozambique); Whitearmor's ExxonMobil deadline is Dec 28 (all unverified). |
| **Threat / CVE** | LockBit 3.0 (leaked builder; used by many affiliates) and unattributed attempted attack; no CVE disclosed. Sources: Deccan Herald (Dec 26); Giornale di Brescia, Eco di Bergamo, bsnews.it, CyberSIXT (Dec 26); ransomware.live, DeXpose (Dec 26-27). |
| **MITRE ATT&CK** | T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery, T1489 Service Stop, T1078 Valid Accounts, T1021.001 Remote Desktop Protocol, T1651 Cloud Administration Command, T1562.007 Disable or Modify Cloud Firewall |
| **Category** | Impact (Ransomware) / Initial Access (Energy Utility Cloud-Hosted Application Servers) |
| **First published** | 2026-12-27 |

> **No IOCs published** by BESCOM or A2A. These are behaviour hunts. Replace `<UTILITY_APP_SERVERS>` with your customer-portal, billing, metering and programme (e.g. solar / EV) application servers, including those run by managed-service providers.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Mass renames to ransomware extensions and ransom notes (any server, cloud VMs first)
DeviceFileEvents
| where Timestamp > ago(14d)
| where ActionType in ("FileRenamed","FileCreated","FileModified")
| where FileName matches regex @"(?i)\.(lockbit|lockbit3|[a-z0-9]{9})$" and FileName !endswith ".tmp"
    or FileName has_any ("README.txt","Restore-My-Files","!!-Restore","HOW_TO_DECRYPT")
| summarize Files=count(), Dirs=dcount(FolderPath), Sample=make_set(FileName, 10), First=min(Timestamp), Last=max(Timestamp)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, bin(Timestamp, 10m)
| where Files > 50
| order by Files desc
```

```kql
// 2. Database files touched by something other than the database engine (MySQL / MariaDB / PostgreSQL / SQL Server data dirs)
DeviceFileEvents
| where Timestamp > ago(14d)
| where FolderPath has_any (@"\MySQL\MySQL Server", @"\ProgramData\MySQL", "/var/lib/mysql", "/var/lib/pgsql", "/var/lib/postgresql", @"\MSSQL\DATA")
| where InitiatingProcessFileName !in~ ("mysqld.exe","mysqld","mariadbd","postgres","postgres.exe","sqlservr.exe","mysqldump","mysqldump.exe","backup.exe")
| where ActionType in ("FileRenamed","FileModified","FileDeleted")
| summarize Files=count(), Sample=make_set(FileName, 10) by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, bin(Timestamp, 15m)
| where Files > 10
```

```kql
// 3. Pre-encryption steps: database services stopped, shadow copies / backups deleted, recovery disabled
DeviceProcessEvents
| where Timestamp > ago(14d)
| where (FileName in~ ("net.exe","net1.exe","sc.exe","taskkill.exe","systemctl") and ProcessCommandLine has_any ("mysql","MSSQL","postgres","veeam","backup","sql"))
     or (FileName =~ "vssadmin.exe" and ProcessCommandLine has_any ("delete shadows","resize shadowstorage"))
     or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy delete")
     or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no","ignoreallfailures"))
     or (FileName =~ "wbadmin.exe" and ProcessCommandLine has "delete")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

```kql
// 4. Azure control plane: Run Command, NSG rules opening RDP/SSH/any, extension installs on app-server VMs (attacker or compromised MSP account)
AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue has_any ("MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION","MICROSOFT.COMPUTE/VIRTUALMACHINES/EXTENSIONS/WRITE",
                                    "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE","MICROSOFT.COMPUTE/SNAPSHOTS/DELETE",
                                    "MICROSOFT.RECOVERYSERVICES/VAULTS/BACKUPFABRICS/PROTECTIONCONTAINERS/PROTECTEDITEMS/DELETE")
| where ActivityStatusValue in ("Success","Succeeded")
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup, _ResourceId, Properties
| order by TimeGenerated desc
```

```kql
// 5. Inbound RDP / SSH from the internet to application servers that were not expected to accept it
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where ActionType == "InboundConnectionAccepted" and LocalPort in (3389, 22)
| where not(ipv4_is_private(RemoteIP))
| summarize Conns=count(), Sources=make_set(RemoteIP, 20), First=min(Timestamp) by DeviceName, LocalPort
| order by Conns desc
```

## CrowdStrike Falcon (CQL)

```
// Mass file renames to ransomware extensions / ransom notes
#event_simpleName=/^(FileRenamed|NewExecutableWritten|GenericFileWritten)$/
| TargetFileName=/(\.lockbit3?$|README\.txt$|Restore-My-Files)/i
| bucket(span=10m, field=[ComputerName, ContextBaseFileName], function=count(as=files))
| files > 50
```

```
// Database / backup service stops and recovery inhibition
#event_simpleName=ProcessRollup2
| (FileName=/^(net1?|sc|taskkill)\.exe$/i CommandLine=/mysql|mssql|postgres|veeam|backup|sql/i)
  or (FileName=/^vssadmin\.exe$/i CommandLine=/delete\s+shadows|resize\s+shadowstorage/i)
  or (FileName=/^wmic\.exe$/i CommandLine=/shadowcopy\s+delete/i)
  or (FileName=/^bcdedit\.exe$/i CommandLine=/recoveryenabled\s+no/i)
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])
```

```
// Inbound RDP / SSH accepted from public addresses
#event_simpleName=NetworkReceiveAcceptIP4 LocalPort=/^(3389|22)$/
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"])
| groupBy([ComputerName, LocalPort], function=[count(as=conns), collect([RemoteAddressIP4], limit=20)])
```

## Notes

Ask every managed-service provider that hosts customer-facing or programme servers (billing, metering, solar / EV portals) to confirm EDR coverage, MFA on their cloud admin accounts, immutable backups and that RDP/SSH is not exposed. Keep offline, tested database backups for those servers. A2A and Kelag both warned customers about outage-themed phishing: watch for invoice, refund and meter-reading lures using your brand (CD-175). Related reused hunts: CD-008 (ransomware precursors), CD-151 (Orlen energy ransomware IT-OT spillover). Test in your environment first.
