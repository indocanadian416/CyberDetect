# CD-212 · Hacktivist and Iran-Linked Targeting of Internet-Facing PLCs in Water and Power (Flashpoint Year-End Review, Dec 30-31): Industrial Protocol Sessions From the Internet, Write / Program-Download Commands, Controller Project File Changes, Engineering Software Run Outside Change Windows
| | |
|---|---|
| **Hunts for** | Manipulation of internet-reachable controllers at water, power and cold-storage sites. Flashpoint's 2026 year-end review (Dec 30; reported by Cyber Security News Dec 31) says pro-Russian **NoName057(16)** and **Z-Pentest Alliance** keep claiming industrial intrusions alongside DDoS, **CyberAv3ngers**-branded channels issued conflicting claims, and Iranian-affiliated actors targeted US water and energy PLCs: water and wastewater utilities in at least seven states reported attacks on internet-facing controllers from Jul 27, 2026, and at least one organisation found **modified controller project files and changed process logic**; Iran-linked intrusions likely used legitimate engineering software. Claims are largely unverified, but new-year holiday staffing makes unnoticed changes more likely. Hunt for industrial protocol sessions that cross the internet boundary, write / download / stop commands, and engineering software activity outside change windows. |
| **Threat / CVE** | No CVE; weak or default credentials and exposed PLC / HMI services. No indicators published. Sources: Cyber Security News (Dec 31) citing Flashpoint; US federal PLC advisory (Apr 2026); CD-200 / CD-206 for related exposure. |
| **MITRE ATT&CK** | ATT&CK for ICS: T0883 Internet Accessible Device, T0812 Default Credentials, T0855 Unauthorized Command Message, T0843 Program Download, T0836 Modify Parameter, T0831 Manipulation of Control; Enterprise: T1133 External Remote Services, T1078 Valid Accounts |
| **Category** | Impact / Initial Access (OT: Water, Power, Cold Storage) |
| **First published** | 2027-01-01 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Industrial protocols crossing the internet boundary (firewall logs): Modbus, S7, EtherNet/IP, DNP3, BACnet, IEC-104, OPC UA, Unitronics PCOM
CommonSecurityLog
| where TimeGenerated > datetime(2026-12-20)
| where DestinationPort in (502, 102, 44818, 2222, 20000, 47808, 2404, 4840, 20256, 1911, 789, 9600)
| where not(ipv4_is_private(SourceIP)) or not(ipv4_is_private(DestinationIP))
| summarize Sessions=count(), Allowed=countif(DeviceAction in~ ("allow","accept","permitted")), Ports=make_set(DestinationPort), First=min(TimeGenerated) by SourceIP, DestinationIP
| where Allowed > 0
| order by Allowed desc
```

```kql
// 2. OT sensor alerts (Defender for IoT / partner NDR) for write, program download, stop or firmware commands since Dec 20
SecurityAlert
| where TimeGenerated > datetime(2026-12-20)
| where ProductName has_any ("IoT","OT","Nozomi","Claroty","Dragos","Armis")
| where AlertName has_any ("Program","Download","Upload","Write","Stop","Firmware","Unauthorized PLC","Unauthorized Internet","New Activity","Set Point","Logic")
| project TimeGenerated, AlertName, AlertSeverity, CompromisedEntity, Description, Entities
```

```kql
// 3. Engineering software started outside change windows (evenings, weekends, Dec 24 - Jan 2)
DeviceProcessEvents
| where Timestamp > datetime(2026-12-20)
| where FileName in~ ("Step7.exe","s7tgtopx.exe","Portal.exe","Siemens.Automation.Portal.exe","RSLogix5000.exe","Studio5000.exe","CCW.exe","UniLogic.exe","VisiLogic.exe","Unity Pro XL.exe","ControlExpert.exe","CODESYS.exe","GXWorks3.exe","Connected Components Workbench.exe","zenon6.exe","zenEdit.exe")
| extend LocalHour = hourofday(datetime_utc_to_local(Timestamp, "America/Toronto")), Day = dayofweek(Timestamp)
| where LocalHour !between (7 .. 18) or Day in (0d, 6d) or Timestamp between (datetime(2026-12-24) .. datetime(2027-01-03))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

```kql
// 4. Controller project files modified or copied (possible logic change or theft)
DeviceFileEvents
| where Timestamp > datetime(2026-12-20)
| where FileName matches regex @"(?i)\.(ap1[0-9]|ap[0-9]{2}|acd|l5x|l5k|ccwsln|vlp|ulpr|stu|sta|project|pro|gx3|zip)$"
| where FolderPath has_any ("Automation","Siemens","Rockwell","Unitronics","Schneider","CODESYS","PLC","Projects")
| project Timestamp, DeviceName, ActionType, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessAccountName
```

## CrowdStrike Falcon (CQL)

```
// Engineering workstation software launches, grouped for change-window review
#event_simpleName=ProcessRollup2
| FileName=/^(Step7|s7tgtopx|Portal|Siemens\.Automation\.Portal|RSLogix5000|Studio5000|CCW|UniLogic|VisiLogic|ControlExpert|CODESYS|GXWorks3|zenon6|zenEdit)\.exe$/i
| groupBy([ComputerName, UserName, FileName], function=[min(@timestamp, as=first), max(@timestamp, as=last), count(as=runs)])
```

```
// Hosts with Falcon talking industrial protocols to public addresses
#event_simpleName=NetworkConnectIP4 RemotePort=/^(502|102|44818|20000|47808|2404|4840|20256)$/
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"])
| groupBy([ComputerName, RemoteAddressIP4, RemotePort, ContextBaseFileName], function=count())
```

## Notes

Remove PLCs and HMIs from direct internet exposure (Shodan / Censys checks of your own ranges), change default passwords, and compare running logic with the last known-good project for controllers that were reachable. Add your own engineering-software names and change windows. Replace placeholders before running. Test in your environment first, with your OT team.
