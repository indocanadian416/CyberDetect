# CD-117 · TURNTAG / STRUVITE ICS Malware: Internet-Exposed Rockwell CompactLogix and MicroLogix PLCs, External EtherNet/IP (CIP) Sessions, Tag Writes, Controller Mode Changes and Alarm Suppression
| | |
|---|---|
| **Hunts for** | TURNTAG, the ICS malware Dragos disclosed on Dec 9, 2026 and attributes to the STRUVITE group. TURNTAG is a small Python tool that talks to Rockwell Automation controllers over their native protocol (EtherNet/IP / CIP on TCP 44818, plus PCCC for MicroLogix) and overwrites tag values: it extends alarm and fault timers, forces bypass and shutdown-status bits, moves limits out of range, switches equipment on and turns off or redirects alarm notifications. It needs no exploit and no credentials, only network reach. Wave 1 (Jul 26–27, 2026) stopped about 1,800 MicroLogix 1100/1400 controllers, erased memory, set new passwords and changed IP addresses; wave 2 (Jul 28–31) ran TURNTAG against about 300 CompactLogix controllers and changed at least one value on about 97 percent of them. Targets were selected by internet exposure, often small or remote sites behind cellular routers; about 12 percent of exposed devices are in Canada (Forescout). The hunt looks for EtherNet/IP / CIP sessions between controllers and public IP addresses, inbound 44818 / 2222 allowed at the firewall, cellular gateways forwarding PLC ports, engineering-workstation-like CIP traffic from non-engineering hosts, controller mode / password / IP changes, and alarm-related syslog from HMIs. |
| **Threat / CVE** | No CVE: TURNTAG abuses legitimate protocol functions. Dragos blog and whitepaper, Dec 9, 2026; The Hacker News, Dec 9, 2026. No public IOCs. CIP Security blocked TURNTAG on CompactLogix controllers where it was enabled. |
| **MITRE ATT&CK** | ICS: T0883 Internet Accessible Device, T0836 Modify Parameter, T0878 Alarm Suppression, T0855 Unauthorized Command Message, T0858 Change Operating Mode, T0809 Data Destruction, T0892 Change Credential, T0826 Loss of Availability, T0832 Manipulation of View |
| **Category** | OT / ICS (PLC Manipulation) |
| **First published** | 2026-12-10 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Firewall / NGFW logs: EtherNet/IP (44818 TCP/UDP) or CIP I/O (2222 UDP) between public addresses and internal hosts
let PLCPorts = dynamic([44818, 2222]);
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DestinationPort in (PLCPorts) or SourcePort in (PLCPorts)
| extend SrcPublic = not(ipv4_is_private(SourceIP)), DstPublic = not(ipv4_is_private(DestinationIP))
| where SrcPublic or DstPublic
| summarize Sessions=count(), Bytes=sum(SentBytes + ReceivedBytes), First=min(TimeGenerated), Last=max(TimeGenerated),
            Actions=make_set(DeviceAction, 5) by SourceIP, DestinationIP, DestinationPort, DeviceVendor, DeviceName
| order by Sessions desc
```

```kql
// 2. Defender for IoT / OT network sensor alerts: PLC program, mode, firmware or unauthorized write activity
SecurityAlert
| where TimeGenerated > ago(30d)
| where ProviderName has_any ("IoT", "Azure Defender for IoT", "Microsoft Defender for IoT")
| where AlertName has_any ("PLC", "Program", "Stop", "Mode", "Firmware", "Unauthorized", "Write", "Internet", "Rockwell", "CIP", "EtherNet/IP")
| extend Src = tostring(parse_json(ExtendedProperties).SourceDeviceAddress), Dst = tostring(parse_json(ExtendedProperties).DestinationDeviceAddress)
| project TimeGenerated, AlertName, AlertSeverity, Src, Dst, Description
| order by TimeGenerated desc
```

```kql
// 3. Endpoints (engineering workstations, jump hosts, historians) talking CIP to many controllers or to the internet
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemotePort in (44818, 2222)
| summarize Controllers=dcount(RemoteIP), PublicTargets=dcountif(RemoteIP, RemoteIPType == "Public"),
            Procs=make_set(InitiatingProcessFileName, 10), First=min(Timestamp) by DeviceName
| where Controllers > 20 or PublicTargets > 0
// Expected tools: RSLinx / FactoryTalk Linx, Studio 5000 (RSLogix), FactoryTalk View; flag python.exe, pythonw.exe and unknown binaries
| order by Controllers desc
```

```kql
// 4. Python or scripting interpreters with pycomm3 / cpppo / pylogix style CIP activity on Windows hosts
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("python.exe","pythonw.exe","py.exe")
| where ProcessCommandLine has_any ("pycomm3","pylogix","cpppo","LogixDriver","SLCDriver","44818","enip","write_tag","CompactLogix","MicroLogix")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName
```

```kql
// 5. Cellular routers / OT gateways forwarding PLC ports (syslog): NAT or port-forward rules for 44818 / 2222
Syslog
| where TimeGenerated > ago(30d)
| where SyslogMessage has_any ("44818", "2222") and SyslogMessage has_any ("forward", "DNAT", "port-forward", "virtual server", "NAT rule", "ACCEPT")
| project TimeGenerated, HostName, ProcessName, SyslogMessage
```

## CrowdStrike Falcon (CQL)

```
// Windows / Linux hosts opening EtherNet/IP sessions: count controllers and flag public destinations and interpreters
#event_simpleName=NetworkConnectIP4 RemotePort=44818
| join(query={#event_simpleName=ProcessRollup2 | select([aid, TargetProcessId, FileName, CommandLine])}, field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[FileName, CommandLine], mode=left)
| case { RemoteAddressIP4=/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/ | isPublic := "no"; * | isPublic := "yes" }
| groupBy([ComputerName, FileName, isPublic], function=[count(as=Conns), count(RemoteAddressIP4, distinct=true, as=Controllers), collect([CommandLine], limit=3)])
| Controllers > 20 OR isPublic="yes" OR FileName=/^python/i
```

```
// Script-based CIP tooling on any host (TURNTAG-style Python tag writers)
#event_simpleName=ProcessRollup2
| FileName=/^(python|python3|pythonw|py)(\.exe)?$/i
| CommandLine=/pycomm3|pylogix|cpppo|LogixDriver|SLCDriver|write_tag|44818|enip/i
| groupBy([ComputerName, UserName, FileName, CommandLine], function=[count(), min(@timestamp, as=First)])
```

```
// NG-SIEM firewall data: inbound EtherNet/IP from the internet
#repo=* destination.port=44818 OR destination.port=2222
| !cidr(source.ip, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10"])
| groupBy([source.ip, destination.ip, destination.port, observer.name, event.action], function=[count(as=Sessions), min(@timestamp, as=First)])
| sort(Sessions, order=desc)
```

## Notes

The strongest control is architectural: no controller should be reachable from the internet, including through cellular routers at remote sites. Confirm every Rockwell CompactLogix, ControlLogix and MicroLogix controller is behind a firewall with 44818 / 2222 closed inbound, put the controller key switch in RUN (not REMOTE RUN) where operations allow, enable CIP Security on controllers that support it, and keep a known-good record of critical tag values (alarm timers, limits, bypass bits) to compare against. Independent safety systems limit what tag changes can achieve. Field names vary by firewall connector; adjust before use. Test in your environment first.
