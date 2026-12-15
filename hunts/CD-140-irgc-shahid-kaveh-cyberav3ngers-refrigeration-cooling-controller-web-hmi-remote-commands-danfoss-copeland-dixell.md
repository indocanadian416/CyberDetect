# CD-140 · IRGC "Shahid Kaveh" / CyberAv3ngers Controller Sabotage (EU Sanctions, Dec 14): Internet-Reachable Refrigeration, Cooling and Building Controllers (Danfoss AK-SM / AK-SC, Copeland and Dixell XWEB), Web-HMI Logins From Outside and Remote Setpoint / Defrost Commands
| | |
|---|---|
| **Hunts for** | On Dec 14, 2026 the EU sanctioned the IRGC Electronic and Cyber Centre unit "Shahid Kaveh" (tracked as CyberAv3ngers, MITRE G1027) and three individuals for the Oct 11–12 attack that forced defrost cycles on refrigeration at 700+ French supermarkets. CERT-FR and SecurityWeek tied the compromises to internet-exposed Danfoss AK-SM / AK-SC panels (mostly end-of-life AK-SM 800 / AK-SC 355, some AK-SM 800A on old firmware) and Copeland / Dixell XWEB systems; no specific CVE was confirmed. The same unit has tampered with Unitronics PLCs and used IOControl against fuel and utility devices. Mines and plants run the same kind of web-managed controllers for underground cooling and refrigeration plants, ventilation, cold storage, HVAC and site utilities. The hunt finds these controllers reachable from the internet, web-HMI sessions from public or unexpected IPs, and bursts of setpoint, defrost or alarm changes from engineering hosts. |
| **Threat / CVE** | IRGC Shahid Kaveh / CyberAv3ngers (G1027; IOControl S9046). EU Council Decision (CFSP) 2026/2747, Dec 14. No IOCs released with the sanctions. Related older flaw: CVE-2025-41450 (Danfoss AK-SM 800A, see CD-055). Sources: Security Boulevard Daily OT News (Dec 14), CyberScoop, SecurityWeek (Copeland / Dixell), SecurityOnline (Danfoss AK-SM 800A). |
| **MITRE ATT&CK** | Enterprise: T1190 Exploit Public-Facing Application, T1078.001 Default Accounts, T1133 External Remote Services. ICS: T0883 Internet Accessible Device, T0855 Unauthorized Command Message, T0836 Modify Parameter, T0878 Alarm Suppression, T0831 Manipulation of Control |
| **Category** | OT / ICS (Building, Refrigeration and Cooling Controllers) |
| **First published** | 2026-12-15 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Inbound web / remote sessions from public IPs to controller subnets (firewall CEF). Replace the subnet list with your OT / BMS ranges.
let ControllerNets = dynamic(["10.50.0.0/16", "172.20.0.0/16"]);
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DestinationPort in (80, 443, 8080, 8443, 1041, 502, 47808, 20000)
| where not(ipv4_is_private(SourceIP))
| where ipv4_is_in_any_range(DestinationIP, ControllerNets)
| summarize Sessions=count(), Ports=make_set(DestinationPort), Controllers=make_set(DestinationIP, 20), First=min(TimeGenerated), Last=max(TimeGenerated)
    by SourceIP, DeviceAction
| order by Sessions desc
```

```kql
// 2. Defender device discovery: refrigeration / BMS controllers and whether they are internet-facing
DeviceInfo
| where Timestamp > ago(14d)
| summarize arg_max(Timestamp, *) by DeviceId
| where Vendor has_any ("danfoss", "copeland", "dixell", "emerson", "carel", "eliwell", "johnson controls", "honeywell", "unitronics")
     or Model has_any ("AK-SM", "AK-SC", "XWEB", "StoreView", "boss", "pCOweb", "Vision", "Samba")
| project DeviceName, Vendor, Model, OSVersion, DeviceType, IsInternetFacing, PublicIP
| order by IsInternetFacing desc
```

```kql
// 3. Engineering / workstation hosts driving many HTTP POSTs to controller web UIs in a short window (bulk setpoint or defrost commands)
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemotePort in (80, 443, 8080, 8443)
| where ipv4_is_private(RemoteIP)
| where RemoteUrl has_any ("xml.cgi", "AK-SM", "storeview", "xweb", "defrost", "setpoint") or InitiatingProcessCommandLine has_any ("xml.cgi", "defrost")
| summarize Requests=count(), Targets=dcount(RemoteIP), TargetList=make_set(RemoteIP, 20) by DeviceName, InitiatingProcessFileName, bin(Timestamp, 15m)
| where Targets >= 3 or Requests >= 50
| order by Requests desc
```

## CrowdStrike Falcon (CQL)

```
// Hosts reaching many controllers on web ports in 15 minutes (replace the private range with your OT / BMS subnet)
#event_simpleName=NetworkConnectIP4
| RemotePort=80 OR RemotePort=443 OR RemotePort=8080 OR RemotePort=8443
| cidr(RemoteAddressIP4, subnet=["10.50.0.0/16"])
| bucket(span=15m, field=[aid, ContextBaseFileName], function=[count(as=Conns), count(RemoteAddressIP4, distinct=true, as=Controllers)])
| Controllers >= 3
```

```
// Scripts or tools on engineering hosts posting to controller CGI endpoints
#event_simpleName=ProcessRollup2
| CommandLine=/xml\.cgi|defrost|setpoint|AK-SM|xweb/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])
```

## Notes

The strongest control is not a query: take refrigeration, cooling and BMS controllers off the internet and reach them only through a VPN or jump host (CERT-FR). End-of-life Danfoss AK-SM 800 / AK-SC 355 units cannot be fixed by a factory reset; replace or isolate them. Check that alarms from cooling plants (underground mine refrigeration, cold storage, process chillers) reach a monitored console, because the French attack relied on unattended forced defrost. Pair with CD-055 (Danfoss AK-SM 800A XML CGI), CD-081 (CyberAv3ngers PLC tampering) and CD-117 (TURNTAG / STRUVITE alarm suppression). Test in your environment first.
