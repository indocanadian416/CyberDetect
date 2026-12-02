# CD-081 · CyberAv3ngers (TGR-STA-1128 / Storm-0784): Internet-Exposed PLC Access Over EtherNet/IP-CIP and OPC-UA, Project-File Pulls and Logic Changes, Published Infrastructure
| | |
|---|---|
| **Hunts for** | The Iran-linked CyberAv3ngers playbook described by Unit 42 and Siemens ProductCERT on Nov 30: commercial engineering software, not malware, used against internet-reachable PLCs, HMIs and SCADA gateways to copy project files, modify or delete logic (including add-on instructions), rewrite safety and alarm logic and manipulate HMI values so operators lose view and control. Looks for (1) any connection between your estate and the published TGR-STA-1128 infrastructure, (2) industrial protocols (EtherNet/IP 44818, OPC-UA 4840, ISO-TSAP/S7 102, Modbus 502, DNP3 20000) crossing to or from public addresses, (3) engineering software opening sessions to controllers from hosts that are not approved engineering workstations, and (4) RDP on non-standard ports and the actor's default Windows host names. |
| **Threat / CVE** | No CVE: access relies on controllers being reachable from the internet (Unit 42: "multi-vendor"; Siemens found no unknown flaw in its products). Targets: U.S. water and wastewater and the UK energy sector; scanning also hit North America, Europe and Asia-Pacific. Prior CISA advisory AA26-097A described logic changes that kept downstream code but overrode safe operating limits. Unit 42 says activity went quiet around Jul 24, 2026, but 185.225.17.225 was live at publication. |
| **MITRE ATT&CK** | ICS: T0883 Internet Accessible Device, T0886 Remote Services, T0845 Program Upload, T0889 Modify Program, T0836 Modify Parameter, T0878 Alarm Suppression, T0832 Manipulation of View, T0831 Manipulation of Control. Enterprise: T1021.001 Remote Desktop Protocol, T1571 Non-Standard Port |
| **Category** | OT / ICS |
| **First published** | 2026-12-02 (Daily Threat Review: Energy and Mining) |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Any traffic to or from published TGR-STA-1128 infrastructure (Unit 42, Nov 30, 2026)
let CyberAv3ngersIPs = dynamic([
  "185.82.73.161","185.82.73.162","185.82.73.164","185.82.73.165","185.82.73.167","185.82.73.168","185.82.73.170","185.82.73.171","185.82.73.175",
  "175.110.121.39","175.110.121.41","175.110.121.42","175.110.121.107","175.110.121.108",
  "88.80.150.199","88.80.150.200","88.80.150.202",
  "141.11.164.153","185.225.17.225",
  "193.187.148.113","194.5.212.153","135.136.1.133","5.252.179.25"]);
union isfuzzy=true
 (DeviceNetworkEvents | where Timestamp > ago(90d) | where RemoteIP in (CyberAv3ngersIPs)
   | project Timestamp, Source="MDE", DeviceName, LocalIP, RemoteIP, RemotePort, InitiatingProcessFileName),
 (CommonSecurityLog | where TimeGenerated > ago(90d) | where SourceIP in (CyberAv3ngersIPs) or DestinationIP in (CyberAv3ngersIPs)
   | project Timestamp=TimeGenerated, Source=DeviceVendor, DeviceName=DeviceProduct, LocalIP=DestinationIP, RemoteIP=SourceIP, RemotePort=DestinationPort, InitiatingProcessFileName=Activity)
| order by Timestamp desc
```

```kql
// 2. Industrial protocols crossing to/from public addresses (firewall / OT sensor logs in CommonSecurityLog)
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DestinationPort in (44818, 2222, 4840, 102, 502, 20000, 9600, 1801, 8082)
| extend SrcPublic = not(ipv4_is_private(SourceIP)), DstPublic = not(ipv4_is_private(DestinationIP))
| where SrcPublic or DstPublic
| summarize Sessions=count(), First=min(TimeGenerated), Last=max(TimeGenerated), Actions=make_set(DeviceAction, 5)
          by SourceIP, DestinationIP, DestinationPort, DeviceVendor
| order by Sessions desc
```

```kql
// 3. Engineering software talking to controllers from hosts that are not approved engineering workstations
let ApprovedEWS = dynamic(["EWS-01","EWS-02"]);   // replace with your engineering workstations
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemotePort in (44818, 2222, 4840, 102, 502)
| where InitiatingProcessFileName in~ ("RSLogix5000.exe","Studio5000.exe","LogixDesigner.exe","RSLinx.exe","FTLinx.exe","Siemens.Automation.Portal.exe",
        "s7tgtopx.exe","CCSecurityMgr.exe","UAExpert.exe","ignition.exe","javaw.exe","Unity Pro XL.exe","ControlExpert.exe","CODESYS.exe")
| where DeviceName !in~ (ApprovedEWS)
| summarize Sessions=count(), Targets=make_set(RemoteIP, 20), First=min(Timestamp) by DeviceName, InitiatingProcessFileName, RemotePort
| order by First desc
```

```kql
// 4. Actor default host names or RDP on the actor's non-standard port reaching your perimeter
DeviceLogonEvents
| where Timestamp > ago(90d)
| where RemoteDeviceName in~ ("DESKTOP-BOE5MUC","WIN-UIFT12B70G4","WIN-BB892MB2CEH","WIN-H1H07MIVESP","DESKTOP-0JM8BAV","DESKTOP-T7AM4UD")
| project Timestamp, DeviceName, AccountName, LogonType, RemoteDeviceName, RemoteIP
| union (DeviceNetworkEvents | where Timestamp > ago(30d) | where RemotePort == 43589 or LocalPort == 43589
         | project Timestamp, DeviceName, AccountName=InitiatingProcessAccountName, LogonType="net", RemoteDeviceName="", RemoteIP)
```

## CrowdStrike Falcon (CQL)

```
// Published TGR-STA-1128 infrastructure
#event_simpleName=/^NetworkConnectIP4|NetworkReceiveAcceptIP4$/
| in(field="RemoteAddressIP4", values=["185.82.73.161","185.82.73.162","185.82.73.164","185.82.73.165","185.82.73.167","185.82.73.168","185.82.73.170","185.82.73.171","185.82.73.175","175.110.121.39","175.110.121.41","175.110.121.42","175.110.121.107","175.110.121.108","88.80.150.199","88.80.150.200","88.80.150.202","141.11.164.153","185.225.17.225","193.187.148.113","194.5.212.153","135.136.1.133","5.252.179.25"])
| groupBy([ComputerName, RemoteAddressIP4, RemotePort, ContextBaseFileName], function=[count(), min(@timestamp, as=First)])
```

```
// Industrial protocols to public addresses from managed hosts
#event_simpleName=NetworkConnectIP4
| in(field="RemotePort", values=["44818","2222","4840","102","502","20000"])
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16"])
| groupBy([ComputerName, ContextBaseFileName, RemoteAddressIP4, RemotePort], function=[count(), min(@timestamp, as=First)])
```

```
// Inbound RDP on the actor's non-standard port, or actor host names in RDP logons
#event_simpleName=UserLogon LogonType=10
| ClientComputerName=/^(DESKTOP-BOE5MUC|WIN-UIFT12B70G4|WIN-BB892MB2CEH|WIN-H1H07MIVESP|DESKTOP-0JM8BAV|DESKTOP-T7AM4UD)$/i
| groupBy([ComputerName, UserName, ClientComputerName, RemoteAddressIP4], function=[count(), min(@timestamp, as=First)])
```

## Notes

The published IPs are VPS addresses at UltaHost, WorldStream, BelCloud, CDNEXT/Datacamp, MivoCloud and M247; they can be reassigned, so treat a hit as a lead to verify, not proof. The RDP certificate SHA-256 values (6641e154aeabb9bd9a19ac385a90233c177541635f8c1d873365f434c580d4aa, 8a4dda1f502269be2d2c21ad97fdbe732a8bb17936c04eb75ed680c553178529) and the CNs WIN-UIFT12B70G4 / DESKTOP-BOE5MUC suit TLS inspection or certificate-transparency watches. PLCs carry no EDR: confirm controller logic against a known-good backup (Program Upload/compare in Studio 5000, TIA Portal or your vendor tool) and test alarms and trips before trusting HMI displays again. Query 2 needs firewall or OT sensor logs (Claroty, Nozomi, Dragos, Defender for IoT) forwarded to Sentinel; tune the port list to your vendors. Pair with CD-007 and CD-052.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
