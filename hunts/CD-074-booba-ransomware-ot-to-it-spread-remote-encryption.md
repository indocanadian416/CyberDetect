# CD-074 · Booba Ransomware: Spread From a Utility Plant Network Into IT, .booba Files and Remote Encryption From Unmanaged Hosts
| | |
|---|---|
| **Hunts for** | The pattern ThreatDown described in a November 2026 case: Booba ransomware launched from a water treatment plant network (run by a separate provider) into the local government network behind it, with encryption driven from a machine that had no security agent. Looks for files renamed to `.booba`, bursts of file renames or writes over SMB where the source is a remote IP (encryption from an unmanaged host), SMB/RDP sessions from plant or OT subnets into corporate servers, and connections to the published Booba Project leak site. |
| **Threat / CVE** | Booba ("Booba Project") ransomware, first seen June 2026. ThreatDown (via Security Affairs and DataBreaches.net, Nov 28): an East Coast water plant and its local government; 48 machines locked down, 45 saved, 3 encrypted with the `.booba` extension; no evidence water operations were disrupted; initial access not stated; no state link found. ThreatDown says Booba was 44% of the ransomware cases its analysts handled over 90 days; SOCRadar counted 81 claimed attacks by Nov 17. Leak site per WatchGuard Ransomware Tracker. No CVE. |
| **MITRE ATT&CK** | T1021.002 SMB/Windows Admin Shares, T1021.001 RDP, T1570 Lateral Tool Transfer, T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery; ICS T0866 Exploitation of Remote Services, T0826 Loss of Availability (risk only; not reported) |
| **Category** | Impact / Lateral Movement |
| **First published** | 2026-11-30 (Daily Threat Review: Energy and Mining) |

## Microsoft Defender XDR (KQL)

```kql
// 1. .booba files and mass renames, including those made over SMB by a remote (possibly unmanaged) host
DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName endswith ".booba"
    or (ActionType == "FileRenamed" and isnotempty(RequestSourceIP))
| summarize Files=count(), Booba=countif(FileName endswith ".booba"), First=min(Timestamp),
            Sources=make_set(RequestSourceIP, 10), Accounts=make_set(RequestAccountName, 5), Procs=make_set(InitiatingProcessFileName, 5)
            by DeviceName, bin(Timestamp, 10m)
| where Booba > 0 or Files > 200
| order by First desc
```

```kql
// 2. Remote encryption source: IPs writing over SMB that are not onboarded devices
let Onboarded = DeviceNetworkInfo | where Timestamp > ago(7d) | mv-expand IPAddresses
    | extend IP = tostring(IPAddresses.IPAddress) | distinct IP;
DeviceFileEvents
| where Timestamp > ago(7d)
| where isnotempty(RequestSourceIP) and ActionType in ("FileModified","FileRenamed","FileCreated")
| summarize Writes=count(), Hosts=dcount(DeviceName), Targets=make_set(DeviceName, 10) by RequestSourceIP, bin(Timestamp, 15m)
| where Writes > 300
| join kind=leftanti (Onboarded) on $left.RequestSourceIP == $right.IP
| order by Writes desc
```

```kql
// 3. Sessions from plant / OT subnets into corporate servers (replace ranges)
let PlantNets = dynamic(["10.60.0.0/16"]);
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where ActionType == "InboundConnectionAccepted" and LocalPort in (445, 3389, 5985, 5986, 135)
| where ipv4_is_in_any_range(RemoteIP, PlantNets)
| summarize Conns=count(), First=min(Timestamp), Ports=make_set(LocalPort) by DeviceName, RemoteIP
| order by First desc
```

```kql
// 4. Booba Project leak site (needs proxy/firewall logs that see Tor hostnames)
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where RequestURL has "7t3zi3e7ki6iseun77ofqtr6wmbpgnpc2ada6gstcxp54lw6q2zb7jad"
| project TimeGenerated, SourceIP, DestinationHostName, RequestURL, DeviceVendor
```

## CrowdStrike Falcon (CQL)

```
// .booba files written
#event_simpleName=/FileWritten$|FileRenamed/ event_platform=Win
| TargetFileName=/\.booba$/i
| groupBy([ComputerName, UserName, ContextBaseFileName], function=[count(), min(@timestamp, as=First)])
```

```
// Inbound SMB/RDP to corporate hosts from plant ranges (replace the regex)
#event_simpleName=NetworkReceiveAcceptIP4 LocalPort=/^(445|3389|5985|135)$/
| RemoteAddressIP4=/^10\.60\./
| groupBy([ComputerName, RemoteAddressIP4, LocalPort], function=count())
```

```
// Shadow-copy deletion and recovery tampering on the same hosts
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/shadowcopy\s+delete|delete\s+shadows|bcdedit.*recoveryenabled\s+no|wbadmin\s+delete/i
| groupBy([ComputerName, UserName, FileName, CommandLine], function=count())
```

## Notes

ThreatDown's case shows the blind spot: the encryption came from a plant machine with no agent, so the only host-side evidence was files being changed over SMB on protected machines. Query 2 relies on `RequestSourceIP`, which Defender fills for remote file activity on many but not all file types. ThreatDown published no hashes or network IOCs; the onion address comes from WatchGuard's tracker and was not seen in ThreatDown's report. Utilities and miners whose plant networks are run by a contractor should confirm who monitors those machines and block SMB and RDP from plant ranges into corporate servers except named jump hosts.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
