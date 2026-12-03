# CD-087 · AI-Assisted Intrusion at Machine Speed: Database Credential Recovery From App Config, PHP Upload-Handler Web Shells on Peer Servers Within Minutes and Internal Relays (Microsoft ISP Case, CyberStrikeAI / "Hounded")
| | |
|---|---|
| **Hunts for** | The pattern Microsoft described on Dec 1 (reported by The Hacker News, Dec 2): an operator driving the CyberStrikeAI platform (later a modified ARTEX rebranded "Hounded") against a custom PHP application on Linux. The web process read application config and credential-decoding code, used the app's own database helper with recovered credentials, queried subscriber records about seven minutes after the first command, then used an application upload handler to drop PHP web shells on three peer servers within 13 minutes and relayed traffic through a peer with different reachability. Microsoft saw the same pattern at a government entity, a telecom, a payment provider, a national rail operator and others. Utility customer portals and miners' internal PHP apps fit the same profile. |
| **Threat / CVE** | No CVE (application logic and credential reuse). Published infrastructure: 2.26.80.51 and internet-money.xyz. |
| **MITRE ATT&CK** | T1190 Exploit Public-Facing Application, T1552.001 Unsecured Credentials: Credentials In Files, T1505.003 Server Software Component: Web Shell, T1570 Lateral Tool Transfer, T1090.001 Proxy: Internal Proxy, T1213 Data from Information Repositories |
| **Category** | Initial Access / Lateral Movement |
| **First published** | 2026-12-03 (Daily Threat Review: Energy and Mining) |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Published infrastructure (Microsoft via The Hacker News, Dec 2)
let BadIPs = dynamic(["2.26.80.51"]);
let BadDomains = dynamic(["internet-money.xyz"]);
union isfuzzy=true
 (DeviceNetworkEvents | where Timestamp > ago(30d)
   | where RemoteIP in (BadIPs) or RemoteUrl has_any (BadDomains)
   | project Timestamp, DeviceName, RemoteIP, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine),
 (CommonSecurityLog | where TimeGenerated > ago(30d)
   | where SourceIP in (BadIPs) or DestinationIP in (BadIPs) or RequestURL has_any (BadDomains)
   | project Timestamp = TimeGenerated, DeviceName = DeviceVendor, RemoteIP = coalesce(DestinationIP, SourceIP), RemoteUrl = RequestURL, InitiatingProcessFileName = ApplicationProtocol, InitiatingProcessCommandLine = Activity),
 (DeviceEvents | where Timestamp > ago(30d) and ActionType == "DnsQueryResponse"
   | where tostring(AdditionalFields) has_any (BadDomains)
   | project Timestamp, DeviceName, RemoteIP, RemoteUrl = tostring(AdditionalFields), InitiatingProcessFileName, InitiatingProcessCommandLine)
| order by Timestamp desc
```

```kql
// 2. Same new PHP file name appearing on 2+ web servers within 30 minutes (upload-handler peer expansion)
DeviceFileEvents
| where Timestamp > ago(14d) and ActionType == "FileCreated"
| where FileName endswith ".php" or FileName endswith ".phtml" or FileName endswith ".phar"
| where InitiatingProcessFileName in~ ("php-fpm","php","php-cgi","httpd","apache2","nginx","www-data")
     or InitiatingProcessAccountName in~ ("www-data","apache","nginx")
| summarize Hosts=dcount(DeviceName), HostList=make_set(DeviceName, 10), Paths=make_set(FolderPath, 5), First=min(Timestamp), Last=max(Timestamp) by FileName, SHA256
| where Hosts >= 2 and Last - First < 30m
| order by First desc
```

```kql
// 3. Web-server process reading app config / credential files then connecting to the database port of a peer
let Reads = DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessAccountName in~ ("www-data","apache","nginx")
| where FileName has_any ("config.php","database.php",".env","settings.php","wp-config.php","db.ini","credentials")
| project ReadTime = Timestamp, DeviceName, FileName;
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessAccountName in~ ("www-data","apache","nginx")
| where RemotePort in (3306, 5432, 1433, 1521, 27017, 6379)
| join kind=inner Reads on DeviceName
| where Timestamp between (ReadTime .. ReadTime + 15m)
| summarize Peers=dcount(RemoteIP), PeerList=make_set(RemoteIP, 10), Files=make_set(FileName) by DeviceName, bin(Timestamp, 15m)
| where Peers >= 2
```

## CrowdStrike Falcon (CQL)

```
// Published infrastructure
#event_simpleName=/^(NetworkConnectIP4|DnsRequest)$/
| RemoteAddressIP4="2.26.80.51" OR DomainName=/internet-money\.xyz$/i
| groupBy([ComputerName, #event_simpleName, ContextBaseFileName, RemoteAddressIP4, DomainName], function=[count(), min(@timestamp, as=First)])
```

```
// Same new PHP file written by the web server on 2+ hosts (peer web-shell expansion)
#event_simpleName=/^(NewScriptWritten|WebScriptFileWritten|GenericFileWritten)$/ event_platform=Lin
| TargetFileName=/\.(php|phtml|phar)$/i
| ContextBaseFileName=/^(php-fpm[\d\.]*|php[\d\.]*|php-cgi|httpd|apache2|nginx)$/i
| FileBase := replace(field=TargetFileName, regex=".*[\\/]", with="")
| groupBy([FileBase], function=[count(ComputerName, distinct=true, as=Hosts), collect(ComputerName, limit=10), min(@timestamp, as=First), max(@timestamp, as=Last)])
| Hosts >= 2
```

```
// Web server process opening outbound connections to internal database ports on several peers
#event_simpleName=NetworkConnectIP4 event_platform=Lin
| ContextBaseFileName=/^(php-fpm[\d\.]*|php[\d\.]*|php-cgi|httpd|apache2|nginx)$/i
| in(field="RemotePort", values=["3306","5432","1433","1521","27017","6379"])
| bucket(span=15m, field=[ComputerName], function=[count(RemoteAddressIP4, distinct=true, as=Peers)])
| Peers >= 2
```

## Notes

Microsoft stresses a shared pattern, not a single actor, across eight intrusions. The infrastructure is short-lived: 2.26.80.51 sits on PLAY2GO (AS215439, geo DE) and internet-money.xyz was registered on 2026-10-17 at Registrar.eu and still resolved to that IP on Dec 3 (Intel MCP). Expect rotation, so the behavioural queries matter more than the IOCs. Move database credentials out of web-readable config, restrict upload handlers to non-executable storage, and block web-server-to-web-server traffic that is not required.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
