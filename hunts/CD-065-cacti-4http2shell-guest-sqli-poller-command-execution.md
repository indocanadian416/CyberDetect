# CD-065 · Cacti 4HTTP2SHELL Zero-Day: Guest-Session Second-Order SQL Injection to Poller Command Execution
| | |
|---|---|
| **Hunts for** | Exploitation of the unpatched Cacti 1.2.31 chain disclosed on 2026-11-26 ("4HTTP2SHELL" / "4HTTP2ROOT"): a guest session saves a non-numeric `preview_graphs_per_page` value through `auth_profile.php?action=update_data`, `graph_view.php` places it in a LIMIT clause (stacked SQL injection), the injected UPDATE rewrites a poller item argument, and `graph_realtime.php` passes it to PHP `popen()`. Commands run as the Cacti web/poller account (`www-data`, `apache`, sometimes root). The public PoC drops a PHP web shell. |
| **Threat / CVE** | No CVE assigned; no vendor patch as of 2026-11-28 (Cyber Kendra, InfoSec Monkey). Public PoC on GitHub (2026-11-26) plus a Python reproduction (2026-11-27). Previdian logged 22 time-based SQL injection attempts from one IP on 2026-11-27, no confirmed command execution. Requires the built-in guest account to be enabled. Energy relevance: Cacti graphs SNMP data from substation routers, RTU gateways, firewalls and plant networks, and stores SNMP community strings and device credentials. |
| **MITRE ATT&CK** | T1190 Exploit Public-Facing Application, T1078.001 Default Accounts (guest), T1059.004 Unix Shell, T1505.003 Web Shell, T1552.001 Credentials in Files (stored SNMP credentials) |
| **Category** | Initial Access / Exploitation |
| **First published** | 2026-11-28 (Daily Threat Review: Energy and Mining) |

## Microsoft Sentinel (KQL)

```kql
// 1. The four-request sequence from one client: profile save, graph view, realtime graph
let window = 30m;
union isfuzzy=true
  (W3CIISLog | project TimeGenerated, Src=cIP, Host=sSiteName, Uri=strcat(csUriStem, "?", csUriQuery), Status=tostring(scStatus)),
  (CommonSecurityLog | project TimeGenerated, Src=SourceIP, Host=DestinationHostName, Uri=RequestURL, Status=tostring(EventOutcome)),
  (Syslog | where ProcessName in~ ("httpd","apache2","nginx") | extend Uri=extract(@"\"(?:GET|POST) ([^ ]+)", 1, SyslogMessage), Src=extract(@"^(\d{1,3}(?:\.\d{1,3}){3})", 1, SyslogMessage) | project TimeGenerated, Src, Host=HostName, Uri, Status="")
| where TimeGenerated > ago(14d)
| extend U = url_decode(Uri)
| extend Step = case(U has "auth_profile.php" and U has "update_data", "1_profile_save",
                     U has "graph_view.php", "2_graph_view",
                     U has "graph_realtime.php", "4_realtime", "")
| where Step != ""
| summarize Steps=make_set(Step), First=min(TimeGenerated), Last=max(TimeGenerated), Samples=make_set(U, 6) by Src, Host, bin(TimeGenerated, window)
| where set_has_element(Steps, "1_profile_save") and set_has_element(Steps, "4_realtime")
| order by First desc
```

```kql
// 2. SQL injection markers in Cacti parameters (time-based probes seen by Previdian)
union isfuzzy=true
  (W3CIISLog | project TimeGenerated, Src=cIP, Uri=strcat(csUriStem, "?", csUriQuery)),
  (CommonSecurityLog | project TimeGenerated, Src=SourceIP, Uri=RequestURL)
| where TimeGenerated > ago(14d)
| extend U = url_decode(Uri)
| where U has_any ("auth_profile.php","graph_view.php","graph_realtime.php")
| where U matches regex @"(?i)(preview_graphs_per_page=[^&]*[^0-9&])|sleep\(|benchmark\(|;\s*update\s|poller_item|union\s+select"
| summarize Hits=count(), Samples=make_set(U, 5), First=min(TimeGenerated) by Src
```

## Microsoft Defender XDR (KQL)

```kql
// 3. Shells and downloaders spawned by the Cacti web server or poller
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ ("php","php-fpm","php-cgi","httpd","apache2","nginx","spine")
   or InitiatingProcessCommandLine has_any ("poller.php","cmd.php","graph_realtime.php","/cacti/")
| where FileName in~ ("sh","bash","dash","curl","wget","nc","ncat","python","python3","perl","base64","socat")
| where not(ProcessCommandLine has_any ("rrdtool","snmpget","snmpwalk","ping -c"))   // normal poller work; tune for your install
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp desc
```

```kql
// 4. New PHP files under the Cacti directory or temp paths written by the web/poller user
DeviceFileEvents
| where Timestamp > ago(14d)
| where ActionType in ("FileCreated","FileModified")
| where FileName endswith ".php" or FileName endswith ".phtml"
| where FolderPath has_any ("/cacti/", "/usr/share/cacti", "/var/www/html/cacti", "/tmp/", "/var/tmp/")
| where InitiatingProcessAccountName in~ ("www-data","apache","nginx","cacti","root")
| where InitiatingProcessFileName !in~ ("dpkg","rpm","yum","dnf","apt","unattended-upgr")
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## CrowdStrike Falcon (CQL)

```
// Shells from PHP / web server / poller on Cacti hosts
#event_simpleName=ProcessRollup2 event_platform=Lin
| ParentBaseFileName=/^(php(-fpm|-cgi)?[0-9.]*|httpd|apache2|nginx|spine)$/i
| FileName=/^(sh|bash|dash|curl|wget|nc|ncat|python3?|perl|base64|socat)$/i
| CommandLine!=/rrdtool|snmpget|snmpwalk/i
| groupBy([ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], function=count())
```

```
// PHP files written in Cacti or temp paths
#event_simpleName=/^(NewScriptWritten|.*FileWritten)$/ event_platform=Lin
| TargetFileName=/(cacti\/|\/tmp\/|\/var\/tmp\/).*\.(php|phtml)$/i
| groupBy([ComputerName, TargetFileName, ContextBaseFileName], function=count())
```

```
// NG-SIEM web logs: auth_profile save followed by realtime graph from one source
url.path=/(auth_profile|graph_view|graph_realtime)\.php/i
| case { url.path=/auth_profile/i | step:="1_profile"; url.path=/graph_realtime/i | step:="4_realtime"; * | step:="2_view" }
| groupBy([source.ip, url.domain], function=[collect(step), count(), min(@timestamp, as=First)])
```

## Host checks (run on the Cacti server)

```sql
-- Expected result: 0 rows. Non-numeric values mean the injection was planted.
SELECT user_id, name, value FROM settings_user
WHERE name = 'preview_graphs_per_page' AND value NOT REGEXP '^[0-9]+$';

-- Shell metacharacters in poller arguments
SELECT id, local_data_id, arg1 FROM poller_item WHERE arg1 REGEXP '[;|`]|\\$\\(';

-- Is guest access on?
SELECT name, value FROM settings WHERE name IN ('guest_user','auth_method');
```

## Notes

Mitigate now: set Guest User to "No User", disable the guest account, and restrict the Cacti web interface to the management subnet. Upgrading to 1.2.31 does not fix this chain (1.2.31 is the confirmed vulnerable build). If compromise is found, isolate the server, rotate every SNMP community and device credential Cacti stores, and rebuild. Query 1's Syslog parsing depends on your Apache/nginx log format.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
