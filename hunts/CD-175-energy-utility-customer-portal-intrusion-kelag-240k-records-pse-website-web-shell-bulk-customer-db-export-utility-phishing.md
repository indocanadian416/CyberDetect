# CD-175 · Energy Utility Customer Portal Intrusion (Kelag Website / Customer Database Breach, Up to 240,000 Records and 121 Bank Details, Dec 20; PSE Corporate Website Attack, Dec 21): Shells and Recon Under Portal Web Servers, Bulk Customer-Database Reads and Exports, High-Volume Scraping of Account Endpoints, Follow-On Phishing That Impersonates the Utility
| | |
|---|---|
| **Hunts for** | Intrusions into internet-facing customer portals, websites and the databases behind them, following the **Kelag** breach (Austrian energy supplier: unauthorized access via its website on Dec 20, up to 240,000 customer records, bank details of 121 customers; reported under Austria's NIS law Dec 22, disclosed Dec 23; energy supply unaffected) and the **PSE** attack (Poland's transmission system operator took its corporate website offline Dec 21; grid management and market data unaffected). Both come during a wave of European holiday-season attacks (Orlen, Tauron, Caixa Geral de Depósitos, Luxembourg cadastre, Spain's DGT) and an Australian Signals Directorate request that critical infrastructure operators disconnect non-essential internet-facing systems. Neither company has said how the attackers got in, so this hunt covers the common paths: web application exploitation leading to shells under the web server, bulk reads or dumps of customer tables, scraping of account endpoints, and phishing that reuses stolen customer data. |
| **Threat / CVE** | No CVE or attribution published. Sources: Anadolu Agency (Kelag, Dec 23; PSE, Dec 22), Startitup.sk (Kelag NIS report and data-protection notification, Dec 23), DER STANDARD (Kelag), Security Boulevard / Viakoo Daily OT Security News (Dec 24), BleepingComputer (Australian agencies, Dec 23). |
| **MITRE ATT&CK** | T1190 Exploit Public-Facing Application, T1505.003 Web Shell, T1059 Command and Scripting Interpreter, T1213 Data from Information Repositories, T1005 Data from Local System, T1567 Exfiltration Over Web Service, T1566 Phishing |
| **Category** | Initial Access / Collection (Energy Customer Portals, Web Applications) |
| **First published** | 2026-12-25 |

> Replace `<PORTAL_HOST_PATTERN>` with the naming pattern of your customer portal, web and portal-database servers, `<ORG_NAME>` with your company or brand name, and `<YOUR_DOMAINS>` with your legitimate sending domains.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Shells, recon and download tools spawned by web server or app-server processes on portal hosts
DeviceProcessEvents
| where Timestamp > ago(30d)
| where DeviceName matches regex @"(?i)<PORTAL_HOST_PATTERN>"
| where InitiatingProcessFileName in~ ("w3wp.exe","httpd","apache2","nginx","php-fpm","php-cgi.exe","php.exe","java","java.exe","tomcat9","node","node.exe","python3","dotnet")
| where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","whoami.exe","net.exe","nltest.exe","certutil.exe","bitsadmin.exe","rundll32.exe",
                      "sh","bash","dash","curl","wget","nc","ncat","whoami","id","uname","base64","python3","perl")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp desc
```

```kql
// 2. New script files written into web roots (possible web shells)
DeviceFileEvents
| where Timestamp > ago(30d)
| where DeviceName matches regex @"(?i)<PORTAL_HOST_PATTERN>"
| where ActionType in ("FileCreated","FileModified","FileRenamed")
| where FolderPath has_any (@"\inetpub\", @"\wwwroot\", "/var/www/", "/srv/www/", "/usr/share/nginx/", "/opt/tomcat/webapps/", "/webapps/")
| where FileName matches regex @"(?i)\.(aspx|ashx|asmx|asp|php|phtml|jsp|jspx|war|cgi|pl)$"
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
```

```kql
// 3. Database dump / bulk export tools run on portal or portal-database hosts
DeviceProcessEvents
| where Timestamp > ago(30d)
| where DeviceName matches regex @"(?i)<PORTAL_HOST_PATTERN>"
| where FileName in~ ("sqlcmd.exe","bcp.exe","osql.exe","mysqldump","mysqldump.exe","pg_dump","pg_dumpall","expdp","exp","mongoexport","mongodump","7z.exe","7za.exe","rar.exe","tar","zip","gzip")
   or ProcessCommandLine has_any ("SELECT * FROM", "INTO OUTFILE", "COPY (SELECT", "queryout", "--all-databases")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

```kql
// 4. Scraping of customer-account endpoints in IIS logs: one client pulling many account records
W3CIISLog
| where TimeGenerated > ago(14d)
| where csUriStem has_any ("/account", "/customer", "/kunden", "/invoice", "/rechnung", "/api/", "/export", "/download", "/profile", "/meter", "/contract")
| summarize Requests=count(), DistinctUris=dcount(csUriStem), DistinctQueries=dcount(csUriQuery), Bytes=sum(scBytes),
            Errors=countif(scStatus >= 400) by cIP, bin(TimeGenerated, 1h)
| where Requests > 500 or DistinctQueries > 200
| order by Requests desc
```

```kql
// 5. Follow-on phishing impersonating your company (display name or subject uses your brand, sender outside your domains)
EmailEvents
| where Timestamp > ago(14d)
| where EmailDirection == "Inbound"
| where SenderDisplayName has "<ORG_NAME>" or Subject has "<ORG_NAME>"
| where not(SenderFromDomain has_any (dynamic(["<YOUR_DOMAINS>"])))
| summarize Messages=count(), Recipients=dcount(RecipientEmailAddress), Subjects=make_set(Subject, 10) by SenderFromAddress, SenderFromDomain, DeliveryAction
| order by Messages desc
```

## CrowdStrike Falcon (CQL)

```
// Shells and recon tools spawned by web or app servers on portal hosts
#event_simpleName=ProcessRollup2
| ComputerName=/<PORTAL_HOST_PATTERN>/i
| ParentBaseFileName=/^(w3wp\.exe|httpd|apache2|nginx|php-fpm|php-cgi\.exe|php\.exe|java(\.exe)?|tomcat\d*|node(\.exe)?|dotnet)$/i
| FileName=/^(cmd|powershell|pwsh|whoami|net|nltest|certutil|bitsadmin|rundll32)\.exe$|^(sh|bash|dash|curl|wget|nc|ncat|whoami|id|uname|base64|python3|perl)$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
```

```
// Script files written into web roots
#event_simpleName=/^(NewScriptWritten|NewExecutableWritten|GenericFileWritten|JspFileWritten|PhpFileWritten|AspxFileWritten)$/
| ComputerName=/<PORTAL_HOST_PATTERN>/i
| TargetFileName=/(\\inetpub\\|\\wwwroot\\|\/var\/www\/|\/srv\/www\/|\/webapps\/).*\.(aspx|ashx|asmx|asp|php|phtml|jsp|jspx|war|cgi|pl)$/i
| table([@timestamp, ComputerName, TargetFileName, ContextBaseFileName])
```

```
// Database dump / bulk export tools on portal or portal-database hosts
#event_simpleName=ProcessRollup2
| ComputerName=/<PORTAL_HOST_PATTERN>/i
| FileName=/^(sqlcmd\.exe|bcp\.exe|osql\.exe|mysqldump(\.exe)?|pg_dump(all)?|expdp|exp|mongoexport|mongodump|7za?\.exe|rar\.exe)$/i
   or CommandLine=/INTO OUTFILE|COPY \(SELECT|queryout|--all-databases/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName])
```

## Notes

Kelag and PSE have not said how attackers got in; treat this as a hunt for any web-tier intrusion on customer-facing systems, not a single exploit. Check WAF and reverse-proxy logs for the same scraping pattern as query 4 if you do not use IIS. Expect phishing that quotes real customer details after a customer-data breach, including against your own staff if a supplier or peer is breached. Follow the Australian Signals Directorate advice to take non-essential internet-facing systems offline over the holidays where you can. Pair with CD-173 (Movable Type / web CMS) and CD-151 (Orlen). Test in your environment first.
