# CD-066 · Utility GIS Data Theft: Bulk ArcGIS / GeoServer Extraction from Internet-Facing Web Servers (WhiteArmor Eversource Claim)
| | |
|---|---|
| **Hunts for** | Bulk extraction of grid-asset and customer GIS data from ArcGIS Enterprise / Portal / Server and GeoServer: very large or paginated REST `query` and WFS `GetFeature` pulls, `replicas` / `createReplica` and `extract` jobs, service-directory crawling by one client, new ArcGIS admin tokens, and unusual outbound volume from GIS hosts. This is the data WhiteArmor says it took from Eversource (16 million grid-infrastructure records, 97,000 GPS-tagged field photos, development and staging ArcGIS environments). |
| **Threat / CVE** | WhiteArmor extortion group (leak-site post 2026-11-26, $10M demand, countdown to 2026-12-16; BreachNews, ransomware.live). Claim unverified; Eversource has not commented. NMFTA (2026-11-12) says WhiteArmor targets vulnerable internet-facing web servers, uses AI tooling to find weaknesses and focuses on data theft rather than encryption. Related exposure: GeoServer CVE-2026-120705 / CVE-2026-129243 (KEV 2026-11-27, due 2026-11-30). |
| **MITRE ATT&CK** | T1190 Exploit Public-Facing Application, T1213 Data from Information Repositories, T1530 Data from Cloud Storage, T1078 Valid Accounts, T1041 Exfiltration Over C2 Channel, T1567.002 Exfiltration to Cloud Storage |
| **Category** | Collection / Exfiltration |
| **First published** | 2026-11-28 (Daily Threat Review: Energy and Mining) |

## Microsoft Sentinel (KQL)

```kql
// 1. Bulk feature pulls from ArcGIS REST and GeoServer WFS by one client
let gisHosts = dynamic(["<your ArcGIS / Portal / GeoServer host names>"]);
union isfuzzy=true
  (W3CIISLog | project TimeGenerated, Src=cIP, Host=sSiteName, Uri=strcat(csUriStem, "?", csUriQuery), Bytes=tolong(scBytes), Status=tostring(scStatus)),
  (CommonSecurityLog | project TimeGenerated, Src=SourceIP, Host=DestinationHostName, Uri=RequestURL, Bytes=tolong(SentBytes), Status=tostring(EventOutcome))
| where TimeGenerated > ago(14d)
| extend U = url_decode(Uri)
| where U has_any ("/arcgis/rest/services", "/server/rest/services", "/portal/sharing/rest", "/wfs", "/ows", "/geoserver")
| extend Kind = case(U has "/query" and U matches regex @"(?i)where=1%3D1|where=1=1|resultRecordCount=\d{4,}|returnGeometry=true", "rest_bulk_query",
                     U has_any ("createReplica","/replicas","extractData","/exportItem","/export?"), "replica_or_export",
                     U matches regex @"(?i)request=GetFeature" and not(U matches regex @"(?i)maxFeatures=\d{1,3}(&|$)|count=\d{1,3}(&|$)"), "wfs_getfeature_unbounded",
                     U matches regex @"(?i)/rest/services/?(\?f=(json|pjson))?$", "service_directory", "")
| where Kind != ""
| summarize Requests=count(), Services=dcount(tostring(split(U, "?")[0])), MB=round(sum(Bytes)/1048576.0, 1), Kinds=make_set(Kind), First=min(TimeGenerated) by Src, Host, bin(TimeGenerated, 1h)
| where Requests > 200 or Services > 25 or MB > 500 or set_has_element(Kinds, "replica_or_export")
| order by MB desc
```

```kql
// 2. Field-photo / attachment harvesting (GPS-tagged photos are stored as feature attachments)
union isfuzzy=true
  (W3CIISLog | project TimeGenerated, Src=cIP, Uri=strcat(csUriStem, "?", csUriQuery), Bytes=tolong(scBytes)),
  (CommonSecurityLog | project TimeGenerated, Src=SourceIP, Uri=RequestURL, Bytes=tolong(SentBytes))
| where TimeGenerated > ago(14d)
| where Uri has "/attachments/" or Uri has "queryAttachments"
| summarize Downloads=count(), MB=round(sum(Bytes)/1048576.0, 1) by Src, bin(TimeGenerated, 1h)
| where Downloads > 500
```

## Microsoft Defender XDR (KQL)

```kql
// 3. Unusual outbound volume from GIS servers to the internet
let gisDevices = DeviceProcessEvents
  | where Timestamp > ago(1d)
  | where FileName in~ ("ArcGISServer.exe","ArcSOC.exe","javaw.exe","java.exe","Portal.exe") or ProcessCommandLine has_any ("ArcGIS","geoserver","GEOSERVER_DATA_DIR")
  | distinct DeviceId;
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where DeviceId in (gisDevices)
| where RemoteIPType == "Public" and ActionType == "ConnectionSuccess"
| where InitiatingProcessFileName in~ ("rclone.exe","curl.exe","powershell.exe","pwsh.exe","python.exe","7z.exe","winscp.exe","sh","bash","curl","python3")
   or RemoteUrl has_any ("mega.nz","mega.io","dropbox","transfer.sh","gofile","anonfiles","temp.sh","catbox","pixeldrain")
| summarize Conns=count(), Urls=make_set(RemoteUrl, 10), First=min(Timestamp) by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName
```

```kql
// 4. Shells or archivers launched by GIS server processes (exploit or web-shell follow-on)
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ ("ArcSOC.exe","ArcGISServer.exe","javaw.exe","java.exe","w3wp.exe","tomcat9.exe")
| where InitiatingProcessCommandLine has_any ("ArcGIS","geoserver","Portal") or InitiatingProcessFileName =~ "ArcSOC.exe"
| where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe","7z.exe","rar.exe","tar.exe","curl.exe","certutil.exe","rclone.exe","sh","bash")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

## CrowdStrike Falcon (CQL)

```
// Shells / archivers / exfil tools from GIS server processes
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(ArcSOC|ArcGISServer|Portal|javaw?|tomcat\d*)(\.exe)?$/i
| FileName=/^(cmd|powershell|pwsh|7z|rar|tar|curl|certutil|rclone|sh|bash)(\.exe)?$/i
| groupBy([ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], function=count())
```

```
// NG-SIEM web logs: bulk ArcGIS / WFS pulls per source per hour
url.path=/(\/rest\/services|\/sharing\/rest|\/wfs|\/ows|\/geoserver)/i
| url.query=/where=1(%3D|=)1|createReplica|replicas|extractData|request=GetFeature|queryAttachments/i
| bucket(span=1h, field=[source.ip, url.domain], function=[count(as=Requests), sum(http.response.body.bytes, as=Bytes)])
| Requests > 200
```

## Notes

Baseline first: GIS portals legitimately serve large map pulls to field apps, outage maps and contractors, so key on clients that are new, external, or crawl many services. Check that the services behind public outage and asset maps do not expose customer, landowner or attachment layers to anonymous users, and that development / staging ArcGIS environments are not internet-facing. Run CD-060 alongside this hunt for GeoServer exploitation. The WhiteArmor claim is unverified and no IOCs have been published.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
