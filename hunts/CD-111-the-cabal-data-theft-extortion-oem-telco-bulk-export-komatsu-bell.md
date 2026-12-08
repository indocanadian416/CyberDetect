# CD-111 · "The Cabal" Data-Theft Extortion (Komatsu, Bell Canada / Bell Media Claims): Bulk SharePoint / OneDrive Downloads, Secret and Credential File Staging, Cloud-Storage Uploads, Agent-Speed Graph Activity and Archive Staging
| | |
|---|---|
| **Hunts for** | The data-theft-only extortion pattern of "The Cabal", a new group whose leak site appeared around Dec 4, 2026. On Dec 7 it listed Komatsu (about 1.1 TB: JSON, spreadsheets, binaries, disk images; claimed attack Nov 23) and Bell Canada / Bell Media (31.9 GB: wiki exports and 283 credential and key files), after DoorDash. Bell confirmed a Nov 17 intrusion by an "agentic threat actor", but no link to this group is shown. No IOCs are published, so the hunt looks for the behaviour behind such claims: one account pulling hundreds of documents in an hour, collection of secret and key files, bulk uploads to cloud storage with rclone / azcopy / MEGA and similar, Graph API activity at machine speed, and large archives being staged. |
| **Threat / CVE** | No CVE. The Cabal leak-site claims against Komatsu and Bell Canada / Bell Media (ransomware.live, BreachNews, Dec 7, 2026). Unverified criminal claims; no IOCs. |
| **MITRE ATT&CK** | T1213 Data from Information Repositories, T1552.001 Credentials In Files, T1560.001 Archive via Utility, T1567.002 Exfiltration to Cloud Storage, T1530 Data from Cloud Storage, T1657 Financial Theft |
| **Category** | Collection / Exfiltration (Data-Theft Extortion) |
| **First published** | 2026-12-08 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. One account downloading or accessing 500+ SharePoint / OneDrive files in an hour
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in ("FileDownloaded","FileSyncDownloadedFull","FileAccessed","PageViewed")
| summarize Files=dcount(OfficeObjectId), Sites=dcount(Site_Url), IPs=make_set(ClientIP, 5) by UserId, bin(TimeGenerated, 1h)
| where Files >= 500
| order by Files desc
```

```kql
// 2. Secret, key and credential files read or copied in bulk on endpoints
DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName endswith_cs ".pem" or FileName endswith ".key" or FileName endswith ".pfx" or FileName endswith ".kdbx" or FileName endswith ".ppk"
   or FileName in~ ("id_rsa","id_ed25519",".env","credentials","credentials.json","secrets.json","web.config")
| where ActionType in ("FileCreated","FileModified","FileRenamed")
| summarize Files=dcount(FileName), Paths=make_set(FolderPath, 20) by DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, bin(Timestamp, 1h)
| where Files >= 10
```

```kql
// 3. Cloud-storage upload volume by process (MB uploaded per host per hour)
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteUrl has_any ("mega.nz","mega.co.nz","mega.io","dropboxapi.com","content.dropboxapi.com","s3.amazonaws.com","blob.core.windows.net","storage.googleapis.com","pcloud.com","filebin","transfer.sh","gofile.io")
| summarize Conns=count(), Urls=make_set(RemoteUrl, 10) by DeviceName, InitiatingProcessFileName, bin(Timestamp, 1h)
| where Conns >= 50
| order by Conns desc
```

```kql
// 4. Agent-speed Graph activity: one identity making thousands of drive / site / message reads per hour
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(7d)
| where RequestUri has_any ("/drives/","/sites/","/messages","/content")
| where RequestMethod == "GET"
| summarize Calls=count(), Ips=make_set(IPAddress, 5), Agents=make_set(UserAgent, 5) by UserId, AppId, ServicePrincipalId, bin(TimeGenerated, 1h)
| where Calls >= 2000
| order by Calls desc
```

```kql
// 5. Large archive staging (7-Zip, WinRAR, tar, Compress-Archive)
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("7z.exe","7za.exe","rar.exe","winrar.exe","tar.exe") or ProcessCommandLine has "Compress-Archive"
| where ProcessCommandLine has_any (" a ","-v","-p","-hp","-mx","-cf","DestinationPath")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

## CrowdStrike Falcon (CQL)

```
// Bulk-transfer and sync tools to cloud storage
#event_simpleName=ProcessRollup2
| FileName=/^(rclone|megacmd|megasync|restic|s3browser|cyberduck|winscp|gsutil|azcopy)(\.exe)?$/i
  or CommandLine=/rclone\s+(copy|sync)|azcopy\s+copy|aws\s+s3\s+(cp|sync)|curl\s+.*(-T|--upload-file)/i
| groupBy([ComputerName, UserName, FileName, CommandLine], function=[count(), min(@timestamp, as=First)])
```

```
// Archive tools creating split or password-protected archives
#event_simpleName=ProcessRollup2
| FileName=/^(7za?|rar|winrar|tar)(\.exe)?$/i CommandLine=/\s(-v\d|-p|-hp|-mhe)/i
| groupBy([ComputerName, UserName, CommandLine], function=[count(), min(@timestamp, as=First)])
```

## Notes

Ask equipment OEMs and telecom / managed-network providers that hold your fleet, telematics, site, remote-support or network data whether they are affected. Rotate shared vendor credentials and API keys you cannot confirm are safe. Tune thresholds to your environment. Pair with CD-083 (agentic machine-speed access).

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
