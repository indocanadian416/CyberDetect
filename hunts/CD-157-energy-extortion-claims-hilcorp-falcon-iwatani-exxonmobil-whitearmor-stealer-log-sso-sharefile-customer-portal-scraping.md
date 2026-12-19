# CD-157 · Energy Extortion Claims (Falcon / Hilcorp Energy, Bavacai / Iwatani, Whitearmor / ExxonMobil) and Utility Customer-Portal Theft (Tauron, Origin Energy): Stealer-Log Credential Reuse on SSO and File Sharing, Bulk Customer-Portal Exports
| | |
|---|---|
| **Hunts for** | The access patterns behind this week's energy extortion claims. On Dec 19 the Falcon group listed US oil and gas producer Hilcorp Energy (publication deadline Dec 22); on Dec 18 Bavacai listed Japanese gas supplier Iwatani; Whitearmor listed ExxonMobil on Dec 8 and SOCRadar found employee and third-party accounts in Dec 5–8 stealer logs, naming the federated identity provider and a Citrix ShareFile tenant as the assets at risk. All three are unverified claims. In Poland, Tauron's retail units (about 6 million customers) had customer data accessed (Dec 17), and in Australia Origin Energy found unauthorised access to its online customer portal. This hunt looks for sign-ins with credentials likely taken from infostealer logs (new device + new country + legacy or token-replay patterns), mass downloads from SharePoint / OneDrive / ShareFile, and bulk record exports or scraping from customer portals and CRM. |
| **Threat / CVE** | No CVEs or IOCs published for these claims. Falcon (ransomware.live, first seen Dec 19 09:24 UTC), Bavacai (RansomNews, Dec 18), Whitearmor (SOCRadar, Dec 8; group also claimed Ardian this week), Tauron (company, Rzeczpospolita via BankInfoSecurity), Origin Energy (ASX release via Sulat). |
| **MITRE ATT&CK** | T1078 Valid Accounts, T1539 Steal Web Session Cookie, T1550.004 Web Session Cookie, T1213.002 SharePoint, T1530 Data from Cloud Storage, T1567.002 Exfiltration to Cloud Storage, T1657 Financial Theft (extortion) |
| **Category** | Initial Access / Collection (Extortion, Energy) |
| **First published** | 2026-12-19 |

> Replace `<PORTAL_APPS>` with your customer-portal / CRM application names in Entra ID and `<PORTAL_HOSTS>` with their web front-ends.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Successful sign-ins from a country and device never seen for that user in 30 days (stealer-log reuse)
let lookback = 30d;
let known = SigninLogs
| where TimeGenerated between (ago(lookback) .. ago(1d)) and ResultType == 0
| summarize KnownCountries=make_set(LocationDetails.countryOrRegion), KnownDevices=make_set(tostring(DeviceDetail.deviceId)) by UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == 0
| extend Country=tostring(LocationDetails.countryOrRegion), DeviceId=tostring(DeviceDetail.deviceId)
| join kind=inner known on UserPrincipalName
| where not(set_has_element(KnownCountries, Country)) and (isempty(DeviceId) or not(set_has_element(KnownDevices, DeviceId)))
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Country, ClientAppUsed, AuthenticationRequirement, RiskLevelDuringSignIn
```

```kql
// 2. Token / cookie replay: same session ID used from two different IPs or ASNs within an hour
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(7d) and ResultType == 0
| summarize IPs=make_set(IPAddress), Countries=make_set(tostring(parse_json(LocationDetails).countryOrRegion)), First=min(TimeGenerated), Last=max(TimeGenerated)
    by UserPrincipalName, SessionId, bin(TimeGenerated, 1h)
| where array_length(IPs) > 1 and array_length(Countries) > 1
```

```kql
// 3. Mass downloads / syncs from SharePoint, OneDrive (and ShareFile via proxy) by one user in an hour
union isfuzzy=true
  (CloudAppEvents | where Timestamp > ago(7d) | where ActionType in ("FileDownloaded", "FileSyncDownloadedFull", "FileAccessed")
     | summarize Files=dcount(ObjectName), IPs=make_set(IPAddress, 10) by AccountDisplayName, Application, bin(Timestamp, 1h)),
  (CommonSecurityLog | where TimeGenerated > ago(7d) | where RequestURL has "sharefile.com" and RequestMethod == "GET"
     | summarize Files=count(), IPs=make_set(SourceIP, 10) by AccountDisplayName=SourceUserName, Application="ShareFile", Timestamp=bin(TimeGenerated, 1h))
| where Files > 300
| order by Files desc
```

```kql
// 4. Customer portal / CRM bulk exports or scraping (high request rate or export actions)
union isfuzzy=true
  (CloudAppEvents | where Timestamp > ago(7d) | where Application has_any (dynamic(["<PORTAL_APPS>"])) and ActionType has_any ("Export", "Report", "BulkApi", "Query")
     | summarize Actions=count() by AccountDisplayName, IPAddress, Application, bin(Timestamp, 1h) | where Actions > 50),
  (W3CIISLog | where TimeGenerated > ago(7d) | where sSiteName has_any (dynamic(["<PORTAL_HOSTS>"])) and scStatus == 200
     | summarize Requests=count(), Accounts=dcount(csUserName), Paths=make_set(csUriStem, 10) by cIP, bin(TimeGenerated, 1h) | where Requests > 2000)
```

## CrowdStrike Falcon (CQL)

```
// Identity Protection: successful authentications from a new geolocation for the account
#event_simpleName=/^(ActiveDirectoryAuthentication|SsoApplicationAccess)$/
| groupBy([SourceAccountUserPrincipalName, SourceEndpointIpAddress, Country], function=[count(), min(@timestamp, as=first_seen)])
| first_seen > now()-1d
```

```
// Endpoints: browser credential / cookie stores read by non-browser processes (infostealer behaviour feeding these claims)
#event_simpleName=FileOpenInfo
| TargetFileName=/\\(Login Data|Cookies|Web Data|Local State|logins\.json|cookies\.sqlite)$/i
| ContextBaseFileName!=/^(chrome|msedge|firefox|brave|opera|explorer|MsMpEng|SearchProtocolHost)\.exe$/i
| groupBy([ComputerName, ContextBaseFileName], function=[count(), collect([TargetFileName], limit=10)])
```

## Notes

If your organisation, a joint-venture partner or an oilfield-services supplier is named on a leak site, assume the claim may be real until checked: pull sign-in logs for the 30 days before the listing, revoke sessions and refresh tokens for exposed accounts, and check file-sharing audit logs for bulk downloads. Expect Hilcorp-, Orlen-, Tauron- and ExxonMobil-themed phishing. Pair with CD-136 (energy extortion data theft) and CD-008. Test in your environment first.
