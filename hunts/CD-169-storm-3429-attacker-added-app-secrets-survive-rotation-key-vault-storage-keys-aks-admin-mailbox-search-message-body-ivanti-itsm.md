# CD-169 · Storm-3429 Persistence After the Ivanti Cloud ITSM Breach (Microsoft, Dec 22): Attacker-Added App Secrets and Certificates That Survive Ivanti Credential Rotation, Sign-ins With Those New Key IDs, Key Vault Listing, Storage Account Keys and AKS Admin Credentials, Mailbox $search for Passwords / VPN / Connection Strings, Message Body Retrieval
| | |
|---|---|
| **Hunts for** | The second stage of the Ivanti cloud ITSM credential theft. Microsoft's Dec 22 blog says Storm-3429, after signing in with stolen Ivanti integration secrets, **added its own client secrets and certificates to other applications and service principals** in multiple tenants between Dec 18 and Dec 21, then signed in with some of them (sign-in `ServicePrincipalCredentialKeyId` matched the new key IDs). Added secrets expire **December 2028**; added certificates **January 2027**. Rotating only the Ivanti credentials therefore may not remove access. In a subset of tenants the actor listed Key Vault secrets, keys and certificates and pulled **storage account keys and AKS cluster-admin credentials** through Azure Resource Manager, and searched mailboxes through Microsoft Graph for "password", "secret", "VPN", "SQL", "connection string", "API key" and "passwd" before reading full message bodies. Earliest successful sign-in: Dec 18 08:13 UTC ("Ivanti Entra ID Connector"); broad wave Dec 19 22:16 to Dec 20 ~01:40 UTC. Ivanti cloud ITSM and ITAM were still suspended at 05:00 UTC Dec 23; Ivanti told all commercial ITSM customers on Dec 22 to treat shared credentials as compromised. |
| **Threat / CVE** | No CVE (stolen credentials, no zero-day per Ivanti). Sources: Microsoft Security blog, "Storm-3429 uses AOFs and targets Ivanti integration credentials…" (Dec 22); The Hacker News, "Hackers Behind Ivanti Breach Signed In Using App Secrets They Created" (Dec 23); Help Net Security (Dec 23); Rescana (Ivanti IOC list). |
| **IOCs** | 24 IPs in Microsoft's IOC table: Ivanti's 23 plus `129.226.120[.]225` (new vs CD-166). Intel MCP ip_lookup Dec 23 on 129.226.120[.]225: AS132203 Tencent, HK, datacenter, not on DROP, not Tor. User agents `python-requests/2.31.0`, `Python-urllib/3.12`, `curl/7.88.1` (context only). Error codes AADSTS7000215 / 7000222 / 700016 / 700027. Display names "Ivanti", "Ivanti Service Manager (ISM)", "Ivanti ITSM Email", "Ivanti Entra ID Connector" are customer-chosen. Verdict: suspicious (vendor-listed). |
| **MITRE ATT&CK** | T1098.001 Additional Cloud Credentials, T1078.004 Valid Accounts: Cloud Accounts, T1199 Trusted Relationship, T1555.006 Cloud Secrets Management Stores, T1580 Cloud Infrastructure Discovery, T1087.004 Account Discovery: Cloud Account, T1114.002 Remote Email Collection, T1119 Automated Collection |
| **Category** | Persistence / Credential Access (SaaS Supply Chain, Identity, Azure) |
| **First published** | 2026-12-23 |

> **Defanged IOCs:** every IP in this file, including inside the KQL and CQL queries, is defanged (`[.]`). Replace `[.]` with `.` before running the searches.

> Run from **2026-12-17**. Entra Free keeps sign-in logs 7 days, P1/P2 30 days: export now. Graph activity queries need MicrosoftGraphActivityLogs enabled before the activity.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Credentials (secrets / certificates) added to ANY app or service principal since Dec 17 - app-initiated first, then 2028 expiry
AuditLogs
| where TimeGenerated > datetime(2026-12-17)
| where OperationName has_any ("Add service principal credentials", "Certificates and secrets management", "Add service principal",
                               "Add owner to application", "Add owner to service principal", "Add app role assignment to service principal",
                               "Consent to application")
| extend InitiatedByApp = tostring(InitiatedBy.app.displayName), InitiatedByUser = tostring(InitiatedBy.user.userPrincipalName),
         InitiatedIP = coalesce(tostring(InitiatedBy.app.ipAddress), tostring(InitiatedBy.user.ipAddress))
| mv-expand TR = TargetResources
| extend Target = tostring(TR.displayName), TargetId = tostring(TR.id), Props = tostring(TR.modifiedProperties)
| extend Expiry2028 = Props has "2028", Expiry2027Jan = Props has "2027-01"
| project TimeGenerated, OperationName, Target, TargetId, InitiatedByApp, InitiatedByUser, InitiatedIP, Expiry2028, Expiry2027Jan, Props
| order by isnotempty(InitiatedByApp) desc, Expiry2028 desc, TimeGenerated asc
```

```kql
// 2. Sign-ins that used a credential key ID that was ADDED since Dec 17 (Microsoft's key-ID match) - the rotation-proof backdoor check
let added = AuditLogs
| where TimeGenerated > datetime(2026-12-17)
| where OperationName has_any ("Add service principal credentials", "Certificates and secrets management")
| mv-expand TR = TargetResources
| mv-expand MP = TR.modifiedProperties
| where tostring(MP.displayName) in ("KeyDescription", "FederatedIdentityCredentials", "KeyIdentifier") or tostring(MP.newValue) has "KeyIdentifier="
| extend KeyIds = extract_all(@"KeyIdentifier=([0-9a-fA-F-]{36})", tostring(MP.newValue))
| mv-expand KeyId = KeyIds to typeof(string)
| summarize AddedAt=min(TimeGenerated), AddedBy=any(tostring(InitiatedBy.app.displayName)) by KeyId, App=tostring(TR.displayName);
AADServicePrincipalSignInLogs
| where TimeGenerated > datetime(2026-12-17) and ResultType == "0"
| join kind=inner added on $left.ServicePrincipalCredentialKeyId == $right.KeyId
| summarize FirstUse=min(TimeGenerated), LastUse=max(TimeGenerated), Signins=count(), IPs=make_set(IPAddress, 20),
            Resources=make_set(ResourceDisplayName, 10) by ServicePrincipalName, AppId, KeyId, AddedAt, AddedBy
| order by FirstUse asc
```

```kql
// 3. Service principal sign-ins from Microsoft's 24 Storm-3429 IPs, or with scripted user agents, since Dec 17 (defanged - re-fang before running)
let storm3429 = dynamic(["43.129.162[.]44","43.132.115[.]221","43.132.131[.]52","43.132.192[.]10","43.132.193[.]105","43.132.198[.]185",
  "43.135.15[.]21","43.135.19[.]148","43.135.41[.]35","43.135.87[.]132","43.154.207[.]124","43.159.193[.]195","43.162.132[.]81",
  "43.162.133[.]89","43.162.217[.]241","101.32.72[.]225","101.32.76[.]2","101.32.202[.]214","101.32.207[.]229","119.28.10[.]96",
  "124.156.107[.]54","129.226.67[.]248","129.226.120[.]225","150.109.104[.]46"]);
AADServicePrincipalSignInLogs
| where TimeGenerated > datetime(2026-12-17)
| where IPAddress in (storm3429) or ResultType in ("7000215","7000222","700016","700027")
| summarize Success=countif(ResultType == "0"), Fails=countif(ResultType != "0"), Apps=dcount(AppId),
            AppNames=make_set(ServicePrincipalName, 20), KeyIds=make_set(ServicePrincipalCredentialKeyId, 20) by IPAddress
| extend IOC = IPAddress in (storm3429), SprayPattern = Apps >= 3 and Fails > 0
| where IOC or SprayPattern
| order by IOC desc, Success desc
```

```kql
// 4. Graph mailbox $search for credential terms and individual message body reads by apps (needs MicrosoftGraphActivityLogs)
MicrosoftGraphActivityLogs
| where TimeGenerated > datetime(2026-12-17) and ResponseStatusCode between (200 .. 299)
| where isempty(UserId)   // app-only token
| where RequestUri has "/messages" and (RequestUri has "$search" or RequestUri matches regex @"(?i)/messages/[A-Za-z0-9=_-]{20,}")
| extend SearchTerm = url_decode(extract(@"(?i)\$search=([^&]+)", 1, RequestUri))
| extend CredTerm = SearchTerm has_any ("password","passwd","secret","vpn","sql","connection string","api key","apikey")
| summarize Searches=countif(isnotempty(SearchTerm)), CredSearches=countif(CredTerm), MessageReads=countif(isempty(SearchTerm)),
            Terms=make_set(SearchTerm, 20), IPs=make_set(IPAddress, 10), UAs=make_set(UserAgent, 5) by AppId, ServicePrincipalId
| order by CredSearches desc, MessageReads desc
```

```kql
// 5. Azure: Key Vault listing, storage account key retrieval and AKS cluster-admin credential pulls by service principals since Dec 17
AzureActivity
| where TimeGenerated > datetime(2026-12-17)
| where OperationNameValue in~ ("MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION",
                                 "MICROSOFT.CONTAINERSERVICE/MANAGEDCLUSTERS/LISTCLUSTERADMINCREDENTIAL/ACTION",
                                 "MICROSOFT.CONTAINERSERVICE/MANAGEDCLUSTERS/LISTCLUSTERUSERCREDENTIAL/ACTION",
                                 "MICROSOFT.KEYVAULT/VAULTS/READ", "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE")
| extend Caller = tostring(Caller), IsApp = Caller matches regex @"^[0-9a-fA-F-]{36}$"
| summarize Ops=count(), Operations=make_set(OperationNameValue), Resources=make_set(_ResourceId, 20), IPs=make_set(CallerIpAddress, 10)
            by Caller, IsApp
| order by IsApp desc, Ops desc
// Key Vault data plane: AzureDiagnostics | where ResourceProvider == "MICROSOFT.KEYVAULT" and OperationName in ("SecretList","SecretGet","KeyList","CertificateList")
```

## CrowdStrike Falcon (CQL)

```
// Falcon Identity Protection / Entra connector: authentications from Storm-3429 IPs (adjust field name to your connector; defanged - re-fang before running)
#event_simpleName=/^(ActiveDirectory|SsoUserLogon|UserLogon|IdpEntityRisk)/
| in(field="SourceEndpointIpAddress", values=["43.129.162[.]44","43.132.115[.]221","43.132.131[.]52","43.132.192[.]10","43.132.193[.]105","43.132.198[.]185","43.135.15[.]21","43.135.19[.]148","43.135.41[.]35","43.135.87[.]132","43.154.207[.]124","43.159.193[.]195","43.162.132[.]81","43.162.133[.]89","43.162.217[.]241","101.32.72[.]225","101.32.76[.]2","101.32.202[.]214","101.32.207[.]229","119.28.10[.]96","124.156.107[.]54","129.226.67[.]248","129.226.120[.]225","150.109.104[.]46"])
| table([@timestamp, #event_simpleName, UserName, SourceEndpointIpAddress, ComputerName])
```

```
// Falcon Cloud Security / Azure activity ingested to LogScale: storage key and AKS admin credential pulls (adjust #repo / field names to your Azure connector)
#repo=/azure|cloud/i
| operationName.value=/storageAccounts\/listKeys|managedClusters\/listClusterAdminCredential|managedClusters\/listClusterUserCredential/i
| groupBy([caller, operationName.value, resourceId, callerIpAddress], function=count())
```

```
// Endpoints using credentials pulled from mail: kubectl / az / sqlcmd / VPN clients launched with new config files after Dec 17
#event_simpleName=ProcessRollup2
| FileName=/^(kubectl|az|sqlcmd|sqlplus|openvpn|vpncli|psql|azcopy)(\.exe)?$/i
| CommandLine=/(--kubeconfig|admin|AccountKey=|-P\s|password|\.ovpn)/i
| groupBy([ComputerName, UserName, FileName], function=[min(@timestamp, as=first_seen), max(@timestamp, as=last_seen), collect(CommandLine, limit=5)])
```

## Notes

Rotating the Ivanti integration secrets is necessary but not sufficient. For every app and service principal: remove any secret or certificate you did not add since Dec 17 (look hard at secrets expiring Dec 2028 and certificates expiring Jan 2027), disable (do not delete) affected service principals to keep evidence, and remember issued tokens stay valid 60–90 minutes. Rotate storage account keys, AKS admin credentials and Key Vault contents if query 5 hits, and rotate every password, VPN, SQL and API secret found in mailboxes that were searched (query 4). Apply Conditional Access for workload identities to single-tenant apps and scope mailbox access with RBAC for Applications in Exchange Online. Pair with CD-166 (initial secret abuse) and CD-161 (machine-speed AI-agent activity). Test in your environment first.
