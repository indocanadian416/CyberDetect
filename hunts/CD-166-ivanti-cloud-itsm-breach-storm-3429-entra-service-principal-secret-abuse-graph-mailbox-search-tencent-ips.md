# CD-166 · Ivanti Cloud ITSM Breach and Microsoft Storm-3429 (Dec 17–22): Stolen ITSM Integration Secrets Used Against Entra ID Tenants: Service Principal Sign-ins from Tencent Cloud IPs, Invalid-Secret Failures Then Success, Graph Directory Reconnaissance, Mailbox Searches, New App Credentials
| | |
|---|---|
| **Hunts for** | Abuse of application credentials that customers stored in Ivanti's cloud IT Service Management (ITSM) service. Ivanti says suspicious activity began Dec 17 in its WAZ environment; an AI-assisted automated intrusion (Ivanti names ARTEX tooling) reached a database of integration credentials (Exchange, Microsoft Graph, Entra ID, LDAP/AD, ADFS/SAML, SAP, Salesforce, GitHub, SFTP, AI API keys and more). From Dec 19 Microsoft saw an actor it tracks as **Storm-3429** use those secrets to sign in as Ivanti service principals, query Microsoft Graph, search mailboxes and add persistence, with no interactive user sign-in and therefore no MFA. Ivanti suspended all cloud ITSM landscapes globally on Dec 21 (03:22 UTC); still down on Dec 22 with no restoration time. Ivanti says a "handful" of customers (one FAQ says one) were affected and published 23 suspect IPs, all in Tencent Cloud (AS132203, Hong Kong). |
| **Threat / CVE** | No CVE or zero-day per Ivanti. Unrelated but same product: CVE-2026-126124 (Ivanti ITSM deserialization RCE, CVSS 10.0, EPSS 0.039, not KEV, patched Dec 8 on-prem; cloud fixed Nov 8). Sources: Ivanti ITSM Security Incident KB; Microsoft Threat Intelligence (X, Dec 21; Defender XDR Threat Analytics 60be2058-4745-4053-bd6c-84acb4b10350); The Hacker News (Dec 21 and Dec 22); Nomios UK SOC findings (Dec 21); Rescana; BreachNews. |
| **IOCs** | 23 IPs published by Ivanti as suspected malicious (Tencent Cloud, HK). Intel MCP on Dec 22: AS132203 Tencent, datacenter, not on Spamhaus DROP. Shared cloud space: an IP match is a lead, not proof. User agent `python-requests/2.31.0` noted by Ivanti but not an IOC on its own. Error `AADSTS7000215` (invalid client secret) after rotation is a lead. |
| **MITRE ATT&CK** | T1199 Trusted Relationship, T1078.004 Valid Accounts: Cloud Accounts, T1087.004 Account Discovery: Cloud Account, T1526 Cloud Service Discovery, T1114.002 Remote Email Collection, T1098.001 Additional Cloud Credentials, T1119 Automated Collection |
| **Category** | Initial Access / Collection (SaaS Supply Chain, Identity) |
| **First published** | 2026-12-22 |

> **Defanged IOCs:** every IP in this file, including inside the KQL and CQL queries, is defanged (`[.]`). Replace `[.]` with `.` before running the searches.

> Replace `<ITSM_APP_IDS>` with the application (client) IDs of every Entra app your Ivanti / HEAT / ISM / Neurons ITSM integrations use. Graph activity and mailbox audit queries need Microsoft Graph activity logs and Purview Audit enabled before the activity.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Service principal sign-ins from Ivanti's 23 suspect IPs, or any ITSM-named app, since Dec 17 (defanged - re-fang before running)
let ivanti_iocs = dynamic(["43.129.162[.]44","43.132.115[.]221","43.132.131[.]52","43.132.192[.]10","43.132.193[.]105","43.132.198[.]185",
  "43.135.15[.]21","43.135.19[.]148","43.135.41[.]35","43.135.87[.]132","43.154.207[.]124","43.159.193[.]195","43.162.132[.]81",
  "43.162.133[.]89","43.162.217[.]241","101.32.72[.]225","101.32.76[.]2","101.32.202[.]214","101.32.207[.]229","119.28.10[.]96",
  "124.156.107[.]54","129.226.67[.]248","150.109.104[.]46"]);
let itsm_apps = dynamic(["<ITSM_APP_IDS>"]);
AADServicePrincipalSignInLogs
| where TimeGenerated > datetime(2026-12-17)
| where IPAddress in (ivanti_iocs) or AppId in (itsm_apps)
     or ServicePrincipalName has_any ("ivanti","heat","ism","neurons","service desk","servicedesk")
| extend Country = tostring(parse_json(LocationDetails).countryOrRegion)
| summarize First=min(TimeGenerated), Last=max(TimeGenerated), Signins=count(), Fails=countif(ResultType != "0"),
            IPs=make_set(IPAddress, 20), Countries=make_set(Country), Resources=make_set(ResourceDisplayName, 10)
            by ServicePrincipalName, AppId
| extend IOCHit = array_length(set_intersect(IPs, ivanti_iocs)) > 0
| order by IOCHit desc, Fails desc
```

```kql
// 2. Invalid client secret (7000215 / 7000222) followed by a success from a new IP for the same app
let fails = AADServicePrincipalSignInLogs
| where TimeGenerated > ago(10d) and ResultType in ("7000215","7000222")
| project FailTime=TimeGenerated, AppId, FailIP=IPAddress;
let baseline = AADServicePrincipalSignInLogs
| where TimeGenerated between (ago(40d) .. ago(10d)) and ResultType == "0"
| summarize KnownIPs=make_set(IPAddress, 200) by AppId;
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(10d) and ResultType == "0"
| join kind=inner fails on AppId
| where TimeGenerated between (FailTime .. FailTime + 6h)
| join kind=leftouter baseline on AppId
| where isnull(KnownIPs) or not(set_has_element(KnownIPs, IPAddress))
| project TimeGenerated, ServicePrincipalName, AppId, IPAddress, FailIP, FailTime, ResourceDisplayName
```

```kql
// 3. Persistence: new secrets / certificates / owners / consents on apps and service principals since Dec 17
AuditLogs
| where TimeGenerated > datetime(2026-12-17)
| where OperationName has_any ("Update application – Certificates and secrets management", "Add service principal credentials",
        "Add owner to application", "Add owner to service principal", "Consent to application",
        "Add app role assignment to service principal", "Add delegated permission grant", "Add application")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
         ActorIP = coalesce(tostring(InitiatedBy.user.ipAddress), tostring(InitiatedBy.app.ipAddress)),
         Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, ActorIP, Target, Result
| order by TimeGenerated desc
```

```kql
// 4. Graph reconnaissance and mailbox reads by ITSM apps or from IOC IPs (needs MicrosoftGraphActivityLogs; defanged - re-fang before running)
let ivanti_iocs = dynamic(["43.129.162[.]44","43.132.115[.]221","43.132.131[.]52","43.132.192[.]10","43.132.193[.]105","43.132.198[.]185",
  "43.135.15[.]21","43.135.19[.]148","43.135.41[.]35","43.135.87[.]132","43.154.207[.]124","43.159.193[.]195","43.162.132[.]81",
  "43.162.133[.]89","43.162.217[.]241","101.32.72[.]225","101.32.76[.]2","101.32.202[.]214","101.32.207[.]229","119.28.10[.]96",
  "124.156.107[.]54","129.226.67[.]248","150.109.104[.]46"]);
let itsm_apps = dynamic(["<ITSM_APP_IDS>"]);
MicrosoftGraphActivityLogs
| where TimeGenerated > datetime(2026-12-17)
| where IPAddress in (ivanti_iocs) or AppId in (itsm_apps)
| extend Area = case(RequestUri has_any ("/messages","/mailFolders","/search/query"), "Mail",
                     RequestUri has_any ("/users","/groups","/directoryRoles","/organization"), "Directory",
                     RequestUri has_any ("/applications","/servicePrincipals"), "Apps", "Other")
| summarize Calls=count(), Areas=make_set(Area), Sample=make_set(RequestUri, 10), UAs=make_set(UserAgent, 5)
            by AppId, ServicePrincipalId, IPAddress, bin(TimeGenerated, 1h)
| where Calls > 50 or set_has_element(Areas, "Mail") or set_has_element(Areas, "Apps")
```

```kql
// 5. Mailbox access by applications (Purview / Exchange audit)
OfficeActivity
| where TimeGenerated > datetime(2026-12-17)
| where Operation in ("MailItemsAccessed","SearchQueryInitiatedExchange","Send","SendAs")
| where isnotempty(AppId) or ClientInfoString has "python-requests"
| summarize Ops=count(), Mailboxes=dcount(MailboxOwnerUPN), Sample=make_set(MailboxOwnerUPN, 10) by AppId, ClientIP, Operation
| order by Mailboxes desc
```

## CrowdStrike Falcon (CQL)

```
// Falcon Identity Protection / Entra ID connector: authentications from Ivanti's suspect IPs (adjust the IP field name to your connector; defanged - re-fang before running)
#event_simpleName=/^(ActiveDirectory|SsoUserLogon|UserLogon|IdpEntityRisk)/
| in(field="SourceEndpointIpAddress", values=["43.129.162[.]44","43.132.115[.]221","43.132.131[.]52","43.132.192[.]10","43.132.193[.]105","43.132.198[.]185","43.135.15[.]21","43.135.19[.]148","43.135.41[.]35","43.135.87[.]132","43.154.207[.]124","43.159.193[.]195","43.162.132[.]81","43.162.133[.]89","43.162.217[.]241","101.32.72[.]225","101.32.76[.]2","101.32.202[.]214","101.32.207[.]229","119.28.10[.]96","124.156.107[.]54","129.226.67[.]248","150.109.104[.]46"])
| table([@timestamp, #event_simpleName, UserName, SourceEndpointIpAddress, ComputerName])
```

```
// Endpoints or on-prem ITSM servers talking to the suspect IPs (on-prem ITSM: also check Anonymous User abuse; defanged - re-fang before running)
#event_simpleName=NetworkConnectIP4
| in(field="RemoteAddressIP4", values=["43.129.162[.]44","43.132.115[.]221","43.132.131[.]52","43.132.192[.]10","43.132.193[.]105","43.132.198[.]185","43.135.15[.]21","43.135.19[.]148","43.135.41[.]35","43.135.87[.]132","43.154.207[.]124","43.159.193[.]195","43.162.132[.]81","43.162.133[.]89","43.162.217[.]241","101.32.72[.]225","101.32.76[.]2","101.32.202[.]214","101.32.207[.]229","119.28.10[.]96","124.156.107[.]54","129.226.67[.]248","150.109.104[.]46"])
| table([@timestamp, ComputerName, UserName, ContextBaseFileName, RemoteAddressIP4, RemotePort])
```

```
// Scripted clients using python-requests on servers that host integrations (context, not an IOC)
#event_simpleName=ProcessRollup2
| CommandLine=/python.*(graph\.microsoft\.com|login\.microsoftonline\.com|requests)/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])
```

## Notes

Rotate every secret that was ever entered into Ivanti cloud ITSM now; do not wait for the service to return. Ivanti's order: Email & collaboration, then Identity & access management, then the rest (SAP, Salesforce, GitHub, SFTP, database imports, AI keys). Delete old secrets only after replacements work, then watch for `AADSTS7000215` from unknown IPs. Apply Conditional Access for workload identities so ITSM apps can only sign in from expected ranges, trim Graph permissions (Mail.ReadWrite, Mail.Send, Directory.Read.All) and scope mailbox access with an Exchange Application Access Policy. On-prem ITSM: disable Anonymous User access. Graph calls can show Microsoft addresses rather than the attacker's. Pair with CD-161 (machine-speed AI-agent activity). Test in your environment first.
