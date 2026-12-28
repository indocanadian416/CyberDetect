# CD-188 · MSPbots Breach: Attackers Abusing MSP Partner-Granted Access (MSPbots Entra OAuth App and Stored Integration Secrets; Kaseya and Huntress Revoke Access): MSPbots Service-Principal Sign-Ins and Graph Reads, Headless Python-urllib Activity on Consented Apps, New App Credentials / Consent Grants / Mail Rules Since Dec 23
| | |
|---|---|
| **Hunts for** | Abuse of access that IT service providers granted to the **MSPbots** reporting / automation platform. MSPbots confirmed a breach (vendor discovery **Dec 24**, CEO disclosure **Dec 25 16:49 UTC**); attackers used the access partners had granted, including Microsoft Entra / Microsoft 365 app consent and stored PSA / RMM integration secrets. **Kaseya disabled MSPbots access and urged partners to revoke it (Dec 26-27)**; Huntress reportedly shut off more than 1,000 MSPbots applications. Guardz (Dec 27) saw the MSPbots service principal reading Planner plan lists under an administrator's identity at ~150 reads/hour for 13 days (Dec 13-25) and an app update in a second tenant by a `Python-urllib` client on Dec 25. Organisations whose IT, OT or shared services are run by an MSP (carve-outs, transition-service agreements) inherit this exposure even if they never bought MSPbots themselves. |
| **Threat / CVE** | MSPbots third-party platform breach (no CVE; trusted-relationship / OAuth app abuse). Sources: Guardz, "MSPbots Breach: One Microsoft 365 Tenant on a Schedule" (Dec 27); Forewarn / Kaseya partner notice (Dec 26); globalhackmap daily brief (Dec 27). |
| **MITRE ATT&CK** | T1199 Trusted Relationship, T1550.001 Application Access Token, T1528 Steal Application Access Token, T1098.001 Additional Cloud Credentials, T1213 Data from Information Repositories, T1114.003 Email Forwarding Rule |
| **Category** | Initial Access / Persistence (MSP Supply Chain, Microsoft 365 / Entra ID) |
| **First published** | 2026-12-28 |

> **Defanged IOCs:** every IP in this file, including inside the KQL and CQL queries, is defanged (`[.]`). Replace `[.]` with `.` before running the searches.
>
> Indicators below are as published by Guardz. **192.34.22[.]4** (with `Python-urllib/3.6`) is described as MSPbots' own egress address: activity from it shows the app was used, not that the use was malicious. 173.211.46[.]148 is high confidence; 118.179.136[.]122 only if a sign-in succeeded. The three ranges are low confidence (likely proxies): do not block on them alone. Intel MCP ip_lookup (Dec 28): 192.34.22[.]4 = AS2734 CoreSite (US), not DROP-listed; 173.211.46[.]148 = AS212238 CDNEXT Datacamp, not DROP-listed; 118.179.136[.]122 = AS23956 AmberIT (BD), not DROP-listed. Replace `<MSPBOTS_APP_ID>` with the application ID of the MSPbots enterprise app in your tenant (Entra admin centre > Enterprise applications).

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. MSPbots service principal sign-ins and the published IPs (defanged - re-fang before running)
let ips = dynamic(["192.34.22[.]4","173.211.46[.]148","118.179.136[.]122"]);
let ranges = dynamic(["102.206.48[.]0/22","150.40.118[.]0/23","31.58.214[.]0/24"]);
union isfuzzy=true AADServicePrincipalSignInLogs, SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| where AppDisplayName has "MSPbots" or ServicePrincipalName has "MSPbots" or AppId == "<MSPBOTS_APP_ID>"
     or IPAddress in (ips) or ipv4_is_in_any_range(IPAddress, ranges)
| summarize SignIns=count(), First=min(TimeGenerated), Last=max(TimeGenerated), Results=make_set(ResultType), UAs=make_set(UserAgent, 5)
    by AppDisplayName, AppId, IPAddress, UserPrincipalName
| order by Last desc
```

```kql
// 2. What the app read: Graph activity by the MSPbots app (Planner, mail, files, directory) (defanged - re-fang before running)
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(30d)
| where AppId == "<MSPBOTS_APP_ID>" or IPAddress in ("192.34.22[.]4","173.211.46[.]148","118.179.136[.]122") or UserAgent has "Python-urllib"
| extend Area = extract(@"/v1\.0/([^/?]+)", 1, RequestUri)
| summarize Calls=count(), Areas=make_set(Area, 20), Methods=make_set(RequestMethod) by AppId, IPAddress, UserAgent, bin(TimeGenerated, 1d)
| order by TimeGenerated desc
```

```kql
// 3. Persistence after Dec 23: new app secrets / certs, consent grants, role assignments, inbox or transport rules
AuditLogs
| where TimeGenerated > datetime(2026-12-23)
| where OperationName in~ ("Add service principal credentials","Update application – Certificates and secrets management ","Consent to application","Add delegated permission grant","Add app role assignment to service principal","Add member to role","Update application","Remove service principal")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), ActorIP = tostring(InitiatedBy.user.ipAddress)
| project TimeGenerated, OperationName, Actor, ActorIP, Target=tostring(TargetResources[0].displayName), Result
| union (OfficeActivity | where TimeGenerated > datetime(2026-12-23) | where Operation in~ ("New-InboxRule","Set-InboxRule","New-TransportRule","Set-Mailbox","Add-MailboxPermission") | project TimeGenerated, OperationName=Operation, Actor=UserId, ActorIP=ClientIP, Target=OfficeObjectId, Result=ResultStatus)
| order by TimeGenerated desc
```

## CrowdStrike Falcon (CQL)

```
// Falcon Identity / Shield or ingested Entra sign-in logs: MSPbots app or published IPs (defanged - re-fang before running)
#repo=* (AppDisplayName=/MSPbots/i OR AppId="<MSPBOTS_APP_ID>" OR SourceIP=/^(192\.34\.22[.]4|173\.211\.46[.]148|118\.179\.136[.]122)$/ OR cidr(SourceIP, subnet=["102.206.48[.]0/22","150.40.118[.]0/23","31.58.214[.]0/24"]))
| groupBy([AppDisplayName, SourceIP, UserPrincipalName], function=[count(as=events), min(@timestamp, as=first), max(@timestamp, as=last)])
```

```
// Endpoints / servers talking to the published IPs (RMM / PSA servers holding MSPbots integrations) (defanged - re-fang before running)
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4=/^(192\.34\.22[.]4|173\.211\.46[.]148|118\.179\.136[.]122)$/ OR cidr(RemoteAddressIP4, subnet=["102.206.48[.]0/22","150.40.118[.]0/23","31.58.214[.]0/24"])
| groupBy([ComputerName, ContextBaseFileName, RemoteAddressIP4, RemotePort], function=count(as=conns))
```

## Notes

Ask every MSP / service provider (IT, OT support, shared services) whether they use MSPbots and whether its app or API keys touched your tenant, PSA or RMM. Export then remove the MSPbots enterprise app and grants in each tenant; rotate PSA / RMM / M365 secrets it held; revoke sessions of admins whose identity the app used. Inventory all third-party apps with delegated admin or application permissions. Correlate by application ID, not only IP. Test in your environment first.
