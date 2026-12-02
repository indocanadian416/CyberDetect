# CD-083 · Agentic Offensive Frameworks at Machine Speed: Spray Burst, First Success, Then App Credentials or Privileged Role Within Hours (CISA AOF Alert, Nov 30)
| | |
|---|---|
| **Hunts for** | The identity end of the intrusions CISA says it has "observed and responded to" across federal, state/local and critical-infrastructure organisations using LLM-driven toolkits (ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI): one source or a small rotating pool generating hundreds of failed sign-ins per minute across many accounts, a success, and then within hours a new app secret/certificate, a self-assigned privileged role, or Microsoft Graph enumeration by the same user. The time gap is the signal: humans take days, agents take minutes to hours. |
| **Threat / CVE** | No single CVE. CISA alert of Nov 30, 2026 (reported by Cybersecurity Dive, The Register and CyberScoop on Dec 1): the frameworks do not create new techniques but raise "speed and scale"; mitigations are reduced internet exposure, fast patching, phishing-resistant MFA, segmentation and least privilege. Builds on CD-040, CD-045 to CD-049 (ARTEX set). |
| **MITRE ATT&CK** | T1110.003 Brute Force: Password Spraying, T1078.004 Valid Accounts: Cloud Accounts, T1098.001 Account Manipulation: Additional Cloud Credentials, T1098.003 Additional Cloud Roles, T1087.004 Account Discovery: Cloud Account |
| **Category** | Initial Access / Credential Access |
| **First published** | 2026-12-02 (Daily Threat Review: Energy and Mining) |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Machine-speed spray: >100 failures/min or >50 distinct users in 5 min from one IP, followed by any success
let Sprays = SigninLogs
  | where TimeGenerated > ago(7d) and ResultType != "0"
  | summarize Fails=count(), Users=dcount(UserPrincipalName) by IPAddress, bin(TimeGenerated, 5m)
  | where Fails > 500 or Users > 50
  | summarize SprayStart=min(TimeGenerated), PeakFails=max(Fails), PeakUsers=max(Users) by IPAddress;
SigninLogs
| where TimeGenerated > ago(7d) and ResultType == "0"
| join kind=inner Sprays on IPAddress
| where TimeGenerated between (SprayStart .. SprayStart + 6h)
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, PeakFails, PeakUsers, SprayStart, ConditionalAccessStatus
```

```kql
// 2. Same user adds app credentials or gets a privileged role within 6 hours of a risky/first-seen sign-in
let Risky = SigninLogs
  | where TimeGenerated > ago(7d) and ResultType == "0"
  | where RiskLevelDuringSignIn in ("medium","high") or (isnotempty(RiskEventTypes_V2) and RiskEventTypes_V2 != "[]")
  | project SignIn=TimeGenerated, UPN=tolower(UserPrincipalName), IPAddress;
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has_any ("Add service principal credentials","Certificates and secrets management","Add member to role","Add eligible member to role","Add app role assignment","Consent to application")
| extend UPN = tolower(tostring(InitiatedBy.user.userPrincipalName))
| join kind=inner Risky on UPN
| where TimeGenerated between (SignIn .. SignIn + 6h)
| project TimeGenerated, UPN, OperationName, Target=tostring(TargetResources[0].displayName), SignIn, IPAddress, MinutesAfter=datetime_diff("minute", TimeGenerated, SignIn)
| order by MinutesAfter asc
```

## CrowdStrike Falcon (CQL)

```
// Falcon Identity / NG-SIEM: failed-auth bursts from one source across many accounts (5-minute buckets)
#event_simpleName=/^(UserLogonFailed2|ActiveDirectoryAuthenticationFailure)$/
| bucket(span=5m, field=[RemoteAddressIP4], function=[count(as=Fails), count(UserName, distinct=true, as=Users)])
| Fails > 300 OR Users > 50
| sort(Fails, order=desc)
```

```
// Entra ID audit data in NG-SIEM: app credential or role grants
#Vendor=microsoft #event.module=entraid
| event.action=/(Add service principal credentials|Add member to role|Consent to application|Certificates and secrets management)/i
| groupBy([user.name, event.action, source.ip], function=[count(), min(@timestamp, as=First)])
```

## Notes

Thresholds are deliberately high to pick out tool-driven bursts; lower them for small tenants. Smart Lockout hides some failures, so also check `AADNonInteractiveUserSignInLogs`. The CrowdStrike Entra ID query depends on how your NG-SIEM parser names fields; adjust `#event.module` and `event.action`. Expect noise from authorised red teams and vulnerability scanners: exclude their IPs. Run with CD-079 (portal exploitation bursts) and the ARTEX set CD-045 to CD-049.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
