# CD-092 · Device-Code Phishing to Rogue Entra Device Registration (Huntress "MH-" Campaign): MH- Device Names, ROADtools Builds, Device-Code Sign-In Then Registration Within 30 Minutes and Scripted Sign-In IPs
| | |
|---|---|
| **Hunts for** | A device-code phishing campaign tracked by Huntress (Dec 3) that registered 468 rogue Entra ID devices across 305 organizations in November. Victims approve an attacker's device code behind a fake "Adobe-protected NDA" lure; the token is redeemed by `python-requests/2.32.5`, a Windows device named `MH-` + 16 hex characters with build 10.0.19041.928 (ROADtools default) is registered, and the attacker then reads OneDrive, SharePoint and Exchange. The Primary Refresh Token tied to the rogue device survives a password reset, so the device itself must be found and deleted. Activity ran on weekdays; device-code sign-ins came through residential proxies, so IP blocking alone will not stop it. |
| **Threat / CVE** | No CVE. Same technique chain as Storm-2372; no named actor. Defender raised "User session compromised by device code phishing" on 25 of 47 victims visible to Huntress. |
| **MITRE ATT&CK** | T1566.002 Phishing: Spearphishing Link, T1528 Steal Application Access Token, T1098.005 Account Manipulation: Device Registration, T1550.001 Use Alternate Authentication Material: Application Access Token, T1078.004 Valid Accounts: Cloud Accounts, T1090.002 Proxy: External Proxy |
| **Category** | Identity / Credential Access |
| **First published** | 2026-12-04 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Rogue device registrations: MH- names, GraphSpy default, ROADtools / tool-default OS builds
AuditLogs
| where TimeGenerated > ago(60d)
| where OperationName in ("Add device","Register device")
| extend DeviceName = tostring(TargetResources[0].displayName),
         Props = tostring(TargetResources[0].modifiedProperties),
         Initiator = tostring(InitiatedBy.user.userPrincipalName)
| where DeviceName matches regex @"^MH-[0-9A-F]{16}$" or DeviceName == "GraphSpy-Device"
   or Props has_any ("10.0.19041.928","10.0.19045.2006")
| project TimeGenerated, OperationName, DeviceName, Initiator, Props
| order by TimeGenerated desc
```

```kql
// 2. Device-code sign-in followed by a device registration by the same user within 30 minutes
let DeviceCode = SigninLogs
    | where TimeGenerated > ago(60d)
    | where AuthenticationProtocol =~ "deviceCode" and ResultType == 0
    | project CodeTime=TimeGenerated, UserPrincipalName, CodeIP=IPAddress, AppDisplayName, UserAgent;
AuditLogs
| where TimeGenerated > ago(60d)
| where OperationName in ("Add device","Register device")
| extend UserPrincipalName = tostring(InitiatedBy.user.userPrincipalName),
         DeviceName = tostring(TargetResources[0].displayName)
| project RegTime=TimeGenerated, UserPrincipalName, DeviceName
| join kind=inner DeviceCode on UserPrincipalName
| where RegTime between (CodeTime .. CodeTime + 30m)
| project CodeTime, RegTime, UserPrincipalName, DeviceName, CodeIP, AppDisplayName, UserAgent
```

```kql
// 3. Sign-ins from the campaign's scripted sign-in IPs or with its user agents (interactive + non-interactive)
let CampaignIPs = dynamic(["181.214.147.42","92.62.251.249","37.252.11.196","146.103.38.149","193.109.193.166"]);
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(60d)
| where IPAddress in (CampaignIPs) or ipv4_is_in_range(IPAddress, "181.214.147.0/24")
   or UserAgent has "python-requests/2.32.5" or UserAgent startswith "Dsreg/10.0"
| summarize SignIns=count(), Apps=make_set(AppDisplayName, 10), IPs=make_set(IPAddress, 10), First=min(TimeGenerated), Last=max(TimeGenerated) by UserPrincipalName, UserAgent
```

## CrowdStrike Falcon (CQL)

```
// NG-SIEM / Entra ID connector: sign-ins from the campaign IPs (181.214.147.0/24 is on Spamhaus DROP)
#repo=*
| in(field="source.ip", values=["181.214.147.42","92.62.251.249","37.252.11.196","146.103.38.149","193.109.193.166"])
| groupBy([user.name, source.ip, user_agent.original], function=[count(), min(@timestamp, as=First), max(@timestamp, as=Last)])
```

```
// NG-SIEM / Entra ID connector: token redemption and device registration user agents
#repo=*
| user_agent.original=/python-requests\/2\.32\.5|^Dsreg\/10\.0/i
| groupBy([user.name, source.ip, user_agent.original], function=[count(), min(@timestamp, as=First)])
```

## Indicators (copy-ready)

| Indicator | Role | Verdict |
|---|---|---|
| 181.214.147.42 (AS213772, PL) | Scripted sign-ins; /24 on Spamhaus DROP (SBL693543) | Confirmed malicious, high |
| 92.62.251.249 (AS215703, PL) | Scripted sign-ins | Confirmed malicious, medium |
| 37.252.11.196 (AS200088, PL) | Scripted sign-ins | Confirmed malicious, medium |
| 146.103.38.149 (AS213772, LT) | Scripted sign-ins | Confirmed malicious, medium |
| 193.109.193.166 (AS212238, PL) | Current scripted sign-in IP (ongoing) | Confirmed malicious, medium |
| `^MH-[0-9A-F]{16}$`, build 10.0.19041.928, `python-requests/2.32.5`, `Dsreg/10.0` | Device and tool artefacts | Confirmed malicious pattern |

## Notes

Delete any rogue device **before** resetting the user's password or revoking sessions; the device's PRT otherwise keeps working. Then revoke refresh tokens, reset credentials and review mailbox rules and OneDrive/SharePoint access. Block the device-code flow with Conditional Access wherever it is not needed, and require MFA to register or join devices. `DESKTOP-` names with tool-default builds need context before calling them malicious. IPs go stale quickly; re-check before blocking.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
