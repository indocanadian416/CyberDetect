# CD-071 · FortiGate Credential Reuse ("FortiBleed"): Spray-then-Success on Admin and SSL VPN, New Admin Accounts and Config Pulls
| | |
|---|---|
| **Hunts for** | Abuse of internet-facing FortiGate management and SSL VPN with reused or leaked credentials: many failed admin or VPN logins followed by a success, one source testing many usernames, successful logins from first-seen IPs, creation or elevation of admin accounts, configuration changes or backups soon after an unusual login, and downstream Windows logons from the VPN address pool. |
| **Threat / CVE** | "FortiBleed" (June 2026 reporting cluster; not a CVE): credential reuse plus brute force against FortiGate. Qualys names CVE-2026-24858 and CVE-2025-59718 (FortiCloud SSO bypasses) as likely credential sources. WSJ via TechCrunch (2026-11-24): US officials suspect Iran in as many as 50 hacks of oil, LNG and chemical tankers, possibly using FortiBleed access; the count is unconfirmed. Relevant to utilities and pipeline operators that run FortiGate at the IT/OT edge. |
| **MITRE ATT&CK** | T1110.003 Password Spraying, T1110.004 Credential Stuffing, T1078 Valid Accounts, T1133 External Remote Services, T1098 Account Manipulation, T1602 Data from Configuration Repository |
| **Category** | Initial Access / Network Infrastructure |
| **First published** | 2026-11-29 (Daily Threat Review: Energy and Mining) |

## Microsoft Sentinel (KQL)

```kql
// 1. Spray-then-success against FortiGate admin and SSL VPN (Fortinet CEF in CommonSecurityLog)
// Log IDs: 0100032001 admin login ok, 0100032002 admin login failed, 0101039426 SSL VPN login failed.
// Confirm the IDs for your FortiOS version; also matched on text as a fallback.
CommonSecurityLog
| where TimeGenerated > ago(14d)
| where DeviceVendor == "Fortinet"
| where DeviceEventClassID in ("0100032001","0100032002","0101039426","0101039424")
     or Activity has_any ("login","ssl-login","ssl-web")
| extend Failed = DeviceEventClassID in ("0100032002","0101039426") or Message has "fail" or DeviceAction has "fail"
| summarize Fails=countif(Failed), Success=countif(not(Failed)), Users=dcount(DestinationUserName),
            UserList=make_set(DestinationUserName, 10), First=min(TimeGenerated)
          by SourceIP, DeviceName, bin(TimeGenerated, 1h)
| where (Fails >= 10 and Success >= 1) or Users >= 5
| order by Fails desc
```

```kql
// 2. Successful admin / VPN logins from source IPs not seen in the previous 30 days
let lookback = CommonSecurityLog
  | where TimeGenerated between (ago(44d) .. ago(14d)) | where DeviceVendor == "Fortinet"
  | where DeviceEventClassID == "0100032001" or (Activity has "login" and not(Message has "fail"))
  | distinct SourceIP;
CommonSecurityLog
| where TimeGenerated > ago(14d) | where DeviceVendor == "Fortinet"
| where DeviceEventClassID == "0100032001" or (Activity has "login" and not(Message has "fail"))
| where SourceIP !in (lookback)
| project TimeGenerated, DeviceName, SourceIP, DestinationUserName, Activity, Message
```

```kql
// 3. Admin account changes, config backups or changes within 24h of a first-seen login
CommonSecurityLog
| where TimeGenerated > ago(14d) | where DeviceVendor == "Fortinet"
| where Message has_any ("system.admin","Add system.admin","Edit system.admin","backup","Configuration changed","local-in-policy","trusthost","user.local","vpn.ssl")
| project TimeGenerated, DeviceName, SourceIP, DestinationUserName, Activity, Message
| order by TimeGenerated desc
```

## CrowdStrike Falcon NG-SIEM (CQL)

```
// FortiGate login outcomes by source and user (Fortinet parser in Falcon Next-Gen SIEM)
#Vendor="fortinet"
| Vendor.logid=/^(0100032001|0100032002|0101039424|0101039426)$/
| groupBy([source.ip, user.name, Vendor.logid], function=count())
| sort(_count, order=desc)
```

```
// Admin account and configuration changes
#Vendor="fortinet"
| Vendor.msg=/system\.admin|backup|Configuration changed|local-in-policy|trusthost|vpn\.ssl/i
| groupBy([source.ip, user.name, Vendor.msg], function=count())
```

```
// Downstream: Windows network logons from the SSL VPN pool (replace the CIDR)
#event_simpleName=UserLogon LogonType=3
| cidr(RemoteAddressIP4, subnet="10.212.134.0/24")
| groupBy([UserName, ComputerName, RemoteAddressIP4], function=count())
```

## Notes

FortiBleed is a credential problem, not one vulnerability: patching alone does not close it. Rotate local admin and SSL VPN passwords, LDAP/RADIUS bind secrets and API tokens on any FortiGate that has been internet-reachable; enforce MFA; complete the PBKDF2 hash migration. 10.212.134.0/24 is FortiOS's default SSL VPN tunnel range; replace it with yours. Vessels and remote OT sites often forward no FortiGate logs to the SIEM; pull the logs from FortiAnalyzer or the device.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
