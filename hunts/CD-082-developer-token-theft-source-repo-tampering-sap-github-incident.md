# CD-082 · Developer Token Theft and Source-Repository Tampering: Unusual GitHub Token Use, Bulk Clones, Force-Pushes and Signing-Key Access (SAP GitHub Incident)
| | |
|---|---|
| **Hunts for** | The pattern reported in the SAP incident (SecurityWeek, Der Spiegel, Handelsblatt, Nov 27 to Dec 1): attackers using stolen employee authentication tokens to copy and alter source code on GitHub, after which the vendor rotated signing keys, restricted GitHub access and paused automated builds. In your own estate, hunts for (1) personal access tokens or OAuth/app tokens used from new IPs, ASNs or countries, (2) bulk repository clones or archive downloads by one identity, (3) force-pushes, branch-protection changes and new deploy keys, and (4) access to code-signing material or CI secrets from unusual hosts. Also useful for SAP-dependent teams checking that no unexpected SAP developer tooling or sample code was pulled into builds while SAP investigates. |
| **Threat / CVE** | No CVE. SAP confirmed suspicious activity and says it found no evidence of unauthorised access to customer business data; reports say tampered code has not been shown to reach customer deliveries. Actor not named; AI assistance alleged but unconfirmed. Unrelated: The Gentlemen listed SAP's Latin American operations in October. |
| **MITRE ATT&CK** | T1528 Steal Application Access Token, T1550.001 Use Alternate Authentication Material: Application Access Token, T1213.003 Data from Information Repositories: Code Repositories, T1195.002 Compromise Software Supply Chain, T1098.001 Additional Cloud Credentials, T1552.004 Unsecured Credentials: Private Keys |
| **Category** | Supply Chain / Credential Access |
| **First published** | 2026-12-02 (Daily Threat Review: Energy and Mining) |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. GitHub audit log (GitHub Enterprise connector): token use from a new country/ASN vs 30-day baseline
let lookback = 30d;
let baseline = GitHubAuditLogPolling_CL
  | where TimeGenerated between (ago(lookback) .. ago(1d))
  | summarize KnownCountries=make_set(tostring(actor_location_country_code_s), 20) by Actor=actor_s;
GitHubAuditLogPolling_CL
| where TimeGenerated > ago(1d)
| where isnotempty(programmatic_access_type_s) or action_s has_any ("git.clone","git.fetch","repo.download_zip","personal_access_token")
| extend Country = tostring(actor_location_country_code_s)
| join kind=leftouter baseline on $left.actor_s == $right.Actor
| where not(set_has_element(KnownCountries, Country))
| summarize Events=count(), Repos=dcount(repo_s), Actions=make_set(action_s, 10), IPs=make_set(actor_ip_s, 10) by actor_s, Country
| order by Repos desc
```

```kql
// 2. Bulk clone/download, force-push, protection and key changes in 1 hour
GitHubAuditLogPolling_CL
| where TimeGenerated > ago(7d)
| summarize Clones=countif(action_s in ("git.clone","repo.download_zip")),
            ForcePush=countif(action_s == "git.push" and tostring(forced_b) == "true"),
            Protect=countif(action_s startswith "protected_branch."),
            Keys=countif(action_s in ("public_key.create","repo.add_deploy_key","deploy_key.create","personal_access_token.request_created","oauth_authorization.create")),
            Repos=dcount(repo_s) by actor_s, bin(TimeGenerated, 1h)
| where Clones > 25 or Repos > 25 or ForcePush > 0 or Protect > 0 or Keys > 0
| order by TimeGenerated desc
```

```kql
// 3. Code-signing keys, CI secrets and git credential stores read by unusual processes
DeviceFileEvents
| where Timestamp > ago(14d)
| where FileName endswith ".pfx" or FileName endswith ".p12" or FileName endswith ".snk" or FileName in~ (".git-credentials","hosts.yml",".npmrc",".pypirc")
     or FolderPath has_any (@"\.config\gh\", "/.config/gh/", @"\.ssh\", "/.ssh/")
| where InitiatingProcessFileName !in~ ("git.exe","git","gh.exe","gh","signtool.exe","msbuild.exe","code.exe","devenv.exe","ssh.exe","ssh")
| project Timestamp, DeviceName, FolderPath, FileName, ActionType, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```

## CrowdStrike Falcon (CQL)

```
// Git/gh clone storms from one host (bulk copy of repositories)
#event_simpleName=ProcessRollup2
| FileName=/^(git|gh)(\.exe)?$/i CommandLine=/\s(clone|repo\s+clone|archive)\s/i
| groupBy([ComputerName, UserName], function=[count(as=Clones), min(@timestamp, as=First), collect(CommandLine, limit=10)])
| Clones > 20
```

```
// Signing material and token stores touched by non-developer tools
#event_simpleName=/^(FileOpenInfo|PfxFileWritten|GenericFileWritten)$/
| TargetFileName=/(\.pfx|\.p12|\.snk|\.git-credentials|[\\\/]\.config[\\\/]gh[\\\/]hosts\.yml|\.npmrc|\.pypirc)$/i
| ContextBaseFileName!=/^(git|gh|signtool|msbuild|code|devenv|ssh)(\.exe)?$/i
| groupBy([ComputerName, UserName, ContextBaseFileName, TargetFileName], function=[count(), min(@timestamp, as=First)])
```

## Notes

Query 1 and 2 assume the Microsoft Sentinel GitHub (audit log) connector; field names vary by connector version (`GitHubAuditLogPolling_CL`, `GitHubAuditLogsV2_CL`), so adjust. GitHub Enterprise Cloud must have IP disclosure enabled for actor IPs and countries to appear. Rotate any token that hits, review its recent pushes, and require fine-grained, short-lived tokens with SSO enforcement. SAP customers: no customer action has been requested by SAP; watch SAP's trust centre and verify signatures on any SAP software or notes you install while the investigation continues.

> Test in your own environment before relying on this query. CrowdStrike field names should be confirmed in your Falcon console.
