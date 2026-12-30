# CD-201 · Ansible Galaxy Registry Breach (Dec 7-26; Confirmed Dec 28): Collections Pulled From Galaxy During the Window, Attacker Uploads (exfilpoc / exfilprobe, pwnfrag), Galaxy Tokens and GitHub OAuth to Rotate
| | |
|---|---|
| **Hunts for** | Exposure to the **Ansible Galaxy** compromise. On **Dec 7** an attacker uploaded 14 collection versions from one namespace (`exfilpoc` 1.0.1-1.0.9, `exfilprobe`, `exfilprobe2`-`exfilprobe5`) built to run code inside Galaxy's **import worker**, which held Galaxy's database, storage and Kubernetes credentials. The payloads read environment variables, AWS / Kubernetes credentials and secret directories, listed cluster resources and queried the database for users' **GitHub OAuth tokens** and the admin password hash, returning results through the import error log. Galaxy kept serving downloads until it was taken offline on **Dec 26**; Red Hat / the Ansible community confirmed the incident on **Dec 28**. StepSecurity found no malicious change in 1,026 recovered versions published in the window but flagged `os_migrate.vmware_migration_kit 2.4.0` for review and could not recover `artis3n.tailscale 1.2.1`. Ansible is widely used to automate IT and some OT / edge configuration, so hunt for collections pulled during the window and for the attacker artifacts. |
| **Threat / CVE** | No CVE. Sources: Ansible community notice (Dec 28); StepSecurity analysis; The Next Web; SecurityWeek (Dec 29). Indicators: attacker collection names and strings `pwnfrag.py`, module `pwn`, `pwnfrag-db9-done` (behavioural; 14 SHA-256 hashes are in StepSecurity's report). No network indicators. |
| **MITRE ATT&CK** | T1195.001 Compromise Software Dependencies and Development Tools, T1552.001 Credentials In Files, T1528 Steal Application Access Token, T1078.004 Cloud Accounts |
| **Category** | Supply Chain (Automation / Configuration Management) |
| **First published** | 2026-12-30 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Hosts that pulled collections from Galaxy during the exposure window (Dec 7-26)
DeviceNetworkEvents
| where Timestamp between (datetime(2026-12-07) .. datetime(2026-12-27))
| where RemoteUrl has_any ("galaxy.ansible.com","ansible-galaxy-ng") or (RemoteUrl has "s3" and InitiatingProcessCommandLine has "ansible-galaxy")
| summarize Pulls=count(), First=min(Timestamp), Last=max(Timestamp) by DeviceName, InitiatingProcessAccountName, InitiatingProcessCommandLine
```

```kql
// 2. ansible-galaxy install commands and the collections named, during and after the window
DeviceProcessEvents
| where Timestamp > datetime(2026-12-07)
| where ProcessCommandLine has "ansible-galaxy" and ProcessCommandLine has_any ("install","download")
| extend Flagged = ProcessCommandLine has_any ("exfilpoc","exfilprobe","os_migrate.vmware_migration_kit","artis3n.tailscale")
| project Timestamp, DeviceName, AccountName, Flagged, ProcessCommandLine
| order by Flagged desc, Timestamp asc
```

```kql
// 3. Attacker artifacts on disk (collection names, pwnfrag doc fragment, pwn module)
DeviceFileEvents
| where Timestamp > datetime(2026-12-07)
| where FolderPath has "ansible_collections" and (FolderPath has_any ("exfilpoc","exfilprobe") or FileName in~ ("pwnfrag.py","pwn.py"))
| project Timestamp, DeviceName, ActionType, FolderPath, FileName, SHA256, InitiatingProcessCommandLine
```

## CrowdStrike Falcon (CQL)

```
// ansible-galaxy installs since Dec 7, flagging the attacker / review-list collections
#event_simpleName=ProcessRollup2 CommandLine=/ansible-galaxy\s+(collection\s+)?(install|download)/i
| Flagged:=if(CommandLine=/exfilpoc|exfilprobe|vmware_migration_kit|artis3n\.tailscale/i, then="yes", else="no")
| table([@timestamp, ComputerName, UserName, Flagged, CommandLine])
```

```
// Attacker artifact file names under ansible_collections
#event_simpleName=/^(NewScriptWritten|FileWritten|PyFileWritten)$/ TargetFileName=/ansible_collections.*(exfilpoc|exfilprobe|pwnfrag\.py|[\/\\]pwn\.py)/i
| table([@timestamp, ComputerName, ContextBaseFileName, TargetFileName])
```

## Notes

Do not re-download from Galaxy until Red Hat says which versions were affected. Run `ansible-galaxy collection list`, check installed sources, and compare installed content with the publisher's git tag or GitHub release rather than Galaxy; diff `MANIFEST.json`, `requirements.txt` and `bindep.txt` against previous versions. Revoke the "Ansible Galaxy" GitHub OAuth app and rotate Galaxy API tokens used for publishing. Test in your environment first.
