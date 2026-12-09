# CD-114 · HashiCorp CI Bot-Account Compromise (HCSEC-2026-64): Unexpected Terraform Provider, Vault and Packer Binaries, Unpinned `terraform init` Upgrades, Off-Site Downloads and Secrets Access From IaC Runners
| | |
|---|---|
| **Hunts for** | Fallout from the Dec 5, 2026 compromise of HashiCorp CI systems: attackers hijacked two GitHub bot accounts, planted credential-stealing code in 12 repositories and obtained credentials that could sign and distribute releases (possibly release-signing keys), affecting the AWS, Google Cloud and Azure Terraform providers, Vault and Vault plugins, Packer and the developer portal's download links. HashiCorp says no published release has been found tampered with and has frozen releases while it rotates credentials. The hunt finds HashiCorp binaries that first appeared on your hosts after Dec 5, `terraform init -upgrade` or unpinned provider pulls, HashiCorp binaries fetched from anywhere other than releases.hashicorp.com / registry.terraform.io, and IaC runners or Vault hosts suddenly reading cloud credential files or making new outbound connections. |
| **Threat / CVE** | No CVE. HashiCorp security advisory HCSEC-2026-64; SecurityWeek, Aikido Security and StepSecurity reporting (Dec 8, 2026). No IOCs published in the coverage reviewed. |
| **MITRE ATT&CK** | T1195.002 Compromise Software Supply Chain, T1553.002 Code Signing, T1552.001 Credentials In Files, T1552.005 Cloud Instance Metadata API, T1105 Ingress Tool Transfer |
| **Category** | Supply Chain (Infrastructure-as-Code and Secrets Management) |
| **First published** | 2026-12-09 |

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. HashiCorp binaries (terraform, provider plugins, vault, packer) first seen on a host since Dec 5
let Since = datetime(2026-12-05);
DeviceFileEvents
| where Timestamp > Since
| where ActionType in ("FileCreated","FileModified","FileRenamed")
| where FileName matches regex @"(?i)^(terraform|vault|packer|consul|nomad)(\.exe)?$" or FileName matches regex @"(?i)^terraform-provider-(aws|google|google-beta|azurerm|azuread)_v"
| summarize FirstSeen=min(Timestamp), Hashes=make_set(SHA256, 10), Paths=make_set(FolderPath, 10) by DeviceName, FileName, InitiatingProcessFileName
| order by FirstSeen desc
```

```kql
// 2. Unpinned or upgrading Terraform runs and Vault / Packer installs since Dec 5
DeviceProcessEvents
| where Timestamp > datetime(2026-12-05)
| where (FileName in~ ("terraform.exe","terraform") and ProcessCommandLine has_any ("init -upgrade","init  -upgrade","providers mirror","providers lock"))
     or (ProcessCommandLine has_any ("hashicorp/tap","apt-get install vault","apt-get install terraform","apt-get install packer","choco install terraform","choco install vault","winget install Hashicorp"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

```kql
// 3. HashiCorp binaries downloaded from hosts other than the official release / registry domains
DeviceNetworkEvents
| where Timestamp > datetime(2026-12-05)
| where InitiatingProcessFileName in~ ("curl.exe","wget","curl","powershell.exe","pwsh.exe","terraform.exe","terraform","packer","vault")
| where RemoteUrl has_any ("terraform","vault","packer","hashicorp")
| where not(RemoteUrl has_any ("releases.hashicorp.com","registry.terraform.io","checkpoint-api.hashicorp.com","apt.releases.hashicorp.com","rpm.releases.hashicorp.com","github.com/hashicorp","objects.githubusercontent.com"))
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl, RemoteIP
```

```kql
// 4. Terraform / Vault / Packer processes reading cloud credential files or hitting instance metadata
union
  (DeviceFileEvents
   | where Timestamp > datetime(2026-12-05)
   | where InitiatingProcessFileName matches regex @"(?i)^(terraform|terraform-provider-.*|vault|packer)(\.exe)?$"
   | where FolderPath has_any (@"\.aws\", "/.aws/", @"\.azure\", "/.azure/", "gcloud", ".config/gcloud", ".kube", ".ssh", ".vault-token")
   | project Timestamp, DeviceName, InitiatingProcessFileName, Detail=strcat(FolderPath, "\\", FileName)),
  (DeviceNetworkEvents
   | where Timestamp > datetime(2026-12-05)
   | where InitiatingProcessFileName matches regex @"(?i)^(terraform-provider-.*|vault|packer)(\.exe)?$"
   | where RemoteIP == "169.254.169.254" or RemoteIPType == "Public"
   | summarize Detail=strcat_array(make_set(RemoteUrl, 10), ", "), Timestamp=min(Timestamp) by DeviceName, InitiatingProcessFileName)
| order by Timestamp desc
```

## CrowdStrike Falcon (CQL)

```
// HashiCorp binaries written since Dec 5 (compare hashes with releases.hashicorp.com SHA256SUMS)
#event_simpleName=/^(NewExecutableWritten|PeFileWritten|ExecutableDeleted)$/ @timestamp>="2026-12-05T00:00:00Z"
| TargetFileName=/(\\|\/)(terraform|vault|packer|terraform-provider-(aws|google|google-beta|azurerm|azuread)_v[^\\\/]*)(\.exe)?$/i
| groupBy([ComputerName, TargetFileName, SHA256HashData], function=[count(), min(@timestamp, as=FirstSeen)])
```

```
// terraform init -upgrade and HashiCorp package installs
#event_simpleName=ProcessRollup2
| CommandLine=/terraform(\.exe)?\s+init\s+.*-upgrade|providers\s+(mirror|lock)|install\s+(vault|terraform|packer)|hashicorp\/tap/i
| groupBy([ComputerName, UserName, FileName, CommandLine], function=[count(), min(@timestamp, as=First)])
```

## Notes

Pin Terraform providers to known versions with a committed `.terraform.lock.hcl`, pause automated HashiCorp upgrades until HashiCorp lifts its release freeze, verify every binary against the published SHA256SUMS and signature, and review CI/CD and Vault audit logs for unexpected token use since Dec 5. Rotate any cloud credentials that IaC runners hold if an unexpected binary is found.

> Test in your own environment before relying on this query. CrowdStrike field and event names should be confirmed in your Falcon console.
