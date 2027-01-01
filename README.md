# CyberDetect

Threat hunting queries for **Microsoft Defender XDR / Sentinel (KQL)** and **CrowdStrike Falcon (CQL / LogScale)**, written alongside a daily threat-intelligence briefing.

Each hunt is one Markdown file with the query name, what it hunts for, the threat or CVE behind it, the MITRE ATT&CK mapping, and copy-ready queries for each platform. **Newest briefing first.**

**Browse and search every hunt:** [indocanadian416.github.io/CyberDetect](https://indocanadian416.github.io/CyberDetect/)

## Hunt index (newest first)

### Friday, Jan 1, 2027

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-213](hunts/CD-213-cve-exposure-2027-01-01.md) | CVE Exposure Check: Jan 1 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-212](hunts/CD-212-hacktivist-and-iran-linked-plc-targeting-water-power-flashpoint-year-end-internet-facing-controllers-modbus-s7-enip-writes-project-file-changes-engineering-software.md) | Hacktivist and Iran-Linked Targeting of Internet-Facing PLCs in Water and Power (Flashpoint Year-End Review): Industrial Protocols Crossing the Internet Edge, Write / Program-Download Commands, Off-Hours Engineering Software, Controller Project File Changes | Impact / Initial Access (OT: Water, Power, Cold Storage) | Sentinel + Defender + CrowdStrike |
| [CD-211](hunts/CD-211-utility-billing-and-energy-supplier-incidents-caselle-uss-csg-portal-outages-fronius-solar-inverter-ransomware-rs-group-vendor-themed-phishing-payment-redirection.md) | Utility Billing and Energy-Supplier Incidents (Caselle, USS and CSG Billing Outages at 18+ Utilities; Fronius Ransomware and Extortion; RS Group): Vendor-Themed Phishing, Look-Alike Senders, Payment Redirection, Supplier Remote-Support Tools | Initial Access / Supply Chain (Utility Billing, Energy Equipment Suppliers) | Sentinel + Defender + CrowdStrike |
| [CD-210](hunts/CD-210-ot-edge-and-scada-criticals-dec-30-31-copa-data-zenon-straton-tcp-1200-traversal-default-zenonsrv-sql-icp-das-ua-5200-ua-2200-robustel-m1200-weblogin-root-injection.md) | OT Edge and SCADA Criticals Dec 30-31: COPA-DATA zenon STRATONRT TCP 1200 Traversal and Default zenOnSrv SQL Login (CVE-2026-162484, CVE-2026-162487), ICP DAS UA-5200 / UA-2200 Root Injection With PoCs (CVE-2026-162740, CVE-2026-162739), Robustel M1200 /weblogin (CVE-2026-71999) | Initial Access (OT / SCADA and Industrial Edge) | Sentinel + Defender + CrowdStrike |
| [CD-209](hunts/CD-209-halopsa-halo2shell-unauthenticated-api-tickets-slack-import-auth-bypass-kev-dec-31-due-jan-3-emailtemplate-preview-sentitems-w3wp-wkhtmltoimage-cve-2026-160777.md) | HaloPSA "Halo2Shell" Auth Bypass to SYSTEM, KEV Dec 31, Due Jan 3 (CVE-2026-160777, Public PoC): Anonymous /api/Tickets Bursts, EmailStore and EmailTemplate/preview, SentItems Payloads, w3wp -> wkhtmltoimage Shells, HALOPSA-OP- API Applications | Initial Access / Privilege Escalation (PSA / ITSM, MSP Tooling) | Sentinel + Defender + CrowdStrike |
| [CD-200](hunts/CD-200-carel-boss-hvac-refrigeration-supervisor-predictable-privileged-credentials-kev-dec-29-due-jan-1-tcp-8443-logins-setpoint-changes-cve-2026-149358.md) | CAREL boss HVAC / Refrigeration Supervisors *(reused: KEV due today, Jan 1)* | Initial Access / Impact (OT / Cooling Supervisors) | Sentinel + Defender + CrowdStrike |
| [CD-199](hunts/CD-199-cisa-kev-dec-29-nu-html-checker-schema-rce-w3c-breach-glpi-genericobject-php-injection-pluginimage-htaccess-cve-2026-161211-cve-2026-52728-cve-2020-15175.md) | Nu HTML Checker / GLPI KEV Flaws *(reused: KEV due today, Jan 1)* | Initial Access / Lateral Movement (Web Applications, ITSM) | Sentinel + Defender + CrowdStrike |
| [CD-203](hunts/CD-203-trellix-hx-console-zero-day-chain-ssrf-pdf-endpoint-auth-bypass-content-upload-kev-dec-30-cve-2026-13403-cve-2026-107101-cve-2026-107105.md) | Trellix HX Console Zero-Day Chain *(reused: KEV due Jan 2)* | Initial Access / Execution (EDR Management Console) | Sentinel + Defender + CrowdStrike |
| [CD-204](hunts/CD-204-vmware-vcenter-sendmail-workflow-command-injection-kev-dec-30-due-jan-2-new-admins-smtp-setting-changes-shells-from-vcenter-services-cve-2026-149566.md) | VMware vCenter Sendmail-Workflow Command Injection *(reused: KEV due Jan 2)* | Execution / Privilege Abuse (Virtualisation Management) | Sentinel + Defender + CrowdStrike |
| [CD-205](hunts/CD-205-cisa-kev-dec-30-papercut-ng-mf-release-station-xml-rpc-token-deserialization-rce-settings-tamper-scan-destination-write-cve-2026-94182-cve-2026-160619.md) | CISA KEV Dec 30 PaperCut NG/MF Chain *(reused: two CVEs due Jan 2)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-188](hunts/CD-188-mspbots-oauth-app-breach-msp-partner-access-abuse-entra-service-principal-plan-reads-kaseya-huntress-revocation.md) | MSPbots OAuth App Breach / MSP Partner Access Abuse *(reused: HaloPSA stores RMM and Microsoft 365 tokens for MSP clients)* | Initial Access / Trusted Relationship (MSP) | Sentinel + Defender + CrowdStrike |
| [CD-197](hunts/CD-197-phoenix-contact-supplier-cyberattack-data-theft-ransomware-prep-supplier-remote-access-unscheduled-ot-software-installs-supplier-phishing.md) | Phoenix Contact Supplier Cyberattack *(reused with CD-211: energy-supplier incidents)* | Initial Access / Supply Chain (OT and Industrial Automation Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Fronius ransomware; holiday staffing)* | Impact | Defender + CrowdStrike |

### Thursday, Dec 31, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-208](hunts/CD-208-cve-exposure-2026-12-31.md) | CVE Exposure Check: Dec 31 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-207](hunts/CD-207-citrix-netscaler-saml-authentication-bypass-mass-exploitation-dec-24-cgi-samlauth-relaystate-anonymous-clientless-vpn-sessions-webshells-cve-2026-19490.md) | Citrix NetScaler SAML Authentication Bypass Mass-Exploited Dec 24 (CVE-2026-19490, KEV, EPSS 0.74): /cgi/samlauth POSTs With "Y3R4P" RelayState, Anonymous Clientless VPN Sessions, nsppe Restarts, Leftover Web Shells | Initial Access (Remote Access / VPN Edge) | Sentinel + Defender + CrowdStrike |
| [CD-206](hunts/CD-206-remote-site-connectivity-zerotier-hosted-controller-key-exposure-rogue-members-teltonika-rutos-api-bulk-command-injection-cve-2026-82104.md) | Remote-Site Connectivity: ZeroTier Central Breach (Dec 18-22, Hosted Controller Keys Possibly Exposed) and Teltonika RutOS /api/bulk Pre-Auth Command Injection (CVE-2026-82104, Public PoC): ZeroTier Clients and Joins on OT / Field Hosts, RUT WebUI Access From Unexpected Sources | Initial Access / Lateral Movement (Remote-Site and OT Connectivity) | Sentinel + Defender + CrowdStrike |
| [CD-205](hunts/CD-205-cisa-kev-dec-30-papercut-ng-mf-release-station-xml-rpc-token-deserialization-rce-settings-tamper-scan-destination-write-cve-2026-94182-cve-2026-160619.md) | CISA KEV Dec 30 PaperCut NG/MF Chain (CVE-2026-94182 Release Station XML-RPC Token, CVE-2026-160619 Deserialization RCE, CVE-2026-160616, CVE-2026-160618): Children of pc-app, New JARs, XML-RPC Hits From the Internet, Rogue Accounts | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-204](hunts/CD-204-vmware-vcenter-sendmail-workflow-command-injection-kev-dec-30-due-jan-2-new-admins-smtp-setting-changes-shells-from-vcenter-services-cve-2026-149566.md) | VMware vCenter Sendmail-Workflow Command Injection, KEV Dec 30, Due Jan 2 (CVE-2026-149566; 8.0 U3m Still Vulnerable): New vCenter Admins, SMTP Setting Changes, Shells From vCenter Services, Admin Logins From New Sources | Execution / Privilege Abuse (Virtualisation Management) | Sentinel + Defender + CrowdStrike |
| [CD-203](hunts/CD-203-trellix-hx-console-zero-day-chain-ssrf-pdf-endpoint-auth-bypass-content-upload-kev-dec-30-cve-2026-13403-cve-2026-107101-cve-2026-107105.md) | Trellix HX Console Zero-Day Chain, KEV Dec 30, Due Jan 2 (CVE-2026-13403 SSRF-to-Command Execution, CVE-2026-107101 Auth Bypass, CVE-2026-107105 Content Upload): Unexpected Sources Reaching the Controller, Outbound From the Appliance, Shells Under xagt | Initial Access / Execution (EDR Management Console) | Sentinel + Defender + CrowdStrike |
| [CD-192](hunts/CD-192-sonicwall-sma1000-management-api-authentication-bypass-kev-dec-28-due-dec-31-config-export-ssh-key-changes-cve-2026-152654.md) | SonicWall SMA1000 Management-API Authentication Bypass *(reused: KEV federal due date today, Dec 31)* | Initial Access / Persistence (Remote Access / VPN Edge) | Sentinel + Defender + CrowdStrike |
| [CD-200](hunts/CD-200-carel-boss-hvac-refrigeration-supervisor-predictable-privileged-credentials-kev-dec-29-due-jan-1-tcp-8443-logins-setpoint-changes-cve-2026-149358.md) | CAREL boss HVAC / Refrigeration Supervisors *(reused: KEV due Jan 1)* | Initial Access / Impact (OT / Cooling Supervisors) | Sentinel + Defender + CrowdStrike |
| [CD-199](hunts/CD-199-cisa-kev-dec-29-nu-html-checker-schema-rce-w3c-breach-glpi-genericobject-php-injection-pluginimage-htaccess-cve-2026-161211-cve-2026-52728-cve-2020-15175.md) | Nu HTML Checker / GLPI KEV Flaws *(reused: KEV due Jan 1)* | Initial Access / Lateral Movement (Web Applications, ITSM) | Sentinel + Defender + CrowdStrike |
| [CD-178](hunts/CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains *(reused with CD-205: chain now in CISA KEV)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-197](hunts/CD-197-phoenix-contact-supplier-cyberattack-data-theft-ransomware-prep-supplier-remote-access-unscheduled-ot-software-installs-supplier-phishing.md) | Phoenix Contact Supplier Cyberattack *(reused: IT restrictions continue this week)* | Initial Access / Supply Chain (OT and Industrial Automation Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-175](hunts/CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: Chile grid coordinator project-platform database accessed Dec 24)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Booba claim on Southwest Water Authority; Phoenix Contact ransomware preparation)* | Impact | Defender + CrowdStrike |

### Wednesday, Dec 30, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-202](hunts/CD-202-cve-exposure-2026-12-30.md) | CVE Exposure Check: Dec 30 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-201](hunts/CD-201-ansible-galaxy-registry-breach-dec-7-26-import-worker-credential-theft-exfilprobe-pwnfrag-collections-installed-during-window.md) | Ansible Galaxy Registry Breach (Dec 7-26, Confirmed Dec 28): Collections Pulled During the Window, Attacker Uploads (exfilpoc / exfilprobe, pwnfrag), Galaxy Tokens and GitHub OAuth to Rotate | Supply Chain (Automation / Configuration Management) | Sentinel + Defender + CrowdStrike |
| [CD-200](hunts/CD-200-carel-boss-hvac-refrigeration-supervisor-predictable-privileged-credentials-kev-dec-29-due-jan-1-tcp-8443-logins-setpoint-changes-cve-2026-149358.md) | CAREL boss HVAC / Refrigeration Supervisors: Predictable Privileged Credentials Exploited as Zero-Day, KEV Dec 29, Due Jan 1 (CVE-2026-149358): TCP 8443 Logins From Outside Admin Networks, Set-Point and Alarm Changes | Initial Access / Impact (OT / Cooling Supervisors) | Sentinel + Defender + CrowdStrike |
| [CD-199](hunts/CD-199-cisa-kev-dec-29-nu-html-checker-schema-rce-w3c-breach-glpi-genericobject-php-injection-pluginimage-htaccess-cve-2026-161211-cve-2026-52728-cve-2020-15175.md) | CISA KEV Dec 29 (Due Jan 1): Nu HTML Checker Schema RCE Behind the W3C Breach (CVE-2026-161211) and GLPI genericobject PHP Injection / pluginimage.send.php (CVE-2026-52728, CVE-2020-15175): Shells Under Java and PHP, SSH-Key Lateral Movement | Initial Access / Lateral Movement (Web Applications, ITSM) | Sentinel + Defender + CrowdStrike |
| [CD-198](hunts/CD-198-citrix-endpoint-management-cloud-breach-apache-axis-cve-2026-90436-stolen-ldap-bind-vpn-wifi-credentials-apns-xenmobile-server.md) | Citrix Endpoint Management Cloud Breach via Apache Axis CVE-2026-90436 (Data Stolen Dec 24): Reuse of Stolen LDAP Bind, Entra, VPN and Wi-Fi Credentials; On-Prem XenMobile Server Exploitation | Credential Access / Initial Access (MDM, Directory, VPN) | Sentinel + Defender + CrowdStrike |
| [CD-197](hunts/CD-197-phoenix-contact-supplier-cyberattack-data-theft-ransomware-prep-supplier-remote-access-unscheduled-ot-software-installs-supplier-phishing.md) | Phoenix Contact Cyberattack (Dec 26; Data Stolen, Ransomware Preparation, IT Offline): Supplier Remote-Support Sessions, Unscheduled Phoenix Contact Software / Firmware Installs, Supplier-Themed Phishing | Initial Access / Supply Chain (OT and Industrial Automation Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-192](hunts/CD-192-sonicwall-sma1000-management-api-authentication-bypass-kev-dec-28-due-dec-31-config-export-ssh-key-changes-cve-2026-152654.md) | SonicWall SMA1000 Management-API Authentication Bypass *(reused: KEV federal due date Dec 31)* | Initial Access / Persistence (Remote Access / VPN Edge) | Sentinel + Defender + CrowdStrike |
| [CD-194](hunts/CD-194-hyflock-ransomware-mexico-energy-sener-cnh-exposed-toolkit-chisel-tunnel-mssql-xp-cmdshell-sysvol-cpassword-godpotato-impacket.md) | HYFLOCK Ransomware Toolkit Aimed at Mexico's Energy Sector *(reused: SENER leak deadline Dec 30)* | Impact (Ransomware) / Credential Access (Energy Ministry, Hydrocarbons Regulator) | Sentinel + Defender + CrowdStrike |
| [CD-175](hunts/CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: SUEZ customer portals still down Dec 29)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Phoenix Contact ransomware preparation; VantaCore claim on Severneftegazprom)* | Impact | Defender + CrowdStrike |

### Tuesday, Dec 29, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-196](hunts/CD-196-cve-exposure-2026-12-29.md) | CVE Exposure Check: Dec 29 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-195](hunts/CD-195-cisa-kev-dec-28-movable-type-perl-code-injection-rocket-terminal-emulator-web-websocket-tcp-pivot-cve-2026-139968-cve-2026-155261.md) | CISA KEV Dec 28 Web-Tier Flaws (Due Dec 31): Movable Type Unauthenticated Perl Code Injection (CVE-2026-139968) and Rocket Terminal Emulator Web WebSocket TCP Pivot (CVE-2026-155261): Shells Under the Web Server, RTE Web Fan-Out to Internal Services | Initial Access / Lateral Movement (Web Applications, Mainframe Access Gateways) | Sentinel + Defender + CrowdStrike |
| [CD-194](hunts/CD-194-hyflock-ransomware-mexico-energy-sener-cnh-exposed-toolkit-chisel-tunnel-mssql-xp-cmdshell-sysvol-cpassword-godpotato-impacket.md) | HYFLOCK Ransomware Toolkit Aimed at Mexico's Energy Sector (SENER Claim, CNH Domain Reached, Exposed Operator Server): Chisel Tunnels, MSSQL xp_cmdshell, SYSVOL cpassword Probing, GodPotato, Impacket, Backup Destruction | Impact (Ransomware) / Credential Access (Energy Ministry, Hydrocarbons Regulator) | Sentinel + Defender + CrowdStrike |
| [CD-193](hunts/CD-193-halopsa-halo2shell-now-exploited-in-the-wild-self-hosted-rogue-windows-accounts-api-keys-sqlservr-xp-cmdshell-fixed-2-250-115.md) | HaloPSA "Halo2Shell" Now Exploited in the Wild on Self-Hosted Instances (Fixed 2.250.115 / 2.264.9): New Windows Accounts, sqlservr / w3wp Child Shells, xp_cmdshell, Rogue API Keys That Survive Patching | Initial Access / Persistence (IT Service Management / PSA) | Sentinel + Defender + CrowdStrike |
| [CD-192](hunts/CD-192-sonicwall-sma1000-management-api-authentication-bypass-kev-dec-28-due-dec-31-config-export-ssh-key-changes-cve-2026-152654.md) | SonicWall SMA1000 Management-API Authentication Bypass Added to KEV Dec 28, Due Dec 31 (CVE-2026-152654, 9.8): Management / SSH Access From Outside Admin Networks, Config Exports, New SSH Keys and Accounts, Pivots From the Appliance | Initial Access / Persistence (Remote Access / VPN Edge) | Sentinel + Defender + CrowdStrike |
| [CD-178](hunts/CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains *(reused: 26.0.8 / 25.0.15 now released, CVE-2026-160619 / -160620; check for compromise before and after patching)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-189](hunts/CD-189-halopsa-halo2shell-unauthenticated-rce-public-exploit-iis-w3wp-wkhtmltoimage-shell-rogue-api-application-hosted-platform-offline.md) | HaloPSA "Halo2Shell" Exploit Chain *(reused with CD-193: now exploited in the wild)* | Initial Access / Persistence (IT Service Management / PSA) | Sentinel + Defender + CrowdStrike |
| [CD-187](hunts/CD-187-smb-3-1-1-aes-gmac-signing-bypass-now-actively-exploited-acn-csirt-italia-aitm-file-tampering-cve-2026-126983.md) | SMB 3.1.1 AES-GMAC Signing Bypass *(reused: still exploited, still no Windows patch)* | Credential Access / Collection / Impact (File Servers, SMB) | Sentinel + Defender + CrowdStrike |
| [CD-175](hunts/CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: holiday wave on SUEZ, TotalEnergies Belgium, Endesa, Kelag customer systems)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: HYFLOCK SENER deadline Dec 30)* | Impact | Defender + CrowdStrike |

### Monday, Dec 28, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-191](hunts/CD-191-cve-exposure-2026-12-28.md) | CVE Exposure Check: Dec 28 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-190](hunts/CD-190-linux-kernel-ktls-dirty-wrap-local-privilege-escalation-exploited-cert-polska-industrial-gateways-cve-2026-145930.md) | Linux Kernel kTLS "Dirty Wrap" Local Privilege Escalation Exploited (CVE-2026-145930, CERT Polska): tls Module Loads, Root Shells From Non-Root Parents, SUID / passwd Writes on Servers and Industrial Gateways | Privilege Escalation (Linux Servers, OT / Industrial Gateways) | Sentinel + Defender + CrowdStrike |
| [CD-189](hunts/CD-189-halopsa-halo2shell-unauthenticated-rce-public-exploit-iis-w3wp-wkhtmltoimage-shell-rogue-api-application-hosted-platform-offline.md) | HaloPSA "Halo2Shell" Unauthenticated RCE Chain Published (No CVE; Hosted Platform Offline Dec 27): w3wp → wkhtmltoimage → Shell, Anonymous /api/tickets Then Template Preview, Rogue HALOPSA-OP API Apps | Initial Access / Persistence (IT Service Management / PSA) | Sentinel + Defender + CrowdStrike |
| [CD-188](hunts/CD-188-mspbots-oauth-app-breach-msp-partner-access-abuse-entra-service-principal-plan-reads-kaseya-huntress-revocation.md) | MSPbots Breach: Abuse of MSP Partner-Granted Entra OAuth App and Integration Secrets (Kaseya / Huntress Revoke Access): Service-Principal Sign-Ins, Graph Reads, New App Credentials / Consent Grants / Mail Rules Since Dec 23 | Initial Access / Persistence (MSP Supply Chain, Microsoft 365 / Entra ID) | Sentinel + Defender + CrowdStrike |
| [CD-187](hunts/CD-187-smb-3-1-1-aes-gmac-signing-bypass-now-actively-exploited-acn-csirt-italia-aitm-file-tampering-cve-2026-126983.md) | SMB 3.1.1 AES-GMAC Signing Bypass Now Actively Exploited (CVE-2026-126983, ACN / CSIRT Italia, No Windows Patch): Mitigation Drift, AiTM / ARP / Relay Tooling, SMB File-Write Bursts Without Signing Errors | Credential Access / Collection / Impact (File Servers, SMB) | Sentinel + Defender + CrowdStrike |
| [CD-178](hunts/CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains *(reused: fix 26.0.8 / 25.0.15 ships tonight, Dec 28 18:00 EST; check for compromise before and after patching)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-175](hunts/CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: SUEZ customer portals, TotalEnergies Power & Gas Belgium customer area, Endesa e-signature supplier)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-176](hunts/CD-176-windows-smb-3-1-1-aes-gmac-signing-bypass-nonce-reuse-multichannel-unpatched-adv260003-mitigation-check-cve-2026-126983.md) | Windows SMB AES-GMAC Mitigation Check *(reused with CD-187: now actively exploited)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-118](hunts/CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Mass Exploitation Post-Compromise *(reused: EPSS 0.998, self-propagating)* | Initial Access / Persistence (IIS / ASP.NET) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: holiday leak-site surge; Whitearmor ExxonMobil and Kangra Coal deadlines Dec 28)* | Impact | Defender + CrowdStrike |

### Sunday, Dec 27, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-186](hunts/CD-186-cve-exposure-2026-12-27.md) | CVE Exposure Check: Dec 27 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-185](hunts/CD-185-partyline-webrtc-card-skimmer-utility-bill-tax-payment-portals-chatsdk-fake-library-jsdelivr-udp-40000-45179.md) | PartyLine WebRTC Card Skimmer on 300+ Payment Pages Including Utility-Bill Portals (ChatSDK Fake-Library Loader, UDP 40000 / 45179): Browser WebRTC to the Skimmer Fleet, Web-Root Script Changes on Payment Pages | Collection / Supply Chain (Customer Payment Pages, Utility Billing Portals) | Sentinel + Defender + CrowdStrike |
| [CD-184](hunts/CD-184-siemens-sicam-fsi-manager-hardcoded-credential-rce-tycon-tpdin-sc48-20-remote-power-relay-control-telnet-snmp-cve-2026-121878-cve-2026-149932.md) | Grid-Monitoring and Remote-Site Power Controllers Exposed (Siemens SICAM FSI Manager CVE-2026-121878; Tycon TPDIN-SC48-20 CVE-2026-149932 / -149933 / -149934): OT Management Access From Non-Engineering Hosts, Telnet / SNMP to Remote Power Controllers, SICAM FSI Manager Shells | Initial Access / Impact (OT / ICS, Grid Monitoring, Remote-Site Power Control) | Sentinel + Defender + CrowdStrike |
| [CD-183](hunts/CD-183-keycloak-identity-broker-login-account-takeover-realm-admin-without-password-mfa-cve-2026-127227.md) | Keycloak Identity-Broker Login Account Takeover (CVE-2026-127227, Reportedly Exploited): Broker Logins Where the Session User Changes, Realm-Admin Logins via External IdPs, Admin Events After Brokered Logins | Initial Access / Privilege Escalation (Identity Provider / SSO) | Sentinel + Defender + CrowdStrike |
| [CD-182](hunts/CD-182-energy-utility-ransomware-lockbit-3-cloud-hosted-app-server-mysql-encryption-bescom-a2a-holiday-portal-outage.md) | Energy Utility Ransomware on Cloud-Hosted Application Servers (BESCOM LockBit 3.0 on Azure-Hosted SRTPV Server; A2A Digital Services Down After Attempted Attack): Mass .lockbit Renames, Database Files Encrypted, Service Stops and Shadow Deletion, Azure Run Command / NSG Changes | Impact (Ransomware) / Initial Access (Energy Utility Cloud-Hosted Application Servers) | Sentinel + Defender + CrowdStrike |
| [CD-178](hunts/CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains *(reused: still unpatched; fix 26.0.8 / 25.0.15 ships Dec 28 18:00 EST)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-175](hunts/CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: A2A customer area and app down; outage-themed phishing)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-161](hunts/CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: Orlando Health confirms ARTEX AI-driven attack)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-180](hunts/CD-180-turntag-struvite-ics-malware-internet-exposed-rockwell-compactlogix-micrologix-process-value-overwrite-carel-boss-cve-2026-149358.md) | TURNTAG / STRUVITE and CAREL boss *(reused: remote-site OT exposure alongside SICAM / Tycon)* | Impact / Initial Access (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: VantaCore lists Severneftegazprom, Exodus lists MIA AGS; Whitearmor ExxonMobil and Kangra Coal deadlines Dec 28)* | Impact | Defender + CrowdStrike |

### Saturday, Dec 26, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-181](hunts/CD-181-cve-exposure-2026-12-26.md) | CVE Exposure Check: Dec 26 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-180](hunts/CD-180-turntag-struvite-ics-malware-internet-exposed-rockwell-compactlogix-micrologix-process-value-overwrite-carel-boss-cve-2026-149358.md) | TURNTAG / STRUVITE ICS Malware Against Internet-Exposed Rockwell MicroLogix / CompactLogix Controllers (Oil and Gas, Water, Manufacturing) and CAREL boss Predictable-Credential Exploitation (CVE-2026-149358): CIP Traffic Across the Internet Boundary, Controller Access From Non-Engineering Hosts, Inbound Access to OT Management Interfaces | Impact / Initial Access (OT / ICS, PLCs, Building and Refrigeration Supervisors) | Sentinel + Defender + CrowdStrike |
| [CD-179](hunts/CD-179-anacron-supply-chain-backdoor-debian-ubuntu-26-10-kali-tmp-anacron-4096-byte-trigger-root-child-process-cve-2026-159651.md) | Anacron Supply-Chain Backdoor (CVE-2026-159651; Ubuntu 26.10, Kali Rolling, Debian Testing): Vulnerable Package Inventory, 4,096-Byte /tmp/anacron-* Trigger Files From Non-Root Users, Unexpected Root Children of anacron | Supply Chain / Privilege Escalation (Linux Workstations, Engineering and Assessment Hosts) | Sentinel + Defender + CrowdStrike |
| [CD-178](hunts/CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains (Targeted Exploitation, Fix 26.0.8 / 25.0.15 Due Dec 28): Shells Under the PaperCut Java Process, Unexpected lib-ext Plugins, server.log Tampering, Outbound Connections From the Application Server, Internet Access to 9191/9192 | Initial Access / Persistence (Print Management, Internet-Facing Application Servers) | Sentinel + Defender + CrowdStrike |
| [CD-173](hunts/CD-173-movable-type-mt-wizard-cgi-command-injection-data-api-disclosure-kev-dec23-nu-html-checker-schematron-rce-w3c-cve-2026-125615.md) | Movable Type mt-wizard.cgi Command Injection *(reused: EPSS now 0.825; KEV due today Dec 26)* | Initial Access (Web Applications) | Sentinel + Defender + CrowdStrike |
| [CD-163](hunts/CD-163-khnp-supplier-procurement-portal-identity-bypass-employee-data-enumeration-rogue-admin-accounts-catdv-cve-2026-156441.md) | KHNP Supplier Portal / Quantum CatDV Rogue-Admin *(reused: CatDV KEV due today Dec 26)* | Initial Access / Collection (Third-Party Portals, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-161](hunts/CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: PaperCut says AI-generated multi-step chains hit internet-facing NG/MF servers; bots weaponise fixes within 24-48 hours)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-167](hunts/CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access *(reused: holiday off-hours OT logons; TURNTAG targets remote sites behind cellular gateways)* | Initial Access / Lateral Movement (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-176](hunts/CD-176-windows-smb-3-1-1-aes-gmac-signing-bypass-nonce-reuse-multichannel-unpatched-adv260003-mitigation-check-cve-2026-126983.md) | Windows SMB 3.1.1 AES-GMAC Signing Bypass *(reused: still no Windows patch)* | Credential Access / Collection (Windows File Sharing, IT-OT File Transfer) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: LockBit lists Mozambique energy firm CTRG; Qilin lists Aluminum Blanking Company; Kangra Coal deadline Dec 28)* | Impact | Defender + CrowdStrike |

### Friday, Dec 25, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-177](hunts/CD-177-cve-exposure-2026-12-25.md) | CVE Exposure Check: Dec 25 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-176](hunts/CD-176-windows-smb-3-1-1-aes-gmac-signing-bypass-nonce-reuse-multichannel-unpatched-adv260003-mitigation-check-cve-2026-126983.md) | Windows SMB 3.1.1 AES-GMAC Signing Bypass (CVE-2026-126983, ADV260003, No Patch): Mitigation Deployment Check (Signing Algorithm Order, SMB Encryption, Multichannel), Inbound SMB From Unexpected Sources, Remote File Changes From New Source Addresses | Credential Access / Collection (Windows File Sharing, IT-OT File Transfer) | Sentinel + Defender + CrowdStrike |
| [CD-175](hunts/CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion (Kelag Website / Customer Database Breach, Up to 240,000 Records; PSE Website Attack): Shells Under Portal Web Servers, Web-Root Script Drops, Bulk Customer-Database Exports, Account-Endpoint Scraping, Brand-Impersonation Phishing | Initial Access / Collection (Energy Customer Portals, Web Applications) | Sentinel + Defender + CrowdStrike |
| [CD-173](hunts/CD-173-movable-type-mt-wizard-cgi-command-injection-data-api-disclosure-kev-dec23-nu-html-checker-schematron-rce-w3c-cve-2026-125615.md) | Movable Type mt-wizard.cgi Command Injection *(reused: EPSS jumps to 0.746 with a public Nuclei template; KEV due Dec 26)* | Initial Access (Web Applications) | Sentinel + Defender + CrowdStrike |
| [CD-163](hunts/CD-163-khnp-supplier-procurement-portal-identity-bypass-employee-data-enumeration-rogue-admin-accounts-catdv-cve-2026-156441.md) | KHNP Supplier Portal / Quantum CatDV Rogue-Admin *(reused: CatDV KEV due Dec 26)* | Initial Access / Collection (Third-Party Portals, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-171](hunts/CD-171-cve-exposure-2026-12-23.md) | CVE Exposure Check: Dec 23 Briefing *(reused: ServiceNow and Apple KEVs due today Dec 25)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-172](hunts/CD-172-trellix-hx-console-zero-day-femex-pdf-ssrf-rce-content-update-upload-xagt-child-process-agent-push-cve-2026-13403.md) | Trellix HX Console Zero-Days *(reused: still not in CISA KEV; IOCs customer-only)* | Initial Access / Execution (Security Tooling, Endpoint Management) | Sentinel + Defender + CrowdStrike |
| [CD-151](hunts/CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Energy Ransomware *(reused: PSE website attack and Kelag breach extend the European energy wave)* | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-167](hunts/CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access *(reused: holiday off-hours OT logons; ASD asks CI operators to disconnect non-essential internet-facing systems)* | Initial Access / Lateral Movement (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-169](hunts/CD-169-storm-3429-attacker-added-app-secrets-survive-rotation-key-vault-storage-keys-aks-admin-mailbox-search-message-body-ivanti-itsm.md) | Storm-3429 Persistence After the Ivanti Cloud ITSM Breach *(reused: Ivanti ITSM cloud still suspended)* | Persistence / Credential Access (SaaS Supply Chain, Identity, Azure) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Eclipse lists ALANOD aluminium and Adient; Kangra Coal deadline Dec 28; Redwire timers Dec 26)* | Impact | Defender + CrowdStrike |

### Thursday, Dec 24, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-174](hunts/CD-174-cve-exposure-2026-12-24.md) | CVE Exposure Check: Dec 24 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-173](hunts/CD-173-movable-type-mt-wizard-cgi-command-injection-data-api-disclosure-kev-dec23-nu-html-checker-schematron-rce-w3c-cve-2026-125615.md) | Movable Type mt-wizard.cgi Unauthenticated Command Injection (CVE-2026-125615, EPSS 0.26) and Data API Disclosure (CVE-2026-144980), KEV Dec 23, Due Dec 26, Plus Self-Hosted Nu HTML Checker Schematron RCE (W3C Breach): Installer / Data API Requests, Shells Under Perl CGI or the Validator's Java Process, SSH Key Use From Web Hosts | Initial Access (Web Applications) | Sentinel + Defender + CrowdStrike |
| [CD-172](hunts/CD-172-trellix-hx-console-zero-day-femex-pdf-ssrf-rce-content-update-upload-xagt-child-process-agent-push-cve-2026-13403.md) | Trellix HX Console Zero-Days (CVE-2026-13403 v4 10.0, CVE-2026-107105, CVE-2026-107101): Unauthenticated /femex/ PDF-Endpoint SSRF to Command Execution and Upload to the Security-Content Update Directory: Non-Agent Requests to HX / HX-DMZ, Unexpected xagt Child Processes and File Drops Across Many Endpoints, Silent Agents | Initial Access / Execution (Security Tooling, Endpoint Management) | Sentinel + Defender + CrowdStrike |
| [CD-169](hunts/CD-169-storm-3429-attacker-added-app-secrets-survive-rotation-key-vault-storage-keys-aks-admin-mailbox-search-message-body-ivanti-itsm.md) | Storm-3429 Persistence After the Ivanti Cloud ITSM Breach *(reused: Ivanti ITSM cloud still suspended, no restoration date; CSA says hunt Hong Kong, China and Singapore logins beyond Microsoft's IPs)* | Persistence / Credential Access (SaaS Supply Chain, Identity, Azure) | Sentinel + Defender + CrowdStrike |
| [CD-171](hunts/CD-171-cve-exposure-2026-12-23.md) | CVE Exposure Check: Dec 23 Briefing *(reused: ServiceNow and Apple KEVs due tomorrow Dec 25)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-163](hunts/CD-163-khnp-supplier-procurement-portal-identity-bypass-employee-data-enumeration-rogue-admin-accounts-catdv-cve-2026-156441.md) | KHNP Supplier Portal / Quantum CatDV Rogue-Admin *(reused: CatDV CVE-2026-156441 / -156442 added to KEV Dec 23, due Dec 26)* | Initial Access / Collection (Third-Party Portals, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-161](hunts/CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: Hunt.io found Hermes and ARTEX agent frameworks running a campaign against 130+ defense and aerospace firms)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-170](hunts/CD-170-oracle24shell-oracle-database-xml-db-pre-auth-rce-listener-presentation-http-ora-07445-qmh-error-shell-under-ora-process-cve-2026-127507.md) | Oracle24Shell Oracle Database XML DB Pre-Auth RCE *(reused: EPSS holds at 0.506)* | Initial Access (Database / ERP Backend) | Sentinel + Defender + CrowdStrike |
| [CD-151](hunts/CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Energy Ransomware *(reused: Orlen CEO says full recovery could take weeks; Poland reports ~900 incidents a day and warns of holiday disruption)* | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-167](hunts/CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access *(reused: holiday off-hours OT logons)* | Initial Access / Lateral Movement (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Eclipse / Kangra Coal deadline Dec 28; Redwire leak timer today)* | Impact | Defender + CrowdStrike |

### Wednesday, Dec 23, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-171](hunts/CD-171-cve-exposure-2026-12-23.md) | CVE Exposure Check: Dec 23 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-170](hunts/CD-170-oracle24shell-oracle-database-xml-db-pre-auth-rce-listener-presentation-http-ora-07445-qmh-error-shell-under-ora-process-cve-2026-127507.md) | Oracle24Shell: Oracle Database XML DB Pre-Auth RCE (CVE-2026-127507, EPSS 0.51, 12 public PoCs): Listener Connections With PRESENTATION=HTTP / *XDB Services From Untrusted Sources, ORA-07445 qmh_error Crash Bursts, Shells Spawned by Oracle Server Processes | Initial Access (Database / ERP Backend) | Sentinel + Defender + CrowdStrike |
| [CD-169](hunts/CD-169-storm-3429-attacker-added-app-secrets-survive-rotation-key-vault-storage-keys-aks-admin-mailbox-search-message-body-ivanti-itsm.md) | Storm-3429 Persistence After the Ivanti Cloud ITSM Breach: Attacker-Added App Secrets and Certificates That Survive Ivanti Credential Rotation, Sign-ins With New Key IDs, Key Vault / Storage Keys / AKS Admin Credential Pulls, Mailbox $search for Passwords and VPN, Message Body Reads | Persistence / Credential Access (SaaS Supply Chain, Identity, Azure) | Sentinel + Defender + CrowdStrike |
| [CD-166](hunts/CD-166-ivanti-cloud-itsm-breach-storm-3429-entra-service-principal-secret-abuse-graph-mailbox-search-tencent-ips.md) | Ivanti Cloud ITSM Breach and Microsoft Storm-3429 *(reused: Microsoft adds 129.226.120[.]225; pair with CD-169)* | Initial Access / Collection (SaaS Supply Chain, Identity) | Sentinel + Defender + CrowdStrike |
| [CD-161](hunts/CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: Microsoft says Storm-3429 used an agentic offensive framework)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-164](hunts/CD-164-utility-extortion-claims-qilin-greater-augusta-wallstreet-nan-jen-gas-sig-geneva-customer-data-vpn-no-mfa-psexec-veeam-esxi.md) | Utility Extortion Claims *(reused: Nan Jen deadline today Dec 23; Eclipse claims Kangra Coal Dec 22)* | Initial Access / Impact (Ransomware, Utilities) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Eclipse / Kangra Coal, deadline Dec 28)* | Impact | Defender + CrowdStrike |
| [CD-167](hunts/CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access *(reused: Glens Falls wastewater transformer failure blamed on cyber incident; holiday off-hours OT logons)* | Initial Access / Lateral Movement (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-155](hunts/CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited *(reused: deadline passed; unpatched = assume compromised)* | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-139](hunts/CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS .NET / IIS RCE *(reused: Ofgem FiT / SEG apps offline for .NET patching; NemesIIS infrastructure probing Oracle24Shell)* | Initial Access | Sentinel + Defender + CrowdStrike |

### Tuesday, Dec 22, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-168](hunts/CD-168-cve-exposure-2026-12-22.md) | CVE Exposure Check: Dec 22 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-167](hunts/CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access (Sector16 Sentencing) and Orlen / Tauron Split Assessment: Internet-Reachable HMI and Engineering Sessions, Remote-Access Tools on OT Jump Hosts, Engineering-Tool Updater Abuse (DEUTZ SerDia Pattern), Off-Hours OT Logons | Initial Access / Lateral Movement (OT / ICS, Oil and Gas) | Sentinel + Defender + CrowdStrike |
| [CD-166](hunts/CD-166-ivanti-cloud-itsm-breach-storm-3429-entra-service-principal-secret-abuse-graph-mailbox-search-tencent-ips.md) | Ivanti Cloud ITSM Breach and Microsoft Storm-3429: Stolen ITSM Integration Secrets Used Against Entra ID Tenants: Service Principal Sign-ins from Tencent Cloud IPs, Invalid-Secret Failures Then Success, Graph Reconnaissance, Mailbox Searches, New App Credentials | Initial Access / Collection (SaaS Supply Chain, Identity) | Sentinel + Defender + CrowdStrike |
| [CD-155](hunts/CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited *(reused: KEV deadline passed Dec 21; unpatched = assume compromised)* | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-161](hunts/CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: ARTEX named in Ivanti breach; pair with CD-166)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-160](hunts/CD-160-falcon-transocean-hilcorp-offshore-drilling-oil-gas-claims-energy-supplier-extortion-vpn-stealer-logins-rclone-exfil.md) | Falcon Claims Transocean and Hilcorp *(reused: deadline today Dec 22)* | Initial Access / Exfiltration (Extortion, Oil and Gas) | Sentinel + Defender + CrowdStrike |
| [CD-164](hunts/CD-164-utility-extortion-claims-qilin-greater-augusta-wallstreet-nan-jen-gas-sig-geneva-customer-data-vpn-no-mfa-psexec-veeam-esxi.md) | Utility Extortion Claims *(reused: Wallstreet / Nan Jen deadline Dec 23)* | Initial Access / Impact (Ransomware, Utilities) | Sentinel + Defender + CrowdStrike |
| [CD-159](hunts/CD-159-orlen-destructive-op-masked-as-ransomware-tauron-encryption-ransom-wiper-gpo-deploy-mbr-vss-no-note.md) | Orlen Destructive Operation / Tauron Encryption *(reused: officials say the two are not linked; pair with CD-167)* | Impact (Destructive / Ransomware, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-139](hunts/CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS .NET / IIS RCE *(reused: EPSS 0.998)* | Initial Access | Sentinel + Defender + CrowdStrike |

### Monday, Dec 21, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-165](hunts/CD-165-cve-exposure-2026-12-21.md) | CVE Exposure Check: Dec 21 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-164](hunts/CD-164-utility-extortion-claims-qilin-greater-augusta-wallstreet-nan-jen-gas-sig-geneva-customer-data-vpn-no-mfa-psexec-veeam-esxi.md) | Utility Extortion Claims Dec 20 (Qilin / Greater Augusta Utility District, Wallstreet / Nan Jen Natural Gas) and SIG Geneva Customer Data Theft: Single-Factor VPN Logins, PsExec / Remote Service Execution, Veeam Credential Access, ESXi Encryption, Customer Web-Form Scraping | Initial Access / Impact (Ransomware, Utilities) | Sentinel + Defender + CrowdStrike |
| [CD-163](hunts/CD-163-khnp-supplier-procurement-portal-identity-bypass-employee-data-enumeration-rogue-admin-accounts-catdv-cve-2026-156441.md) | KHNP Supplier / Procurement Portal Breach and Quantum CatDV Rogue-Admin Zero-Day: Identity-Check Bypass, Bulk Employee / Vendor Record Enumeration, Rogue Admin Accounts, Vishing Follow-Up | Initial Access / Collection (Third-Party Portals, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-155](hunts/CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited *(reused: KEV due today Dec 21)* | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-160](hunts/CD-160-falcon-transocean-hilcorp-offshore-drilling-oil-gas-claims-energy-supplier-extortion-vpn-stealer-logins-rclone-exfil.md) | Falcon Claims Transocean and Hilcorp *(reused: deadline Dec 22; pair with CD-164)* | Initial Access / Exfiltration (Extortion, Oil and Gas) | Sentinel + Defender + CrowdStrike |
| [CD-159](hunts/CD-159-orlen-destructive-op-masked-as-ransomware-tauron-encryption-ransom-wiper-gpo-deploy-mbr-vss-no-note.md) | Orlen Destructive Operation / Tauron Encryption *(reused: no attribution yet)* | Impact (Destructive / Ransomware, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-139](hunts/CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS .NET / IIS RCE *(reused: Rockwell FactoryTalk affected)* | Initial Access | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Qilin, Wallstreet claims)* | Impact | Defender + CrowdStrike |

### Sunday, Dec 20, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-162](hunts/CD-162-cve-exposure-2026-12-20.md) | CVE Exposure Check: Dec 20 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-161](hunts/CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation of Critical Infrastructure (Swiss NCSC: Artex, CyberStrikeAI, PentAGI) and Contractor Remote Access to Grid IT (NESO allegation): Edge Exploit Bursts, Fast Post-Exploit Admin Creation, Off-Profile Contractor Sessions | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-160](hunts/CD-160-falcon-transocean-hilcorp-offshore-drilling-oil-gas-claims-energy-supplier-extortion-vpn-stealer-logins-rclone-exfil.md) | Falcon Claims Transocean and Hilcorp (Dec 19) Plus Energy-Supplier Listings (Beetmann, Runergy, Banlaw): Stealer-Log VPN / SSO Logins, Remote-Access Tool Installs, Archive Staging and Rclone / Cloud Exfiltration | Initial Access / Exfiltration (Extortion, Oil and Gas) | Sentinel + Defender + CrowdStrike |
| [CD-159](hunts/CD-159-orlen-destructive-op-masked-as-ransomware-tauron-encryption-ransom-wiper-gpo-deploy-mbr-vss-no-note.md) | Polish Energy Attacks Reassessed (Dec 19): Orlen as a Destructive Operation Masked as Ransomware, Tauron as Encryption-Plus-Ransom: Wiper-Style Destruction, GPO / Remote-Exec Mass Deployment, Disk and Boot Tampering, Encryption Without a Ransom Note | Impact (Destructive / Ransomware, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-155](hunts/CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited *(reused: KEV due tomorrow Dec 21)* | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-151](hunts/CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Energy Ransomware *(reused: pair with CD-159)* | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-157](hunts/CD-157-energy-extortion-claims-hilcorp-falcon-iwatani-exxonmobil-whitearmor-stealer-log-sso-sharefile-customer-portal-scraping.md) | Energy Extortion Claims and Stealer-Log Sign-ins *(reused: Hilcorp deadline Dec 22; pair with CD-160)* | Initial Access / Collection (Extortion, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-150](hunts/CD-150-cve-exposure-2026-12-17.md) | CVE Exposure Check: Dec 17 *(reused: FortiWeb EPSS now 0.759)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-147](hunts/CD-147-cisco-asa-ftd-vpn-web-server-rce-root-cve-2026-131524-ssl-vpn-auth-bypass-session-hijack.md) | Cisco ASA / FTD VPN Web Server RCE *(reused: deadline passed Dec 19)* | Initial Access (Edge Firewall / VPN) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Tauron, Falcon claims)* | Impact | Defender + CrowdStrike |

### Saturday, Dec 19, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-158](hunts/CD-158-cve-exposure-2026-12-19.md) | CVE Exposure Check: Dec 19 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-157](hunts/CD-157-energy-extortion-claims-hilcorp-falcon-iwatani-exxonmobil-whitearmor-stealer-log-sso-sharefile-customer-portal-scraping.md) | Energy Extortion Claims (Falcon / Hilcorp Energy, Bavacai / Iwatani, Whitearmor / ExxonMobil) and Utility Customer-Portal Theft (Tauron, Origin): Stealer-Log Credential Reuse on SSO and File Sharing, Bulk Portal Exports | Initial Access / Collection (Extortion, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-156](hunts/CD-156-acronis-cpanel-plugin-lpe-kev-dec18-veeam-vbk-extraction-backup-repository-access-cve-2026-152079.md) | Backup Platforms Under Attack: Acronis Backup Plugin for cPanel / WHM LPE (CVE-2026-152070 / -152079, KEV Dec 18) and Veeam .vbk Extraction From Non-Backup Hosts | Privilege Escalation / Collection (Backup Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-155](hunts/CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited (CVE-2026-146888, -146868 and six more; KEV Dec 18, due Dec 21): AWV Web Shells, LDAP-Connector Abuse Against AD, AS-REP Roasting / Zerologon / Coercion, Chisel, Veeam Backup Reading | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-057](hunts/CD-057-juniper-ssc-salt-and-mitel-micollab-awv-appliance-rce.md) | Mitel MiCollab AWV Appliance RCE *(reused: November chain CVE-2026-133323 / -133303; pair with CD-155)* | Initial Access | Defender + CrowdStrike |
| [CD-147](hunts/CD-147-cisco-asa-ftd-vpn-web-server-rce-root-cve-2026-131524-ssl-vpn-auth-bypass-session-hijack.md) | Cisco ASA / FTD VPN Web Server RCE *(reused: KEV due today Dec 19)* | Initial Access (Edge Firewall / VPN) | Sentinel + Defender + CrowdStrike |
| [CD-148](hunts/CD-148-sap-netweaver-abap-saml2-forged-assertion-auth-bypass-sap-star-ddic-impersonation-cve-2026-120017.md) | SAP NetWeaver SAML2 Bypass *(reused: KEV due today Dec 19)* | Initial Access (ERP) | Sentinel + Defender + CrowdStrike |
| [CD-150](hunts/CD-150-cve-exposure-2026-12-17.md) | CVE Exposure Check: Dec 17 *(reused: FortiWeb EPSS now 0.581, HTTP.sys 0.790; both due today)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-151](hunts/CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Energy Ransomware *(reused: recovery complete, no group or entry vector yet)* | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Hilcorp / Falcon claim; pair with CD-151)* | Impact | Defender + CrowdStrike |
| [CD-136](hunts/CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: Tauron, Hilcorp, ExxonMobil; pair with CD-157)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-152](hunts/CD-152-barracuda-esg-mail-log-command-injection-root-log-wipe-cve-2026-151754.md) | Barracuda ESG Mail-Log Command Injection *(reused: EPSS doubled to 0.023)* | Initial Access (Email Gateway / Edge Appliance) | Sentinel + Defender + CrowdStrike |
| [CD-146](hunts/CD-146-the-gentlemen-raas-mining-claims-trevali-edge-vpn-access-netlogon-gpo-deploy-byovd-defender-tamper.md) | The Gentlemen RaaS Mining Claims *(reused: Trevali claim still unconfirmed)* | Impact (Ransomware) / Initial Access (Edge VPN) | Sentinel + Defender + CrowdStrike |

### Friday, Dec 18, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-154](hunts/CD-154-cve-exposure-2026-12-18.md) | CVE Exposure Check: Dec 18 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-153](hunts/CD-153-pingam-self-service-registration-reserved-identity-collision-privilege-escalation-cve-2026-133146.md) | Ping Identity PingAM Self-Service Registration Privilege Escalation Exploited (CVE-2026-133146, KEV Dec 17): Usernames Colliding With Reserved / Admin Identities, Admin Actions by New Accounts | Initial Access / Privilege Escalation (Identity Platform) | Sentinel + Defender + CrowdStrike |
| [CD-152](hunts/CD-152-barracuda-esg-mail-log-command-injection-root-log-wipe-cve-2026-151754.md) | Barracuda Email Security Gateway Mail-Log Command Injection Exploited (CVE-2026-151754, KEV Dec 17): Crafted Mail Metadata Run as Root, Persistent Files, Wiped Appliance Logs | Initial Access (Email Gateway / Edge Appliance) | Sentinel + Defender + CrowdStrike |
| [CD-151](hunts/CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Ransomware Attack (Dec 17): Energy-Group Ransomware With IT-to-Operations Spillover — Mass Remote Execution, Shadow-Copy / Backup Deletion, ESXi Encryption, Service Stops, IT-to-OT Boundary Crossings | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-142](hunts/CD-142-vmware-vcenter-vmdir-auth-bypass-rogue-sso-admin-svcmon-sts-key-theft-golden-saml-cve-2026-123903.md) | VMware vCenter vmdir Auth Bypass *(reused: KEV due today Dec 18, EPSS 0.856)* | Initial Access / Credential Access (Virtualisation and Identity) | Sentinel + Defender + CrowdStrike |
| [CD-147](hunts/CD-147-cisco-asa-ftd-vpn-web-server-rce-root-cve-2026-131524-ssl-vpn-auth-bypass-session-hijack.md) | Cisco ASA / FTD VPN Web Server RCE *(reused: KEV due Dec 19)* | Initial Access (Edge Firewall / VPN) | Sentinel + Defender + CrowdStrike |
| [CD-148](hunts/CD-148-sap-netweaver-abap-saml2-forged-assertion-auth-bypass-sap-star-ddic-impersonation-cve-2026-120017.md) | SAP NetWeaver SAML2 Bypass *(reused: KEV due Dec 19, EPSS doubled)* | Initial Access (ERP) | Sentinel + Defender + CrowdStrike |
| [CD-146](hunts/CD-146-the-gentlemen-raas-mining-claims-trevali-edge-vpn-access-netlogon-gpo-deploy-byovd-defender-tamper.md) | The Gentlemen RaaS Mining Claims *(reused: Trevali claim still unconfirmed)* | Impact (Ransomware) / Initial Access (Edge VPN) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Orlen ransomware; pair with CD-151)* | Impact | Defender + CrowdStrike |
| [CD-136](hunts/CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: Tauron customer-data incident, Play / Western Water deadline Dec 19)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-135](hunts/CD-135-fsb-centre16-static-tundra-router-smart-install-snmp-tftp-config-theft-energy-cve-2018-0171.md) | FSB Centre 16 Router Targeting *(reused: Orlen attack "likely from the East"; no attribution yet)* | Initial Access / Collection (Network Infrastructure) | Sentinel + Defender + CrowdStrike |

### Thursday, Dec 17, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-150](hunts/CD-150-cve-exposure-2026-12-17.md) | CVE Exposure Check: Dec 17 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-149](hunts/CD-149-deutz-serdia-updater-supply-chain-credential-stealer-zz9911probe-vbs-dpapi-deutz-diagnose.md) | DEUTZ SerDia Engine-Diagnostic Updater Supply-Chain Attack: DeutzUpdateTool.exe Dropping zz9911 VBS Credential Stealers, Startup / GPO-Script Persistence, DPAPI, VPN and SSH Credential Theft, Uploads to the Update Domain | Supply Chain / Credential Access (OEM Diagnostic Software) | Sentinel + Defender + CrowdStrike |
| [CD-148](hunts/CD-148-sap-netweaver-abap-saml2-forged-assertion-auth-bypass-sap-star-ddic-impersonation-cve-2026-120017.md) | SAP NetWeaver AS ABAP SAML2 Authentication Bypass Exploited (CVE-2026-120017, KEV Dec 16): Metadata Download Then Unsigned SAML POSTs, Forged Logons as SAP* / DDIC | Initial Access (ERP) | Sentinel + Defender + CrowdStrike |
| [CD-147](hunts/CD-147-cisco-asa-ftd-vpn-web-server-rce-root-cve-2026-131524-ssl-vpn-auth-bypass-session-hijack.md) | Cisco Secure Firewall ASA / FTD VPN Web Server RCE as Root (CVE-2026-131524, KEV Dec 16, Exploited Since November) and SSL VPN Auth Bypass / Session Hijack (CVE-2026-131525 to -131529) | Initial Access (Edge Firewall / VPN) | Sentinel + Defender + CrowdStrike |
| [CD-146](hunts/CD-146-the-gentlemen-raas-mining-claims-trevali-edge-vpn-access-netlogon-gpo-deploy-byovd-defender-tamper.md) | The Gentlemen RaaS Claims Miner Trevali (Dec 17): Edge-VPN Access, NETLOGON / GPO Mass Deployment, BYOVD and Defender Tampering, SOCKS Scheduled Tasks and Known C2 | Impact (Ransomware) / Initial Access (Edge VPN) | Sentinel + Defender + CrowdStrike |
| [CD-142](hunts/CD-142-vmware-vcenter-vmdir-auth-bypass-rogue-sso-admin-svcmon-sts-key-theft-golden-saml-cve-2026-123903.md) | VMware vCenter vmdir Auth Bypass *(reused: KEV due Dec 18, EPSS up to 0.85)* | Initial Access / Credential Access (Virtualisation and Identity) | Sentinel + Defender + CrowdStrike |
| [CD-071](hunts/CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse *(reused: The Gentlemen FortiGate access; pair with CD-146)* | Initial Access | Defender + CrowdStrike |
| [CD-136](hunts/CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: Trevali claim, Play / Western Water deadline Dec 19)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: The Gentlemen mining claims)* | Impact | Defender + CrowdStrike |
| [CD-139](hunts/CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS Follow-On Payloads *(reused: IIS2Bleed CVE-2026-145705 now KEV, chains to ViewState RCE)* | Post-Exploitation / Impact (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-138](hunts/CD-138-atlas-copco-cyber-incident-supplier-trust-review-vendor-portal-remote-monitoring-phishing.md) | Atlas Copco Supplier Incident *(reused: no cause disclosed; pair with CD-149 for OEM software)* | Supply Chain / Initial Access (Industrial Supplier) | Sentinel + Defender + CrowdStrike |

### Wednesday, Dec 16, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-145](hunts/CD-145-cve-exposure-2026-12-16.md) | CVE Exposure Check: Dec 16 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-144](hunts/CD-144-energy-retailer-meter-data-portal-breaches-origin-1bill-yurika-third-party-portal-bulk-export.md) | Energy Retailer and Meter-Data Portal Breaches (Origin Customer Portal and 1Bill, Energy Queensland / Yurika InfoDynamics Portal): Third-Party-Hosted Portals, Anomalous Admin Sign-Ins, Bulk Exports and Breached-Brand Phishing | Collection / Exfiltration (Customer and Third-Party Portals) | Sentinel + Defender + CrowdStrike |
| [CD-143](hunts/CD-143-onlyoffice-workspace-viewstate-rce-mono-service-shells-docker-sudo-cve-2026-142119.md) | ONLYOFFICE Workspace ViewState RCE (CVE-2026-142119, KEV Dec 15): Mono / ONLYOFFICE Service Shells and Downloaders, Docker sudo Abuse (CVE-2026-142121) and Oversized Login-Page ViewState POSTs | Initial Access (Collaboration / Web Servers, Linux) | Sentinel + Defender + CrowdStrike |
| [CD-142](hunts/CD-142-vmware-vcenter-vmdir-auth-bypass-rogue-sso-admin-svcmon-sts-key-theft-golden-saml-cve-2026-123903.md) | VMware vCenter vmdir Authentication Bypass Exploited (CVE-2026-123903, KEV Dec 15): Internet-Reachable LDAP / vmdir Ports, Failed SRP Binds Followed by Directory Writes, Rogue SSO Admin "Service Monitor" (svcmon), STS Signing-Key Reads | Initial Access / Credential Access (Virtualisation and Identity) | Sentinel + Defender + CrowdStrike |
| [CD-138](hunts/CD-138-atlas-copco-cyber-incident-supplier-trust-review-vendor-portal-remote-monitoring-phishing.md) | Atlas Copco Supplier Incident *(reused: applications still offline, no cause disclosed)* | Supply Chain / Initial Access (Industrial Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-139](hunts/CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS Follow-On Payloads *(reused: Trend Micro Japan partner-portal leak, IIS OOB EPSS 0.88)* | Post-Exploitation / Impact (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-078](hunts/CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: pair with CD-144)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-136](hunts/CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: Play claim on Western Water, deadline Dec 19)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-135](hunts/CD-135-fsb-centre16-static-tundra-router-smart-install-snmp-tftp-config-theft-energy-cve-2018-0171.md) | FSB Centre 16 Router Targeting *(reused: keep running)* | Initial Access / Collection (Network Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Akira disruption, affiliates still active)* | Impact | Defender + CrowdStrike |

### Tuesday, Dec 15, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-141](hunts/CD-141-cve-exposure-2026-12-15.md) | CVE Exposure Check: Dec 15 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-140](hunts/CD-140-irgc-shahid-kaveh-cyberav3ngers-refrigeration-cooling-controller-web-hmi-remote-commands-danfoss-copeland-dixell.md) | IRGC "Shahid Kaveh" / CyberAv3ngers Controller Sabotage (EU Sanctions, Dec 14): Internet-Reachable Refrigeration, Cooling and Building Controllers (Danfoss AK-SM / AK-SC, Copeland and Dixell XWEB), Web-HMI Logins From Outside and Remote Setpoint / Defrost Commands | OT / ICS (Building, Refrigeration and Cooling Controllers) | Sentinel + Defender + CrowdStrike |
| [CD-139](hunts/CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS Follow-On Payloads (Cynet and Sophos): ARTEX-FLEET Markers and FleetAgent V8 RAT, Weaxor (.rox) Encryptor in System32, .sorry via MSBuild, svc_iis Backdoor Accounts and New Infrastructure (CVE-2026-142748) | Post-Exploitation / Impact (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-138](hunts/CD-138-atlas-copco-cyber-incident-supplier-trust-review-vendor-portal-remote-monitoring-phishing.md) | Atlas Copco Cyber Incident (Dec 14) as a Supplier Risk to Mines and Plants: Vendor Mail and Lures, Supplier Portal and Remote-Monitoring Traffic, Vendor Accounts and Service-Technician Remote Access | Supply Chain / Initial Access (Industrial Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-131](hunts/CD-131-nemesiis-sorry-ransomware-exchange-iis-msbuild-devicehealth-task-cve-2026-142748.md) | NemesIIS Sorry Ransomware *(reused: pair with CD-139)* | Impact (Ransomware) / Initial Access (Web and Exchange Servers) | Sentinel + Defender + CrowdStrike |
| [CD-118](hunts/CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Post-Compromise *(reused: ARTEX web shells on 81 US government servers)* | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-127](hunts/CD-127-nemesiis-operator-infrastructure-acronis-sophos-iocs-edr-killer-cobalt-strike-miners-cve-2026-142748.md) | NemesIIS Operator Infrastructure *(reused: pair with CD-139)* | Post-Exploitation / Command and Control (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-110](hunts/CD-110-teamviewer-unauth-rce-chain-vendor-remote-access-ot-cve-2026-125690.md) | TeamViewer / Vendor Remote Access on OT *(reused: pair with CD-138 for supplier technicians)* | Initial Access / Remote Access (OT) | Sentinel + Defender + CrowdStrike |
| [CD-070](hunts/CD-070-rhysida-ransomware-mining-supplier-precursors-multotec.md) | Mining Supplier Ransomware Precursors *(reused: Atlas Copco incident)* | Impact | Defender + CrowdStrike |
| [CD-055](hunts/CD-055-danfoss-ak-sm-800a-xml-cgi-abuse-kev-cve-2025-41450.md) | Danfoss AK-SM 800A XML CGI *(reused: pair with CD-140)* | OT / ICS | Defender + CrowdStrike |
| [CD-081](hunts/CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers PLC Tampering *(reused: EU sanctions on Shahid Kaveh)* | OT / ICS | Defender + CrowdStrike |
| [CD-135](hunts/CD-135-fsb-centre16-static-tundra-router-smart-install-snmp-tftp-config-theft-energy-cve-2018-0171.md) | FSB Centre 16 Router Targeting *(reused: keep running)* | Initial Access / Collection (Network Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-136](hunts/CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: LockBit Direct Energy leak date today)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |

### Monday, Dec 14, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-137](hunts/CD-137-cve-exposure-2026-12-14.md) | CVE Exposure Check: Dec 14 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-136](hunts/CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Extortion Data Theft Against Energy and Chemicals Firms (Sasol / ScarlettGroup, Direct Energy / LockBit, Valmet / Falcon Claims): Infostealer-Driven Sign-Ins, Bulk HR / Payroll / Medical-Aid Downloads, Mailbox Exports and File-Host Uploads | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-135](hunts/CD-135-fsb-centre16-static-tundra-router-smart-install-snmp-tftp-config-theft-energy-cve-2018-0171.md) | FSB Centre 16 / Static Tundra Against Energy Networks (UK Attribution, Dec 14): Internet Smart Install (TCP 4786), Default SNMP Communities, TFTP Config Pulls and Router Config Changes (CVE-2018-0171, KEV) | Initial Access / Collection (Network Infrastructure, Energy OT edge) | Sentinel + Defender + CrowdStrike |
| [CD-131](hunts/CD-131-nemesiis-sorry-ransomware-exchange-iis-msbuild-devicehealth-task-cve-2026-142748.md) | NemesIIS Sorry Ransomware *(reused: no new reporting; keep running)* | Impact (Ransomware) / Initial Access (Web and Exchange Servers) | Sentinel + Defender + CrowdStrike |
| [CD-132](hunts/CD-132-windows-server-2012-r2-internet-facing-iis-aspnet-nemesiis-no-fix-exposure-cve-2026-142748.md) | Unpatchable NemesIIS Exposure *(reused: Server 2012 R2)* | Exposure / Initial Access (Legacy Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-129](hunts/CD-129-vite-dev-server-network-exposed-module-id-injection-rce-kev-cve-2026-140097.md) | Vite Dev Server Exposure *(reused: KEV due today)* | Initial Access / Developer Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: pair with CD-135 for site routers)* | OT / ICS | Defender + CrowdStrike |
| [CD-071](hunts/CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse *(reused: edge-device credential hygiene)* | Initial Access | Defender + CrowdStrike |
| [CD-078](hunts/CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: Direct Energy / LADWP; pair with CD-136)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Sasol, Valmet claims)* | Impact | Defender + CrowdStrike |

### Sunday, Dec 13, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-134](hunts/CD-134-cve-exposure-2026-12-13.md) | CVE Exposure Check: Dec 13 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-133](hunts/CD-133-sungrow-logger1000a-solar-datalogger-hardcoded-credentials-cyberpower-ppbe-ups-rce-cve-2026-125936.md) | Solar and UPS Management Exposure: Sungrow Logger1000A Hard-Coded / Predictable Credentials and Unsigned Firmware (CVE-2026-125935 to -125938) and CyberPower PPBE File Upload / Path Traversal to Code Execution (CVE-2026-120992, CVE-2026-123004) | OT / ICS (Solar PV and Power Management) | Sentinel + Defender + CrowdStrike |
| [CD-132](hunts/CD-132-windows-server-2012-r2-internet-facing-iis-aspnet-nemesiis-no-fix-exposure-cve-2026-142748.md) | Unpatchable NemesIIS Exposure: Internet-Facing Windows Server 2012 / 2012 R2 Running IIS, w3wp Reading the WinSxS Carrier, vbc.exe Compilation and Re-Exploitation After Isolation | Exposure / Initial Access (Legacy Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-131](hunts/CD-131-nemesiis-sorry-ransomware-exchange-iis-msbuild-devicehealth-task-cve-2026-142748.md) | NemesIIS to "Sorry" Ransomware on Exchange and IIS (CVE-2026-142748, KEV, Known Ransomware Use): X-ATOUXL Header, w3wp Spawning MSBuild, DeviceHealth Scheduled Task, Global\WinSingle Mutex, Database Service Stops and .sorry Files | Impact (Ransomware) / Initial Access (Web and Exchange Servers) | Sentinel + Defender + CrowdStrike |
| [CD-127](hunts/CD-127-nemesiis-operator-infrastructure-acronis-sophos-iocs-edr-killer-cobalt-strike-miners-cve-2026-142748.md) | NemesIIS Operator Infrastructure *(reused: pair with CD-131)* | Post-Exploitation / Command and Control (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-118](hunts/CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Post-Compromise *(reused: Huntress 3,395 servers; pair with CD-131 / CD-132)* | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-122](hunts/CD-122-fortimanager-fortianalyzer-admin-auth-bypass-rce-kev-cve-2026-147577.md) | FortiManager / FortiAnalyzer Auth Bypass *(reused: KEV due today)* | Initial Access / Network Infrastructure (Firewall Management) | Sentinel + Defender + CrowdStrike |
| [CD-123](hunts/CD-123-iis-forms-auth-path-equivalence-access-bypass-rce-oob-kev-cve-2026-105519.md) | IIS Forms-Auth Path-Equivalence Bypass *(reused: KEV due today)* | Initial Access / Exploitation (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-088](hunts/CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | TeamCity Build-Agent Impersonation *(reused: KEV due today)* | Supply Chain / Initial Access (CI/CD) | Sentinel + Defender + CrowdStrike |
| [CD-129](hunts/CD-129-vite-dev-server-network-exposed-module-id-injection-rce-kev-cve-2026-140097.md) | Vite Dev Server Exposure *(reused: KEV due Dec 14)* | Initial Access / Developer Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-126](hunts/CD-126-ignition-cirrus-link-mqtt-embedded-h2-database-empty-password-rce-cve-2026-129747.md) | Ignition / Cirrus Link MQTT H2 *(reused: pair with CD-133 for remote-site gateways)* | OT / ICS (SCADA Gateway) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Sorry ransomware; Valmet / Falcon claim)* | Impact | Defender + CrowdStrike |

### Saturday, Dec 12, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-130](hunts/CD-130-cve-exposure-2026-12-12.md) | CVE Exposure Check: Dec 12 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-129](hunts/CD-129-vite-dev-server-network-exposed-module-id-injection-rce-kev-cve-2026-140097.md) | Vite Dev Server Module-Identifier Injection to File Read and RCE (CVE-2026-140097, KEV Dec 11, Due Dec 14): Dev Servers Bound to All Interfaces, Inbound Connections to 5173 / 4173, Crafted Virtual-Module Requests and node Spawning Shells | Initial Access / Developer Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-128](hunts/CD-128-emperador-ransomware-systemkiller-byovd-ksldriver-edr-kill-loop-recovery-disable.md) | Emperador Ransomware "SystemKiller" EDR Killer: Microsoft-Signed KSLDriver.sys Loads, New Kernel-Driver Services, Security-Agent Kill Loop, Task Manager / Registry Editor / Safe Mode Disabled and Mass Service Stops | Defense Evasion / Impact (Ransomware) | Sentinel + Defender + CrowdStrike |
| [CD-127](hunts/CD-127-nemesiis-operator-infrastructure-acronis-sophos-iocs-edr-killer-cobalt-strike-miners-cve-2026-142748.md) | NemesIIS Operator Infrastructure and Payloads (Acronis TRU and Sophos): IOC IPs, Relay Domains, Payload Hashes, WINMM.dll Side-Load via zoom.exe, Scheduled Tasks, svc_iis Accounts and Marker Files | Post-Exploitation / Command and Control (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-126](hunts/CD-126-ignition-cirrus-link-mqtt-embedded-h2-database-empty-password-rce-cve-2026-129747.md) | Ignition SCADA Gateways: Cirrus Link MQTT Engine / Transmission / Injector Embedded H2 Database With Empty Admin Password (CVE-2026-129747) and Hard-Coded Shutdown Password (CVE-2026-134908): Remote Connections to TCP 9092–9098, Gateway Java Spawning Shells, Vulnerable Modules and Silent Alarm-Store Loss | OT / ICS (SCADA Gateway) | Sentinel + Defender + CrowdStrike |
| [CD-122](hunts/CD-122-fortimanager-fortianalyzer-admin-auth-bypass-rce-kev-cve-2026-147577.md) | FortiManager / FortiAnalyzer Auth Bypass *(reused: KEV due Dec 13)* | Initial Access / Network Infrastructure (Firewall Management) | Sentinel + Defender + CrowdStrike |
| [CD-123](hunts/CD-123-iis-forms-auth-path-equivalence-access-bypass-rce-oob-kev-cve-2026-105519.md) | IIS Forms-Auth Path-Equivalence Bypass *(reused: KEV due Dec 13; Cyber Centre AL26-031)* | Initial Access / Exploitation (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-118](hunts/CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Post-Compromise *(reused: pair with CD-127; Sophos saw Weaxor ransomware on 22 servers)* | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-117](hunts/CD-117-turntag-struvite-internet-exposed-rockwell-plc-cip-tag-writes-alarm-suppression.md) | TURNTAG / STRUVITE PLC Tag Writes *(reused: pair with CD-126 for SCADA alarm integrity)* | OT / ICS (PLC Manipulation) | Sentinel + Defender + CrowdStrike |
| [CD-093](hunts/CD-093-codesys-online-services-rce-mbnet-static-mqtt-credentials-cve-2026-127148.md) | CODESYS Online-Services RCE (PLC2Shell) *(reused: Schneider adds Modicon M258 / LMC058 / LMC078 / M310, mitigations only)* | OT / ICS | Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Escambia River Electric Cooperative / Metaencryptor claim; pair with CD-128)* | Impact | Defender + CrowdStrike |
| [CD-078](hunts/CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: Escambia River Electric Cooperative claim)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |

### Friday, Dec 11, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-125](hunts/CD-125-cve-exposure-2026-12-11.md) | CVE Exposure Check: Dec 11 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-124](hunts/CD-124-pan-os-saml-signature-verification-bypass-dos-ssrf-kev-cve-2026-0342.md) | PAN-OS SAML Response Signature-Verification Flaw (CVE-2026-0342, KEV Dec 10): Crafted SAML Responses to GlobalProtect / Management / Captive Portal, Maintenance-Mode Crashes, Firewall-Originated Requests to Internal Services | Initial Access / Network Infrastructure (Firewall and Remote Access) | Sentinel + Defender + CrowdStrike |
| [CD-123](hunts/CD-123-iis-forms-auth-path-equivalence-access-bypass-rce-oob-kev-cve-2026-105519.md) | Second Exploited IIS Flaw: ASP.NET Forms-Authentication Path-Equivalence Bypass to RCE (CVE-2026-105519, Out-of-Band Dec 10, KEV): Anonymous 200s on Protected Paths, Path-Variant Requests, w3wp Children and Missing OOB KBs | Initial Access / Exploitation (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-122](hunts/CD-122-fortimanager-fortianalyzer-admin-auth-bypass-rce-kev-cve-2026-147577.md) | FortiManager / FortiAnalyzer Admin Auth Bypass to Unauthenticated Command Execution (CVE-2026-147577, KEV Dec 10): Fortinet IOC IPs, Admin-Port Access, /tmp/a_auth_keys.bak, New Admins / SSH Keys and Unexpected Pushes to Managed FortiGates | Initial Access / Network Infrastructure (Firewall Management) | Sentinel + Defender + CrowdStrike |
| [CD-118](hunts/CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Post-Compromise *(reused: EPSS now 0.99, Huntress 3,247 servers; pair with CD-123)* | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-088](hunts/CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | TeamCity Build-Agent Impersonation *(reused: CVE-2026-136858 now KEV, due Dec 13)* | Supply Chain / Initial Access (CI/CD) | Sentinel + Defender + CrowdStrike |
| [CD-117](hunts/CD-117-turntag-struvite-internet-exposed-rockwell-plc-cip-tag-writes-alarm-suppression.md) | TURNTAG / STRUVITE PLC Tag Writes *(reused: UK attributes July industrial-device attack to Iran)* | OT / ICS (PLC Manipulation) | Sentinel + Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: pair with CD-122 / CD-124)* | OT / ICS | Defender + CrowdStrike |
| [CD-120](hunts/CD-120-cisco-secure-email-gateway-header-code-injection-f5-bigip-apm-vdi-rce-kev-cve-2026-131530.md) | Cisco SEG and F5 BIG-IP APM *(reused: Cisco KEV due Dec 12)* | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-078](hunts/CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: Mexican Ministry of Energy / Hyflock claim)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |

### Thursday, Dec 10, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-121](hunts/CD-121-cve-exposure-2026-12-10.md) | CVE Exposure Check: Dec 10 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-120](hunts/CD-120-cisco-secure-email-gateway-header-code-injection-f5-bigip-apm-vdi-rce-kev-cve-2026-131530.md) | Exploited Edge Appliances (KEV Dec 9): Cisco Secure Email Gateway Anti-Spam Header Code Injection to Root (CVE-2026-131530) and F5 BIG-IP APM VDI-Profile Unauthenticated RCE (CVE-2026-145717): Malformed Headers, Appliance Outbound Connections, Cluster SSH Key Reuse, TMM Crashes and New Admin Sessions | Initial Access / Network Infrastructure (Email Gateway and Remote Access) | Sentinel + Defender + CrowdStrike |
| [CD-119](hunts/CD-119-caspian-raven-word-template-macro-persistence-plink-reverse-ssh-cloudflared-service-ews-mailbox-theft.md) | Caspian Raven Espionage: Word Startup-Template Macro Persistence, Plink Reverse SSH Tunnels, cloudflared Service Install, OWA / VPN Password Spraying and Bulk EWS Mailbox Downloads | Espionage / Collection (Email) | Sentinel + Defender + CrowdStrike |
| [CD-118](hunts/CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Mass Exploitation, Post-Compromise Stage (CVE-2026-142748, now KEV): WinSxS Carrier Reads, Paired vbc.exe Compiles, o_*.txt Output Files, GodPotato, XMRig, Cloud-Credential Sweeps and Operator Infrastructure | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-117](hunts/CD-117-turntag-struvite-internet-exposed-rockwell-plc-cip-tag-writes-alarm-suppression.md) | TURNTAG / STRUVITE ICS Malware: Internet-Exposed Rockwell CompactLogix and MicroLogix PLCs, External EtherNet/IP (CIP) Sessions, Tag Writes, Mode Changes and Alarm Suppression | OT / ICS (PLC Manipulation) | Sentinel + Defender + CrowdStrike |
| [CD-113](hunts/CD-113-nemesiis-iis-aspnet-runtime-compilation-rce-cve-2026-142748.md) | NemesIIS Initial Exploitation *(updated: new query 7, exploit marker / RCE test commands / recon under w3wp; pair with CD-118, now KEV)* | Initial Access / Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-107](hunts/CD-107-exchange-owa-zero-day-xss-crafted-email-session-abuse-cve-2026-145693.md) | Exchange Server OWA Zero-Day XSS *(reused; KEV due today, Dec 10, still no patch)* | Initial Access / Collection (Email Server) | Sentinel + Defender + CrowdStrike |
| [CD-081](hunts/CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused: pair with CD-117, TURNTAG)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: pair with CD-117)* | OT / ICS | Defender + CrowdStrike |
| [CD-115](hunts/CD-115-watchguard-fireware-ikev2-preauth-rce-ivanti-vtm-auth-bypass-cve-2026-93887.md) | Remote-Site Edge Devices: WatchGuard and Ivanti vTM *(reused: pair with CD-120)* | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: NemesIIS EDR-rollback checks, ExxonMobil / WhiteArmor claim)* | Impact | Defender + CrowdStrike |

### Wednesday, Dec 9, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-116](hunts/CD-116-cve-exposure-2026-12-09.md) | CVE Exposure Check: Dec 9 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-115](hunts/CD-115-watchguard-fireware-ikev2-preauth-rce-ivanti-vtm-auth-bypass-cve-2026-93887.md) | Remote-Site Edge Devices: WatchGuard Fireware IKEv2 Pre-Auth RCE (CVE-2026-93887), WatchGuard System Manager Unauthenticated Access and Ivanti vTM Admin Auth Bypass (CVE-2026-141275): iked Crashes, IKEv2 Floods, New Admin Sessions and Config Changes | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-114](hunts/CD-114-hashicorp-ci-bot-compromise-terraform-vault-packer-release-tampering.md) | HashiCorp CI Bot-Account Compromise (HCSEC-2026-64): Unexpected Terraform Provider, Vault and Packer Binaries, Unpinned Upgrades, Off-Site Downloads and Secrets Access From IaC Runners | Supply Chain (IaC and Secrets Management) | Sentinel + Defender + CrowdStrike |
| [CD-113](hunts/CD-113-nemesiis-iis-aspnet-runtime-compilation-rce-cve-2026-142748.md) | NemesIIS: IIS / Classic ASP.NET Runtime-Compilation Unauthenticated RCE (CVE-2026-142748): w3wp Shells, Unexpected Compiles, New Web Files, Crafted-Path Requests and Scanner IPs | Initial Access / Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-107](hunts/CD-107-exchange-owa-zero-day-xss-crafted-email-session-abuse-cve-2026-145693.md) | Exchange Server OWA Zero-Day XSS *(reused; KEV due Dec 10, still no patch)* | Initial Access / Collection (Email Server) | Sentinel + Defender + CrowdStrike |
| [CD-106](hunts/CD-106-managed-vdi-cloud-pc-provider-compromise-pivot-to-production-lg-cns.md) | Managed VDI / Cloud PC Provider Pivot to Production *(reused: LG Energy Solution, 14 of 15 plants back, police investigation)* | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Transnet port terminals, Energo / Aurora claim)* | Impact | Defender + CrowdStrike |
| [CD-078](hunts/CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: Energo / Aurora claim, NRG / Direct Energy deadline Dec 15)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-081](hunts/CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused)* | OT / ICS | Sentinel + Defender + CrowdStrike |

### Tuesday, Dec 8, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-112](hunts/CD-112-cve-exposure-2026-12-08.md) | CVE Exposure Check: Dec 8 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-111](hunts/CD-111-the-cabal-data-theft-extortion-oem-telco-bulk-export-komatsu-bell.md) | "The Cabal" Data-Theft Extortion (Komatsu, Bell Canada / Bell Media Claims): Bulk SharePoint / OneDrive Downloads, Secret-File Staging, Cloud-Storage Uploads, Agent-Speed Graph Activity and Archive Staging | Collection / Exfiltration (Data-Theft Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-110](hunts/CD-110-teamviewer-unauth-rce-chain-vendor-remote-access-ot-cve-2026-125690.md) | TeamViewer Unauthenticated RCE Chain on Vendor and OT Remote-Access Hosts (CVE-2026-125690): TeamViewer Spawning Shells, Unpatched Builds, OT / Engineering Installs, Executable Writes and First-Time Peers | Initial Access / Remote Access | Sentinel + Defender + CrowdStrike |
| [CD-107](hunts/CD-107-exchange-owa-zero-day-xss-crafted-email-session-abuse-cve-2026-145693.md) | Exchange Server OWA Zero-Day XSS *(reused; now CISA KEV, due Dec 10)* | Initial Access / Collection (Email Server) | Sentinel + Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: pair with CD-110, TeamViewer)* | OT / ICS | Defender + CrowdStrike |
| [CD-083](hunts/CD-083-agentic-offensive-framework-machine-speed-spray-to-privilege-cisa-aof.md) | Agentic Offensive Framework Machine-Speed Spray to Privilege *(reused: pair with CD-111)* | Identity / Credential Access | Sentinel + CrowdStrike |
| [CD-078](hunts/CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: NRG / Direct Energy, LockBit deadline Dec 15)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-106](hunts/CD-106-managed-vdi-cloud-pc-provider-compromise-pivot-to-production-lg-cns.md) | Managed VDI / Cloud PC Provider Pivot to Production *(reused: LG Energy Solution, 13 of 15 plants back)* | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-101](hunts/CD-101-battery-supply-chain-peer-ransomware-pre-encryption-staging-gpo-mass-deploy.md) | Supply-Chain Peer Ransomware *(reused: LG Energy Solution)* | Impact / Supply Chain (Ransomware) | Sentinel + Defender + CrowdStrike |
| [CD-081](hunts/CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused)* | OT / ICS | Sentinel + Defender + CrowdStrike |

### Monday, Dec 7, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-109](hunts/CD-109-cve-exposure-2026-12-07.md) | CVE Exposure Check: Dec 7 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-108](hunts/CD-108-litellm-proxy-unauth-file-read-master-key-theft-pnpm-store-traversal-cve-2026-145672.md) | AI Gateway and Developer Tooling: LiteLLM Proxy Unauthenticated File Read and Master-Key Theft (CVE-2026-145672) and pnpm Global Virtual Store Traversal Overwriting Git Hooks (CVE-2026-145650) | Credential Access / Supply Chain (AI and Developer Tooling) | Sentinel + Defender + CrowdStrike |
| [CD-107](hunts/CD-107-exchange-owa-zero-day-xss-crafted-email-session-abuse-cve-2026-145693.md) | Exchange Server OWA Zero-Day XSS via Crafted Email (CVE-2026-145693): OWA-Created Inbox and Forwarding Rules, Script-Laden Inbound Mail, Suspicious OWA Requests, w3wp Children and OWA Web-Folder Writes | Initial Access / Collection (Email Server) | Sentinel + Defender + CrowdStrike |
| [CD-106](hunts/CD-106-managed-vdi-cloud-pc-provider-compromise-pivot-to-production-lg-cns.md) | Managed VDI / Cloud PC Provider Compromise Pivoting to Production (LG CNS → LG Energy Solution): VDI Fan-Out to Servers, Admin Tools on VDI Hosts, Provider-Account Sign-In Anomalies and Staging From VDI | Initial Access / Lateral Movement (Trusted Relationship, MSP) | Sentinel + Defender + CrowdStrike |
| [CD-101](hunts/CD-101-battery-supply-chain-peer-ransomware-pre-encryption-staging-gpo-mass-deploy.md) | Supply-Chain Peer Ransomware *(reused: LG Energy Solution 15-plant halt)* | Impact / Supply Chain (Ransomware) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: LG Energy Solution / LG CNS)* | Impact | Defender + CrowdStrike |
| [CD-096](hunts/CD-096-azure-apim-classic-secret-theft-kev-cve-2026-139934-equinor.md) | Azure API Management Classic Secret Theft *(reused; KEV due Dec 7)* | Credential Access / Cloud | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-100](hunts/CD-100-cve-exposure-2026-12-05.md) | CVE Exposure Check: Dec 5 *(reused: PingIDM KEV due Dec 7)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-103](hunts/CD-103-manageengine-applications-manager-management-socket-unauth-rce-cve-2026-121827.md) | ManageEngine Applications Manager Management Socket Unauthenticated RCE *(reused)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-049](hunts/CD-049-artex-console-on-your-hosts-ai-key-session-harvesting.md) | ARTEX Console on Your Hosts: AI Key and Session Harvesting *(reused: pair with CD-108)* | Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-081](hunts/CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused)* | OT / ICS | Sentinel + Defender + CrowdStrike |

### Sunday, Dec 6, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-105](hunts/CD-105-cve-exposure-2026-12-06.md) | CVE Exposure Check: Dec 6 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-104](hunts/CD-104-grafana-zabbix-datasource-viewer-script-execute-calico-flexvolume-escape-cve-2026-110338.md) | Monitoring and Container Platform Abuse: Grafana Zabbix Data Source Viewer Script Execution (CVE-2026-110338) and Calico FlexVolume Path Traversal to Node Root (CVE-2026-129109) | Privilege Escalation / Monitoring and Container Platforms | Sentinel + Defender + CrowdStrike |
| [CD-103](hunts/CD-103-manageengine-applications-manager-management-socket-unauth-rce-cve-2026-121827.md) | ManageEngine Applications Manager Management Socket Unauthenticated RCE (CVE-2026-121827): JVM-Spawned Shells, Non-Admin Inbound Connections, Web-Root Writes and Version Inventory | Initial Access / Exploitation (Monitoring Platform) | Sentinel + Defender + CrowdStrike |
| [CD-102](hunts/CD-102-play-ransomware-electric-cooperative-grixba-adfind-winrar-exfil-playcrypt.md) | Play Ransomware Against Electric Utilities (Jasper County REMC Leak-Site Claim): Grixba and AdFind Discovery, AV Tampering, WinRAR + WinSCP Exfiltration and PlayCrypt Notes | Ransomware / Utilities | Sentinel + Defender + CrowdStrike |
| [CD-101](hunts/CD-101-battery-supply-chain-peer-ransomware-pre-encryption-staging-gpo-mass-deploy.md) | Supply-Chain Peer Ransomware (LG Energy Solution Global IT Shutdown): Pre-Encryption Staging, GPO / PsExec Mass Deployment, Recovery Destruction and Partner Traffic | Impact / Supply Chain (Ransomware) | Sentinel + Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: LG Energy Solution, Play / Jasper County REMC)* | Impact | Defender + CrowdStrike |
| [CD-083](hunts/CD-083-agentic-offensive-framework-machine-speed-spray-to-privilege-cisa-aof.md) | Agentic Offensive Framework Machine-Speed Spray to Privilege *(reused: FBI PSA Dec 5 on autonomous AI frameworks)* | Identity / Credential Access | Sentinel + CrowdStrike |
| [CD-045](hunts/CD-045-artex-agentic-framework-user-agents.md) | ARTEX Agentic Framework User Agents *(reused: FBI PSA Dec 5, "artex" in user agents and account names)* | Initial Access / Recon | Sentinel + CrowdStrike |
| [CD-081](hunts/CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused: Unit 42 escalation coverage Dec 3–5)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-096](hunts/CD-096-azure-apim-classic-secret-theft-kev-cve-2026-139934-equinor.md) | Azure API Management Classic Secret Theft *(reused; KEV due Dec 7)* | Credential Access / Cloud | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-100](hunts/CD-100-cve-exposure-2026-12-05.md) | CVE Exposure Check: Dec 5 *(reused: PingIDM KEV due Dec 7)* | Exposure / Vulnerability | Defender + CrowdStrike |

### Saturday, Dec 5, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-100](hunts/CD-100-cve-exposure-2026-12-05.md) | CVE Exposure Check: Dec 5 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-099](hunts/CD-099-veeam-backup-replication-role-abuse-prejob-script-ssh-connector-em-cert-cve-2026-108145.md) | Veeam Backup & Replication Role Abuse (KB4948: CVE-2026-108145 / -87904 / -93027 / -108144): Pre-Job Script Injection, SSH Connector Misuse, Enterprise Manager Certificate Registration and Credential Disclosure | Privilege Escalation / Impact (Backup Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-098](hunts/CD-098-elinktek-uz801-4g-dongle-backdoor-c2-hardcoded-credentials-cve-2026-105103.md) | Elinktek UZ801 4G LTE USB Dongle Backdoor and Hard-Coded Credentials (CVE-2026-105103 / -105104): Manufacturer C2 Beacons, MQTT to the Vendor Broker, Unmanaged Cellular Modems on OT and Engineering Hosts | Supply Chain / OT Remote Access | Sentinel + Defender + CrowdStrike |
| [CD-097](hunts/CD-097-n-able-n-central-4everable2shell-axis-soap-root-escalation-cve-2026-90436.md) | N-able N-central "4EverAble2Shell" (CVE-2026-90436, KEV): ServerUI SOAP Fault Exploitation, nable_wrapper.pl Root Escalation, java_update / xvd.service Persistence, Monero Miners and Huntback IOCs | Initial Access / Supply Chain (RMM) | Sentinel + Defender + CrowdStrike |
| [CD-096](hunts/CD-096-azure-apim-classic-secret-theft-kev-cve-2026-139934-equinor.md) | Azure API Management Classic Secret Theft (CVE-2026-139934, KEV): Secret-Listing Operations, Direct Management API Use, Downstream Key Vault Reads and New-Source Service Principal Sign-Ins | Credential Access / Cloud | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-088](hunts/CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | JetBrains TeamCity Build-Agent Impersonation *(reused; exploitation attempts now reported by BleepingComputer and SecurityWeek)* | Supply Chain / Initial Access | Sentinel + Defender + CrowdStrike |
| [CD-091](hunts/CD-091-veeam-service-provider-console-agent-impersonation-file-write-cve-2026-58073.md) | Veeam Service Provider Console Agent Impersonation *(reused; exploited, pair with CD-099)* | Initial Access / Impact (Backup Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-078](hunts/CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: NRG Energy customer-data theft 8-K, Dec 4)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-094](hunts/CD-094-acronis-backup-cpanel-plesk-plugin-incorrect-authorization-kev-cve-2026-87887.md) | Acronis Backup Plugin for cPanel/WHM and Plesk *(reused; KEV due Dec 17)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: cellular dongles, CD-098)* | OT / ICS | Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Veeam B&R and VSPC, N-central)* | Impact | Defender + CrowdStrike |

### Friday, Dec 4, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-095](hunts/CD-095-cve-exposure-2026-12-04.md) | CVE Exposure Check: Dec 4 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-094](hunts/CD-094-acronis-backup-cpanel-plesk-plugin-incorrect-authorization-kev-cve-2026-87887.md) | Acronis Backup Plugin for cPanel/WHM and Plesk Incorrect Authorization (CVE-2026-87887, KEV): Plugin Spawning Shells, Plugin Configuration Changes, Suspicious Plugin Endpoint Requests and Version Inventory | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-093](hunts/CD-093-codesys-online-services-rce-mbnet-static-mqtt-credentials-cve-2026-127148.md) | CODESYS Control Online Services RCE (PLC2SHELL, CVE-2026-127148) and mbNET / Helmholz REX Static MQTT Credentials (CVE-2026-60051): Controller and Router Access From Unexpected Hosts, Runtime Inventory | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-092](hunts/CD-092-device-code-phishing-rogue-entra-device-registration-mh-roadtools.md) | Device-Code Phishing to Rogue Entra Device Registration (Huntress "MH-" Campaign): MH- Device Names, ROADtools Builds, Device-Code Sign-In Then Registration Within 30 Minutes and Scripted Sign-In IPs | Identity / Credential Access | Sentinel + CrowdStrike NG-SIEM |
| [CD-091](hunts/CD-091-veeam-service-provider-console-agent-impersonation-file-write-cve-2026-58073.md) | Veeam Service Provider Console Agent Impersonation and File Write to RCE (CVE-2026-58073 / CVE-2026-58072): Unknown Agent Sources, Non-Veeam Child Processes, New Web/Script Files and Backup Tampering | Initial Access / Impact (Backup Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-088](hunts/CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | JetBrains TeamCity Build-Agent Impersonation *(reused; watchTowr sees exploitation attempts)* | Supply Chain / Initial Access | Sentinel + Defender + CrowdStrike |
| [CD-077](hunts/CD-077-rejetto-hfs-session-forgery-server-code-rce-cve-2026-61500.md) | Rejetto HFS Session Forgery to server_code RCE *(reused; KEV deadline passed, EPSS 0.553)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-071](hunts/CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse ("FortiBleed") *(reused; up to 50 tankers hit, Fortinet edge suspected)* | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Veeam exploitation, Qilin)* | Impact | Defender + CrowdStrike |
| [CD-007](hunts/CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused: CODESYS, mbNET/REX)* | OT / ICS | Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: CODESYS, mbNET/REX)* | OT / ICS | Defender + CrowdStrike |
| [CD-073](hunts/CD-073-plant-wellfield-control-host-os-integrity-recommissioning-lance.md) | Control-System Host OS Integrity Before Re-Commissioning *(reused; Lance restored from backups)* | OT / ICS | Defender + CrowdStrike |
| [CD-086](hunts/CD-086-hpe-networking-central-on-prem-hardcoded-ssh-api-auth-bypass-cve-2026-137285.md) | HPE Networking Central On-Premises Hard-Coded Credentials and API Auth Bypass *(reused)* | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |

### Thursday, Dec 3, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-090](hunts/CD-090-cve-exposure-2026-12-03.md) | CVE Exposure Check: Dec 3 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-089](hunts/CD-089-wago-wbm-routing-command-injection-profibus-config-cve-2026-80466.md) | WAGO Controllers and Panels: WBM Routing Command Injection and Unauthorized PROFIBUS Changes (CVE-2026-80466 / CVE-2026-88850, ICSA-26-335-01) | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-088](hunts/CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | JetBrains TeamCity Build-Agent Impersonation (CVE-2026-136858): Agent Registrations From Unknown IPs, New Agent Names and Secret Access by Unexpected Agents | Supply Chain / Initial Access | Sentinel + Defender + CrowdStrike |
| [CD-087](hunts/CD-087-ai-assisted-php-upload-handler-webshell-peer-expansion-cyberstrikeai-hounded.md) | AI-Assisted Intrusion at Machine Speed: App-Config Credential Recovery, PHP Upload-Handler Web Shells on Peer Servers Within Minutes and Internal Relays (Microsoft ISP Case, CyberStrikeAI / Hounded) | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-086](hunts/CD-086-hpe-networking-central-on-prem-hardcoded-ssh-api-auth-bypass-cve-2026-137285.md) | HPE Networking Central On-Premises Hard-Coded Credentials and API Auth Bypass (CVE-2026-137285 / -137286 / -137289): SSH Logins, Unexpected API Callers and Config Pushes | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-081](hunts/CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused: IRGC attribution and AI-use reporting, Dec 3)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-007](hunts/CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused: CyberAv3ngers, WAGO)* | OT / ICS | Defender + CrowdStrike |
| [CD-078](hunts/CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: N0n claims Eviny and GulfMark Energy)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-083](hunts/CD-083-agentic-offensive-framework-machine-speed-spray-to-privilege-cisa-aof.md) | Agentic Offensive Frameworks at Machine Speed *(reused: Microsoft ISP case)* | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-084](hunts/CD-084-wp-rocket-path-traversal-rce-cve-2026-125812.md) | WP Rocket Path Traversal to PHP RCE *(reused; still exploited, utility web defacement context)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-077](hunts/CD-077-rejetto-hfs-session-forgery-server-code-rce-cve-2026-61500.md) | Rejetto HFS Session Forgery to server_code RCE *(reused; KEV due today)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |

### Wednesday, Dec 2, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-085](hunts/CD-085-cve-exposure-2026-12-02.md) | CVE Exposure Check: Dec 2 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-084](hunts/CD-084-wp-rocket-path-traversal-rce-cve-2026-125812.md) | WP Rocket Path Traversal to Unauthenticated PHP Code Execution (CVE-2026-125812): Traversal Requests, New PHP in wp-content and PHP Spawning Shells | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-083](hunts/CD-083-agentic-offensive-framework-machine-speed-spray-to-privilege-cisa-aof.md) | Agentic Offensive Frameworks at Machine Speed: Spray Burst, First Success, Then App Credentials or Privileged Role Within Hours (CISA AOF Alert) | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-082](hunts/CD-082-developer-token-theft-source-repo-tampering-sap-github-incident.md) | Developer Token Theft and Source-Repository Tampering: Unusual GitHub Token Use, Bulk Clones, Force-Pushes and Signing-Key Access (SAP GitHub Incident) | Supply Chain / Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-081](hunts/CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers (TGR-STA-1128 / Storm-0784): Internet-Exposed PLC Access Over EtherNet/IP-CIP and OPC-UA, Project-File Pulls and Logic Changes, Published Infrastructure | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-077](hunts/CD-077-rejetto-hfs-session-forgery-server-code-rce-cve-2026-61500.md) | Rejetto HFS Session Forgery to server_code RCE *(reused; KEV due Dec 3)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-007](hunts/CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused: CyberAv3ngers)* | OT / ICS | Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: CyberAv3ngers)* | OT / ICS | Defender + CrowdStrike |
| [CD-045](hunts/CD-045-artex-agentic-framework-user-agents.md) | ARTEX and Agentic Offensive Framework User Agents *(reused: CISA AOF alert)* | Reconnaissance / Initial Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-079](hunts/CD-079-automated-ai-assisted-exploitation-public-portals-canada-gc.md) | Automated (AI-Assisted) Exploitation of Public Portals *(reused: CISA AOF alert, Canada update)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-065](hunts/CD-065-cacti-4http2shell-guest-sqli-poller-command-execution.md) | Cacti 4HTTP2SHELL Zero-Day *(reused; still no CVE or patch)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |

### Tuesday, Dec 1, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-080](hunts/CD-080-cve-exposure-2026-12-01.md) | CVE Exposure Check: Dec 1 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-079](hunts/CD-079-automated-ai-assisted-exploitation-public-portals-canada-gc.md) | Automated (AI-Assisted) Exploitation of Public Portals: Multi-Exploit Bursts From One Source, Then Web-Server Child Processes and New Files (Government of Canada Incident) | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-078](hunts/CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft: Infostealer-Exposed Sign-Ins and Bulk Export (LockBit5 Direct Energy Claim, JERA) | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-077](hunts/CD-077-rejetto-hfs-session-forgery-server-code-rce-cve-2026-61500.md) | Rejetto HFS Session Forgery to server_code RCE (CVE-2026-61500, KEV due Dec 3) | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-050](hunts/CD-050-checkpoint-management-gt13-cve-2026-16232.md) | Check Point Security Management Server Intrusions by GT13 *(reused; HFS relay flaw now KEV)* | Initial Access / Defense Impairment | Sentinel + Defender + CrowdStrike |
| [CD-060](hunts/CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain *(reused; KEV deadline passed Nov 30)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-061](hunts/CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover *(reused; KEV deadline passed Nov 30)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-075](hunts/CD-075-abb-relion-relay-engineering-access-cve-2026-4641.md) | ABB Relion Relays and SMU615 Engineering Access *(reused; still no fix)* | OT / ICS | Defender + CrowdStrike |
| [CD-073](hunts/CD-073-plant-wellfield-control-host-os-integrity-recommissioning-lance.md) | Control-System Host OS Integrity Before Re-Commissioning *(reused; Lance restart under way)* | OT / ICS | Defender + CrowdStrike |
| [CD-074](hunts/CD-074-booba-ransomware-ot-to-it-spread-remote-encryption.md) | Booba Ransomware Plant-to-IT Spread *(reused)* | Impact / Lateral Movement | Defender + Sentinel + CrowdStrike |

### Monday, Nov 30, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-076](hunts/CD-076-cve-exposure-2026-11-30.md) | CVE Exposure Check: Nov 30 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-075](hunts/CD-075-abb-relion-relay-engineering-access-cve-2026-4641.md) | ABB Relion Protection Relays and SMU615: Engineering Access From Unexpected Hosts (CVE-2026-4641) | OT / ICS | Defender + CrowdStrike |
| [CD-074](hunts/CD-074-booba-ransomware-ot-to-it-spread-remote-encryption.md) | Booba Ransomware: Spread From a Utility Plant Network Into IT, .booba Files and Remote Encryption From Unmanaged Hosts | Impact / Lateral Movement | Defender + Sentinel + CrowdStrike |
| [CD-073](hunts/CD-073-plant-wellfield-control-host-os-integrity-recommissioning-lance.md) | Plant and Wellfield Control-System Hosts: Windows OS Integrity Before Re-Commissioning (Peninsula Energy Lance) | OT / ICS | Defender + CrowdStrike |
| [CD-060](hunts/CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain *(reused; KEV due today)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-061](hunts/CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover *(reused; KEV due today)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-071](hunts/CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse ("FortiBleed") *(reused; tanker reporting continues, Telegraph Nov 29)* | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-069](hunts/CD-069-losttrust-eclipse-streamer-mpcmdrun-mpclient-sideload.md) | LostTrust / Eclipse "Streamer" *(reused; C2 domains still resolve)* | Defense Evasion / Command and Control | Defender + CrowdStrike |
| [CD-065](hunts/CD-065-cacti-4http2shell-guest-sqli-poller-command-execution.md) | Cacti 4HTTP2SHELL Zero-Day *(reused; still no CVE or patch)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: Lance restart under way)* | OT / ICS | Defender + CrowdStrike |

### Sunday, Nov 29, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-072](hunts/CD-072-cve-exposure-2026-11-29.md) | CVE Exposure Check: Nov 29 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-071](hunts/CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse ("FortiBleed"): Spray-then-Success on Admin and SSL VPN, New Admin Accounts and Config Pulls | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-070](hunts/CD-070-rhysida-ransomware-mining-supplier-precursors-multotec.md) | Rhysida Ransomware Precursors at Mining Suppliers and Sites: PsExec, AnyDesk, NTDS Dump, Log Clearing, Shadow-Copy Deletion and .rhysida Impact | Impact / Lateral Movement | Defender + CrowdStrike |
| [CD-069](hunts/CD-069-losttrust-eclipse-streamer-mpcmdrun-mpclient-sideload.md) | LostTrust / Eclipse "Streamer": MpCmdRun.exe Side-Loading MpClient.dll, TmAsEngine.exe Masquerade, HTSOCKS Tunnel and OneDrive C2 | Defense Evasion / Command and Control | Defender + CrowdStrike |
| [CD-060](hunts/CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain *(reused; KEV due Nov 30)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-061](hunts/CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover *(reused; KEV due Nov 30, EPSS now 0.055)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-065](hunts/CD-065-cacti-4http2shell-guest-sqli-poller-command-execution.md) | Cacti 4HTTP2SHELL Zero-Day *(reused; still no CVE or patch)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-066](hunts/CD-066-utility-gis-arcgis-bulk-data-theft-whitearmor.md) | Utility GIS Data Theft *(reused; WhiteArmor Eversource deadline Dec 16)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: Lance still suspended)* | OT / ICS | Defender + CrowdStrike |

### Saturday, Nov 28, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-068](hunts/CD-068-cve-exposure-2026-11-28.md) | CVE Exposure Check: Nov 28 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-067](hunts/CD-067-bravox-ransomware-tor-rdp-onion-ssh-socks-edr-killer.md) | BravoX Ransomware: Tor Onion-Service RDP, dmw.exe SSH/SOCKS Tunnel, Warsaw_PM EDR Killer, Rclone and .bx-0000 Encryption | Impact / Command and Control | Defender + Sentinel + CrowdStrike |
| [CD-066](hunts/CD-066-utility-gis-arcgis-bulk-data-theft-whitearmor.md) | Utility GIS Data Theft: Bulk ArcGIS / GeoServer Extraction from Internet-Facing Web Servers (WhiteArmor Eversource Claim) | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-065](hunts/CD-065-cacti-4http2shell-guest-sqli-poller-command-execution.md) | Cacti 4HTTP2SHELL Zero-Day: Guest-Session Second-Order SQL Injection to Poller Command Execution | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-060](hunts/CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain *(reused; now KEV, due Nov 30)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-061](hunts/CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover *(reused; CVE-2026-136716 now KEV, due Nov 30)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-055](hunts/CD-055-danfoss-ak-sm-800a-xml-cgi-abuse-kev-cve-2025-41450.md) | Danfoss AK-SM 800A Supervisory Controllers *(reused; KEV due today)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-056](hunts/CD-056-xen-orchestra-auth-bypass-cve-2026-133469-ustar-persistence.md) | Xen Orchestra Authentication Bypass *(reused; KEV due today)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-057](hunts/CD-057-juniper-ssc-salt-and-mitel-micollab-awv-appliance-rce.md) | Juniper SSC and Mitel MiCollab *(reused; KEV due today)* | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-058](hunts/CD-058-vpn-intrusion-to-cloud-exfil-smart-meter-utility-vendors.md) | VPN Intrusion to Cloud-Storage Exfiltration *(reused: Eversource, Elektro-Ruppen, Uplight)* | Initial Access / Exfiltration | Defender + Sentinel + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: Lance still suspended)* | OT / ICS | Defender + CrowdStrike |

### Friday, Nov 27, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-064](hunts/CD-064-cve-exposure-2026-11-27.md) | CVE Exposure Check: Nov 27 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-063](hunts/CD-063-volant-manticore-kuboshell-pinata-ipfs-rogue-rmm.md) | Volant Manticore: KuboShell IPFS/Pinata Backdoor, Rogue NetLock / N-able / MeshCentral RMM and Published IOCs | Initial Access / Command and Control | Defender + CrowdStrike |
| [CD-062](hunts/CD-062-nfs2root-linux-nfsd-pre-auth-root-cve-2026-99362.md) | NFS2ROOT: Linux nfsd Pre-Auth Remote Root Exposure and Post-Exploit Signs (CVE-2026-99362) | Exposure / Lateral Movement | Defender + CrowdStrike |
| [CD-061](hunts/CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover: Exposed install.php and User 1 Changes (CVE-2026-136716, CVE-2026-132165) | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-060](hunts/CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain (CVE-2026-120705, CVE-2026-129243, CVE-2026-129245) | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: Lance still suspended)* | OT / ICS | Defender + CrowdStrike |
| [CD-058](hunts/CD-058-vpn-intrusion-to-cloud-exfil-smart-meter-utility-vendors.md) | VPN Intrusion to Cloud-Storage Exfiltration *(reused: Qilin smart-meter listing, Uplight countdown)* | Initial Access / Exfiltration | Defender + Sentinel + CrowdStrike |
| [CD-039](hunts/CD-039-iis-w3wp-idunno-anticsrf-deserialization-cve-2026-131914.md) | IIS Worker Process Exploitation via Idunno.AntiCsrf *(reused; KEV due today)* | Initial Access / Exploitation | Defender + Sentinel + CrowdStrike |
| [CD-055](hunts/CD-055-danfoss-ak-sm-800a-xml-cgi-abuse-kev-cve-2025-41450.md) | Danfoss AK-SM 800A Supervisory Controllers *(reused; KEV due Nov 28)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-025](hunts/CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse (ARMORY CASTLE) *(reused; EPSS rising)* | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-024](hunts/CD-024-cve-exposure-2026-11-19-java4shell.md) | CVE Exposure Check incl. Java4Shell *(reused; EPSS now 0.59)* | Exposure / Vulnerability | Defender + CrowdStrike |

### Thursday, Nov 26, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-059](hunts/CD-059-cve-exposure-2026-11-26.md) | CVE Exposure Check: Nov 26 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-058](hunts/CD-058-vpn-intrusion-to-cloud-exfil-smart-meter-utility-vendors.md) | VPN Intrusion to Cloud-Storage Exfiltration (Osaki Electric Smart-Meter Ransomware, Uplight Utility Data Claim) | Initial Access / Exfiltration | Defender + Sentinel + CrowdStrike |
| [CD-057](hunts/CD-057-juniper-ssc-salt-and-mitel-micollab-awv-appliance-rce.md) | Juniper Session Smart Conductor Salt Injection and Mitel MiCollab AWV Compromise (CVE-2026-103406, CVE-2026-133323 and related) | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-056](hunts/CD-056-xen-orchestra-auth-bypass-cve-2026-133469-ustar-persistence.md) | Xen Orchestra Authentication Bypass and XCP-ng Host Persistence (CVE-2026-133469) | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-055](hunts/CD-055-danfoss-ak-sm-800a-xml-cgi-abuse-kev-cve-2025-41450.md) | Danfoss AK-SM 800A Supervisory Controllers: xml.cgi Auth Bypass and Unexpected Access (CVE-2025-41450, CVE-2023-25914/25915, CVE-2026-129713) | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-050](hunts/CD-050-checkpoint-management-gt13-cve-2026-16232.md) | Check Point Security Management Server Intrusions by GT13 *(reused; EPSS now 0.80)* | Initial Access / Defense Impairment | Sentinel + Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused)* | OT / ICS | Defender + CrowdStrike |
| [CD-045](hunts/CD-045-artex-agentic-framework-user-agents.md) | ARTEX and Agentic Offensive Framework User Agents *(reused: Italy / Switzerland AI-agent warnings)* | Reconnaissance / Initial Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-007](hunts/CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused)* | OT / ICS | Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Osaki pattern)* | Impact | Defender + CrowdStrike |

### Wednesday, Nov 25, 2026 (daily briefing + healthcare)

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-054](hunts/CD-054-healthcare-exploited-cves-30d-redcap-monai-vpn.md) | Healthcare: Actively Exploited CVEs of the Last 30 Days (REDCap, MONAI Label, Remote Access, Firewall Managers) *(ad hoc)* | Exposure / Healthcare | Defender + CrowdStrike |
| [CD-053](hunts/CD-053-cve-exposure-2026-11-25.md) | CVE Exposure Check: Nov 25 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-052](hunts/CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access (Peninsula Energy, Lance) | OT / ICS | Defender + CrowdStrike |
| [CD-051](hunts/CD-051-panos-php2shell-fragnesia-mgmt-root-cve-2026-46300.md) | PAN-OS Management Interface: PHP2Shell and Fragnesia Root Chain (CVE-2026-109618, CVE-2026-46300) | Initial Access / Privilege Escalation | Sentinel + CrowdStrike NG-SIEM |
| [CD-050](hunts/CD-050-checkpoint-management-gt13-cve-2026-16232.md) | Check Point Security Management Server Intrusions by GT13 (CVE-2026-16232) | Initial Access / Defense Impairment | Sentinel + Defender + CrowdStrike |
| [CD-039](hunts/CD-039-iis-w3wp-idunno-anticsrf-deserialization-cve-2026-131914.md) | IIS Worker Process Exploitation via Idunno.AntiCsrf *(reused; now KEV, due Nov 27)* | Initial Access / Exploitation | Defender + Sentinel + CrowdStrike |
| [CD-026](hunts/CD-026-checkpoint-php2shell-tsga-esxi-wiper.md) | Check Point Gateway to ESXi Wiper (PHP2Shell) *(reused)* | Initial Access / Impact | Defender + Sentinel + CrowdStrike |
| [CD-042](hunts/CD-042-azure-apim-classic-secret-exposure-equinor-skagerak.md) | Azure API Management Classic: Secret Reads *(reused)* | Cloud / Credential Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-007](hunts/CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused: Peninsula Energy)* | OT / ICS | Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Wednesday, Nov 25, 2026 (ARTEX special)

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-045](hunts/CD-045-artex-agentic-framework-user-agents.md) | ARTEX and Agentic Offensive Framework User Agents (artex-pentest, artex-audit, norma/0.4, ARTeX-authorized-pentest and related) | Reconnaissance / Initial Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-046](hunts/CD-046-artex-agentic-attack-infrastructure-ip-sweep-wiz.md) | ARTEX Agentic-Attack Infrastructure Sweep (Wiz "Agentic attacks in the wild" IPs + Datadog / Corelight) | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-047](hunts/CD-047-artex-self-labelled-artifacts-cloud-agent-behaviour.md) | ARTEX Self-Labelled Artifacts (pentest-\*, csai-\*, artex-probe-\*, ArtexProbe) and Agent Cloud Behaviour in AWS / Entra | Persistence / Discovery | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-048](hunts/CD-048-artex-kubernetes-node-escape-ld-so-preload-rootkit.md) | Agentic Kubernetes Node Escape and Persistence (root-mount pods, nsenter, kubelet PKI, `ld.so.preload` rootkit) | Privilege Escalation / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-049](hunts/CD-049-artex-console-on-your-hosts-ai-key-session-harvesting.md) | ARTEX Running Inside Your Estate and AI Key / Coding-Assistant Session Harvesting | Execution / Credential Access | Defender + CrowdStrike |
| [CD-040](hunts/CD-040-autonomous-ai-pentest-framework-intrusion-cairn-iocs-spray.md) | Autonomous AI Pentest-Framework Intrusions *(reused: same spraying and fast-admin logic applies to ARTEX)* | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike |

### Tuesday, Nov 24, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-044](hunts/CD-044-cve-exposure-2026-11-24.md) | CVE Exposure Check: Nov 24 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-043](hunts/CD-043-n-able-mail-assure-ldap-sync-ssrf-cve-2026-134624.md) | N-able Mail Assure / SpamExperts LDAP Sync Abuse (CVE-2026-134624) | Initial Access / Supply Chain | Defender + CrowdStrike |
| [CD-042](hunts/CD-042-azure-apim-classic-secret-exposure-equinor-skagerak.md) | Azure API Management Classic: Secret Reads and Use of Exposed Credentials (Equinor / Skagerak Energi) | Cloud / Credential Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-030](hunts/CD-030-python-startup-persistence-monai-label-ai-agent.md) | Python Startup-File Persistence and Reverse Shells *(reused: MONAI Label CVE-2026-133968, now KEV)* | Persistence / Execution | Defender + CrowdStrike |
| [CD-040](hunts/CD-040-autonomous-ai-pentest-framework-intrusion-cairn-iocs-spray.md) | Autonomous AI Pentest-Framework Intrusions *(reused: Cairn)* | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-039](hunts/CD-039-iis-w3wp-idunno-anticsrf-deserialization-cve-2026-131914.md) | IIS Worker Process Exploitation via Idunno.AntiCsrf *(reused; still no patch)* | Initial Access / Exploitation | Defender + Sentinel + CrowdStrike |
| [CD-001](hunts/CD-001-outlook-external-smb-ntlm-leak.md) | Outlook Connecting to External SMB *(reused; KEV due today)* | Credential Access | Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Monday, Nov 23, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-041](hunts/CD-041-cve-exposure-2026-11-23.md) | CVE Exposure Check: Nov 23 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-040](hunts/CD-040-autonomous-ai-pentest-framework-intrusion-cairn-iocs-spray.md) | Autonomous AI Pentest-Framework Intrusions (Cairn / CL-STA-1238 / Operation Snowball): IOCs, Spraying, Fast Admin Creation | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-039](hunts/CD-039-iis-w3wp-idunno-anticsrf-deserialization-cve-2026-131914.md) | IIS Worker Process Exploitation via Idunno.AntiCsrf Deserialization (CVE-2026-131914) | Initial Access / Exploitation | Defender + Sentinel + CrowdStrike |
| [CD-033](hunts/CD-033-ghostscript-imagemagick-cups-spawning-shells-upload2shell.md) | Ghostscript / ImageMagick / CUPS Spawning Shells *(reused: Upload2Shell)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-029](hunts/CD-029-cisco-expressway-cve-2026-76466-lateral-movement.md) | Cisco Expressway Cluster Takeover *(reused; KEV due today)* | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-025](hunts/CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse *(reused; KEV due today)* | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-016](hunts/CD-016-java-app-servers-spawning-shells.md) | Java Application Servers Spawning Shells *(reused: SAP NetWeaver EP, Roller; KEV due today)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-014](hunts/CD-014-web-server-spawning-shells.md) | Web Server Processes Spawning Shells *(reused: IIS / AntiCsrf)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Sunday, Nov 22, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-038](hunts/CD-038-cve-exposure-2026-11-22.md) | CVE Exposure Check: Nov 22 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-037](hunts/CD-037-tomcat-tribes-cluster-unknown-node-cve-2026-133325.md) | Apache Tomcat Cluster (Tribes) Connections From Unknown Nodes (CVE-2026-133325) | Initial Access / Credential Access | Defender + CrowdStrike |
| [CD-036](hunts/CD-036-entra-connect-health-tenant-contact-admin-changes.md) | Entra Tenant Contact, Connect Health and Admin Changes (Connect Health API Exposure) | Cloud Identity | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-035](hunts/CD-035-email-bombing-teams-fake-it-support-remote-access.md) | Email Bombing Followed by External Teams "IT Support" and Remote-Access Tools | Initial Access / Social Engineering | Defender + CrowdStrike |
| [CD-034](hunts/CD-034-softether-vpn-bridge-webworm-ntmonitor.md) | Rogue SoftEther VPN Bridge (Webworm "NtMonitor VPN") | Command and Control / Persistence | Defender + CrowdStrike |
| [CD-033](hunts/CD-033-ghostscript-imagemagick-cups-spawning-shells-upload2shell.md) | Ghostscript / ImageMagick / CUPS Spawning Shells (Upload2Shell, CVE-2026-125396) | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-031](hunts/CD-031-ruby-rails-gitlab-spawning-shells-ruby2shell.md) | Ruby / Rails / GitLab Processes Spawning Shells *(reused: GitLab CVE-2026-110264 EPSS spike)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-029](hunts/CD-029-cisco-expressway-cve-2026-76466-lateral-movement.md) | Cisco Expressway Cluster Takeover *(reused; KEV due Nov 23)* | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-025](hunts/CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse *(reused; KEV due Nov 23)* | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-016](hunts/CD-016-java-app-servers-spawning-shells.md) | Java Application Servers Spawning Shells *(reused: Tomcat, Roller, SAP NetWeaver Java)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Saturday, Nov 21, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-032](hunts/CD-032-cve-exposure-2026-11-21.md) | CVE Exposure Check: Nov 21 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-031](hunts/CD-031-ruby-rails-gitlab-spawning-shells-ruby2shell.md) | Ruby / Rails / GitLab Processes Spawning Shells (Ruby2Shell) | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-030](hunts/CD-030-python-startup-persistence-monai-label-ai-agent.md) | Python Startup-File Persistence and Reverse Shells (MONAI Label, Cairn AI agents) | Persistence / Execution | Defender + CrowdStrike |
| [CD-029](hunts/CD-029-cisco-expressway-cve-2026-76466-lateral-movement.md) | Cisco Expressway Cluster Takeover and Lateral Movement (CVE-2026-76466) | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-025](hunts/CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse *(reused; now in KEV)* | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-016](hunts/CD-016-java-app-servers-spawning-shells.md) | Java Application Servers Spawning Shells *(reused: Apache Roller, SAP NetWeaver Java)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Friday, Nov 20, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-028](hunts/CD-028-cve-exposure-2026-11-20.md) | CVE Exposure Check: Nov 20 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-027](hunts/CD-027-ncentral-cryptominer-4everable2shell.md) | Crypto Miners on RMM Servers (N-central 4EverAble2Shell) | Impact | Defender + CrowdStrike |
| [CD-026](hunts/CD-026-checkpoint-php2shell-tsga-esxi-wiper.md) | Check Point Gateway to ESXi Wiper (PHP2Shell, TSGA, destroy_v6) | Initial Access / Impact | Defender + Sentinel + CrowdStrike |
| [CD-025](hunts/CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse (CVE-2026-123890, ARMORY CASTLE) | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Thursday, Nov 19, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-024](hunts/CD-024-cve-exposure-2026-11-19-java4shell.md) | CVE Exposure Check: Nov 19 Briefing (incl. Java4Shell) | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-021](hunts/CD-021-as-rep-roasting.md) | AS-REP Roasting After Server Compromise | Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-020](hunts/CD-020-identity-device-code-legacy-auth-mfa-registration.md) | Identity: Device-Code and Legacy-Auth Sign-ins, New MFA/Passkey Registrations | Cloud Identity | Sentinel |
| [CD-019](hunts/CD-019-rogue-screenconnect-service.md) | Rogue ScreenConnect Client Installed as a Service | Persistence | Defender + CrowdStrike |
| [CD-018](hunts/CD-018-agent-framework-pypi-stealer.md) | Malicious agent-framework PyPI Package (1.26.1 / 1.26.2) | Supply Chain | Defender + CrowdStrike |
| [CD-017](hunts/CD-017-network-iocs-confluence-ncentral-optimizely.md) | Network Indicators: Confluence/Axis, N-central, Optimizely, SCKit Wave 2 | Command and Control | Defender + CrowdStrike |
| [CD-016](hunts/CD-016-java-app-servers-spawning-shells.md) | Java Application Servers Spawning Shells | Initial Access / Exploitation | Defender + CrowdStrike |

### Thursday, Nov 12, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-023](hunts/CD-023-cve-exposure-2026-11-12.md) | CVE Exposure Check: Nov 12 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-015](hunts/CD-015-aws-third-party-role-assumption-qubole.md) | AWS: Third-Party Role Assumption (Qubole Supply Chain) | Cloud / Supply Chain | Sentinel |
| [CD-014](hunts/CD-014-web-server-spawning-shells.md) | Web Server Processes Spawning Shells | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-013](hunts/CD-013-sckit-network-iocs-screenconnect-baseline.md) | SCKit Network Indicators and Unknown ScreenConnect Instances | Command and Control | Defender + CrowdStrike |
| [CD-012](hunts/CD-012-sckit-host-artifacts.md) | SCKit Host Artifacts (Files, Processes, Scheduled Task, Run Key) | Persistence | Defender + CrowdStrike |

### Wednesday, Nov 11, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-022](hunts/CD-022-cve-exposure-2026-11-11.md) | CVE Exposure Check: Nov 11 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-011](hunts/CD-011-siemens-software-center-dll-sideload.md) | Siemens Software Center DLL Side-Loading | Execution / Defense Evasion | Defender + CrowdStrike |
| [CD-010](hunts/CD-010-clickfix-run-dialog-finger.md) | ClickFix: Commands From the Run Dialog and finger.exe Abuse | Execution | Defender + CrowdStrike |
| [CD-009](hunts/CD-009-cpguard-supply-chain-script-execution.md) | cPGuard Processes Downloading or Running Scripts | Supply Chain | Defender + CrowdStrike |
| [CD-008](hunts/CD-008-ransomware-precursors.md) | Ransomware Precursors (Shadow Copy Deletion, Log Clearing, Recovery Disable) *(reused 11-12, 11-19, 11-20, 11-21, 11-22, 11-23)* | Impact | Defender + CrowdStrike |
| [CD-007](hunts/CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs | OT / ICS | Defender + CrowdStrike |
| [CD-006](hunts/CD-006-sshd-spawning-shells.md) | SSH Sessions Spawning Shells (Rare Accounts) *(reused 11-12)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-005](hunts/CD-005-sap-processes-spawning-shells.md) | SAP Kernel Processes Spawning Shells *(reused 11-12)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-004](hunts/CD-004-service-principal-signin-new-ip.md) | Service Principals Signing In From New IPs | Cloud Identity | Defender |
| [CD-003](hunts/CD-003-new-local-accounts-group-additions.md) | New Local Accounts or Local Group Additions (RMM Takeover) *(reused 11-12)* | Persistence | Defender + CrowdStrike |
| [CD-002](hunts/CD-002-dc-lsass-unexpected-children.md) | Domain Controller: Unexpected Child Processes of lsass.exe | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-001](hunts/CD-001-outlook-external-smb-ntlm-leak.md) | Outlook Connecting to External SMB (NTLM Hash Leak) | Credential Access | Defender + CrowdStrike |

## CVE index (newest first)

### 2027-01-01

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-160777 / -160778 | HaloPSA "Halo2Shell" /api/Tickets Slack-import auth bypass (9.8, public PoC, **KEV Dec 31, due Jan 3**) / /api/kbarticle/vote missing authorization (8.1, not KEV), fixed 2.250.115 / 2.264.9 | CD-209, CD-213 |
| CVE-2026-162484 / -162487 | COPA-DATA zenon 16 STRATONRT TCP 1200 path traversal / default zenOnSrv SQL credentials (9.8 each, not KEV), fixed build 714421 | CD-210, CD-213 |
| CVE-2026-162740 / -162739 | ICP DAS UA-5200 / UA-2200 unauthenticated root command injection (10.0, public PoCs, no fix listed) | CD-210, CD-213 |
| CVE-2026-71999 | Robustel M1200 /weblogin unauthenticated root command injection (9.8), fixed 5.3.7 | CD-210, CD-213 |
| CVE-2026-162399 | Red Hat resource-agents redis agent root command execution on Pacemaker nodes (9.8) | CD-213 |
| CVE-2026-13403 / -107101 / -107105 / -149566 / -94182 / -160619 | Trellix HX, vCenter, PaperCut (KEV, **due Jan 2**) — carried over | CD-203, CD-204, CD-205, CD-213 |
| CVE-2026-149358 / -161211 / -52728 / CVE-2020-15175 | CAREL boss, Nu HTML Checker, GLPI (KEV, **due today**) — carried over | CD-199, CD-200, CD-213 |

### 2026-12-31

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-13403 / -107101 / -107105 | Trellix HX Console SSRF-to-command execution / host-header auth bypass / content-directory upload (9.8 / 10.0 / 9.1), zero-day exploited, **KEV Dec 30, due Jan 2** | CD-203, CD-208 |
| CVE-2026-149566 | VMware vCenter sendmail-workflow command injection (7.2, EPSS 0.013, **KEV Dec 30, due Jan 2**), fixed 8.0 U3n / 9.0.2.0400 / 9.1.2.0100 | CD-204, CD-208 |
| CVE-2026-94182 / -160619 / -160616 / -160618 | PaperCut NG/MF Release Station XML-RPC token (9.8) / device-integration deserialization RCE (9.8) / settings tamper (6.5) / scan-destination write (4.9) (**KEV Dec 30**, due Jan 2 / Jan 13), fixed 26.0.8 / 25.0.15 | CD-205, CD-178, CD-208 |
| CVE-2026-19490 | Citrix NetScaler ADC / Gateway SAML authentication bypass (9.8, **EPSS 0.742**, KEV Sep 9), mass-exploited Dec 24 | CD-207, CD-208 |
| CVE-2026-82104 | Teltonika RutOS / TswOS /api/bulk pre-auth command injection (v4 9.4, public PoC, not KEV), fixed RutOS 7.24.3 / TswOS 1.10.1 | CD-206, CD-208 |
| CVE-2026-149358 / -161211 / -52728 / CVE-2020-15175 / CVE-2026-152654 | CAREL boss, Nu HTML Checker, GLPI (KEV, due Jan 1) / SonicWall SMA1000 (KEV, due Dec 31) — carried over | CD-199, CD-200, CD-192, CD-208 |

### 2026-12-30

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-149358 | CAREL boss supervisors predictable privileged credentials (vendor 9.3, exploited as zero-day Nov 2026, **KEV Dec 29, due Jan 1**) | CD-200, CD-202 |
| CVE-2026-161211 | Nu HTML Checker (vnu) malicious-schema RCE, used in the W3C breach (9.8, EPSS 0.030, **KEV Dec 29, due Jan 1**), fixed 26.12.22 | CD-199, CD-202 |
| CVE-2026-52728 / CVE-2020-15175 | GLPI genericobject PHP injection (v4 8.9) / GLPI pluginimage.send.php file exposure (7.4, EPSS 0.699) (**KEV Dec 29, due Jan 1**) | CD-199, CD-202 |
| CVE-2026-90436 | Apache Axis 1.x unsafe reflection (9.8, **EPSS 0.995**, KEV Nov 18, Metasploit), exploited in the Citrix Endpoint Management cloud breach; XenMobile Server hotfixes | CD-198, CD-202 |
| CVE-2026-81735 | ByteDance UI-TARS MCP servers unauthenticated command execution (10.0, EPSS 0.005), exploited per VulnCheck, not CISA KEV | CD-202 |
| CVE-2026-162047 | mbusd Modbus TCP-to-RTU gateway out-of-bounds read (7.5 / v4 7.7, public exploit), fixed 0.5.4 | CD-202 |
| CVE-2026-152654 / -126983 / -145930 | SonicWall SMA1000 (KEV, due Dec 31) / SMB AES-GMAC (exploited, no Windows patch) / Dirty Wrap (exploited) — carried over | CD-192, CD-202 |

### 2026-12-29

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-152654 | SonicWall SMA1000 management-API authentication bypass (9.8, EPSS 0.020, **KEV Dec 28, due Dec 31**) | CD-192, CD-196 |
| CVE-2026-139968 | Six Apart Movable Type unauthenticated Perl code injection (9.8 / v4 9.3, EPSS 0.022, **KEV Dec 28, due Dec 31**) | CD-195, CD-196 |
| CVE-2026-155261 | Rocket Terminal Emulator Web Edition unauthenticated WebSocket TCP connections (7.2, EPSS 0.006, **KEV Dec 28, due Dec 31**) | CD-195, CD-196 |
| CVE-2026-160619 / -160620 | PaperCut NG/MF device-integration deserialization RCE / username-normalization admin impersonation (v4 9.2 each), fixed 26.0.8 / 25.0.15 | CD-178, CD-196 |
| (no CVE) | HaloPSA "Halo2Shell", **now exploited in the wild** on self-hosted instances, fixed 2.250.115 / 2.264.9 | CD-193, CD-189 |
| CVE-2026-126983 / -145930 / -142748 / -109618 / -138442 | SMB AES-GMAC (exploited, no Windows patch) / Dirty Wrap (exploited) / NemesIIS (EPSS 0.998) / PHP2Shell (0.99999) / ServiceNow — carried over | CD-196 |

### 2026-12-28

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-126983 | Windows / Samba SMB 3.1.1 AES-GMAC signing bypass (7.4, EPSS 0.012, **actively exploited per ACN / CSIRT Italia Dec 26**, no Windows patch, not KEV) | CD-187, CD-176, CD-191 |
| CVE-2026-145930 | Linux kernel kTLS "Dirty Wrap" local privilege escalation (7.8, EPSS 0.006, **exploited per CERT Polska**) | CD-190, CD-191 |
| (no CVE) | HaloPSA "Halo2Shell" unauthenticated RCE chain, public exploit Dec 27 | CD-189 |
| CVE-2026-156441 / -156442 | Quantum CatDV Server account creation / SQLi (9.1 / 7.7, KEV Dec 23, due Dec 26 passed) | CD-191 |
| CVE-2026-142748 / -109618 / -145693 / -138442 / -145459 | NemesIIS (**EPSS 0.998**) / PHP2Shell (0.99999) / Exchange OWA (0.374) / ServiceNow (0.033) / Apple iOS — all KEV | CD-191 |
| (no CVE yet) / CVE-2026-81578 | PaperCut NG/MF zero-day chain, fix **Dec 28 23:00 UTC**; prior KEV chain | CD-178, CD-191 |

### 2026-12-27

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-127227 | Keycloak / RH-SSO identity-broker login account takeover (9.6, EPSS 0.015, public PoC, **reportedly exploited**, not KEV) | CD-183, CD-186 |
| CVE-2026-121878 | Siemens SICAM FSI Manager hard-coded credentials, unauthenticated RCE (9.8 / v4 9.3, EPSS 0.015) | CD-184, CD-186 |
| CVE-2026-149932 / -149933 / -149934 | Tycon TPDIN-SC48-20 V3 missing auth / unsigned firmware / hard-coded Telnet-SNMP (10.0 each) | CD-184, CD-186 |
| CVE-2026-138442 | ServiceNow AI Platform sandbox escape RCE (10.0, **EPSS 0.033, rising**, KEV Dec 22) | CD-186 |
| (no CVE yet) | PaperCut NG/MF zero-day chain, fix due **Dec 28 23:00 UTC**; prior KEVs CVE-2026-81578 / -82078 | CD-178, CD-186 |
| CVE-2026-159651 / -125615 / -126983 / -145693 | Anacron backdoor (EPSS 0.004) / Movable Type (0.825) / SMB signing (no patch) / Exchange OWA (**EPSS 0.374**) | CD-186 |

### 2026-12-26

| CVE | Product / issue | Hunts |
|---|---|---|
| (no CVE yet) | PaperCut NG/MF AI-assisted zero-day exploit chain, **targeted exploitation of internet-facing servers**, fix 26.0.8 / 25.0.15 due Dec 28 23:00 UTC | CD-178, CD-181 |
| CVE-2026-81578 / -82078 | PaperCut NG/MF prior chain: unauthenticated config access / unsafe class loading (9.8 / 9.1, EPSS 0.853 / 0.630, KEV Aug 31, Metasploit) | CD-178, CD-181 |
| CVE-2026-159651 | Debian anacron 2.3-46..2.3-53 embedded root backdoor (7.0, EPSS 0.002; Ubuntu 26.10, Kali rolling) | CD-179, CD-181 |
| CVE-2026-149358 | CAREL boss supervisor predictable service-account credentials (v4 9.3, **exploited** per CAREL / CSIRT Italia) | CD-180, CD-181 |
| CVE-2026-125615 / -144980 | Movable Type / PowerCMS mt-wizard.cgi command injection / Data API disclosure (9.8, **EPSS 0.825**, **KEV due today Dec 26**) | CD-173, CD-181 |
| CVE-2026-156441 / -156442 | Quantum CatDV rogue admin / SQL injection (9.1 / 7.7, EPSS 0.016, **KEV due today Dec 26**) | CD-163, CD-181 |
| CVE-2026-152070 / -152079 | Acronis Backup plugin for cPanel & WHM local privilege escalation (8.8, KEV Dec 18, due Jan 1) | CD-181 |
| CVE-2026-126983 | Windows SMB 3.1.1 AES-GMAC signing bypass (7.4, EPSS 0.012, no Windows patch) | CD-176, CD-181 |
| CVE-2026-145693 | Exchange Server SE OWA XSS (9.3, EPSS 0.303, KEV, mitigation only) | CD-181 |

### 2026-12-25

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-125615 | Six Apart Movable Type / PowerCMS mt-wizard.cgi unauthenticated OS command injection (9.8 / v4 9.3, **EPSS 0.746, up from 0.264**, public Nuclei template, **KEV Dec 23, due Dec 26**) | CD-173, CD-177 |
| CVE-2026-156441 / -156442 | Quantum CatDV Server rogue admin creation / SQL injection (9.1 / 7.7, EPSS 0.014, **KEV Dec 23, due Dec 26**) | CD-163, CD-177 |
| CVE-2026-126983 | Windows SMB 3.1.1 AES-GMAC signing bypass via nonce reuse (7.4, EPSS 0.011, not exploited, **no Windows patch**, ADV260003; Samba fixed) | CD-176, CD-177 |
| CVE-2026-145693 | Exchange Server SE OWA cross-site scripting (9.3, EPSS 0.303, KEV Dec 7, permanent fix not yet available, mitigation required) | CD-177 |
| CVE-2026-138442 / CVE-2026-145459 | ServiceNow AI Platform sandbox escape RCE (10.0) / Apple MobileBackup (7.0), **KEV due Dec 25** | CD-171, CD-177 |
| CVE-2026-146431 | Dropbear SSH < 2026.95 ECDSA timing private-key extraction (8.7, EPSS 0.015; Comrex codec intrusions) | CD-177 |
| CVE-2026-11721 | BIND / DNSSEC resolvers cross-zone cache poisoning (7.5, EPSS 0.004) | CD-177 |
| CVE-2026-13403 / -107105 | Trellix HX Console (v4 10.0 / 9.2, exploited, not KEV) | CD-172, CD-177 |

### 2026-12-24

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-125615 | Six Apart Movable Type / PowerCMS mt-wizard.cgi unauthenticated OS command injection (9.8 / v4 9.3, **EPSS 0.264**, **KEV Dec 23, due Dec 26**, forensic triage) | CD-173, CD-174 |
| CVE-2026-144980 | Six Apart Movable Type Data API unauthenticated information disclosure (7.5 / v4 8.7, EPSS 0.008, **KEV Dec 23, due Dec 26**) | CD-173, CD-174 |
| CVE-2026-156441 / -156442 | Quantum CatDV Server rogue admin creation / SQL injection (9.1 / 7.7, EPSS 0.008, **KEV Dec 23, due Dec 26**, forensic triage) | CD-163, CD-174 |
| CVE-2026-13403 | Trellix HX Console unauthenticated PDF-endpoint SSRF to command execution (v4 10.0, EPSS 0.007, exploited per Trellix / NCSC-NL / ENISA, not CISA KEV) | CD-172, CD-174 |
| CVE-2026-107105 / -107101 | Trellix HX Console authorization bypass: arbitrary upload to security-content update directory / information exposure (v4 9.2, EPSS 0.007, exploited, not KEV) | CD-172, CD-174 |
| CVE-2026-138442 | ServiceNow AI Platform sandbox escape RCE (10.0, EPSS 0.028 up from 0.016, KEV due Dec 25) | CD-171, CD-174 |
| CVE-2026-127507 | Oracle24Shell Oracle Database XML DB pre-auth RCE (9.8, EPSS 0.506, not KEV) | CD-170, CD-174 |
| CVE-2026-154269 | Drupal core JSON:API restricted-resource information disclosure (5.3, EPSS 0.017, KEV Dec 17) | CD-174 |

### 2026-12-23

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-138442 | ServiceNow AI Platform unsafe reflection / script sandbox escape, unauthenticated RCE (10.0 / v4 9.3, EPSS 0.016, **KEV Dec 22, due Dec 25**; hosted instances patched by ServiceNow) | CD-171 |
| CVE-2026-145459 | Apple iOS / iPadOS MobileBackup SQL injection code execution (7.0, EPSS 0.004, **KEV Dec 22, due Dec 25**, fixed 27.3.1) | CD-171 |
| CVE-2026-127507 | Oracle24Shell: Oracle Database XML DB pre-auth RCE (9.8, **EPSS 0.506 up from 0.073**, not KEV, 12 public PoCs, probing seen) | CD-170, CD-171 |
| CVE-2026-126124 | Ivanti IT Service Management deserialization RCE (10.0, EPSS 0.039, not KEV; not the cloud breach vector) | CD-166, CD-171 |
| CVE-2026-146888 / -146868 / -155112 / -155111 / -155117 / -146857 / -146859 / -146879 | Mitel MiCollab / MiVB SVI exploited flaws (KEV, deadline passed Dec 21; -146888 EPSS 0.038) | CD-155, CD-171 |
| CVE-2026-156441 / -156442 | Quantum CatDV Server rogue admin / SQLi (9.1 / 7.7, exploited, EPSS 0.008) | CD-163, CD-171 |
| CVE-2026-142383 | FortiWeb path traversal admin bypass (9.8, EPSS 0.759, KEV) | CD-150, CD-171 |
| CVE-2026-131524 | Cisco ASA / FTD VPN web server RCE (10.0, EPSS 0.098, KEV) | CD-147, CD-171 |
| CVE-2026-151754 | Barracuda ESG mail-log command injection (9.8, EPSS 0.028, KEV) | CD-152, CD-171 |
| CVE-2026-133146 | PingAM self-registration privilege escalation (9.8, EPSS 0.029, KEV) | CD-153, CD-171 |
| CVE-2026-142748 | NemesIIS .NET / IIS RCE (9.8, EPSS 0.998, KEV, ransomware use, Metasploit) | CD-139, CD-171 |

### 2026-12-22

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-126124 | Ivanti IT Service Management deserialization RCE (10.0, EPSS 0.039, not KEV; not linked to the cloud ITSM breach per Ivanti) | CD-166, CD-168 |
| CVE-2026-127507 | Oracle Database XML DB unauthenticated RCE over HTTPS (9.8, EPSS 0.073, not KEV, Dec 15 CPU) | CD-168 |
| CVE-2026-145459 | Apple iOS / iPadOS MobileBackup code execution (7.0, possibly exploited in targeted attacks, new Dec 21) | CD-168 |
| CVE-2026-146888 / -146868 / -155112 / -155111 / -155117 / -146857 / -146859 / -146879 | Mitel MiCollab / MiVB SVI exploited flaws (KEV, **deadline passed Dec 21**; -146888 EPSS 0.041) | CD-155, CD-168 |
| CVE-2026-156441 / -156442 | Quantum CatDV Server rogue admin / SQLi (9.1 / 7.7, exploited, first EPSS 0.006, not KEV) | CD-163, CD-168 |
| CVE-2026-142383 | FortiWeb path traversal admin bypass (9.8, EPSS 0.759, KEV) | CD-150, CD-168 |
| CVE-2026-131524 | Cisco ASA / FTD VPN web server RCE (10.0, EPSS 0.098, KEV) | CD-147, CD-168 |
| CVE-2026-151754 | Barracuda ESG mail-log command injection (9.8, EPSS 0.028, KEV) | CD-152, CD-168 |
| CVE-2026-133146 | PingAM self-registration privilege escalation (9.8, EPSS 0.027, KEV) | CD-153, CD-168 |
| CVE-2026-142748 | NemesIIS .NET / IIS RCE (9.8, EPSS 0.998, KEV, ransomware use, Metasploit) | CD-139, CD-168 |
| CVE-2026-152070 / -152079 | Acronis Backup plugin for cPanel & WHM LPE (8.8, KEV, due Jan 1) | CD-156, CD-168 |

### 2026-12-21

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-146888 / -146868 / -155112 / -155111 / -155117 / -146857 / -146859 / -146879 | Mitel MiCollab / MiVB SVI exploited flaws (9.0 to 6.5, EPSS 0.006–0.034, **KEV due today**) | CD-155, CD-165 |
| CVE-2026-156441 / -156442 | Quantum CatDV Server unauthenticated admin account creation / authenticated SQLi (9.1 / 7.7, exploited in the wild, not KEV, new Dec 21) | CD-163, CD-165 |
| CVE-2026-152070 / -152079 | Acronis Backup plugin for cPanel & WHM LPE (8.8, EPSS 0.008 / 0.035, KEV Dec 18) | CD-156, CD-165 |
| CVE-2026-142383 | FortiWeb path traversal admin bypass (9.8, EPSS 0.759, KEV) | CD-150, CD-165 |
| CVE-2026-131524 | Cisco ASA / FTD VPN web server RCE (10.0, EPSS 0.098, KEV) | CD-147, CD-165 |
| CVE-2026-151754 | Barracuda ESG mail-log command injection (9.8, EPSS 0.028, KEV) | CD-152, CD-165 |
| CVE-2026-133146 | PingAM self-registration privilege escalation (9.8, EPSS 0.027 up from 0.024, KEV) | CD-153, CD-165 |
| CVE-2026-145693 | Exchange OWA spoofing (9.3, EPSS 0.303, KEV) | CD-165 |
| CVE-2026-142748 | NemesIIS .NET / IIS RCE (9.8, EPSS 0.998, KEV, ransomware use; Rockwell FactoryTalk affected) | CD-139, CD-165 |
| CVE-2026-91974 | Xen Orchestra xoa-updater unauthenticated root RCE (9.8, first EPSS 0.008, not KEV) | CD-162, CD-165 |

### 2026-12-20

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-146888 / -146868 / -155112 / -155111 / -155117 / -146857 / -146859 / -146879 | Mitel MiCollab / MiVB SVI exploited flaws (9.0 to 6.5, EPSS 0.006–0.034, **KEV due Dec 21**) | CD-155, CD-162 |
| CVE-2026-152070 / -152079 | Acronis Backup plugin for cPanel & WHM LPE (8.8, EPSS 0.008 / 0.035 up from 0.008, KEV Dec 18) | CD-156, CD-162 |
| CVE-2026-142383 | FortiWeb path traversal admin bypass (9.8, EPSS 0.759 up from 0.581, KEV) | CD-150, CD-162 |
| CVE-2026-131524 | Cisco ASA / FTD VPN web server RCE (10.0, EPSS 0.098, KEV, deadline passed) | CD-147, CD-161, CD-162 |
| CVE-2026-151754 | Barracuda ESG mail-log command injection (9.8, EPSS 0.028, KEV Dec 17) | CD-152, CD-161, CD-162 |
| CVE-2026-133146 | PingAM self-service registration privilege escalation (9.8, EPSS 0.024 up from 0.0085, KEV Dec 17) | CD-153, CD-162 |
| CVE-2026-154269 | Drupal core missing authorization (5.3, EPSS 0.016, KEV Dec 17) | CD-162 |
| CVE-2026-145693 / CVE-2026-139934 | Exchange OWA spoofing (9.3, EPSS 0.303) / Azure API Management EoP (9.8, EPSS 0.117), both KEV | CD-162 |
| CVE-2026-142748 | NemesIIS .NET / IIS RCE (9.8, EPSS 0.998, KEV, ransomware use) | CD-139, CD-162 |
| CVE-2026-91974 | Xen Orchestra xoa-updater unauthenticated root RCE (9.8, not KEV, new Dec 19) | CD-162 |

### 2026-12-19

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-146888 | Mitel MiCollab AWV unauthenticated command injection (9.0, **KEV Dec 18**, due Dec 21) | CD-155, CD-158 |
| CVE-2026-146868 | Mitel MiCollab Client Service file upload, also MiVB SVI (9.9, **KEV Dec 18**) | CD-155, CD-158 |
| CVE-2026-155112 / -155111 / -146857 / -146859 / -146879 | Mitel MiCollab AWV command injection, insecure web config, admin SQLi, admin command injection, hard-coded credentials (8.8 / 8.1 / 7.2 / 7.2 / 6.5, **KEV Dec 18**) | CD-155, CD-158 |
| CVE-2026-155117 | Mitel MiCollab NuPoint UM local command execution (7.8, **KEV Dec 18**) | CD-155, CD-158 |
| CVE-2026-155121 / -155120 / -155119 / -155114 | Mitel NuPoint / AWV critical flaws, not confirmed exploited (10.0 / 10.0 / 9.8 / 9.1) | CD-158 |
| CVE-2026-133323 / -133303 | Mitel MiCollab AWV November chain (10.0 / 9.0, EPSS 0.124 / 0.016, KEV Nov 25) | CD-057, CD-155, CD-158 |
| CVE-2026-152070 / -152079 | Acronis Backup plugin for cPanel & WHM local privilege escalation (8.8, EPSS 0.0014 / 0.0082, **KEV Dec 18**, due Jan 1) | CD-156, CD-158 |
| CVE-2026-131524 | Cisco ASA / FTD VPN web server RCE (10.0, EPSS 0.098, **KEV due today**) | CD-147, CD-158 |
| CVE-2026-120017 | SAP NetWeaver SAML2 bypass (10.0, EPSS 0.011, **KEV due today**) | CD-148, CD-158 |
| CVE-2026-142383 | FortiWeb path traversal admin bypass (9.8, EPSS 0.581 up from 0.048, **KEV due today**) | CD-150, CD-158 |
| CVE-2026-145705 | Windows HTTP.sys "IIS2Bleed" (7.5, EPSS 0.790, KEV due today) | CD-150, CD-158 |
| CVE-2026-151754 | Barracuda ESG mail-log command injection (9.8, EPSS 0.023, KEV Dec 17) | CD-152, CD-158 |
| CVE-2026-133146 | PingAM self-service registration privilege escalation (9.8 / v4 9.5, EPSS 0.0085, KEV Dec 17) | CD-153, CD-158 |
| CVE-2026-142748 | NemesIIS .NET / IIS RCE (9.8, EPSS 0.998, KEV, ransomware use) | CD-139, CD-158 |

### 2026-12-18

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-151754 | Barracuda ESG mail-log command injection, root, log wiping (9.8, EPSS 0.011, **KEV Dec 17**) | CD-152, CD-154 |
| CVE-2026-116606 / CVE-2026-111560 | Barracuda ESG auth bypass + timezone command injection chain (9.8 / 7.2, EPSS 0.771 / 0.665, KEV Nov 10) | CD-152, CD-154 |
| CVE-2026-133146 | PingAM self-service registration reserved-identity collision (v4 9.5, **KEV Dec 17**) | CD-153, CD-154 |
| CVE-2026-154269 | Drupal core missing authorization (5.3, **KEV Dec 17**) | CD-154 |
| CVE-2026-131524 | Cisco ASA / FTD VPN web server RCE (10.0, EPSS 0.094, KEV Dec 16, due Dec 19) | CD-147, CD-154 |
| CVE-2026-120017 | SAP NetWeaver SAML2 bypass (10.0, EPSS 0.010, KEV Dec 16, due Dec 19) | CD-148, CD-154 |
| CVE-2026-142383 | FortiWeb path traversal admin bypass (9.8, EPSS 0.048, KEV Dec 16) | CD-150, CD-154 |
| CVE-2026-145705 | Windows HTTP.sys "IIS2Bleed" (7.5, EPSS 0.746, KEV Dec 16) | CD-150, CD-154 |
| CVE-2026-123903 | VMware vCenter vmdir auth bypass (9.8, EPSS 0.856, **KEV due Dec 18**) | CD-142, CD-154 |
| CVE-2026-142748 | NemesIIS .NET / IIS RCE (9.8, EPSS 0.998, KEV, ransomware use) | CD-139, CD-154 |
| CVE-2026-127148 | CODESYS Control runtime OOB write in Schneider Modicon / PacDrive / BESS controllers (9.8, EPSS 0.025, not KEV, unpatched in some products) | CD-154 |

### 2026-12-17

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-131524 | Cisco ASA / FTD VPN web server RCE as root (10.0, **KEV Dec 16**, exploited since November, no workaround) | CD-147, CD-150 |
| CVE-2026-131525 / -131526 / -131527 / -131529 | Cisco ASA / FTD SSL VPN auth bypass and session hijack (7.4 / 6.8; not exploited) | CD-147, CD-150 |
| CVE-2026-120017 | SAP NetWeaver AS ABAP SAML2 forged-assertion bypass (10.0, **KEV Dec 16**, Onapsis in-the-wild) | CD-148, CD-150 |
| CVE-2026-142383 | FortiWeb path traversal admin bypass (9.8, EPSS 0.025, **KEV Dec 16**, planted admins per Lava) | CD-150 |
| CVE-2026-145705 | Windows HTTP.sys "IIS2Bleed" OOB read (7.5, EPSS 0.769, **KEV Dec 16**) | CD-150, CD-139 |
| CVE-2026-58072 / -58073 | Veeam Service Provider Console file write / agent impersonation (9.9 / 9.8, **KEV Dec 16**) | CD-150 |
| CVE-2026-41225 | F5 BIG-IP iControl REST command execution (7.2, **KEV Dec 16**) | CD-150 |
| CVE-2025-29927 | Next.js middleware authorization bypass (9.1, EPSS 0.992, **KEV Dec 16**) | CD-150 |
| CVE-2026-123903 | VMware vCenter vmdir auth bypass (9.8, EPSS 0.852, **KEV due Dec 18**) | CD-142, CD-150 |
| CVE-2024-55591 | FortiOS / FortiProxy auth bypass (9.6, KEV, The Gentlemen initial access) | CD-146, CD-150 |

### 2026-12-15

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-142748 | NemesIIS (9.8, EPSS 0.9999, KEV, ransomware use): new ARTEX-FLEET / FleetAgent V8 RAT (Cynet), Weaxor .rox and .sorry chains (Sophos), ARTEX web shells on 81 US government servers (Infrawatch) | CD-139, CD-141 |
| CVE-2026-105519 | IIS path-equivalence RCE (8.1, EPSS 0.555, KEV overdue) | CD-139, CD-141 |
| CVE-2026-0342 | PAN-OS / Panorama SAML (7.5, v4 8.3): **KEV due Dec 24** | CD-141 |
| CVE-2026-151073 | D-Link DIR-820LW mydlink api_page command injection (9.8, EPSS 0.10); end of life, no fix | CD-141 |
| CVE-2026-151154 | FusionPBX ≤ 5.6.5 inbound-fax caller-ID command injection (9.8) | CD-141 |
| CVE-2026-115487 | Google MCP Toolbox 0.26.0–1.14.0 missing authentication (v4 9.5) | CD-141 |

### 2026-12-14

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2018-0171 | Cisco IOS / IOS XE Smart Install RCE (9.8); KEV 2021; EPSS 0.970; public PoC; FSB Centre 16 / Static Tundra tradecraft after UK attribution of June energy-sector attack (Dec 14) | CD-135, CD-137 |
| CVE-2008-4128 | Cisco IOS 12.4 HTTP admin CSRF (8.1); KEV Jul 2026; end-of-life devices; Centre 16 | CD-135, CD-137 |
| CVE-2026-145705 | Windows HTTP.sys out-of-bounds read "IIS2Bleed" (7.5); EPSS 0.129 to 0.740 on Dec 13; not KEV | CD-137 |
| CVE-2026-56105 / CVE-2026-35017 | Iocharger EV charger firmware before 20261027: OCPP DataTransfer and web UI command injection (v4 9.2 / 8.6); not exploited | CD-137 |
| CVE-2026-149137 | FortiManager / FortiAnalyzer path traversal to RCE (9.8); not KEV | CD-137 |
| CVE-2026-140097 | Vite dev server RCE: **KEV due Dec 14** | CD-129, CD-137 |

### 2026-12-13

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-142748 | .NET Framework / IIS "NemesIIS" (9.8); KEV (due Dec 12, **known ransomware use**); EPSS 0.9999; Unit 42 / Huntress: Sorry ransomware on Exchange and Server 2012 R2 IIS (no fix for 2012 R2); 3,395 servers | CD-131, CD-132, CD-134 |
| CVE-2026-125936 | Sungrow Logger1000A hidden privileged service account with predictable password (9.9); ICSA-26-344-04; fixed LOGGER-SV300.001.00.P065B002; not exploited | CD-133, CD-134 |
| CVE-2026-125938 | Sungrow Logger1000A password recovery with hard-coded key (9.9) | CD-133, CD-134 |
| CVE-2026-125937 | Sungrow Logger1000A unsigned firmware upload to code execution (8.2, v4 9.3) | CD-133, CD-134 |
| CVE-2026-125935 | Sungrow Logger1000A publicly known hard-coded credentials (7.6, v4 8.4) | CD-133, CD-134 |
| CVE-2026-123004 | CyberPower PowerPanel Business Edition profile-import path traversal to SYSTEM code execution (9.1, v4 9.4); ICSA-26-344-02; fixed 4.13 | CD-133, CD-134 |
| CVE-2026-120992 | CyberPower PPBE unrestricted file upload (6.8, v4 8.2) | CD-133, CD-134 |
| CVE-2026-105519 / CVE-2026-147577 / CVE-2026-136858 | IIS OOB, FortiManager / FortiAnalyzer, TeamCity: **KEV due Dec 13** | CD-123, CD-122, CD-088, CD-134 |
| CVE-2026-140097 | Vite dev server RCE: **KEV due Dec 14** | CD-129, CD-134 |

### 2026-12-12

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-129747 | Cirrus Link MQTT Engine / Transmission / cloud Injectors for Inductive Automation Ignition: embedded H2 database admin account with empty password, SQL and Java code execution in the Gateway (9.8); ICSA-26-344-01; fixed 4.0.37 / 5.0.5; not exploited | CD-126, CD-130 |
| CVE-2026-134908 | Same modules: hard-coded H2 management password lets an attacker shut down alarm / history storage silently (7.5, v4 8.7) | CD-126, CD-130 |
| CVE-2026-140097 | Vite dev server module-identifier injection to file read and RCE (v4 9.1); **KEV Dec 11, due Dec 14** | CD-129, CD-130 |
| CVE-2026-142748 | .NET Framework / IIS "NemesIIS" (9.8); KEV Dec 9; EPSS 0.9999; Acronis / Sophos operator infrastructure, Weaxor ransomware on 22 servers | CD-127, CD-118, CD-130 |
| CVE-2026-147577 | FortiManager / FortiAnalyzer auth bypass (9.8); **KEV due Dec 13** | CD-122, CD-130 |
| CVE-2026-105519 | IIS ASP.NET Forms-auth path equivalence (8.1); **KEV due Dec 13**; Cyber Centre AL26-031 | CD-123, CD-130 |
| CVE-2026-136858 | JetBrains TeamCity agent auth bypass (9.1); **KEV due Dec 13** | CD-088, CD-130 |
| CVE-2026-126124 | Ivanti ITSM unauthenticated deserialization RCE (10.0); exploitation attempts (Previdian); not KEV | CD-130 |
| CVE-2026-127148 | CODESYS Control runtime "PLC2Shell" pre-auth RCE (9.8); Schneider adds Modicon M258 / LMC058 / LMC078 / M310 (mitigations only); not exploited | CD-093, CD-130 |
| No CVE | Emperador ransomware SystemKiller BYOVD EDR killer (Microsoft-signed KSLDriver.sys, Symantec) | CD-128 |

### 2026-12-11

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-147577 | Fortinet FortiManager / FortiAnalyzer admin-interface auth bypass to command execution (9.6 Fortinet / 9.8 CNA); **KEV Dec 10, due Dec 13**; exploited against FortiManager; fixed 8.0.3 / 7.6.9 | CD-122, CD-125 |
| CVE-2026-105519 | Microsoft IIS ASP.NET Forms-auth path-equivalence bypass to RCE (8.1); out-of-band Dec 10; **KEV Dec 10, due Dec 13** | CD-123, CD-125 |
| CVE-2026-0342 | Palo Alto PAN-OS / Panorama SAML response signature verification (v4 8.3): DoS to maintenance mode and SSRF; **KEV Dec 10, due Dec 24** | CD-124, CD-125 |
| CVE-2026-136858 | JetBrains TeamCity agent-registration auth bypass (9.1); **added to KEV Dec 10, due Dec 13** | CD-088, CD-125 |
| CVE-2026-142748 | .NET Framework / IIS "NemesIIS" (9.8); KEV Dec 9; EPSS now 0.99; Huntress 3,247 impacted servers by Dec 10 | CD-118, CD-113, CD-125 |
| CVE-2026-131530 | Cisco Secure Email Gateway anti-spam engine (KEV, due Dec 12) | CD-120, CD-125 |

### 2026-12-10

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-142748 | .NET Framework / IIS "NemesIIS" (9.8, EPSS 0.092); **added to KEV Dec 9**; mass exploitation (Huntress: 1,579+ servers by Dec 9 21:00 UTC); webshells, GodPotato, XMRig, cloud-credential sweeps | CD-118, CD-113, CD-121 |
| CVE-2026-145705 | Windows HTTP.sys "IIS2Bleed" out-of-bounds read (7.5); can leak ASP.NET machine keys; chained to RCE in a lab | CD-118, CD-121 |
| CVE-2026-131530 | Cisco Secure Email Gateway anti-spam engine header code injection to root (6.5, Cisco SIR Critical); **KEV Dec 9, due Dec 12**; fixed engine 3.13.3-118 | CD-120, CD-121 |
| CVE-2026-145717 | F5 BIG-IP APM with VDI profile, unauthenticated TMM RCE (9.8); **KEV Dec 9**; EHF fixes | CD-120, CD-121 |
| CVE-2026-144435 | F5 AI Guardrails / Red Team SSRF (6.5, admin, non-default setting); KEV Dec 9 | CD-121 |
| CVE-2026-52910 | Linux kernel BPF reuseport use-after-free (7.8); KEV Dec 9; referenced in Siemens advisories | CD-121 |
| CVE-2026-145693 | Exchange OWA XSS zero-day (9.3); **KEV due Dec 10**; still no patch | CD-107, CD-121 |
| CVE-2026-126124 | Ivanti ITSM unauthenticated deserialization RCE (10.0); exploitation attempt seen by Previdian (target CVE unconfirmed) | CD-121 |
| CVE-2026-136858 | JetBrains TeamCity agent-registration auth bypass (9.1); exploitation attempts (watchTowr) | CD-088, CD-121 |
| No CVE | TURNTAG ICS malware (Dragos, STRUVITE): tag writes and alarm suppression on internet-exposed Rockwell CompactLogix / MicroLogix PLCs | CD-117 |
| No CVE | Caspian Raven (Check Point): espionage against energy, gas and mining organisations in Central Asia and the Caucasus | CD-119 |

### 2026-12-09

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-142748 | .NET Framework / IIS classic ASP.NET runtime-compilation RCE "NemesIIS" (9.8); fixed Dec 8 (restart needed); exploitation attempts within hours (Previdian, GreyNoise, watchTowr); reaches Exchange (unauth) and SharePoint; not KEV | CD-113, CD-116 |
| CVE-2026-132566 | Windows Kerberos unauthenticated RCE (9.8), all supported Windows Server, DCs first | CD-116 |
| CVE-2026-118158, CVE-2026-132575 | Exchange SE RCE (9.8), KB5133455 | CD-116 |
| CVE-2026-130196, CVE-2026-136562 | SharePoint Server SE RCE (9.8) | CD-116 |
| CVE-2026-145693 | Exchange OWA XSS zero-day (9.3); **KEV due Dec 10**; still no patch after Patch Tuesday | CD-107, CD-116 |
| CVE-2026-93887, CVE-2026-133164, CVE-2026-129183, CVE-2026-142511, CVE-2026-129093 | WatchGuard Fireware IKEv2 / iked / management RCE (9.3–9.5) and WSM unauthenticated access (9.9 / 9.3); Fireware 2026.5 / 12.12.5, WSM 2026.5 | CD-115, CD-116 |
| CVE-2026-141275, CVE-2026-126124 | Ivanti vTM admin auth bypass (9.8, 22.9R7); Ivanti ITSM unauthenticated deserialization RCE (10.0) | CD-115, CD-116 |
| CVE-2026-120172, CVE-2026-120161, CVE-2026-120164 | SAP HANA memory corruption (9.1), Web Dispatcher EPP (9.0), BTP Kyma API Gateway auth bypass (10.0) | CD-116 |
| No CVE | HashiCorp CI bot-account compromise (HCSEC-2026-64): Terraform providers, Vault, Packer release credentials exposed; release freeze | CD-114 |

### 2026-12-08

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-145693 | Exchange Server OWA XSS via crafted email (9.3); exploited; **added to KEV Dec 7, due Dec 10**; no patch, EEMS / EOMT mitigation | CD-107, CD-112 |
| CVE-2026-125690 | TeamViewer Remote / Tensor / ONE unauthenticated RCE chain (10.0); fixed 15.84.7; not KEV, no PoC | CD-110, CD-112 |
| CVE-2026-142119 | ONLYOFFICE Workspace ≤12.8 on Mono ViewState integrity bypass to RCE (9.8); fixed 12.9.0 | CD-112 |
| CVE-2026-145767 to CVE-2026-145771 | Edimax BR-6288ACL ≤1.12 command injection (10.0); public PoC; no fix listed | CD-112 |
| CVE-2026-145875 | TOTOLINK LR350 4G router command injection (9.9, authenticated); public PoC | CD-112 |
| CVE-2026-145672, CVE-2026-145650 | Carry-over: LiteLLM key theft, pnpm git-hook traversal | CD-108, CD-112 |
| No CVE | "The Cabal" data-theft claims: Komatsu (~1.1 TB), Bell Canada / Bell Media (31.9 GB) (Dec 7, unverified) | CD-111 |

### 2026-12-07

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-145693, CVE-2026-42897 | Exchange Server OWA XSS zero-day (9.3), exploited, no patch; CVE-2026-42897 mitigation re-issued via EEMS | CD-107, CD-109 |
| CVE-2026-145672 | LiteLLM Enterprise proxy unauthenticated file read / master-key theft (10.0); fixed 1.103.10 / 1.104.8 / 1.105.6 / 1.106.5 | CD-108, CD-109 |
| CVE-2026-145650 | pnpm 12.0–12.9 global virtual store path traversal, git-hook overwrite (10.0); fixed 12.10.0 | CD-108, CD-109 |
| CVE-2026-144988, CVE-2026-144990, CVE-2026-144993 | TOTOLINK CA1200-PoE auth bypass and command injection (10.0 / 10.0 / 9.9); public PoC | CD-109 |
| CVE-2026-139934, CVE-2026-80325, CVE-2026-80326 | KEV due **Dec 7**: Azure APIM Classic, PingIDM | CD-096, CD-100, CD-109 |
| No CVE | LG CNS cloud PC / VDI intrusion; LG Energy Solution halts all 15 plants (suspected ransomware) | CD-106, CD-101, CD-008 |

### 2026-12-06

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-121827, CVE-2026-125736, CVE-2026-123027 | ManageEngine Applications Manager management socket unauthenticated RCE (9.8, EPSS 0.094) and shutdown-socket default password (7.5); fixed build 182900; not KEV | CD-103, CD-105 |
| CVE-2026-137330 | vBulletin2Shell PHP object injection, unauthenticated RCE (9.8); public PoC; fixed 6.2.2/6.2.3/6.2.4 PL1 | CD-105 |
| CVE-2026-129109 | Tigera Calico FlexVolume path traversal, container escape to node root (v4 9.4); fixed 3.32.4 / 3.33.1 | CD-104, CD-105 |
| CVE-2026-110338 | Grafana Zabbix data source: Viewer can run Zabbix scripts with stored credentials (8.2); fixed 6.10.3 | CD-104, CD-105 |
| CVE-2026-93023 | Veeam Backup & Replication SSRF, NTLM capture of stored credentials (v4 8.2, Backup Operator) | CD-105, CD-099 |
| CVE-2026-80466, CVE-2026-88850 | WAGO OS Linux WBM routing command injection (8.8) and PROFIBUS config change (8.1); fixed 4.10.0 (FW32) | CD-105 |
| CVE-2026-145055 | PraisonAI insecure defaults, unauthenticated agent tool execution (9.8); fixed 4.8.0 | CD-105 |
| CVE-2026-139934, CVE-2026-80325, CVE-2026-80326 | Carry-over KEV entries due **Dec 7**: Azure APIM Classic, PingIDM | CD-096, CD-100, CD-105 |
| No CVE | LG Energy Solution global IT shutdown after external cyberattack, suspected ransomware (Dec 6) | CD-101, CD-008 |
| No CVE | Play leak-site claim: Jasper County REMC, US electric co-op (Dec 4, unverified) | CD-102 |

### 2026-12-05

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-139934 | Azure API Management Classic incorrect authorization, secret theft (9.8); **KEV** Dec 4, due **Dec 7**; exploited against Equinor and Skagerak Energi; fixed service-side Nov 19, rotate secrets (MZK9-GH0) | CD-096, CD-100 |
| CVE-2026-80325, CVE-2026-80326 | Ping Identity PingIDM script execution (9.9) and field-level access bypass (8.8); **KEV** Dec 4 | CD-100 |
| CVE-2026-90436 | N-able N-central / Apache Axis 1.x SOAP fault RCE "4EverAble2Shell" (9.8, EPSS 0.666); KEV Nov 18; Huntback: HF2 not enough, use HF4 | CD-097, CD-100 |
| CVE-2026-108144, CVE-2026-108145, CVE-2026-87904, CVE-2026-93027, CVE-2026-93025, CVE-2026-105479 | Veeam Backup & Replication KB4948 role abuse to SYSTEM/root, EM certificate takeover (v4 9.3–9.5); fixed 13.1.2.57 / 12.3.2.4934; not exploited | CD-099, CD-100, CD-008 |
| CVE-2026-105103, CVE-2026-105104 | Elinktek UZ801 4G LTE dongle manufacturer backdoor C2 and hard-coded credentials (9.8); no fix | CD-098 |
| CVE-2026-93646 | Zimbra OnlyOffice DocBuilder token authorization, unauthenticated command execution (9.8); 10.1.21 partial | CD-100 |
| CVE-2026-125688, CVE-2026-125689 | TeamViewer Full Client screen decoder OOB write (8.8); fixed 15.84 | CD-100 |
| CVE-2026-133300 | Azure Center for SAP Solutions incorrect authorization RCE (10.0); cloud-side fix, no customer action | CD-100 |
| CVE-2026-136858, CVE-2026-58073, CVE-2026-58072, CVE-2026-87887 | Carry-overs: TeamCity (**exploitation attempts**), Veeam SPC (exploited), Acronis plugin (KEV due Dec 17) | CD-088, CD-091, CD-094, CD-100 |
| No CVE | NRG Energy customer-data theft (8-K, Dec 4); generation not affected | CD-078 |

### 2026-12-04

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-58073, CVE-2026-58072 | Veeam Service Provider Console < 9.3.0.35057 agent impersonation / credential theft (v4 9.5) and file write to RCE (v4 9.0); **exploited** per Canadian Centre for Cyber Security AV26-777; not KEV | CD-091, CD-095, CD-008 |
| CVE-2026-87887 | Acronis Backup plugin for cPanel/WHM < 1.9.3.1031 and Plesk < 1.8.12.659 incorrect authorization (7.5); **KEV** Dec 3, due **Dec 17** | CD-094, CD-095 |
| CVE-2026-127148 | CODESYS Control online services OOB write, PLC2SHELL (9.8); Linux runtimes wait for 4.24.0.0; not exploited | CD-093, CD-095, CD-007 |
| CVE-2026-60051 | mbNET / mbNET.mini / Helmholz REX static MQTT credentials (9.8); not exploited | CD-093, CD-095 |
| CVE-2026-139281 | Linux netfilter IPv6 conntrack reassembly firewall bypass (9.1); Debian/Ubuntu fixes pending | CD-095 |
| CVE-2026-136858, CVE-2026-137285, CVE-2026-61500 | Carry-overs: TeamCity (**exploitation attempts**), HPE COP, Rejetto HFS (KEV deadline passed, EPSS 0.553) | CD-088, CD-086, CD-077, CD-095 |
| No CVE | Device-code phishing to rogue Entra devices (Huntress "MH-" campaign): 468 devices, 305 orgs | CD-092 |
| No CVE | Tanker cyberattacks and threats, Fortinet edge suspected | CD-071 |

### 2026-12-03

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-137285, CVE-2026-137286, CVE-2026-137289 | HPE Networking Central On-Premises <= 2.5.8.12 hard-coded credentials (CVSS 10.0) and unauthenticated deserialization (9.8); fixed 2.5.8.13; not exploited, not KEV | CD-086, CD-090 |
| CVE-2026-136858 | JetBrains TeamCity On-Premises build-agent impersonation (CVSS 9.1); not exploited | CD-088, CD-090 |
| CVE-2026-80466, CVE-2026-88850 | WAGO OS Linux < 4.10.0 WBM routing command injection and PROFIBUS authorization (ICSA-26-335-01) | CD-089, CD-090 |
| CVE-2026-124827 | Django4Shell GeoDjango RasterField file write (8.8; needs staff login) | CD-090 |
| CVE-2026-98232 | Linux kernel USB2Shell SCSI CDL stack flaw (physical USB; EPSS 0.002 to 0.005) | CD-090 |
| CVE-2026-125812, CVE-2026-61500, CVE-2026-124010 | Carry-overs: WP Rocket (exploited), Rejetto HFS (**KEV**, due **Dec 3**), XWEB EVO (EoS) | CD-084, CD-077, CD-090 |
| No CVE | AI-assisted ISP intrusion (Microsoft, CyberStrikeAI / Hounded): web shells on three peers in 13 minutes | CD-087, CD-083 |
| No CVE | CyberAv3ngers / TGR-STA-1128 update: IRGC attribution (DomainTools), AI use (Recorded Future) | CD-081, CD-007, CD-052 |
| No CVE | N0n data-extortion claims against Eviny (NO) and GulfMark Energy (US) | CD-078 |

### 2026-12-02

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-125812 | WP Rocket < 3.24.2 path traversal to unauthenticated PHP execution (exploited; EPSS 0.073; not KEV) | CD-084, CD-085 |
| CVE-2026-124010, CVE-2026-124014 | Copeland / Dixell XWEB EVO root command injection and config write (end of support; probing seen) | CD-085 |
| CVE-2026-61500 | Rejetto HFS (**KEV**, due **Dec 3**) | CD-077, CD-085 |
| CVE-2026-125160 | TYPO3 CMS (**KEV**, due Dec 14) | CD-080, CD-085 |
| CVE-2026-99362 | Linux nfsd NFS2ROOT (EPSS 0.011 to 0.048) | CD-062, CD-085 |
| CVE-2026-97631, CVE-2025-55182 | EDK II UEFI network boot overflow; React2Shell (**KEV**, React2Keys reporting) | CD-085 |
| No CVE | CyberAv3ngers / TGR-STA-1128 PLC logic and safety-alarm tampering (US water, UK energy; Unit 42, Nov 30) | CD-081, CD-007, CD-052 |
| No CVE | SAP GitHub token theft and source-code tampering report | CD-082 |
| No CVE | CISA alert on agentic offensive frameworks (ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI) | CD-083, CD-045, CD-079 |

### 2026-12-01

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-61500 | Rejetto HFS 3.0.0-3.2.0 session forgery to RCE (**KEV** added Nov 30, due **Dec 3**; used by GT13 as relay) | CD-077, CD-050, CD-080 |
| CVE-2026-125160 | TYPO3 CMS form upload path disclosure (**KEV** added Nov 30, due Dec 14) | CD-080 |
| CVE-2026-16232 | Check Point Security Management SmartConsole auth bypass (**KEV**; EPSS 0.80) | CD-050, CD-080 |
| CVE-2026-124286 | Erlang/OTP ssl TLS 1.2/DTLS client server impersonation (CVSS 4.0 9.1) | CD-080 |
| CVE-2026-120705, CVE-2026-129243, CVE-2026-136716 | GeoServer chain and Drupal installer (**KEV**, deadline passed Nov 30) | CD-060, CD-061, CD-080 |
| CVE-2026-4641, CVE-2026-138109 | ABB Relion relays / SMU615 (no fix) and snap7 S7 server | CD-075, CD-080 |
| No CVE | LockBit5 Direct Energy leak-site claim (Nov 30); JERA partner-data breach (detected Nov 28) | CD-078 |
| No CVE | Government of Canada suspected AI-assisted intrusion; Global Affairs export-permit portal breach | CD-079 |

### 2026-11-30

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-120705, CVE-2026-129243 | GeoServer WFS chain (**KEV**, due **today** Nov 30; still no CVSS/EPSS in NVD) | CD-060, CD-076 |
| CVE-2026-129245 | GeoServer predictable remember-me key (chained; rotate after patching) | CD-060, CD-076 |
| CVE-2026-136716 | Drupal core installer (**KEV**, due **today**; EPSS 0.055, 93rd percentile) | CD-061, CD-076 |
| CVE-2026-4641 | ABB Relion 610/615/620/640 protection relays and SMU615, incorrect authorization (CVSS 7.4, local access; no fix yet) | CD-075, CD-076 |
| CVE-2026-138109 | snap7 <= 1.4.3 S7 server WriteVar stack overflow (public PoC) | CD-076 |
| CVE-2026-24858, CVE-2025-59718 | FortiCloud SSO bypasses (**KEV**) behind FortiBleed; tanker reporting continues (Telegraph Nov 29) | CD-071, CD-076 |
| No CVE | Peninsula Energy Lance: control-system OS software compromised, PLC logic unchanged; restart under way (ASX Nov 29) | CD-073, CD-052 |
| No CVE | Booba ransomware: water plant to local government spread, .booba (ThreatDown, Nov 28) | CD-074 |
| No CVE | Cacti 1.2.31 4HTTP2SHELL (still no patch) | CD-065, CD-076 |

### 2026-11-29

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-120705, CVE-2026-129243 | GeoServer WFS chain (**KEV**, due Nov 30; NVD records published Nov 28, no score yet) | CD-060, CD-072 |
| CVE-2026-136716 | Drupal core installer (**KEV**, due Nov 30; EPSS 0.012 to 0.055) | CD-061, CD-072 |
| CVE-2020-1472, CVE-2024-47769 | ZeroLogon (**KEV**) and IDURAR ERP/CRM, cited for the LostTrust / Eclipse crew (three US energy co-ops in operator records) | CD-069, CD-072 |
| No CVE | LostTrust / Eclipse Streamer implant: MpCmdRun.exe / MpClient.dll side-loading, TmAsEngine.exe, HTSOCKS, OneDrive C2 (SOCRadar Nov 26) | CD-069 |
| No CVE | Rhysida ransomware (Multotec, ZA mining-equipment supplier, listed Nov 28) | CD-070 |
| CVE-2026-24858, CVE-2025-59718 | FortiCloud SSO bypasses behind FortiBleed credential exposure; suspected Iranian tanker hacks (WSJ, Nov 24) | CD-071, CD-072 |
| CVE-2026-76466 | Cisco Expressway database service root RCE (**KEV** Nov 20) | CD-072 |
| No CVE | Cacti 1.2.31 4HTTP2SHELL (still no patch or vendor statement, Nov 28) | CD-065, CD-072 |
| CVE-2026-129713, CVE-2026-123633 | Danfoss AK-SM 8xxA (unpatched), NGINX HTTP/2 (EPSS 0.22) | CD-055, CD-072 |

### 2026-11-28

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-120705, CVE-2026-129243 | GeoServer WFS chain (**KEV Nov 27**, due Nov 30; fixed 3.0.2 / 2.28.6 / 2.27.7) | CD-060, CD-066, CD-068 |
| CVE-2026-136716 | Drupal core installer, second fix (**KEV Nov 27**, due Nov 30) | CD-061, CD-068 |
| No CVE | Cacti 1.2.31 4HTTP2SHELL guest-session SQLi to command execution (public PoC Nov 26; no patch; SQLi probes seen Nov 27) | CD-065, CD-068 |
| No CVE | WhiteArmor claim on Eversource grid GIS and customer data (unverified; deadline Dec 16) | CD-066, CD-058 |
| No CVE | BravoX ransomware (Elektro-Ruppen, CH, listed Nov 27): Tor RDP onion service, SSH/SOCKS tunnel, wsftprm.sys EDR killer | CD-067 |
| CVE-2025-41450, CVE-2026-133469, CVE-2026-103406, Mitel MiCollab set | KEV entries due Nov 28 | CD-055, CD-056, CD-057, CD-068 |
| CVE-2026-129713, CVE-2026-123633 | Danfoss AK-SM 8xxA (unpatched; EPSS doubled), NGINX HTTP/2 (EPSS 0.22) | CD-055, CD-068 |

### 2026-11-27

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-120705, CVE-2026-129243, CVE-2026-129245, CVE-2026-129242, CVE-2026-129244, CVE-2026-120704 | GeoServer WFS stored-query unauthenticated RCE chain (**probed in the wild**, watchTowr Nov 25; Cyber Centre AV26-1207; fixed 3.0.2 / 2.28.6 / 2.27.7) | CD-060, CD-064 |
| CVE-2026-136716, CVE-2026-132165 | Drupal core installer takeover, second fix (**exploited**, SA-CORE-2026-019, Nov 26) and Fail2Install (**KEV**, due Nov 27) | CD-061, CD-064 |
| CVE-2026-99362 | Linux nfsd NFS2ROOT pre-auth remote root (no exploitation reported; RHSA-2026:103817 Nov 26) | CD-062, CD-064 |
| CVE-2026-119055 | Schneider EcoStruxure Power Build Rapsody SSD-file use-after-free (ICSA-26-328-02; energy) | CD-064 |
| CVE-2026-131914, CVE-2026-132224 | Idunno.AntiCsrf, Optimizely (**KEV**, due Nov 27) | CD-039, CD-064 |
| CVE-2026-114938, CVE-2026-123890 | Java4Shell (EPSS 0.59), vCenter ARMORY CASTLE (KEV; EPSS 0.05) | CD-024, CD-025, CD-064 |
| No CVE | Volant Manticore (Iran-nexus): KuboShell IPFS backdoor and rogue RMM (Check Point Nov 24) | CD-063 |

### 2026-11-26

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2023-25914, CVE-2023-25915, CVE-2025-41450 | Danfoss AK-SM 800A supervisory controllers (**KEV Nov 25**; due Nov 28 / Dec 9; European refrigeration tampering) | CD-055, CD-059 |
| CVE-2026-129713 | Danfoss AK-SM 8xxA unauthenticated stack overflow (ICSA-26-328-03; no fix until 5.5.x) | CD-055, CD-059 |
| CVE-2026-133469 | Vates Xen Orchestra empty-JSON cookie auth bypass (**KEV Nov 25**, due Nov 28; exploited) | CD-056, CD-059 |
| CVE-2026-103406 | Juniper Session Smart Conductor salt minion ID root RCE (**KEV Nov 25**, due Nov 28) | CD-057, CD-059 |
| CVE-2026-133323, CVE-2026-133303, CVE-2026-133275, CVE-2026-133311, CVE-2026-133324 | Mitel MiCollab AWV chain (**KEV Nov 25**, due Nov 28; fixed 10.3.0.18) | CD-057, CD-059 |
| CVE-2026-127280 | AutomationDirect C-More EA9 project-file heap overflow (ICSA-26-328-01) | CD-059 |
| CVE-2026-16232 | Check Point SmartConsole (GT13; EPSS 0.035 to 0.80 this week) | CD-050, CD-059 |
| No CVE | Osaki Electric smart-meter ransomware (VPN entry, cloud exfil); Uplight utility data claim (N0n, unverified) | CD-058, CD-008 |

### 2026-11-25

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-90817, CVE-2026-133968 + 13 more | Healthcare set: REDCap and MONAI Label (KEV, exploited), hospital VPNs (Ivanti, SonicWall, Cisco ASA), Cisco FMC (Interlock), PHP2Shell, Confluence/Axis, AntiCsrf, vCenter, Synology, Outlook, WordPress, Drupal | CD-054 |
| CVE-2026-16232, CVE-2026-61500 | Check Point SmartConsole auth bypass (KEV) and Rejetto HFS session forgery; GT13 campaign against 24 management servers (**exploited**, GreyNoise) | CD-050, CD-053 |
| CVE-2026-109618, CVE-2026-109619, CVE-2026-46300 | PAN-OS PHP2Shell + Fragnesia root chain (KEV; **exploited**, PAN-SA-2026-0015) | CD-051, CD-026, CD-053 |
| CVE-2026-131914, CVE-2026-132165, CVE-2026-132224 | Idunno.AntiCsrf, Drupal Core installer, Optimizely Web Experimentation (**KEV Nov 24**, due Nov 27) | CD-039, CD-053 |
| CVE-2026-20131, CVE-2026-20963, CVE-2025-68461, CVE-2026-20045 | Cisco FMC, SharePoint, Roundcube, Cisco Unified CM (KEV; EPSS jumped Nov 24) | CD-053 |
| No CVE | Peninsula Energy Lance uranium ISR plant and wellfield control systems incident (confirmed, cause unknown) | CD-052, CD-007 |

### 2026-11-24

| CVE | Product / issue | Hunts |
|---|---|---|
| No CVE (MZK9-GH0) | Azure API Management Classic secret exposure; behind Equinor and Skagerak Energi (**exploited**, NSM / Microsoft) | CD-042 |
| CVE-2026-134624 | N-able Mail Assure LDAP sync SSRF (**KEV Nov 23**, due Nov 26) | CD-043, CD-044 |
| CVE-2026-133968 | MONAI Label path traversal RCE, Cairn AI agents (**KEV Nov 23**, due Nov 26) | CD-030, CD-044 |
| CVE-2026-124194, CVE-2026-125350 | Outlook spoofing, Chrome XML use-after-free (KEV, **due today, Nov 24**; Outlook EPSS 0.019 to 0.249) | CD-001, CD-044 |
| CVE-2026-115731 | Puppet Server (KEV, due Dec 1; EPSS 0.012 to 0.128) | CD-016, CD-044 |
| CVE-2021-3199, CVE-2026-45247, CVE-2026-5430, CVE-2024-21410 | ONLYOFFICE, Mirasvit Magento, WSO2 API Manager, Exchange NTLM relay (KEV; EPSS rising) | CD-044 |

### 2026-11-23

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-131914 | Idunno.AntiCsrf ASP.NET WebForms module, unkeyed ObjectStateFormatter deserialization, unauthenticated RCE (**exploited, Mandiant; no patch**, not in KEV) | CD-039, CD-041 |
| CVE-2026-20320 | Cisco BroadWorks OCI-P XXE (KEV Nov 10; used by jailbroken AI agent in Operation Snowball) | CD-040, CD-041 |
| CVE-2020-7961 | Liferay Portal JSON deserialization (Operation Snowball) | CD-040, CD-041 |
| CVE-2026-123890, CVE-2026-76466, CVE-2025-42884, CVE-2026-129448 | KEV Nov 20, **due today, Nov 23** | CD-025, CD-029, CD-016, CD-041 |
| CVE-2026-124194, CVE-2026-125350 | Outlook spoofing, Chrome XML use-after-free (KEV, due Nov 24; Chrome EPSS 0.0096 to 0.068) | CD-001, CD-041 |
| CVE-2026-123158 | OpenSSH < 10.6p2 on musl without PAM, password auth bypass (KEV; EPSS 0.19 to 0.96) | CD-006, CD-041 |
| CVE-2026-40217 | LiteLLM guardrails custom-code RCE (KEV Nov 18; EPSS 0.17 to 0.78) | CD-041 |
| CVE-2026-116606, CVE-2026-111560 | Barracuda ESG auth bypass and command injection (KEV Nov 10) | CD-041 |
| CVE-2026-50522 | SharePoint deserialization RCE (KEV; EPSS 0.03 to 0.82) | CD-041 |
| CVE-2026-41253 | iTerm2 <= 3.6.9 SSH conductor escape-sequence code execution (public PoC) | CD-041 |
| No CVE | Autonomous AI pentest frameworks (Cairn, CL-STA-1238, AWS medical-imaging zero-day) | CD-040 |

### 2026-11-22

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-125396 | Upload2Shell: Ghostscript -dSAFER bypass via Type 1 font loader (< 10.08.0; research demos, not in KEV) | CD-033, CD-038 |
| CVE-2026-133325 | Apache Tomcat Tribes cluster join without authentication (TLS 1.3 + PSK; 11.0.28-29, 10.1.62, 9.0.124) | CD-037, CD-038 |
| CVE-2026-101296, CVE-2026-101356, CVE-2026-103119 | Apache Tomcat October fixes (JNDIRealm SASL bypass, HTTP/2 mix-up, response split) | CD-016, CD-038 |
| CVE-2026-110264 | GitLab regex compiler pre-auth RCE (EPSS 0.013 to 0.54 on Nov 21; not in KEV) | CD-031, CD-038 |
| CVE-2026-98432 | Linux kernel IPv4 TCP handshake use-after-free (EPSS 0.008 to 0.82 on Nov 21; not in KEV) | CD-038 |
| CVE-2026-59309 | VMware vCenter vmdir auth bypass, July advisory (EPSS 0.006 to 0.31) | CD-025, CD-038 |
| CVE-2026-123890, CVE-2026-76466, CVE-2025-42884, CVE-2026-129448 | KEV Nov 20, **due Mon Nov 23** | CD-025, CD-029, CD-016, CD-038 |
| CVE-2026-115731 | Puppet Server report deserialization (KEV, due Dec 1) | CD-016, CD-038 |
| No CVE | Entra Connect Health API read exposure of tenant/admin contact data (fixed Nov 19) | CD-036 |
| No CVE | Webworm SoftEther VPN Bridge abuse ("NtMonitor VPN") | CD-034 |

### 2026-11-21

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-123890 | VMware vCenter vmdir auth bypass (**KEV Nov 20**, due Nov 23) | CD-025, CD-032 |
| CVE-2026-76466 | Cisco Expressway clustered root RCE (KEV Nov 20, due Nov 23; F6 incident) | CD-029, CD-032 |
| CVE-2025-42884 | SAP NetWeaver Enterprise Portal JNDI injection (KEV Nov 20, due Nov 23) | CD-016, CD-032 |
| CVE-2026-129448 | Apache Roller XML-RPC deserialization (KEV Nov 20, due Nov 23) | CD-016, CD-032 |
| CVE-2026-133968 | MONAI Label path traversal, exploited by Cairn AI agents (not in KEV, no patched release) | CD-030, CD-032 |
| CVE-2026-132825 | Ruby2Shell, Ruby String case conversion overflow (public PoC) | CD-031, CD-032 |
| CVE-2026-123637, CVE-2026-121805, CVE-2026-120722, CVE-2026-120292, CVE-2026-120285, CVE-2026-116953 | F5 BIG-IP TMM stack overflows (DoS, possible RCE) | CD-032 |
| CVE-2026-126822 | F5 BIG-IP APM SAML SP TMM crash | CD-032 |
| CVE-2026-129975 | GPGME long user ID memory bug | CD-032 |

### 2026-11-20

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-123890 | VMware vCenter vmdir auth bypass (exploited as zero-day per Google; not in KEV as of Nov 20) | CD-025, CD-028 |
| CVE-2026-123891, CVE-2026-123892, CVE-2026-123893 | VMware SDDC Manager SQLi / command injection / root escalation | CD-028 |
| CVE-2026-123894 | VMware Tools for Windows SAML bypass | CD-028 |
| CVE-2026-102764 | BeyondTrust Remote Support (KEV; initial access in vCenter intrusion) | CD-025, CD-028 |
| CVE-2026-109618, CVE-2026-109619 | PHP2Shell (KEV; Check Point gateway intrusions) | CD-026, CD-028 |
| CVE-2026-123039 | Check Point Gaia DynamicCLI root escalation (KEV) | CD-026, CD-028 |
| CVE-2026-115560 | PHP session serializer RCE (fixed Nov 19) | CD-028 |
| CVE-2026-129271, CVE-2026-129272, CVE-2026-129286 | N-central HF3 (public PoC) | CD-027, CD-028 |

### 2026-11-19

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-90436 | Apache Axis 1.x in Confluence DC and N-central (exploited, KEV) | CD-016, CD-017, CD-024 |
| CVE-2026-115731 | Puppet Enterprise / OpenVox RCE (exploited, KEV) | CD-016, CD-024 |
| CVE-2026-115732 | Puppet node impersonation | CD-024 |
| CVE-2026-129448 | Apache Roller XML-RPC deserialization (exploited) | CD-016, CD-024 |
| CVE-2026-114938 | Java4Shell: Java Base64 decoder RCE | CD-016, CD-024 |
| CVE-2024-10441 | Synology DSM (KEV) | CD-024 |
| CVE-2026-90817 | REDCap (KEV) | CD-024 |
| CVE-2026-40217 | LiteLLM sandbox escape (KEV) | CD-024 |
| CVE-2026-123007 | NGINX nginx2root HTTP/2 | CD-014, CD-024 |
| CVE-2026-115560 | PHP critical (expected ID) | CD-014, CD-024 |
| CVE-2026-84869 | ScreenConnect client (exploited) | CD-017, CD-019, CD-024 |
| CVE-2026-123039 | Check Point (KEV Nov 13) | CD-024 |
| CVE-2026-114713 | UnrealIRCd (KEV Nov 13) | CD-024 |

### 2026-11-12

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-119618 | Apache HTTP Server mod_http2 RCE | CD-014, CD-023 |
| CVE-2026-121529 | FortiClient Fortinet2Shell | CD-023 |
| CVE-2026-126261 | FortiManager FGFM RCE | CD-023 |
| CVE-2026-126253 | FortiOS OSPF auth bypass | CD-023 |
| CVE-2026-126147 | FortiMail unauthenticated RCE | CD-023 |
| CVE-2026-121653 | Ivanti Endpoint Manager SQLi | CD-023 |
| CVE-2026-121683 | Ivanti Cloud Services Application | CD-023 |
| CVE-2026-102895 | GPUStack (KEV) | CD-023 |
| VSA-2026-062/063 | Xen Orchestra auth bypass / XCP-ng zero-day (no CVE) | CD-023 |

### 2026-11-11

| CVE | Product / issue | Hunts |
|---|---|---|
| CVE-2026-124194 | Outlook NTLMv2 hash leak (exploited, KEV) | CD-001, CD-022 |
| CVE-2026-125350 | Chrome XML use-after-free (exploited, KEV) | CD-022 |
| CVE-2026-119958 | Windows LDAP RCE | CD-002, CD-022 |
| CVE-2026-118207 | Exchange Server RCE | CD-022 |
| CVE-2026-112967 | Xbox Live Networking RCE | CD-022 |
| CVE-2026-76964, CVE-2026-89126 | SAP ICM2SHELL | CD-005, CD-022 |
| CVE-2026-89103 | SAP PROXYGATE | CD-005, CD-022 |
| CVE-2026-120017 | SAP SAML2 bypass | CD-005, CD-022 |
| CVE-2026-123158 | OpenSSH SSHole (KEV) | CD-006, CD-022 |
| CVE-2026-111497 | Node2Shell / Brotli (KEV) | CD-022 |
| CVE-2026-110936 | Siemens Software Center side-loading (KEV) | CD-011, CD-022 |
| CVE-2026-116606, CVE-2026-111560 | Barracuda ESG chain (exploited, KEV) | CD-003, CD-022 |
| CVE-2026-20320 | Cisco BroadWorks XXE (KEV) | CD-022 |
| CVE-2026-111793 | Openwave Webtop (KEV) | CD-022 |
| CVE-2026-19868 | SonicWall SSLVPN (KEV) | CD-022, CD-024 |
| CVE-2026-123218, CVE-2026-116779 | IBM Aspera Faspex, FreeSWITCH (KEV) | CD-022 |

## Sigma rules

| Rule | Description |
|---|---|
| [outlook-outbound-smb-external.yml](sigma/outlook-outbound-smb-external.yml) | Outlook SMB to a public address (CVE-2026-124194). Same logic as CD-001. |
| [sap-server-process-spawning-shell.yml](sigma/sap-server-process-spawning-shell.yml) | SAP kernel processes spawning shells. Same logic as CD-005. |

## Suggested run order

1. The newest **CVE exposure check** (CD-141, CD-137, CD-134, CD-130, CD-125, CD-100, CD-095, CD-090, CD-085, CD-080, CD-076, CD-072, CD-068, CD-064, CD-059, CD-053, healthcare CD-054, then CD-044, CD-041, CD-038, CD-032, CD-028, CD-024, CD-023, CD-022), to see which hosts are affected at all.
2. Hunts for confirmed-exploited threats: CD-096 (Azure APIM secret theft, KEV due Dec 7), CD-097 (N-central 4EverAble2Shell, KEV), CD-091 (Veeam SPC, exploited per Cyber Centre), CD-092 (device-code phishing rogue devices), CD-094 (Acronis plugin, KEV), CD-087 (AI-assisted peer web-shell expansion), CD-081 (CyberAv3ngers PLC tampering), CD-084 (WP Rocket), CD-083 (agentic spray-to-privilege), CD-077 (HFS, KEV due today), CD-050, CD-060, CD-061, CD-074 (Booba), CD-069 (LostTrust / Eclipse), CD-067, CD-070 (Rhysida), CD-065 (public PoC, probes seen), CD-063, CD-055, CD-056, CD-057, CD-046, CD-045, CD-047, CD-048, CD-049 (ARTEX, run as a set), CD-050, CD-051, CD-042, CD-043, CD-039, CD-040, CD-029, CD-034, CD-035, CD-036, CD-025, CD-030, CD-026, CD-027, CD-016, CD-017, CD-019, CD-021, CD-012, CD-013, CD-003, CD-001.
3. Critical but not yet exploited: CD-099 (Veeam B&R role abuse), CD-098 (Elinktek 4G dongle backdoor), CD-093 (CODESYS PLC2SHELL, mbNET/REX MQTT), CD-086 (HPE COP hard-coded credentials), CD-088 (TeamCity agent takeover), CD-089 (WAGO WBM). Public PoC or research demo, no exploitation reported yet: CD-062 (NFS2ROOT), CD-033 (Upload2Shell), CD-037 (Tomcat cluster), CD-031 (Ruby2Shell, GitLab). Supply-chain checks: CD-018, CD-015, CD-009.
4. Standing hunts: CD-082 (developer token theft and repo tampering), CD-078 (partner-data theft, infostealer sign-ins), CD-079 (automated portal exploitation), CD-073 (control-host OS integrity before restart), CD-075 (ABB relay engineering access), CD-071 (FortiGate credential reuse), CD-066 (utility GIS data theft), CD-058 (VPN to cloud exfil), CD-008 (ransomware precursors), CD-052 and CD-007 (OT remote access and exposure), CD-020 and CD-004 (identity).

## Repository layout

```
CyberDetect/
├── README.md
├── hunts/      one file per hunt, with its own newest-first README index
├── site/       GitHub Pages site (index built from hunts/ on every push)
├── scripts/    build_site_index.py, generates site/hunts.json
└── sigma/      vendor-agnostic Sigma rules
```

New hunts get the next CD number and are listed at the top of the index (here and in [hunts/README.md](hunts/README.md)) under their briefing date. A query reused on a later day keeps its original ID.

## Before you run a query

- **Defender:** table names follow the Defender XDR advanced hunting schema. `EntraIdSpnSignInEvents` needs Entra ID P2. `MicrosoftGraphActivityLogs` and `AKSAudit` need their diagnostic settings enabled (CD-045, CD-048). Queries labelled *Sentinel* need the matching data connector (Entra ID, AWS CloudTrail, Windows Security Events).
- **CrowdStrike:** event names were checked against the Falcon Events Data Dictionary; some field names are unverified. Confirm fields in your Falcon console. Network events carry no host name, so several queries join `aidmaster` for `ComputerName`.
- **IOC sweeps** (CD-013, CD-017, CD-026, CD-029, CD-034, CD-040, CD-046) go stale quickly. Keep lookbacks short and re-check indicators before blocking.
- Appliances (Barracuda, SonicWall, Fortinet, Synology, SAP gateways, Check Point, vCenter, ESXi, Cisco Expressway, F5 BIG-IP) often run no EDR agent; check their own logs.
- Every query is a hunting starting point, not a tuned production detection. Baseline, tune and test before use.

## Disclaimer

Provided as-is for defensive security use. Indicators and CVE details come from open-source reporting at the time of writing and may change.
