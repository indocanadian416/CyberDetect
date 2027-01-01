# Hunts

One file per hunt. **Newest briefing first.** GitHub lists the files above by name (CD-001 first); use this index to see the newest hunts at the top. Each hunt has the query name, what it hunts for, the threat or CVE, MITRE ATT&CK mapping, and Defender (KQL) / CrowdStrike (CQL) queries.

Full CVE index and run order: [main README](../README.md).

## Hunt index (newest first)

### Friday, Jan 1, 2027

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-213](CD-213-cve-exposure-2027-01-01.md) | CVE Exposure Check: Jan 1 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-212](CD-212-hacktivist-and-iran-linked-plc-targeting-water-power-flashpoint-year-end-internet-facing-controllers-modbus-s7-enip-writes-project-file-changes-engineering-software.md) | Hacktivist and Iran-Linked Targeting of Internet-Facing PLCs in Water and Power (Flashpoint Year-End Review): Industrial Protocols Crossing the Internet Edge, Write / Program-Download Commands, Off-Hours Engineering Software, Controller Project File Changes | Impact / Initial Access (OT: Water, Power, Cold Storage) | Sentinel + Defender + CrowdStrike |
| [CD-211](CD-211-utility-billing-and-energy-supplier-incidents-caselle-uss-csg-portal-outages-fronius-solar-inverter-ransomware-rs-group-vendor-themed-phishing-payment-redirection.md) | Utility Billing and Energy-Supplier Incidents (Caselle, USS and CSG Billing Outages at 18+ Utilities; Fronius Ransomware and Extortion; RS Group): Vendor-Themed Phishing, Look-Alike Senders, Payment Redirection, Supplier Remote-Support Tools | Initial Access / Supply Chain (Utility Billing, Energy Equipment Suppliers) | Sentinel + Defender + CrowdStrike |
| [CD-210](CD-210-ot-edge-and-scada-criticals-dec-30-31-copa-data-zenon-straton-tcp-1200-traversal-default-zenonsrv-sql-icp-das-ua-5200-ua-2200-robustel-m1200-weblogin-root-injection.md) | OT Edge and SCADA Criticals Dec 30-31: COPA-DATA zenon STRATONRT TCP 1200 Traversal and Default zenOnSrv SQL Login (CVE-2026-162484, CVE-2026-162487), ICP DAS UA-5200 / UA-2200 Root Injection With PoCs (CVE-2026-162740, CVE-2026-162739), Robustel M1200 /weblogin (CVE-2026-71999) | Initial Access (OT / SCADA and Industrial Edge) | Sentinel + Defender + CrowdStrike |
| [CD-209](CD-209-halopsa-halo2shell-unauthenticated-api-tickets-slack-import-auth-bypass-kev-dec-31-due-jan-3-emailtemplate-preview-sentitems-w3wp-wkhtmltoimage-cve-2026-160777.md) | HaloPSA "Halo2Shell" Auth Bypass to SYSTEM, KEV Dec 31, Due Jan 3 (CVE-2026-160777, Public PoC): Anonymous /api/Tickets Bursts, EmailStore and EmailTemplate/preview, SentItems Payloads, w3wp -> wkhtmltoimage Shells, HALOPSA-OP- API Applications | Initial Access / Privilege Escalation (PSA / ITSM, MSP Tooling) | Sentinel + Defender + CrowdStrike |
| [CD-200](CD-200-carel-boss-hvac-refrigeration-supervisor-predictable-privileged-credentials-kev-dec-29-due-jan-1-tcp-8443-logins-setpoint-changes-cve-2026-149358.md) | CAREL boss HVAC / Refrigeration Supervisors *(reused: KEV due today, Jan 1)* | Initial Access / Impact (OT / Cooling Supervisors) | Sentinel + Defender + CrowdStrike |
| [CD-199](CD-199-cisa-kev-dec-29-nu-html-checker-schema-rce-w3c-breach-glpi-genericobject-php-injection-pluginimage-htaccess-cve-2026-161211-cve-2026-52728-cve-2020-15175.md) | Nu HTML Checker / GLPI KEV Flaws *(reused: KEV due today, Jan 1)* | Initial Access / Lateral Movement (Web Applications, ITSM) | Sentinel + Defender + CrowdStrike |
| [CD-203](CD-203-trellix-hx-console-zero-day-chain-ssrf-pdf-endpoint-auth-bypass-content-upload-kev-dec-30-cve-2026-13403-cve-2026-107101-cve-2026-107105.md) | Trellix HX Console Zero-Day Chain *(reused: KEV due Jan 2)* | Initial Access / Execution (EDR Management Console) | Sentinel + Defender + CrowdStrike |
| [CD-204](CD-204-vmware-vcenter-sendmail-workflow-command-injection-kev-dec-30-due-jan-2-new-admins-smtp-setting-changes-shells-from-vcenter-services-cve-2026-149566.md) | VMware vCenter Sendmail-Workflow Command Injection *(reused: KEV due Jan 2)* | Execution / Privilege Abuse (Virtualisation Management) | Sentinel + Defender + CrowdStrike |
| [CD-205](CD-205-cisa-kev-dec-30-papercut-ng-mf-release-station-xml-rpc-token-deserialization-rce-settings-tamper-scan-destination-write-cve-2026-94182-cve-2026-160619.md) | CISA KEV Dec 30 PaperCut NG/MF Chain *(reused: two CVEs due Jan 2)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-188](CD-188-mspbots-oauth-app-breach-msp-partner-access-abuse-entra-service-principal-plan-reads-kaseya-huntress-revocation.md) | MSPbots OAuth App Breach / MSP Partner Access Abuse *(reused: HaloPSA stores RMM and Microsoft 365 tokens for MSP clients)* | Initial Access / Trusted Relationship (MSP) | Sentinel + Defender + CrowdStrike |
| [CD-197](CD-197-phoenix-contact-supplier-cyberattack-data-theft-ransomware-prep-supplier-remote-access-unscheduled-ot-software-installs-supplier-phishing.md) | Phoenix Contact Supplier Cyberattack *(reused with CD-211: energy-supplier incidents)* | Initial Access / Supply Chain (OT and Industrial Automation Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Fronius ransomware; holiday staffing)* | Impact | Defender + CrowdStrike |

### Thursday, Dec 31, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-208](CD-208-cve-exposure-2026-12-31.md) | CVE Exposure Check: Dec 31 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-207](CD-207-citrix-netscaler-saml-authentication-bypass-mass-exploitation-dec-24-cgi-samlauth-relaystate-anonymous-clientless-vpn-sessions-webshells-cve-2026-19490.md) | Citrix NetScaler SAML Authentication Bypass Mass-Exploited Dec 24 (CVE-2026-19490, KEV, EPSS 0.74): /cgi/samlauth POSTs With "Y3R4P" RelayState, Anonymous Clientless VPN Sessions, nsppe Restarts, Leftover Web Shells | Initial Access (Remote Access / VPN Edge) | Sentinel + Defender + CrowdStrike |
| [CD-206](CD-206-remote-site-connectivity-zerotier-hosted-controller-key-exposure-rogue-members-teltonika-rutos-api-bulk-command-injection-cve-2026-82104.md) | Remote-Site Connectivity: ZeroTier Central Breach (Dec 18-22, Hosted Controller Keys Possibly Exposed) and Teltonika RutOS /api/bulk Pre-Auth Command Injection (CVE-2026-82104, Public PoC): ZeroTier Clients and Joins on OT / Field Hosts, RUT WebUI Access From Unexpected Sources | Initial Access / Lateral Movement (Remote-Site and OT Connectivity) | Sentinel + Defender + CrowdStrike |
| [CD-205](CD-205-cisa-kev-dec-30-papercut-ng-mf-release-station-xml-rpc-token-deserialization-rce-settings-tamper-scan-destination-write-cve-2026-94182-cve-2026-160619.md) | CISA KEV Dec 30 PaperCut NG/MF Chain (CVE-2026-94182 Release Station XML-RPC Token, CVE-2026-160619 Deserialization RCE, CVE-2026-160616, CVE-2026-160618): Children of pc-app, New JARs, XML-RPC Hits From the Internet, Rogue Accounts | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-204](CD-204-vmware-vcenter-sendmail-workflow-command-injection-kev-dec-30-due-jan-2-new-admins-smtp-setting-changes-shells-from-vcenter-services-cve-2026-149566.md) | VMware vCenter Sendmail-Workflow Command Injection, KEV Dec 30, Due Jan 2 (CVE-2026-149566; 8.0 U3m Still Vulnerable): New vCenter Admins, SMTP Setting Changes, Shells From vCenter Services, Admin Logins From New Sources | Execution / Privilege Abuse (Virtualisation Management) | Sentinel + Defender + CrowdStrike |
| [CD-203](CD-203-trellix-hx-console-zero-day-chain-ssrf-pdf-endpoint-auth-bypass-content-upload-kev-dec-30-cve-2026-13403-cve-2026-107101-cve-2026-107105.md) | Trellix HX Console Zero-Day Chain, KEV Dec 30, Due Jan 2 (CVE-2026-13403 SSRF-to-Command Execution, CVE-2026-107101 Auth Bypass, CVE-2026-107105 Content Upload): Unexpected Sources Reaching the Controller, Outbound From the Appliance, Shells Under xagt | Initial Access / Execution (EDR Management Console) | Sentinel + Defender + CrowdStrike |
| [CD-192](CD-192-sonicwall-sma1000-management-api-authentication-bypass-kev-dec-28-due-dec-31-config-export-ssh-key-changes-cve-2026-152654.md) | SonicWall SMA1000 Management-API Authentication Bypass *(reused: KEV federal due date today, Dec 31)* | Initial Access / Persistence (Remote Access / VPN Edge) | Sentinel + Defender + CrowdStrike |
| [CD-200](CD-200-carel-boss-hvac-refrigeration-supervisor-predictable-privileged-credentials-kev-dec-29-due-jan-1-tcp-8443-logins-setpoint-changes-cve-2026-149358.md) | CAREL boss HVAC / Refrigeration Supervisors *(reused: KEV due Jan 1)* | Initial Access / Impact (OT / Cooling Supervisors) | Sentinel + Defender + CrowdStrike |
| [CD-199](CD-199-cisa-kev-dec-29-nu-html-checker-schema-rce-w3c-breach-glpi-genericobject-php-injection-pluginimage-htaccess-cve-2026-161211-cve-2026-52728-cve-2020-15175.md) | Nu HTML Checker / GLPI KEV Flaws *(reused: KEV due Jan 1)* | Initial Access / Lateral Movement (Web Applications, ITSM) | Sentinel + Defender + CrowdStrike |
| [CD-178](CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains *(reused with CD-205: chain now in CISA KEV)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-197](CD-197-phoenix-contact-supplier-cyberattack-data-theft-ransomware-prep-supplier-remote-access-unscheduled-ot-software-installs-supplier-phishing.md) | Phoenix Contact Supplier Cyberattack *(reused: IT restrictions continue this week)* | Initial Access / Supply Chain (OT and Industrial Automation Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-175](CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: Chile grid coordinator project-platform database accessed Dec 24)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Booba claim on Southwest Water Authority; Phoenix Contact ransomware preparation)* | Impact | Defender + CrowdStrike |

### Wednesday, Dec 30, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-202](CD-202-cve-exposure-2026-12-30.md) | CVE Exposure Check: Dec 30 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-201](CD-201-ansible-galaxy-registry-breach-dec-7-26-import-worker-credential-theft-exfilprobe-pwnfrag-collections-installed-during-window.md) | Ansible Galaxy Registry Breach (Dec 7-26, Confirmed Dec 28): Collections Pulled During the Window, Attacker Uploads (exfilpoc / exfilprobe, pwnfrag), Galaxy Tokens and GitHub OAuth to Rotate | Supply Chain (Automation / Configuration Management) | Sentinel + Defender + CrowdStrike |
| [CD-200](CD-200-carel-boss-hvac-refrigeration-supervisor-predictable-privileged-credentials-kev-dec-29-due-jan-1-tcp-8443-logins-setpoint-changes-cve-2026-149358.md) | CAREL boss HVAC / Refrigeration Supervisors: Predictable Privileged Credentials Exploited as Zero-Day, KEV Dec 29, Due Jan 1 (CVE-2026-149358): TCP 8443 Logins From Outside Admin Networks, Set-Point and Alarm Changes | Initial Access / Impact (OT / Cooling Supervisors) | Sentinel + Defender + CrowdStrike |
| [CD-199](CD-199-cisa-kev-dec-29-nu-html-checker-schema-rce-w3c-breach-glpi-genericobject-php-injection-pluginimage-htaccess-cve-2026-161211-cve-2026-52728-cve-2020-15175.md) | CISA KEV Dec 29 (Due Jan 1): Nu HTML Checker Schema RCE Behind the W3C Breach (CVE-2026-161211) and GLPI genericobject PHP Injection / pluginimage.send.php (CVE-2026-52728, CVE-2020-15175): Shells Under Java and PHP, SSH-Key Lateral Movement | Initial Access / Lateral Movement (Web Applications, ITSM) | Sentinel + Defender + CrowdStrike |
| [CD-198](CD-198-citrix-endpoint-management-cloud-breach-apache-axis-cve-2026-90436-stolen-ldap-bind-vpn-wifi-credentials-apns-xenmobile-server.md) | Citrix Endpoint Management Cloud Breach via Apache Axis CVE-2026-90436 (Data Stolen Dec 24): Reuse of Stolen LDAP Bind, Entra, VPN and Wi-Fi Credentials; On-Prem XenMobile Server Exploitation | Credential Access / Initial Access (MDM, Directory, VPN) | Sentinel + Defender + CrowdStrike |
| [CD-197](CD-197-phoenix-contact-supplier-cyberattack-data-theft-ransomware-prep-supplier-remote-access-unscheduled-ot-software-installs-supplier-phishing.md) | Phoenix Contact Cyberattack (Dec 26; Data Stolen, Ransomware Preparation, IT Offline): Supplier Remote-Support Sessions, Unscheduled Phoenix Contact Software / Firmware Installs, Supplier-Themed Phishing | Initial Access / Supply Chain (OT and Industrial Automation Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-192](CD-192-sonicwall-sma1000-management-api-authentication-bypass-kev-dec-28-due-dec-31-config-export-ssh-key-changes-cve-2026-152654.md) | SonicWall SMA1000 Management-API Authentication Bypass *(reused: KEV federal due date Dec 31)* | Initial Access / Persistence (Remote Access / VPN Edge) | Sentinel + Defender + CrowdStrike |
| [CD-194](CD-194-hyflock-ransomware-mexico-energy-sener-cnh-exposed-toolkit-chisel-tunnel-mssql-xp-cmdshell-sysvol-cpassword-godpotato-impacket.md) | HYFLOCK Ransomware Toolkit Aimed at Mexico's Energy Sector *(reused: SENER leak deadline Dec 30)* | Impact (Ransomware) / Credential Access (Energy Ministry, Hydrocarbons Regulator) | Sentinel + Defender + CrowdStrike |
| [CD-175](CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: SUEZ customer portals still down Dec 29)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Phoenix Contact ransomware preparation; VantaCore claim on Severneftegazprom)* | Impact | Defender + CrowdStrike |

### Tuesday, Dec 29, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-196](CD-196-cve-exposure-2026-12-29.md) | CVE Exposure Check: Dec 29 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-195](CD-195-cisa-kev-dec-28-movable-type-perl-code-injection-rocket-terminal-emulator-web-websocket-tcp-pivot-cve-2026-139968-cve-2026-155261.md) | CISA KEV Dec 28 Web-Tier Flaws (Due Dec 31): Movable Type Unauthenticated Perl Code Injection (CVE-2026-139968) and Rocket Terminal Emulator Web WebSocket TCP Pivot (CVE-2026-155261): Shells Under the Web Server, RTE Web Fan-Out to Internal Services | Initial Access / Lateral Movement (Web Applications, Mainframe Access Gateways) | Sentinel + Defender + CrowdStrike |
| [CD-194](CD-194-hyflock-ransomware-mexico-energy-sener-cnh-exposed-toolkit-chisel-tunnel-mssql-xp-cmdshell-sysvol-cpassword-godpotato-impacket.md) | HYFLOCK Ransomware Toolkit Aimed at Mexico's Energy Sector (SENER Claim, CNH Domain Reached, Exposed Operator Server): Chisel Tunnels, MSSQL xp_cmdshell, SYSVOL cpassword Probing, GodPotato, Impacket, Backup Destruction | Impact (Ransomware) / Credential Access (Energy Ministry, Hydrocarbons Regulator) | Sentinel + Defender + CrowdStrike |
| [CD-193](CD-193-halopsa-halo2shell-now-exploited-in-the-wild-self-hosted-rogue-windows-accounts-api-keys-sqlservr-xp-cmdshell-fixed-2-250-115.md) | HaloPSA "Halo2Shell" Now Exploited in the Wild on Self-Hosted Instances (Fixed 2.250.115 / 2.264.9): New Windows Accounts, sqlservr / w3wp Child Shells, xp_cmdshell, Rogue API Keys That Survive Patching | Initial Access / Persistence (IT Service Management / PSA) | Sentinel + Defender + CrowdStrike |
| [CD-192](CD-192-sonicwall-sma1000-management-api-authentication-bypass-kev-dec-28-due-dec-31-config-export-ssh-key-changes-cve-2026-152654.md) | SonicWall SMA1000 Management-API Authentication Bypass Added to KEV Dec 28, Due Dec 31 (CVE-2026-152654, 9.8): Management / SSH Access From Outside Admin Networks, Config Exports, New SSH Keys and Accounts, Pivots From the Appliance | Initial Access / Persistence (Remote Access / VPN Edge) | Sentinel + Defender + CrowdStrike |
| [CD-178](CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains *(reused: 26.0.8 / 25.0.15 now released, CVE-2026-160619 / -160620; check for compromise before and after patching)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-189](CD-189-halopsa-halo2shell-unauthenticated-rce-public-exploit-iis-w3wp-wkhtmltoimage-shell-rogue-api-application-hosted-platform-offline.md) | HaloPSA "Halo2Shell" Exploit Chain *(reused with CD-193: now exploited in the wild)* | Initial Access / Persistence (IT Service Management / PSA) | Sentinel + Defender + CrowdStrike |
| [CD-187](CD-187-smb-3-1-1-aes-gmac-signing-bypass-now-actively-exploited-acn-csirt-italia-aitm-file-tampering-cve-2026-126983.md) | SMB 3.1.1 AES-GMAC Signing Bypass *(reused: still exploited, still no Windows patch)* | Credential Access / Collection / Impact (File Servers, SMB) | Sentinel + Defender + CrowdStrike |
| [CD-175](CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: holiday wave on SUEZ, TotalEnergies Belgium, Endesa, Kelag customer systems)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: HYFLOCK SENER deadline Dec 30)* | Impact | Defender + CrowdStrike |

### Monday, Dec 28, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-191](CD-191-cve-exposure-2026-12-28.md) | CVE Exposure Check: Dec 28 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-190](CD-190-linux-kernel-ktls-dirty-wrap-local-privilege-escalation-exploited-cert-polska-industrial-gateways-cve-2026-145930.md) | Linux Kernel kTLS "Dirty Wrap" Local Privilege Escalation Exploited (CVE-2026-145930, CERT Polska): tls Module Loads, Root Shells From Non-Root Parents, SUID / passwd Writes on Servers and Industrial Gateways | Privilege Escalation (Linux Servers, OT / Industrial Gateways) | Sentinel + Defender + CrowdStrike |
| [CD-189](CD-189-halopsa-halo2shell-unauthenticated-rce-public-exploit-iis-w3wp-wkhtmltoimage-shell-rogue-api-application-hosted-platform-offline.md) | HaloPSA "Halo2Shell" Unauthenticated RCE Chain Published (No CVE; Hosted Platform Offline Dec 27): w3wp → wkhtmltoimage → Shell, Anonymous /api/tickets Then Template Preview, Rogue HALOPSA-OP API Apps | Initial Access / Persistence (IT Service Management / PSA) | Sentinel + Defender + CrowdStrike |
| [CD-188](CD-188-mspbots-oauth-app-breach-msp-partner-access-abuse-entra-service-principal-plan-reads-kaseya-huntress-revocation.md) | MSPbots Breach: Abuse of MSP Partner-Granted Entra OAuth App and Integration Secrets (Kaseya / Huntress Revoke Access): Service-Principal Sign-Ins, Graph Reads, New App Credentials / Consent Grants / Mail Rules Since Dec 23 | Initial Access / Persistence (MSP Supply Chain, Microsoft 365 / Entra ID) | Sentinel + Defender + CrowdStrike |
| [CD-187](CD-187-smb-3-1-1-aes-gmac-signing-bypass-now-actively-exploited-acn-csirt-italia-aitm-file-tampering-cve-2026-126983.md) | SMB 3.1.1 AES-GMAC Signing Bypass Now Actively Exploited (CVE-2026-126983, ACN / CSIRT Italia, No Windows Patch): Mitigation Drift, AiTM / ARP / Relay Tooling, SMB File-Write Bursts Without Signing Errors | Credential Access / Collection / Impact (File Servers, SMB) | Sentinel + Defender + CrowdStrike |
| [CD-178](CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains *(reused: fix 26.0.8 / 25.0.15 ships tonight, Dec 28 18:00 EST; check for compromise before and after patching)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-175](CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: SUEZ customer portals, TotalEnergies Power & Gas Belgium customer area, Endesa e-signature supplier)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-176](CD-176-windows-smb-3-1-1-aes-gmac-signing-bypass-nonce-reuse-multichannel-unpatched-adv260003-mitigation-check-cve-2026-126983.md) | Windows SMB AES-GMAC Mitigation Check *(reused with CD-187: now actively exploited)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-118](CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Mass Exploitation Post-Compromise *(reused: EPSS 0.998, self-propagating)* | Initial Access / Persistence (IIS / ASP.NET) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: holiday leak-site surge; Whitearmor ExxonMobil and Kangra Coal deadlines Dec 28)* | Impact | Defender + CrowdStrike |

### Sunday, Dec 27, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-186](CD-186-cve-exposure-2026-12-27.md) | CVE Exposure Check: Dec 27 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-185](CD-185-partyline-webrtc-card-skimmer-utility-bill-tax-payment-portals-chatsdk-fake-library-jsdelivr-udp-40000-45179.md) | PartyLine WebRTC Card Skimmer on 300+ Payment Pages Including Utility-Bill Portals (ChatSDK Fake-Library Loader, UDP 40000 / 45179): Browser WebRTC to the Skimmer Fleet, Web-Root Script Changes on Payment Pages | Collection / Supply Chain (Customer Payment Pages, Utility Billing Portals) | Sentinel + Defender + CrowdStrike |
| [CD-184](CD-184-siemens-sicam-fsi-manager-hardcoded-credential-rce-tycon-tpdin-sc48-20-remote-power-relay-control-telnet-snmp-cve-2026-121878-cve-2026-149932.md) | Grid-Monitoring and Remote-Site Power Controllers Exposed (Siemens SICAM FSI Manager CVE-2026-121878; Tycon TPDIN-SC48-20 CVE-2026-149932 / -149933 / -149934): OT Management Access From Non-Engineering Hosts, Telnet / SNMP to Remote Power Controllers, SICAM FSI Manager Shells | Initial Access / Impact (OT / ICS, Grid Monitoring, Remote-Site Power Control) | Sentinel + Defender + CrowdStrike |
| [CD-183](CD-183-keycloak-identity-broker-login-account-takeover-realm-admin-without-password-mfa-cve-2026-127227.md) | Keycloak Identity-Broker Login Account Takeover (CVE-2026-127227, Reportedly Exploited): Broker Logins Where the Session User Changes, Realm-Admin Logins via External IdPs, Admin Events After Brokered Logins | Initial Access / Privilege Escalation (Identity Provider / SSO) | Sentinel + Defender + CrowdStrike |
| [CD-182](CD-182-energy-utility-ransomware-lockbit-3-cloud-hosted-app-server-mysql-encryption-bescom-a2a-holiday-portal-outage.md) | Energy Utility Ransomware on Cloud-Hosted Application Servers (BESCOM LockBit 3.0 on Azure-Hosted SRTPV Server; A2A Digital Services Down After Attempted Attack): Mass .lockbit Renames, Database Files Encrypted, Service Stops and Shadow Deletion, Azure Run Command / NSG Changes | Impact (Ransomware) / Initial Access (Energy Utility Cloud-Hosted Application Servers) | Sentinel + Defender + CrowdStrike |
| [CD-178](CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains *(reused: still unpatched; fix 26.0.8 / 25.0.15 ships Dec 28 18:00 EST)* | Initial Access / Persistence (Print Management) | Sentinel + Defender + CrowdStrike |
| [CD-175](CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion *(reused: A2A customer area and app down; outage-themed phishing)* | Initial Access / Collection (Energy Customer Portals) | Sentinel + Defender + CrowdStrike |
| [CD-161](CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: Orlando Health confirms ARTEX AI-driven attack)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-180](CD-180-turntag-struvite-ics-malware-internet-exposed-rockwell-compactlogix-micrologix-process-value-overwrite-carel-boss-cve-2026-149358.md) | TURNTAG / STRUVITE and CAREL boss *(reused: remote-site OT exposure alongside SICAM / Tycon)* | Impact / Initial Access (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: VantaCore lists Severneftegazprom, Exodus lists MIA AGS; Whitearmor ExxonMobil and Kangra Coal deadlines Dec 28)* | Impact | Defender + CrowdStrike |

### Saturday, Dec 26, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-181](CD-181-cve-exposure-2026-12-26.md) | CVE Exposure Check: Dec 26 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-180](CD-180-turntag-struvite-ics-malware-internet-exposed-rockwell-compactlogix-micrologix-process-value-overwrite-carel-boss-cve-2026-149358.md) | TURNTAG / STRUVITE ICS Malware Against Internet-Exposed Rockwell MicroLogix / CompactLogix Controllers (Oil and Gas, Water, Manufacturing) and CAREL boss Predictable-Credential Exploitation (CVE-2026-149358): CIP Traffic Across the Internet Boundary, Controller Access From Non-Engineering Hosts, Inbound Access to OT Management Interfaces | Impact / Initial Access (OT / ICS, PLCs, Building and Refrigeration Supervisors) | Sentinel + Defender + CrowdStrike |
| [CD-179](CD-179-anacron-supply-chain-backdoor-debian-ubuntu-26-10-kali-tmp-anacron-4096-byte-trigger-root-child-process-cve-2026-159651.md) | Anacron Supply-Chain Backdoor (CVE-2026-159651; Ubuntu 26.10, Kali Rolling, Debian Testing): Vulnerable Package Inventory, 4,096-Byte /tmp/anacron-* Trigger Files From Non-Root Users, Unexpected Root Children of anacron | Supply Chain / Privilege Escalation (Linux Workstations, Engineering and Assessment Hosts) | Sentinel + Defender + CrowdStrike |
| [CD-178](CD-178-papercut-ng-mf-ai-assisted-zero-day-exploit-chain-unknown-admins-lib-ext-plugins-server-log-tampering-outbound-app-server.md) | PaperCut NG/MF AI-Assisted Zero-Day Exploit Chains (Targeted Exploitation, Fix 26.0.8 / 25.0.15 Due Dec 28): Shells Under the PaperCut Java Process, Unexpected lib-ext Plugins, server.log Tampering, Outbound Connections From the Application Server, Internet Access to 9191/9192 | Initial Access / Persistence (Print Management, Internet-Facing Application Servers) | Sentinel + Defender + CrowdStrike |
| [CD-173](CD-173-movable-type-mt-wizard-cgi-command-injection-data-api-disclosure-kev-dec23-nu-html-checker-schematron-rce-w3c-cve-2026-125615.md) | Movable Type mt-wizard.cgi Command Injection *(reused: EPSS now 0.825; KEV due today Dec 26)* | Initial Access (Web Applications) | Sentinel + Defender + CrowdStrike |
| [CD-163](CD-163-khnp-supplier-procurement-portal-identity-bypass-employee-data-enumeration-rogue-admin-accounts-catdv-cve-2026-156441.md) | KHNP Supplier Portal / Quantum CatDV Rogue-Admin *(reused: CatDV KEV due today Dec 26)* | Initial Access / Collection (Third-Party Portals, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-161](CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: PaperCut says AI-generated multi-step chains hit internet-facing NG/MF servers; bots weaponise fixes within 24-48 hours)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-167](CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access *(reused: holiday off-hours OT logons; TURNTAG targets remote sites behind cellular gateways)* | Initial Access / Lateral Movement (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-176](CD-176-windows-smb-3-1-1-aes-gmac-signing-bypass-nonce-reuse-multichannel-unpatched-adv260003-mitigation-check-cve-2026-126983.md) | Windows SMB 3.1.1 AES-GMAC Signing Bypass *(reused: still no Windows patch)* | Credential Access / Collection (Windows File Sharing, IT-OT File Transfer) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: LockBit lists Mozambique energy firm CTRG; Qilin lists Aluminum Blanking Company; Kangra Coal deadline Dec 28)* | Impact | Defender + CrowdStrike |

### Friday, Dec 25, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-177](CD-177-cve-exposure-2026-12-25.md) | CVE Exposure Check: Dec 25 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-176](CD-176-windows-smb-3-1-1-aes-gmac-signing-bypass-nonce-reuse-multichannel-unpatched-adv260003-mitigation-check-cve-2026-126983.md) | Windows SMB 3.1.1 AES-GMAC Signing Bypass (CVE-2026-126983, ADV260003, No Patch): Mitigation Deployment Check (Signing Algorithm Order, SMB Encryption, Multichannel), Inbound SMB From Unexpected Sources, Remote File Changes From New Source Addresses | Credential Access / Collection (Windows File Sharing, IT-OT File Transfer) | Sentinel + Defender + CrowdStrike |
| [CD-175](CD-175-energy-utility-customer-portal-intrusion-kelag-240k-records-pse-website-web-shell-bulk-customer-db-export-utility-phishing.md) | Energy Utility Customer Portal Intrusion (Kelag Website / Customer Database Breach, Up to 240,000 Records; PSE Website Attack): Shells Under Portal Web Servers, Web-Root Script Drops, Bulk Customer-Database Exports, Account-Endpoint Scraping, Brand-Impersonation Phishing | Initial Access / Collection (Energy Customer Portals, Web Applications) | Sentinel + Defender + CrowdStrike |
| [CD-173](CD-173-movable-type-mt-wizard-cgi-command-injection-data-api-disclosure-kev-dec23-nu-html-checker-schematron-rce-w3c-cve-2026-125615.md) | Movable Type mt-wizard.cgi Command Injection *(reused: EPSS jumps to 0.746 with a public Nuclei template; KEV due Dec 26)* | Initial Access (Web Applications) | Sentinel + Defender + CrowdStrike |
| [CD-163](CD-163-khnp-supplier-procurement-portal-identity-bypass-employee-data-enumeration-rogue-admin-accounts-catdv-cve-2026-156441.md) | KHNP Supplier Portal / Quantum CatDV Rogue-Admin *(reused: CatDV KEV due Dec 26)* | Initial Access / Collection (Third-Party Portals, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-171](CD-171-cve-exposure-2026-12-23.md) | CVE Exposure Check: Dec 23 Briefing *(reused: ServiceNow and Apple KEVs due today Dec 25)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-172](CD-172-trellix-hx-console-zero-day-femex-pdf-ssrf-rce-content-update-upload-xagt-child-process-agent-push-cve-2026-13403.md) | Trellix HX Console Zero-Days *(reused: still not in CISA KEV; IOCs customer-only)* | Initial Access / Execution (Security Tooling, Endpoint Management) | Sentinel + Defender + CrowdStrike |
| [CD-151](CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Energy Ransomware *(reused: PSE website attack and Kelag breach extend the European energy wave)* | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-167](CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access *(reused: holiday off-hours OT logons; ASD asks CI operators to disconnect non-essential internet-facing systems)* | Initial Access / Lateral Movement (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-169](CD-169-storm-3429-attacker-added-app-secrets-survive-rotation-key-vault-storage-keys-aks-admin-mailbox-search-message-body-ivanti-itsm.md) | Storm-3429 Persistence After the Ivanti Cloud ITSM Breach *(reused: Ivanti ITSM cloud still suspended)* | Persistence / Credential Access (SaaS Supply Chain, Identity, Azure) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Eclipse lists ALANOD aluminium and Adient; Kangra Coal deadline Dec 28; Redwire timers Dec 26)* | Impact | Defender + CrowdStrike |

### Thursday, Dec 24, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-174](CD-174-cve-exposure-2026-12-24.md) | CVE Exposure Check: Dec 24 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-173](CD-173-movable-type-mt-wizard-cgi-command-injection-data-api-disclosure-kev-dec23-nu-html-checker-schematron-rce-w3c-cve-2026-125615.md) | Movable Type mt-wizard.cgi Unauthenticated Command Injection (CVE-2026-125615, EPSS 0.26) and Data API Disclosure (CVE-2026-144980), KEV Dec 23, Due Dec 26, Plus Self-Hosted Nu HTML Checker Schematron RCE (W3C Breach): Installer / Data API Requests, Shells Under Perl CGI or the Validator's Java Process, SSH Key Use From Web Hosts | Initial Access (Web Applications) | Sentinel + Defender + CrowdStrike |
| [CD-172](CD-172-trellix-hx-console-zero-day-femex-pdf-ssrf-rce-content-update-upload-xagt-child-process-agent-push-cve-2026-13403.md) | Trellix HX Console Zero-Days (CVE-2026-13403 v4 10.0, CVE-2026-107105, CVE-2026-107101): Unauthenticated /femex/ PDF-Endpoint SSRF to Command Execution and Upload to the Security-Content Update Directory: Non-Agent Requests to HX / HX-DMZ, Unexpected xagt Child Processes and File Drops Across Many Endpoints, Silent Agents | Initial Access / Execution (Security Tooling, Endpoint Management) | Sentinel + Defender + CrowdStrike |
| [CD-169](CD-169-storm-3429-attacker-added-app-secrets-survive-rotation-key-vault-storage-keys-aks-admin-mailbox-search-message-body-ivanti-itsm.md) | Storm-3429 Persistence After the Ivanti Cloud ITSM Breach *(reused: Ivanti ITSM cloud still suspended, no restoration date; CSA says hunt Hong Kong, China and Singapore logins beyond Microsoft's IPs)* | Persistence / Credential Access (SaaS Supply Chain, Identity, Azure) | Sentinel + Defender + CrowdStrike |
| [CD-171](CD-171-cve-exposure-2026-12-23.md) | CVE Exposure Check: Dec 23 Briefing *(reused: ServiceNow and Apple KEVs due tomorrow Dec 25)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-163](CD-163-khnp-supplier-procurement-portal-identity-bypass-employee-data-enumeration-rogue-admin-accounts-catdv-cve-2026-156441.md) | KHNP Supplier Portal / Quantum CatDV Rogue-Admin *(reused: CatDV CVE-2026-156441 / -156442 added to KEV Dec 23, due Dec 26)* | Initial Access / Collection (Third-Party Portals, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-161](CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: Hunt.io found Hermes and ARTEX agent frameworks running a campaign against 130+ defense and aerospace firms)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-170](CD-170-oracle24shell-oracle-database-xml-db-pre-auth-rce-listener-presentation-http-ora-07445-qmh-error-shell-under-ora-process-cve-2026-127507.md) | Oracle24Shell Oracle Database XML DB Pre-Auth RCE *(reused: EPSS holds at 0.506)* | Initial Access (Database / ERP Backend) | Sentinel + Defender + CrowdStrike |
| [CD-151](CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Energy Ransomware *(reused: Orlen CEO says full recovery could take weeks; Poland reports ~900 incidents a day and warns of holiday disruption)* | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-167](CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access *(reused: holiday off-hours OT logons)* | Initial Access / Lateral Movement (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Eclipse / Kangra Coal deadline Dec 28; Redwire leak timer today)* | Impact | Defender + CrowdStrike |

### Wednesday, Dec 23, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-171](CD-171-cve-exposure-2026-12-23.md) | CVE Exposure Check: Dec 23 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-170](CD-170-oracle24shell-oracle-database-xml-db-pre-auth-rce-listener-presentation-http-ora-07445-qmh-error-shell-under-ora-process-cve-2026-127507.md) | Oracle24Shell: Oracle Database XML DB Pre-Auth RCE (CVE-2026-127507, EPSS 0.51, 12 public PoCs): Listener Connections With PRESENTATION=HTTP / *XDB Services From Untrusted Sources, ORA-07445 qmh_error Crash Bursts, Shells Spawned by Oracle Server Processes | Initial Access (Database / ERP Backend) | Sentinel + Defender + CrowdStrike |
| [CD-169](CD-169-storm-3429-attacker-added-app-secrets-survive-rotation-key-vault-storage-keys-aks-admin-mailbox-search-message-body-ivanti-itsm.md) | Storm-3429 Persistence After the Ivanti Cloud ITSM Breach: Attacker-Added App Secrets and Certificates That Survive Ivanti Credential Rotation, Sign-ins With New Key IDs, Key Vault / Storage Keys / AKS Admin Credential Pulls, Mailbox $search for Passwords and VPN, Message Body Reads | Persistence / Credential Access (SaaS Supply Chain, Identity, Azure) | Sentinel + Defender + CrowdStrike |
| [CD-166](CD-166-ivanti-cloud-itsm-breach-storm-3429-entra-service-principal-secret-abuse-graph-mailbox-search-tencent-ips.md) | Ivanti Cloud ITSM Breach and Microsoft Storm-3429 *(reused: Microsoft adds 129.226.120[.]225; pair with CD-169)* | Initial Access / Collection (SaaS Supply Chain, Identity) | Sentinel + Defender + CrowdStrike |
| [CD-161](CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: Microsoft says Storm-3429 used an agentic offensive framework)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-164](CD-164-utility-extortion-claims-qilin-greater-augusta-wallstreet-nan-jen-gas-sig-geneva-customer-data-vpn-no-mfa-psexec-veeam-esxi.md) | Utility Extortion Claims *(reused: Nan Jen deadline today Dec 23; Eclipse claims Kangra Coal Dec 22)* | Initial Access / Impact (Ransomware, Utilities) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Eclipse / Kangra Coal, deadline Dec 28)* | Impact | Defender + CrowdStrike |
| [CD-167](CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access *(reused: Glens Falls wastewater transformer failure blamed on cyber incident; holiday off-hours OT logons)* | Initial Access / Lateral Movement (OT / ICS) | Sentinel + Defender + CrowdStrike |
| [CD-155](CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited *(reused: deadline passed; unpatched = assume compromised)* | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-139](CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS .NET / IIS RCE *(reused: Ofgem FiT / SEG apps offline for .NET patching; NemesIIS infrastructure probing Oracle24Shell)* | Initial Access | Sentinel + Defender + CrowdStrike |

### Tuesday, Dec 22, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-168](CD-168-cve-exposure-2026-12-22.md) | CVE Exposure Check: Dec 22 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-167](CD-167-sector16-oil-gas-scada-hmi-remote-access-orlen-tauron-split-engineering-tool-updater-abuse-serdia-ot-jump-hosts.md) | Oil and Gas SCADA / HMI Remote Access (Sector16 Sentencing) and Orlen / Tauron Split Assessment: Internet-Reachable HMI and Engineering Sessions, Remote-Access Tools on OT Jump Hosts, Engineering-Tool Updater Abuse (DEUTZ SerDia Pattern), Off-Hours OT Logons | Initial Access / Lateral Movement (OT / ICS, Oil and Gas) | Sentinel + Defender + CrowdStrike |
| [CD-166](CD-166-ivanti-cloud-itsm-breach-storm-3429-entra-service-principal-secret-abuse-graph-mailbox-search-tencent-ips.md) | Ivanti Cloud ITSM Breach and Microsoft Storm-3429: Stolen ITSM Integration Secrets Used Against Entra ID Tenants: Service Principal Sign-ins from Tencent Cloud IPs, Invalid-Secret Failures Then Success, Graph Reconnaissance, Mailbox Searches, New App Credentials | Initial Access / Collection (SaaS Supply Chain, Identity) | Sentinel + Defender + CrowdStrike |
| [CD-155](CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited *(reused: KEV deadline passed Dec 21; unpatched = assume compromised)* | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-161](CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation *(reused: ARTEX named in Ivanti breach; pair with CD-166)* | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-160](CD-160-falcon-transocean-hilcorp-offshore-drilling-oil-gas-claims-energy-supplier-extortion-vpn-stealer-logins-rclone-exfil.md) | Falcon Claims Transocean and Hilcorp *(reused: deadline today Dec 22)* | Initial Access / Exfiltration (Extortion, Oil and Gas) | Sentinel + Defender + CrowdStrike |
| [CD-164](CD-164-utility-extortion-claims-qilin-greater-augusta-wallstreet-nan-jen-gas-sig-geneva-customer-data-vpn-no-mfa-psexec-veeam-esxi.md) | Utility Extortion Claims *(reused: Wallstreet / Nan Jen deadline Dec 23)* | Initial Access / Impact (Ransomware, Utilities) | Sentinel + Defender + CrowdStrike |
| [CD-159](CD-159-orlen-destructive-op-masked-as-ransomware-tauron-encryption-ransom-wiper-gpo-deploy-mbr-vss-no-note.md) | Orlen Destructive Operation / Tauron Encryption *(reused: officials say the two are not linked; pair with CD-167)* | Impact (Destructive / Ransomware, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-139](CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS .NET / IIS RCE *(reused: EPSS 0.998)* | Initial Access | Sentinel + Defender + CrowdStrike |

### Monday, Dec 21, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-165](CD-165-cve-exposure-2026-12-21.md) | CVE Exposure Check: Dec 21 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-164](CD-164-utility-extortion-claims-qilin-greater-augusta-wallstreet-nan-jen-gas-sig-geneva-customer-data-vpn-no-mfa-psexec-veeam-esxi.md) | Utility Extortion Claims Dec 20 (Qilin / Greater Augusta Utility District, Wallstreet / Nan Jen Natural Gas) and SIG Geneva Customer Data Theft: Single-Factor VPN Logins, PsExec / Remote Service Execution, Veeam Credential Access, ESXi Encryption, Customer Web-Form Scraping | Initial Access / Impact (Ransomware, Utilities) | Sentinel + Defender + CrowdStrike |
| [CD-163](CD-163-khnp-supplier-procurement-portal-identity-bypass-employee-data-enumeration-rogue-admin-accounts-catdv-cve-2026-156441.md) | KHNP Supplier / Procurement Portal Breach and Quantum CatDV Rogue-Admin Zero-Day: Identity-Check Bypass, Bulk Employee / Vendor Record Enumeration, Rogue Admin Accounts, Vishing Follow-Up | Initial Access / Collection (Third-Party Portals, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-155](CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited *(reused: KEV due today Dec 21)* | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-160](CD-160-falcon-transocean-hilcorp-offshore-drilling-oil-gas-claims-energy-supplier-extortion-vpn-stealer-logins-rclone-exfil.md) | Falcon Claims Transocean and Hilcorp *(reused: deadline Dec 22; pair with CD-164)* | Initial Access / Exfiltration (Extortion, Oil and Gas) | Sentinel + Defender + CrowdStrike |
| [CD-159](CD-159-orlen-destructive-op-masked-as-ransomware-tauron-encryption-ransom-wiper-gpo-deploy-mbr-vss-no-note.md) | Orlen Destructive Operation / Tauron Encryption *(reused: no attribution yet)* | Impact (Destructive / Ransomware, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-139](CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS .NET / IIS RCE *(reused: Rockwell FactoryTalk affected)* | Initial Access | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Qilin, Wallstreet claims)* | Impact | Defender + CrowdStrike |

### Sunday, Dec 20, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-162](CD-162-cve-exposure-2026-12-20.md) | CVE Exposure Check: Dec 20 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-161](CD-161-ai-agent-machine-speed-exploitation-swiss-ncsc-artex-cyberstrikeai-pentagi-edge-scan-bursts-post-exploit-admin-creation-contractor-remote-access.md) | AI-Agent Machine-Speed Exploitation of Critical Infrastructure (Swiss NCSC: Artex, CyberStrikeAI, PentAGI) and Contractor Remote Access to Grid IT (NESO allegation): Edge Exploit Bursts, Fast Post-Exploit Admin Creation, Off-Profile Contractor Sessions | Initial Access (Edge / Third-Party Access) | Sentinel + Defender + CrowdStrike |
| [CD-160](CD-160-falcon-transocean-hilcorp-offshore-drilling-oil-gas-claims-energy-supplier-extortion-vpn-stealer-logins-rclone-exfil.md) | Falcon Claims Transocean and Hilcorp (Dec 19) Plus Energy-Supplier Listings (Beetmann, Runergy, Banlaw): Stealer-Log VPN / SSO Logins, Remote-Access Tool Installs, Archive Staging and Rclone / Cloud Exfiltration | Initial Access / Exfiltration (Extortion, Oil and Gas) | Sentinel + Defender + CrowdStrike |
| [CD-159](CD-159-orlen-destructive-op-masked-as-ransomware-tauron-encryption-ransom-wiper-gpo-deploy-mbr-vss-no-note.md) | Polish Energy Attacks Reassessed (Dec 19): Orlen as a Destructive Operation Masked as Ransomware, Tauron as Encryption-Plus-Ransom: Wiper-Style Destruction, GPO / Remote-Exec Mass Deployment, Disk and Boot Tampering, Encryption Without a Ransom Note | Impact (Destructive / Ransomware, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-155](CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited *(reused: KEV due tomorrow Dec 21)* | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-151](CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Energy Ransomware *(reused: pair with CD-159)* | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-157](CD-157-energy-extortion-claims-hilcorp-falcon-iwatani-exxonmobil-whitearmor-stealer-log-sso-sharefile-customer-portal-scraping.md) | Energy Extortion Claims and Stealer-Log Sign-ins *(reused: Hilcorp deadline Dec 22; pair with CD-160)* | Initial Access / Collection (Extortion, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-150](CD-150-cve-exposure-2026-12-17.md) | CVE Exposure Check: Dec 17 *(reused: FortiWeb EPSS now 0.759)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-147](CD-147-cisco-asa-ftd-vpn-web-server-rce-root-cve-2026-131524-ssl-vpn-auth-bypass-session-hijack.md) | Cisco ASA / FTD VPN Web Server RCE *(reused: deadline passed Dec 19)* | Initial Access (Edge Firewall / VPN) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Tauron, Falcon claims)* | Impact | Defender + CrowdStrike |

### Saturday, Dec 19, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-158](CD-158-cve-exposure-2026-12-19.md) | CVE Exposure Check: Dec 19 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-157](CD-157-energy-extortion-claims-hilcorp-falcon-iwatani-exxonmobil-whitearmor-stealer-log-sso-sharefile-customer-portal-scraping.md) | Energy Extortion Claims (Falcon / Hilcorp Energy, Bavacai / Iwatani, Whitearmor / ExxonMobil) and Utility Customer-Portal Theft (Tauron, Origin): Stealer-Log Credential Reuse on SSO and File Sharing, Bulk Portal Exports | Initial Access / Collection (Extortion, Energy) | Sentinel + Defender + CrowdStrike |
| [CD-156](CD-156-acronis-cpanel-plugin-lpe-kev-dec18-veeam-vbk-extraction-backup-repository-access-cve-2026-152079.md) | Backup Platforms Under Attack: Acronis Backup Plugin for cPanel / WHM LPE (CVE-2026-152070 / -152079, KEV Dec 18) and Veeam .vbk Extraction From Non-Backup Hosts | Privilege Escalation / Collection (Backup Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-155](CD-155-mitel-micollab-awv-npm-kev-dec18-webshell-ldap-connector-asrep-zerologon-chisel-veeam-cve-2026-146888.md) | Mitel MiCollab / MiVB SVI Eight Flaws Exploited (CVE-2026-146888, -146868 and six more; KEV Dec 18, due Dec 21): AWV Web Shells, LDAP-Connector Abuse Against AD, AS-REP Roasting / Zerologon / Coercion, Chisel, Veeam Backup Reading | Initial Access (Unified Communications) / Credential Access (Active Directory) | Sentinel + Defender + CrowdStrike |
| [CD-057](CD-057-juniper-ssc-salt-and-mitel-micollab-awv-appliance-rce.md) | Mitel MiCollab AWV Appliance RCE *(reused: November chain CVE-2026-133323 / -133303; pair with CD-155)* | Initial Access | Defender + CrowdStrike |
| [CD-147](CD-147-cisco-asa-ftd-vpn-web-server-rce-root-cve-2026-131524-ssl-vpn-auth-bypass-session-hijack.md) | Cisco ASA / FTD VPN Web Server RCE *(reused: KEV due today Dec 19)* | Initial Access (Edge Firewall / VPN) | Sentinel + Defender + CrowdStrike |
| [CD-148](CD-148-sap-netweaver-abap-saml2-forged-assertion-auth-bypass-sap-star-ddic-impersonation-cve-2026-120017.md) | SAP NetWeaver SAML2 Bypass *(reused: KEV due today Dec 19)* | Initial Access (ERP) | Sentinel + Defender + CrowdStrike |
| [CD-150](CD-150-cve-exposure-2026-12-17.md) | CVE Exposure Check: Dec 17 *(reused: FortiWeb EPSS now 0.581, HTTP.sys 0.790; both due today)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-151](CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Energy Ransomware *(reused: recovery complete, no group or entry vector yet)* | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Hilcorp / Falcon claim; pair with CD-151)* | Impact | Defender + CrowdStrike |
| [CD-136](CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: Tauron, Hilcorp, ExxonMobil; pair with CD-157)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-152](CD-152-barracuda-esg-mail-log-command-injection-root-log-wipe-cve-2026-151754.md) | Barracuda ESG Mail-Log Command Injection *(reused: EPSS doubled to 0.023)* | Initial Access (Email Gateway / Edge Appliance) | Sentinel + Defender + CrowdStrike |
| [CD-146](CD-146-the-gentlemen-raas-mining-claims-trevali-edge-vpn-access-netlogon-gpo-deploy-byovd-defender-tamper.md) | The Gentlemen RaaS Mining Claims *(reused: Trevali claim still unconfirmed)* | Impact (Ransomware) / Initial Access (Edge VPN) | Sentinel + Defender + CrowdStrike |

### Friday, Dec 18, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-154](CD-154-cve-exposure-2026-12-18.md) | CVE Exposure Check: Dec 18 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-153](CD-153-pingam-self-service-registration-reserved-identity-collision-privilege-escalation-cve-2026-133146.md) | Ping Identity PingAM Self-Service Registration Privilege Escalation Exploited (CVE-2026-133146, KEV Dec 17): Usernames Colliding With Reserved / Admin Identities, Admin Actions by New Accounts | Initial Access / Privilege Escalation (Identity Platform) | Sentinel + Defender + CrowdStrike |
| [CD-152](CD-152-barracuda-esg-mail-log-command-injection-root-log-wipe-cve-2026-151754.md) | Barracuda Email Security Gateway Mail-Log Command Injection Exploited (CVE-2026-151754, KEV Dec 17): Crafted Mail Metadata Run as Root, Persistent Files, Wiped Appliance Logs | Initial Access (Email Gateway / Edge Appliance) | Sentinel + Defender + CrowdStrike |
| [CD-151](CD-151-orlen-energy-ransomware-it-ot-spillover-mass-remote-exec-gpo-shadow-delete-esxi-pos-outage.md) | Orlen Ransomware Attack (Dec 17): Energy-Group Ransomware With IT-to-Operations Spillover — Mass Remote Execution, Shadow-Copy / Backup Deletion, ESXi Encryption, Service Stops, IT-to-OT Boundary Crossings | Impact (Ransomware) / Lateral Movement (Energy IT-OT) | Sentinel + Defender + CrowdStrike |
| [CD-142](CD-142-vmware-vcenter-vmdir-auth-bypass-rogue-sso-admin-svcmon-sts-key-theft-golden-saml-cve-2026-123903.md) | VMware vCenter vmdir Auth Bypass *(reused: KEV due today Dec 18, EPSS 0.856)* | Initial Access / Credential Access (Virtualisation and Identity) | Sentinel + Defender + CrowdStrike |
| [CD-147](CD-147-cisco-asa-ftd-vpn-web-server-rce-root-cve-2026-131524-ssl-vpn-auth-bypass-session-hijack.md) | Cisco ASA / FTD VPN Web Server RCE *(reused: KEV due Dec 19)* | Initial Access (Edge Firewall / VPN) | Sentinel + Defender + CrowdStrike |
| [CD-148](CD-148-sap-netweaver-abap-saml2-forged-assertion-auth-bypass-sap-star-ddic-impersonation-cve-2026-120017.md) | SAP NetWeaver SAML2 Bypass *(reused: KEV due Dec 19, EPSS doubled)* | Initial Access (ERP) | Sentinel + Defender + CrowdStrike |
| [CD-146](CD-146-the-gentlemen-raas-mining-claims-trevali-edge-vpn-access-netlogon-gpo-deploy-byovd-defender-tamper.md) | The Gentlemen RaaS Mining Claims *(reused: Trevali claim still unconfirmed)* | Impact (Ransomware) / Initial Access (Edge VPN) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Orlen ransomware; pair with CD-151)* | Impact | Defender + CrowdStrike |
| [CD-136](CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: Tauron customer-data incident, Play / Western Water deadline Dec 19)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-135](CD-135-fsb-centre16-static-tundra-router-smart-install-snmp-tftp-config-theft-energy-cve-2018-0171.md) | FSB Centre 16 Router Targeting *(reused: Orlen attack "likely from the East"; no attribution yet)* | Initial Access / Collection (Network Infrastructure) | Sentinel + Defender + CrowdStrike |

### Thursday, Dec 17, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-150](CD-150-cve-exposure-2026-12-17.md) | CVE Exposure Check: Dec 17 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-149](CD-149-deutz-serdia-updater-supply-chain-credential-stealer-zz9911probe-vbs-dpapi-deutz-diagnose.md) | DEUTZ SerDia Engine-Diagnostic Updater Supply-Chain Attack: DeutzUpdateTool.exe Dropping zz9911 VBS Credential Stealers, Startup / GPO-Script Persistence, DPAPI, VPN and SSH Credential Theft, Uploads to the Update Domain | Supply Chain / Credential Access (OEM Diagnostic Software) | Sentinel + Defender + CrowdStrike |
| [CD-148](CD-148-sap-netweaver-abap-saml2-forged-assertion-auth-bypass-sap-star-ddic-impersonation-cve-2026-120017.md) | SAP NetWeaver AS ABAP SAML2 Authentication Bypass Exploited (CVE-2026-120017, KEV Dec 16): Metadata Download Then Unsigned SAML POSTs, Forged Logons as SAP* / DDIC | Initial Access (ERP) | Sentinel + Defender + CrowdStrike |
| [CD-147](CD-147-cisco-asa-ftd-vpn-web-server-rce-root-cve-2026-131524-ssl-vpn-auth-bypass-session-hijack.md) | Cisco Secure Firewall ASA / FTD VPN Web Server RCE as Root (CVE-2026-131524, KEV Dec 16, Exploited Since November) and SSL VPN Auth Bypass / Session Hijack (CVE-2026-131525 to -131529) | Initial Access (Edge Firewall / VPN) | Sentinel + Defender + CrowdStrike |
| [CD-146](CD-146-the-gentlemen-raas-mining-claims-trevali-edge-vpn-access-netlogon-gpo-deploy-byovd-defender-tamper.md) | The Gentlemen RaaS Claims Miner Trevali (Dec 17): Edge-VPN Access, NETLOGON / GPO Mass Deployment, BYOVD and Defender Tampering, SOCKS Scheduled Tasks and Known C2 | Impact (Ransomware) / Initial Access (Edge VPN) | Sentinel + Defender + CrowdStrike |
| [CD-142](CD-142-vmware-vcenter-vmdir-auth-bypass-rogue-sso-admin-svcmon-sts-key-theft-golden-saml-cve-2026-123903.md) | VMware vCenter vmdir Auth Bypass *(reused: KEV due Dec 18, EPSS up to 0.85)* | Initial Access / Credential Access (Virtualisation and Identity) | Sentinel + Defender + CrowdStrike |
| [CD-071](CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse *(reused: The Gentlemen FortiGate access; pair with CD-146)* | Initial Access | Defender + CrowdStrike |
| [CD-136](CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: Trevali claim, Play / Western Water deadline Dec 19)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: The Gentlemen mining claims)* | Impact | Defender + CrowdStrike |
| [CD-139](CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS Follow-On Payloads *(reused: IIS2Bleed CVE-2026-145705 now KEV, chains to ViewState RCE)* | Post-Exploitation / Impact (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-138](CD-138-atlas-copco-cyber-incident-supplier-trust-review-vendor-portal-remote-monitoring-phishing.md) | Atlas Copco Supplier Incident *(reused: no cause disclosed; pair with CD-149 for OEM software)* | Supply Chain / Initial Access (Industrial Supplier) | Sentinel + Defender + CrowdStrike |

### Wednesday, Dec 16, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-145](CD-145-cve-exposure-2026-12-16.md) | CVE Exposure Check: Dec 16 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-144](CD-144-energy-retailer-meter-data-portal-breaches-origin-1bill-yurika-third-party-portal-bulk-export.md) | Energy Retailer and Meter-Data Portal Breaches (Origin Customer Portal and 1Bill, Energy Queensland / Yurika InfoDynamics Portal): Third-Party-Hosted Portals, Anomalous Admin Sign-Ins, Bulk Exports and Breached-Brand Phishing | Collection / Exfiltration (Customer and Third-Party Portals) | Sentinel + Defender + CrowdStrike |
| [CD-143](CD-143-onlyoffice-workspace-viewstate-rce-mono-service-shells-docker-sudo-cve-2026-142119.md) | ONLYOFFICE Workspace ViewState RCE (CVE-2026-142119, KEV Dec 15): Mono / ONLYOFFICE Service Shells and Downloaders, Docker sudo Abuse (CVE-2026-142121) and Oversized Login-Page ViewState POSTs | Initial Access (Collaboration / Web Servers, Linux) | Sentinel + Defender + CrowdStrike |
| [CD-142](CD-142-vmware-vcenter-vmdir-auth-bypass-rogue-sso-admin-svcmon-sts-key-theft-golden-saml-cve-2026-123903.md) | VMware vCenter vmdir Authentication Bypass Exploited (CVE-2026-123903, KEV Dec 15): Internet-Reachable LDAP / vmdir Ports, Failed SRP Binds Followed by Directory Writes, Rogue SSO Admin "Service Monitor" (svcmon), STS Signing-Key Reads | Initial Access / Credential Access (Virtualisation and Identity) | Sentinel + Defender + CrowdStrike |
| [CD-138](CD-138-atlas-copco-cyber-incident-supplier-trust-review-vendor-portal-remote-monitoring-phishing.md) | Atlas Copco Supplier Incident *(reused: applications still offline, no cause disclosed)* | Supply Chain / Initial Access (Industrial Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-139](CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS Follow-On Payloads *(reused: Trend Micro Japan partner-portal leak, IIS OOB EPSS 0.88)* | Post-Exploitation / Impact (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-078](CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: pair with CD-144)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-136](CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: Play claim on Western Water, deadline Dec 19)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-135](CD-135-fsb-centre16-static-tundra-router-smart-install-snmp-tftp-config-theft-energy-cve-2018-0171.md) | FSB Centre 16 Router Targeting *(reused: keep running)* | Initial Access / Collection (Network Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Akira disruption, affiliates still active)* | Impact | Defender + CrowdStrike |

### Tuesday, Dec 15, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-141](CD-141-cve-exposure-2026-12-15.md) | CVE Exposure Check: Dec 15 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-140](CD-140-irgc-shahid-kaveh-cyberav3ngers-refrigeration-cooling-controller-web-hmi-remote-commands-danfoss-copeland-dixell.md) | IRGC "Shahid Kaveh" / CyberAv3ngers Controller Sabotage (EU Sanctions, Dec 14): Internet-Reachable Refrigeration, Cooling and Building Controllers (Danfoss AK-SM / AK-SC, Copeland and Dixell XWEB), Web-HMI Logins From Outside and Remote Setpoint / Defrost Commands | OT / ICS (Building, Refrigeration and Cooling Controllers) | Sentinel + Defender + CrowdStrike |
| [CD-139](CD-139-nemesiis-artex-fleet-v8agent-rat-weaxor-rox-sorry-new-iocs-cynet-sophos-cve-2026-142748.md) | NemesIIS Follow-On Payloads (Cynet and Sophos): ARTEX-FLEET Markers and FleetAgent V8 RAT, Weaxor (.rox) Encryptor in System32, .sorry via MSBuild, svc_iis Backdoor Accounts and New Infrastructure (CVE-2026-142748) | Post-Exploitation / Impact (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-138](CD-138-atlas-copco-cyber-incident-supplier-trust-review-vendor-portal-remote-monitoring-phishing.md) | Atlas Copco Cyber Incident (Dec 14) as a Supplier Risk to Mines and Plants: Vendor Mail and Lures, Supplier Portal and Remote-Monitoring Traffic, Vendor Accounts and Service-Technician Remote Access | Supply Chain / Initial Access (Industrial Supplier) | Sentinel + Defender + CrowdStrike |
| [CD-131](CD-131-nemesiis-sorry-ransomware-exchange-iis-msbuild-devicehealth-task-cve-2026-142748.md) | NemesIIS Sorry Ransomware *(reused: pair with CD-139)* | Impact (Ransomware) / Initial Access (Web and Exchange Servers) | Sentinel + Defender + CrowdStrike |
| [CD-118](CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Post-Compromise *(reused: ARTEX web shells on 81 US government servers)* | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-127](CD-127-nemesiis-operator-infrastructure-acronis-sophos-iocs-edr-killer-cobalt-strike-miners-cve-2026-142748.md) | NemesIIS Operator Infrastructure *(reused: pair with CD-139)* | Post-Exploitation / Command and Control (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-110](CD-110-teamviewer-unauth-rce-chain-vendor-remote-access-ot-cve-2026-125690.md) | TeamViewer / Vendor Remote Access on OT *(reused: pair with CD-138 for supplier technicians)* | Initial Access / Remote Access (OT) | Sentinel + Defender + CrowdStrike |
| [CD-070](CD-070-rhysida-ransomware-mining-supplier-precursors-multotec.md) | Mining Supplier Ransomware Precursors *(reused: Atlas Copco incident)* | Impact | Defender + CrowdStrike |
| [CD-055](CD-055-danfoss-ak-sm-800a-xml-cgi-abuse-kev-cve-2025-41450.md) | Danfoss AK-SM 800A XML CGI *(reused: pair with CD-140)* | OT / ICS | Defender + CrowdStrike |
| [CD-081](CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers PLC Tampering *(reused: EU sanctions on Shahid Kaveh)* | OT / ICS | Defender + CrowdStrike |
| [CD-135](CD-135-fsb-centre16-static-tundra-router-smart-install-snmp-tftp-config-theft-energy-cve-2018-0171.md) | FSB Centre 16 Router Targeting *(reused: keep running)* | Initial Access / Collection (Network Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-136](CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Energy Extortion Data Theft *(reused: LockBit Direct Energy leak date today)* | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |

### Monday, Dec 14, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-137](CD-137-cve-exposure-2026-12-14.md) | CVE Exposure Check: Dec 14 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-136](CD-136-energy-extortion-data-theft-infostealer-signins-bulk-hr-payroll-export-file-host-upload.md) | Extortion Data Theft Against Energy and Chemicals Firms (Sasol / ScarlettGroup, Direct Energy / LockBit, Valmet / Falcon Claims): Infostealer-Driven Sign-Ins, Bulk HR / Payroll / Medical-Aid Downloads, Mailbox Exports and File-Host Uploads | Collection / Exfiltration (Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-135](CD-135-fsb-centre16-static-tundra-router-smart-install-snmp-tftp-config-theft-energy-cve-2018-0171.md) | FSB Centre 16 / Static Tundra Against Energy Networks (UK Attribution, Dec 14): Internet Smart Install (TCP 4786), Default SNMP Communities, TFTP Config Pulls and Router Config Changes (CVE-2018-0171, KEV) | Initial Access / Collection (Network Infrastructure, Energy OT edge) | Sentinel + Defender + CrowdStrike |
| [CD-131](CD-131-nemesiis-sorry-ransomware-exchange-iis-msbuild-devicehealth-task-cve-2026-142748.md) | NemesIIS Sorry Ransomware *(reused: no new reporting; keep running)* | Impact (Ransomware) / Initial Access (Web and Exchange Servers) | Sentinel + Defender + CrowdStrike |
| [CD-132](CD-132-windows-server-2012-r2-internet-facing-iis-aspnet-nemesiis-no-fix-exposure-cve-2026-142748.md) | Unpatchable NemesIIS Exposure *(reused: Server 2012 R2)* | Exposure / Initial Access (Legacy Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-129](CD-129-vite-dev-server-network-exposed-module-id-injection-rce-kev-cve-2026-140097.md) | Vite Dev Server Exposure *(reused: KEV due today)* | Initial Access / Developer Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: pair with CD-135 for site routers)* | OT / ICS | Defender + CrowdStrike |
| [CD-071](CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse *(reused: edge-device credential hygiene)* | Initial Access | Defender + CrowdStrike |
| [CD-078](CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: Direct Energy / LADWP; pair with CD-136)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Sasol, Valmet claims)* | Impact | Defender + CrowdStrike |


### Sunday, Dec 13, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-134](CD-134-cve-exposure-2026-12-13.md) | CVE Exposure Check: Dec 13 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-133](CD-133-sungrow-logger1000a-solar-datalogger-hardcoded-credentials-cyberpower-ppbe-ups-rce-cve-2026-125936.md) | Solar and UPS Management Exposure: Sungrow Logger1000A Hard-Coded / Predictable Credentials and Unsigned Firmware (CVE-2026-125935 to -125938) and CyberPower PPBE File Upload / Path Traversal to Code Execution (CVE-2026-120992, CVE-2026-123004) | OT / ICS (Solar PV and Power Management) | Sentinel + Defender + CrowdStrike |
| [CD-132](CD-132-windows-server-2012-r2-internet-facing-iis-aspnet-nemesiis-no-fix-exposure-cve-2026-142748.md) | Unpatchable NemesIIS Exposure: Internet-Facing Windows Server 2012 / 2012 R2 Running IIS, w3wp Reading the WinSxS Carrier, vbc.exe Compilation and Re-Exploitation After Isolation | Exposure / Initial Access (Legacy Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-131](CD-131-nemesiis-sorry-ransomware-exchange-iis-msbuild-devicehealth-task-cve-2026-142748.md) | NemesIIS to "Sorry" Ransomware on Exchange and IIS (CVE-2026-142748, KEV, Known Ransomware Use): X-ATOUXL Header, w3wp Spawning MSBuild, DeviceHealth Scheduled Task, Global\WinSingle Mutex, Database Service Stops and .sorry Files | Impact (Ransomware) / Initial Access (Web and Exchange Servers) | Sentinel + Defender + CrowdStrike |
| [CD-127](CD-127-nemesiis-operator-infrastructure-acronis-sophos-iocs-edr-killer-cobalt-strike-miners-cve-2026-142748.md) | NemesIIS Operator Infrastructure *(reused: pair with CD-131)* | Post-Exploitation / Command and Control (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-118](CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Post-Compromise *(reused: Huntress 3,395 servers; pair with CD-131 / CD-132)* | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-122](CD-122-fortimanager-fortianalyzer-admin-auth-bypass-rce-kev-cve-2026-147577.md) | FortiManager / FortiAnalyzer Auth Bypass *(reused: KEV due today)* | Initial Access / Network Infrastructure (Firewall Management) | Sentinel + Defender + CrowdStrike |
| [CD-123](CD-123-iis-forms-auth-path-equivalence-access-bypass-rce-oob-kev-cve-2026-105519.md) | IIS Forms-Auth Path-Equivalence Bypass *(reused: KEV due today)* | Initial Access / Exploitation (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-088](CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | TeamCity Build-Agent Impersonation *(reused: KEV due today)* | Supply Chain / Initial Access (CI/CD) | Sentinel + Defender + CrowdStrike |
| [CD-129](CD-129-vite-dev-server-network-exposed-module-id-injection-rce-kev-cve-2026-140097.md) | Vite Dev Server Exposure *(reused: KEV due Dec 14)* | Initial Access / Developer Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-126](CD-126-ignition-cirrus-link-mqtt-embedded-h2-database-empty-password-rce-cve-2026-129747.md) | Ignition / Cirrus Link MQTT H2 *(reused: pair with CD-133 for remote-site gateways)* | OT / ICS (SCADA Gateway) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Sorry ransomware; Valmet / Falcon claim)* | Impact | Defender + CrowdStrike |

### Saturday, Dec 12, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-130](CD-130-cve-exposure-2026-12-12.md) | CVE Exposure Check: Dec 12 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-129](CD-129-vite-dev-server-network-exposed-module-id-injection-rce-kev-cve-2026-140097.md) | Vite Dev Server Module-Identifier Injection to File Read and RCE (CVE-2026-140097, KEV Dec 11, Due Dec 14): Dev Servers Bound to All Interfaces, Inbound Connections to 5173 / 4173, Crafted Virtual-Module Requests and node Spawning Shells | Initial Access / Developer Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-128](CD-128-emperador-ransomware-systemkiller-byovd-ksldriver-edr-kill-loop-recovery-disable.md) | Emperador Ransomware "SystemKiller" EDR Killer: Microsoft-Signed KSLDriver.sys Loads, New Kernel-Driver Services, Security-Agent Kill Loop, Task Manager / Registry Editor / Safe Mode Disabled and Mass Service Stops | Defense Evasion / Impact (Ransomware) | Sentinel + Defender + CrowdStrike |
| [CD-127](CD-127-nemesiis-operator-infrastructure-acronis-sophos-iocs-edr-killer-cobalt-strike-miners-cve-2026-142748.md) | NemesIIS Operator Infrastructure and Payloads (Acronis TRU and Sophos): IOC IPs, Relay Domains, Payload Hashes, WINMM.dll Side-Load via zoom.exe, Scheduled Tasks, svc_iis Accounts and Marker Files | Post-Exploitation / Command and Control (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-126](CD-126-ignition-cirrus-link-mqtt-embedded-h2-database-empty-password-rce-cve-2026-129747.md) | Ignition SCADA Gateways: Cirrus Link MQTT Engine / Transmission / Injector Embedded H2 Database With Empty Admin Password (CVE-2026-129747) and Hard-Coded Shutdown Password (CVE-2026-134908): Remote Connections to TCP 9092–9098, Gateway Java Spawning Shells, Vulnerable Modules and Silent Alarm-Store Loss | OT / ICS (SCADA Gateway) | Sentinel + Defender + CrowdStrike |
| [CD-122](CD-122-fortimanager-fortianalyzer-admin-auth-bypass-rce-kev-cve-2026-147577.md) | FortiManager / FortiAnalyzer Auth Bypass *(reused: KEV due Dec 13)* | Initial Access / Network Infrastructure (Firewall Management) | Sentinel + Defender + CrowdStrike |
| [CD-123](CD-123-iis-forms-auth-path-equivalence-access-bypass-rce-oob-kev-cve-2026-105519.md) | IIS Forms-Auth Path-Equivalence Bypass *(reused: KEV due Dec 13; Cyber Centre AL26-031)* | Initial Access / Exploitation (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-118](CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Post-Compromise *(reused: pair with CD-127; Sophos saw Weaxor ransomware on 22 servers)* | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-117](CD-117-turntag-struvite-internet-exposed-rockwell-plc-cip-tag-writes-alarm-suppression.md) | TURNTAG / STRUVITE PLC Tag Writes *(reused: pair with CD-126 for SCADA alarm integrity)* | OT / ICS (PLC Manipulation) | Sentinel + Defender + CrowdStrike |
| [CD-093](CD-093-codesys-online-services-rce-mbnet-static-mqtt-credentials-cve-2026-127148.md) | CODESYS Online-Services RCE (PLC2Shell) *(reused: Schneider adds Modicon M258 / LMC058 / LMC078 / M310, mitigations only)* | OT / ICS | Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Escambia River Electric Cooperative / Metaencryptor claim; pair with CD-128)* | Impact | Defender + CrowdStrike |
| [CD-078](CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: Escambia River Electric Cooperative claim)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |

### Friday, Dec 11, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-125](CD-125-cve-exposure-2026-12-11.md) | CVE Exposure Check: Dec 11 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-124](CD-124-pan-os-saml-signature-verification-bypass-dos-ssrf-kev-cve-2026-0342.md) | PAN-OS SAML Response Signature-Verification Flaw (CVE-2026-0342, KEV Dec 10): Crafted SAML Responses to GlobalProtect / Management / Captive Portal, Maintenance-Mode Crashes, Firewall-Originated Requests to Internal Services | Initial Access / Network Infrastructure (Firewall and Remote Access) | Sentinel + Defender + CrowdStrike |
| [CD-123](CD-123-iis-forms-auth-path-equivalence-access-bypass-rce-oob-kev-cve-2026-105519.md) | Second Exploited IIS Flaw: ASP.NET Forms-Authentication Path-Equivalence Bypass to RCE (CVE-2026-105519, Out-of-Band Dec 10, KEV): Anonymous 200s on Protected Paths, Path-Variant Requests, w3wp Children and Missing OOB KBs | Initial Access / Exploitation (Web Servers) | Sentinel + Defender + CrowdStrike |
| [CD-122](CD-122-fortimanager-fortianalyzer-admin-auth-bypass-rce-kev-cve-2026-147577.md) | FortiManager / FortiAnalyzer Admin Auth Bypass to Unauthenticated Command Execution (CVE-2026-147577, KEV Dec 10): Fortinet IOC IPs, Admin-Port Access, /tmp/a_auth_keys.bak, New Admins / SSH Keys and Unexpected Pushes to Managed FortiGates | Initial Access / Network Infrastructure (Firewall Management) | Sentinel + Defender + CrowdStrike |
| [CD-118](CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Post-Compromise *(reused: EPSS now 0.99, Huntress 3,247 servers; pair with CD-123)* | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-088](CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | TeamCity Build-Agent Impersonation *(reused: CVE-2026-136858 now KEV, due Dec 13)* | Supply Chain / Initial Access (CI/CD) | Sentinel + Defender + CrowdStrike |
| [CD-117](CD-117-turntag-struvite-internet-exposed-rockwell-plc-cip-tag-writes-alarm-suppression.md) | TURNTAG / STRUVITE PLC Tag Writes *(reused: UK attributes July industrial-device attack to Iran)* | OT / ICS (PLC Manipulation) | Sentinel + Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: pair with CD-122 / CD-124)* | OT / ICS | Defender + CrowdStrike |
| [CD-120](CD-120-cisco-secure-email-gateway-header-code-injection-f5-bigip-apm-vdi-rce-kev-cve-2026-131530.md) | Cisco SEG and F5 BIG-IP APM *(reused: Cisco KEV due Dec 12)* | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-078](CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: Mexican Ministry of Energy / Hyflock claim)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |

### Thursday, Dec 10, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-121](CD-121-cve-exposure-2026-12-10.md) | CVE Exposure Check: Dec 10 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-120](CD-120-cisco-secure-email-gateway-header-code-injection-f5-bigip-apm-vdi-rce-kev-cve-2026-131530.md) | Exploited Edge Appliances (KEV Dec 9): Cisco Secure Email Gateway Anti-Spam Header Code Injection to Root (CVE-2026-131530) and F5 BIG-IP APM VDI-Profile Unauthenticated RCE (CVE-2026-145717): Malformed Headers, Appliance Outbound Connections, Cluster SSH Key Reuse, TMM Crashes and New Admin Sessions | Initial Access / Network Infrastructure (Email Gateway and Remote Access) | Sentinel + Defender + CrowdStrike |
| [CD-119](CD-119-caspian-raven-word-template-macro-persistence-plink-reverse-ssh-cloudflared-service-ews-mailbox-theft.md) | Caspian Raven Espionage: Word Startup-Template Macro Persistence, Plink Reverse SSH Tunnels, cloudflared Service Install, OWA / VPN Password Spraying and Bulk EWS Mailbox Downloads | Espionage / Collection (Email) | Sentinel + Defender + CrowdStrike |
| [CD-118](CD-118-nemesiis-mass-exploitation-post-compromise-webshells-godpotato-xmrig-cloud-credential-sweep-cve-2026-142748.md) | NemesIIS Mass Exploitation, Post-Compromise Stage (CVE-2026-142748, now KEV): WinSxS Carrier Reads, Paired vbc.exe Compiles, o_*.txt Output Files, GodPotato, XMRig, Cloud-Credential Sweeps and Operator Infrastructure | Initial Access / Post-Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-117](CD-117-turntag-struvite-internet-exposed-rockwell-plc-cip-tag-writes-alarm-suppression.md) | TURNTAG / STRUVITE ICS Malware: Internet-Exposed Rockwell CompactLogix and MicroLogix PLCs, External EtherNet/IP (CIP) Sessions, Tag Writes, Mode Changes and Alarm Suppression | OT / ICS (PLC Manipulation) | Sentinel + Defender + CrowdStrike |
| [CD-113](CD-113-nemesiis-iis-aspnet-runtime-compilation-rce-cve-2026-142748.md) | NemesIIS Initial Exploitation *(updated: new query 7, exploit marker / RCE test commands / recon under w3wp; pair with CD-118, now KEV)* | Initial Access / Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-107](CD-107-exchange-owa-zero-day-xss-crafted-email-session-abuse-cve-2026-145693.md) | Exchange Server OWA Zero-Day XSS *(reused; KEV due today, Dec 10, still no patch)* | Initial Access / Collection (Email Server) | Sentinel + Defender + CrowdStrike |
| [CD-081](CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused: pair with CD-117, TURNTAG)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: pair with CD-117)* | OT / ICS | Defender + CrowdStrike |
| [CD-115](CD-115-watchguard-fireware-ikev2-preauth-rce-ivanti-vtm-auth-bypass-cve-2026-93887.md) | Remote-Site Edge Devices: WatchGuard and Ivanti vTM *(reused: pair with CD-120)* | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: NemesIIS EDR-rollback checks, ExxonMobil / WhiteArmor claim)* | Impact | Defender + CrowdStrike |

### Wednesday, Dec 9, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-116](CD-116-cve-exposure-2026-12-09.md) | CVE Exposure Check: Dec 9 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-115](CD-115-watchguard-fireware-ikev2-preauth-rce-ivanti-vtm-auth-bypass-cve-2026-93887.md) | Remote-Site Edge Devices: WatchGuard Fireware IKEv2 Pre-Auth RCE (CVE-2026-93887), WatchGuard System Manager Unauthenticated Access and Ivanti vTM Admin Auth Bypass (CVE-2026-141275): iked Crashes, IKEv2 Floods, New Admin Sessions and Config Changes | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-114](CD-114-hashicorp-ci-bot-compromise-terraform-vault-packer-release-tampering.md) | HashiCorp CI Bot-Account Compromise (HCSEC-2026-64): Unexpected Terraform Provider, Vault and Packer Binaries, Unpinned Upgrades, Off-Site Downloads and Secrets Access From IaC Runners | Supply Chain (IaC and Secrets Management) | Sentinel + Defender + CrowdStrike |
| [CD-113](CD-113-nemesiis-iis-aspnet-runtime-compilation-rce-cve-2026-142748.md) | NemesIIS: IIS / Classic ASP.NET Runtime-Compilation Unauthenticated RCE (CVE-2026-142748): w3wp Shells, Unexpected Compiles, New Web Files, Crafted-Path Requests and Scanner IPs | Initial Access / Exploitation (Web Servers, Exchange, SharePoint) | Sentinel + Defender + CrowdStrike |
| [CD-107](CD-107-exchange-owa-zero-day-xss-crafted-email-session-abuse-cve-2026-145693.md) | Exchange Server OWA Zero-Day XSS *(reused; KEV due Dec 10, still no patch)* | Initial Access / Collection (Email Server) | Sentinel + Defender + CrowdStrike |
| [CD-106](CD-106-managed-vdi-cloud-pc-provider-compromise-pivot-to-production-lg-cns.md) | Managed VDI / Cloud PC Provider Pivot to Production *(reused: LG Energy Solution, 14 of 15 plants back, police investigation)* | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Transnet port terminals, Energo / Aurora claim)* | Impact | Defender + CrowdStrike |
| [CD-078](CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: Energo / Aurora claim, NRG / Direct Energy deadline Dec 15)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-081](CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused)* | OT / ICS | Sentinel + Defender + CrowdStrike |

### Tuesday, Dec 8, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-112](CD-112-cve-exposure-2026-12-08.md) | CVE Exposure Check: Dec 8 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-111](CD-111-the-cabal-data-theft-extortion-oem-telco-bulk-export-komatsu-bell.md) | "The Cabal" Data-Theft Extortion (Komatsu, Bell Canada / Bell Media Claims): Bulk SharePoint / OneDrive Downloads, Secret-File Staging, Cloud-Storage Uploads, Agent-Speed Graph Activity and Archive Staging | Collection / Exfiltration (Data-Theft Extortion) | Sentinel + Defender + CrowdStrike |
| [CD-110](CD-110-teamviewer-unauth-rce-chain-vendor-remote-access-ot-cve-2026-125690.md) | TeamViewer Unauthenticated RCE Chain on Vendor and OT Remote-Access Hosts (CVE-2026-125690): TeamViewer Spawning Shells, Unpatched Builds, OT / Engineering Installs, Executable Writes and First-Time Peers | Initial Access / Remote Access | Sentinel + Defender + CrowdStrike |
| [CD-107](CD-107-exchange-owa-zero-day-xss-crafted-email-session-abuse-cve-2026-145693.md) | Exchange Server OWA Zero-Day XSS *(reused; now CISA KEV, due Dec 10)* | Initial Access / Collection (Email Server) | Sentinel + Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: pair with CD-110, TeamViewer)* | OT / ICS | Defender + CrowdStrike |
| [CD-083](CD-083-agentic-offensive-framework-machine-speed-spray-to-privilege-cisa-aof.md) | Agentic Offensive Framework Machine-Speed Spray to Privilege *(reused: pair with CD-111)* | Identity / Credential Access | Sentinel + CrowdStrike |
| [CD-078](CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: NRG / Direct Energy, LockBit deadline Dec 15)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-106](CD-106-managed-vdi-cloud-pc-provider-compromise-pivot-to-production-lg-cns.md) | Managed VDI / Cloud PC Provider Pivot to Production *(reused: LG Energy Solution, 13 of 15 plants back)* | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-101](CD-101-battery-supply-chain-peer-ransomware-pre-encryption-staging-gpo-mass-deploy.md) | Supply-Chain Peer Ransomware *(reused: LG Energy Solution)* | Impact / Supply Chain (Ransomware) | Sentinel + Defender + CrowdStrike |
| [CD-081](CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused)* | OT / ICS | Sentinel + Defender + CrowdStrike |

### Monday, Dec 7, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-109](CD-109-cve-exposure-2026-12-07.md) | CVE Exposure Check: Dec 7 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-108](CD-108-litellm-proxy-unauth-file-read-master-key-theft-pnpm-store-traversal-cve-2026-145672.md) | AI Gateway and Developer Tooling: LiteLLM Proxy Unauthenticated File Read and Master-Key Theft (CVE-2026-145672) and pnpm Global Virtual Store Traversal Overwriting Git Hooks (CVE-2026-145650) | Credential Access / Supply Chain (AI and Developer Tooling) | Sentinel + Defender + CrowdStrike |
| [CD-107](CD-107-exchange-owa-zero-day-xss-crafted-email-session-abuse-cve-2026-145693.md) | Exchange Server OWA Zero-Day XSS via Crafted Email (CVE-2026-145693): OWA-Created Inbox and Forwarding Rules, Script-Laden Inbound Mail, Suspicious OWA Requests, w3wp Children and OWA Web-Folder Writes | Initial Access / Collection (Email Server) | Sentinel + Defender + CrowdStrike |
| [CD-106](CD-106-managed-vdi-cloud-pc-provider-compromise-pivot-to-production-lg-cns.md) | Managed VDI / Cloud PC Provider Compromise Pivoting to Production (LG CNS → LG Energy Solution): VDI Fan-Out to Servers, Admin Tools on VDI Hosts, Provider-Account Sign-In Anomalies and Staging From VDI | Initial Access / Lateral Movement (Trusted Relationship, MSP) | Sentinel + Defender + CrowdStrike |
| [CD-101](CD-101-battery-supply-chain-peer-ransomware-pre-encryption-staging-gpo-mass-deploy.md) | Supply-Chain Peer Ransomware *(reused: LG Energy Solution 15-plant halt)* | Impact / Supply Chain (Ransomware) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: LG Energy Solution / LG CNS)* | Impact | Defender + CrowdStrike |
| [CD-096](CD-096-azure-apim-classic-secret-theft-kev-cve-2026-139934-equinor.md) | Azure API Management Classic Secret Theft *(reused; KEV due Dec 7)* | Credential Access / Cloud | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-100](CD-100-cve-exposure-2026-12-05.md) | CVE Exposure Check: Dec 5 *(reused: PingIDM KEV due Dec 7)* | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-103](CD-103-manageengine-applications-manager-management-socket-unauth-rce-cve-2026-121827.md) | ManageEngine Applications Manager Management Socket Unauthenticated RCE *(reused)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-049](CD-049-artex-console-on-your-hosts-ai-key-session-harvesting.md) | ARTEX Console on Your Hosts: AI Key and Session Harvesting *(reused: pair with CD-108)* | Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-081](CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused)* | OT / ICS | Sentinel + Defender + CrowdStrike |

### Sunday, Dec 6, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-105](CD-105-cve-exposure-2026-12-06.md) | CVE Exposure Check: Dec 6 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-104](CD-104-grafana-zabbix-datasource-viewer-script-execute-calico-flexvolume-escape-cve-2026-110338.md) | Monitoring and Container Platform Abuse: Grafana Zabbix Data Source Viewer Script Execution (CVE-2026-110338) and Calico FlexVolume Path Traversal to Node Root (CVE-2026-129109) | Privilege Escalation / Monitoring and Container Platforms | Sentinel + Defender + CrowdStrike |
| [CD-103](CD-103-manageengine-applications-manager-management-socket-unauth-rce-cve-2026-121827.md) | ManageEngine Applications Manager Management Socket Unauthenticated RCE (CVE-2026-121827): JVM-Spawned Shells, Non-Admin Inbound Connections, Web-Root Writes and Version Inventory | Initial Access / Exploitation (Monitoring Platform) | Sentinel + Defender + CrowdStrike |
| [CD-102](CD-102-play-ransomware-electric-cooperative-grixba-adfind-winrar-exfil-playcrypt.md) | Play Ransomware Against Electric Utilities (Jasper County REMC Leak-Site Claim): Grixba and AdFind Discovery, AV Tampering, WinRAR + WinSCP Exfiltration and PlayCrypt Notes | Ransomware / Utilities | Sentinel + Defender + CrowdStrike |
| [CD-101](CD-101-battery-supply-chain-peer-ransomware-pre-encryption-staging-gpo-mass-deploy.md) | Supply-Chain Peer Ransomware (LG Energy Solution Global IT Shutdown): Pre-Encryption Staging, GPO / PsExec Mass Deployment, Recovery Destruction and Partner Traffic | Impact / Supply Chain (Ransomware) | Sentinel + Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: LG Energy Solution, Play / Jasper County REMC)* | Impact | Defender + CrowdStrike |
| [CD-083](CD-083-agentic-offensive-framework-machine-speed-spray-to-privilege-cisa-aof.md) | Agentic Offensive Framework Machine-Speed Spray to Privilege *(reused: FBI PSA Dec 5 on autonomous AI frameworks)* | Identity / Credential Access | Sentinel + CrowdStrike |
| [CD-045](CD-045-artex-agentic-framework-user-agents.md) | ARTEX Agentic Framework User Agents *(reused: FBI PSA Dec 5, "artex" in user agents and account names)* | Initial Access / Recon | Sentinel + CrowdStrike |
| [CD-081](CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused: Unit 42 escalation coverage Dec 3–5)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-096](CD-096-azure-apim-classic-secret-theft-kev-cve-2026-139934-equinor.md) | Azure API Management Classic Secret Theft *(reused; KEV due Dec 7)* | Credential Access / Cloud | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-100](CD-100-cve-exposure-2026-12-05.md) | CVE Exposure Check: Dec 5 *(reused: PingIDM KEV due Dec 7)* | Exposure / Vulnerability | Defender + CrowdStrike |

### Saturday, Dec 5, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-100](CD-100-cve-exposure-2026-12-05.md) | CVE Exposure Check: Dec 5 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-099](CD-099-veeam-backup-replication-role-abuse-prejob-script-ssh-connector-em-cert-cve-2026-108145.md) | Veeam Backup & Replication Role Abuse (KB4948: CVE-2026-108145 / -87904 / -93027 / -108144): Pre-Job Script Injection, SSH Connector Misuse, Enterprise Manager Certificate Registration and Credential Disclosure | Privilege Escalation / Impact (Backup Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-098](CD-098-elinktek-uz801-4g-dongle-backdoor-c2-hardcoded-credentials-cve-2026-105103.md) | Elinktek UZ801 4G LTE USB Dongle Backdoor and Hard-Coded Credentials (CVE-2026-105103 / -105104): Manufacturer C2 Beacons, MQTT to the Vendor Broker, Unmanaged Cellular Modems on OT and Engineering Hosts | Supply Chain / OT Remote Access | Sentinel + Defender + CrowdStrike |
| [CD-097](CD-097-n-able-n-central-4everable2shell-axis-soap-root-escalation-cve-2026-90436.md) | N-able N-central "4EverAble2Shell" (CVE-2026-90436, KEV): ServerUI SOAP Fault Exploitation, nable_wrapper.pl Root Escalation, java_update / xvd.service Persistence, Monero Miners and Huntback IOCs | Initial Access / Supply Chain (RMM) | Sentinel + Defender + CrowdStrike |
| [CD-096](CD-096-azure-apim-classic-secret-theft-kev-cve-2026-139934-equinor.md) | Azure API Management Classic Secret Theft (CVE-2026-139934, KEV): Secret-Listing Operations, Direct Management API Use, Downstream Key Vault Reads and New-Source Service Principal Sign-Ins | Credential Access / Cloud | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-088](CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | JetBrains TeamCity Build-Agent Impersonation *(reused; exploitation attempts now reported by BleepingComputer and SecurityWeek)* | Supply Chain / Initial Access | Sentinel + Defender + CrowdStrike |
| [CD-091](CD-091-veeam-service-provider-console-agent-impersonation-file-write-cve-2026-58073.md) | Veeam Service Provider Console Agent Impersonation *(reused; exploited, pair with CD-099)* | Initial Access / Impact (Backup Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-078](CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: NRG Energy customer-data theft 8-K, Dec 4)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-094](CD-094-acronis-backup-cpanel-plesk-plugin-incorrect-authorization-kev-cve-2026-87887.md) | Acronis Backup Plugin for cPanel/WHM and Plesk *(reused; KEV due Dec 17)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: cellular dongles, CD-098)* | OT / ICS | Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Veeam B&R and VSPC, N-central)* | Impact | Defender + CrowdStrike |

### Friday, Dec 4, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-095](CD-095-cve-exposure-2026-12-04.md) | CVE Exposure Check: Dec 4 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-094](CD-094-acronis-backup-cpanel-plesk-plugin-incorrect-authorization-kev-cve-2026-87887.md) | Acronis Backup Plugin for cPanel/WHM and Plesk Incorrect Authorization (CVE-2026-87887, KEV): Plugin Spawning Shells, Plugin Configuration Changes, Suspicious Plugin Endpoint Requests and Version Inventory | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-093](CD-093-codesys-online-services-rce-mbnet-static-mqtt-credentials-cve-2026-127148.md) | CODESYS Control Online Services RCE (PLC2SHELL, CVE-2026-127148) and mbNET / Helmholz REX Static MQTT Credentials (CVE-2026-60051): Controller and Router Access From Unexpected Hosts, Runtime Inventory | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-092](CD-092-device-code-phishing-rogue-entra-device-registration-mh-roadtools.md) | Device-Code Phishing to Rogue Entra Device Registration (Huntress "MH-" Campaign): MH- Device Names, ROADtools Builds, Device-Code Sign-In Then Registration Within 30 Minutes and Scripted Sign-In IPs | Identity / Credential Access | Sentinel + CrowdStrike NG-SIEM |
| [CD-091](CD-091-veeam-service-provider-console-agent-impersonation-file-write-cve-2026-58073.md) | Veeam Service Provider Console Agent Impersonation and File Write to RCE (CVE-2026-58073 / CVE-2026-58072): Unknown Agent Sources, Non-Veeam Child Processes, New Web/Script Files and Backup Tampering | Initial Access / Impact (Backup Infrastructure) | Sentinel + Defender + CrowdStrike |
| [CD-088](CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | JetBrains TeamCity Build-Agent Impersonation *(reused; watchTowr sees exploitation attempts)* | Supply Chain / Initial Access | Sentinel + Defender + CrowdStrike |
| [CD-077](CD-077-rejetto-hfs-session-forgery-server-code-rce-cve-2026-61500.md) | Rejetto HFS Session Forgery to server_code RCE *(reused; KEV deadline passed, EPSS 0.553)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-071](CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse ("FortiBleed") *(reused; up to 50 tankers hit, Fortinet edge suspected)* | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Veeam exploitation, Qilin)* | Impact | Defender + CrowdStrike |
| [CD-007](CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused: CODESYS, mbNET/REX)* | OT / ICS | Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: CODESYS, mbNET/REX)* | OT / ICS | Defender + CrowdStrike |
| [CD-073](CD-073-plant-wellfield-control-host-os-integrity-recommissioning-lance.md) | Control-System Host OS Integrity Before Re-Commissioning *(reused; Lance restored from backups)* | OT / ICS | Defender + CrowdStrike |
| [CD-086](CD-086-hpe-networking-central-on-prem-hardcoded-ssh-api-auth-bypass-cve-2026-137285.md) | HPE Networking Central On-Premises Hard-Coded Credentials and API Auth Bypass *(reused)* | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |

### Thursday, Dec 3, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-090](CD-090-cve-exposure-2026-12-03.md) | CVE Exposure Check: Dec 3 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-089](CD-089-wago-wbm-routing-command-injection-profibus-config-cve-2026-80466.md) | WAGO Controllers and Panels: WBM Routing Command Injection and Unauthorized PROFIBUS Changes (CVE-2026-80466 / CVE-2026-88850, ICSA-26-335-01) | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-088](CD-088-teamcity-build-agent-impersonation-cve-2026-136858.md) | JetBrains TeamCity Build-Agent Impersonation (CVE-2026-136858): Agent Registrations From Unknown IPs, New Agent Names and Secret Access by Unexpected Agents | Supply Chain / Initial Access | Sentinel + Defender + CrowdStrike |
| [CD-087](CD-087-ai-assisted-php-upload-handler-webshell-peer-expansion-cyberstrikeai-hounded.md) | AI-Assisted Intrusion at Machine Speed: App-Config Credential Recovery, PHP Upload-Handler Web Shells on Peer Servers Within Minutes and Internal Relays (Microsoft ISP Case, CyberStrikeAI / Hounded) | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-086](CD-086-hpe-networking-central-on-prem-hardcoded-ssh-api-auth-bypass-cve-2026-137285.md) | HPE Networking Central On-Premises Hard-Coded Credentials and API Auth Bypass (CVE-2026-137285 / -137286 / -137289): SSH Logins, Unexpected API Callers and Config Pushes | Initial Access / Network Infrastructure | Sentinel + Defender + CrowdStrike |
| [CD-081](CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers / TGR-STA-1128 PLC Logic Tampering *(reused: IRGC attribution and AI-use reporting, Dec 3)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-007](CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused: CyberAv3ngers, WAGO)* | OT / ICS | Defender + CrowdStrike |
| [CD-078](CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft *(reused: N0n claims Eviny and GulfMark Energy)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-083](CD-083-agentic-offensive-framework-machine-speed-spray-to-privilege-cisa-aof.md) | Agentic Offensive Frameworks at Machine Speed *(reused: Microsoft ISP case)* | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-084](CD-084-wp-rocket-path-traversal-rce-cve-2026-125812.md) | WP Rocket Path Traversal to PHP RCE *(reused; still exploited, utility web defacement context)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-077](CD-077-rejetto-hfs-session-forgery-server-code-rce-cve-2026-61500.md) | Rejetto HFS Session Forgery to server_code RCE *(reused; KEV due today)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |

### Wednesday, Dec 2, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-085](CD-085-cve-exposure-2026-12-02.md) | CVE Exposure Check: Dec 2 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-084](CD-084-wp-rocket-path-traversal-rce-cve-2026-125812.md) | WP Rocket Path Traversal to Unauthenticated PHP Code Execution (CVE-2026-125812): Traversal Requests, New PHP in wp-content and PHP Spawning Shells | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-083](CD-083-agentic-offensive-framework-machine-speed-spray-to-privilege-cisa-aof.md) | Agentic Offensive Frameworks at Machine Speed: Spray Burst, First Success, Then App Credentials or Privileged Role Within Hours (CISA AOF Alert) | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-082](CD-082-developer-token-theft-source-repo-tampering-sap-github-incident.md) | Developer Token Theft and Source-Repository Tampering: Unusual GitHub Token Use, Bulk Clones, Force-Pushes and Signing-Key Access (SAP GitHub Incident) | Supply Chain / Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-081](CD-081-cyberav3ngers-tgr-sta-1128-plc-logic-tampering-cip-opcua-iocs.md) | CyberAv3ngers (TGR-STA-1128 / Storm-0784): Internet-Exposed PLC Access Over EtherNet/IP-CIP and OPC-UA, Project-File Pulls and Logic Changes, Published Infrastructure | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-077](CD-077-rejetto-hfs-session-forgery-server-code-rce-cve-2026-61500.md) | Rejetto HFS Session Forgery to server_code RCE *(reused; KEV due Dec 3)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-007](CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused: CyberAv3ngers)* | OT / ICS | Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: CyberAv3ngers)* | OT / ICS | Defender + CrowdStrike |
| [CD-045](CD-045-artex-agentic-framework-user-agents.md) | ARTEX and Agentic Offensive Framework User Agents *(reused: CISA AOF alert)* | Reconnaissance / Initial Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-079](CD-079-automated-ai-assisted-exploitation-public-portals-canada-gc.md) | Automated (AI-Assisted) Exploitation of Public Portals *(reused: CISA AOF alert, Canada update)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-065](CD-065-cacti-4http2shell-guest-sqli-poller-command-execution.md) | Cacti 4HTTP2SHELL Zero-Day *(reused; still no CVE or patch)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |

### Tuesday, Dec 1, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-080](CD-080-cve-exposure-2026-12-01.md) | CVE Exposure Check: Dec 1 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-079](CD-079-automated-ai-assisted-exploitation-public-portals-canada-gc.md) | Automated (AI-Assisted) Exploitation of Public Portals: Multi-Exploit Bursts From One Source, Then Web-Server Child Processes and New Files (Government of Canada Incident) | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-078](CD-078-energy-retailer-utility-partner-data-theft-infostealer-logins-bulk-export.md) | Energy Retailer and Utility Partner-Data Theft: Infostealer-Exposed Sign-Ins and Bulk Export (LockBit5 Direct Energy Claim, JERA) | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-077](CD-077-rejetto-hfs-session-forgery-server-code-rce-cve-2026-61500.md) | Rejetto HFS Session Forgery to server_code RCE (CVE-2026-61500, KEV due Dec 3) | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-050](CD-050-checkpoint-management-gt13-cve-2026-16232.md) | Check Point Security Management Server Intrusions by GT13 *(reused; HFS relay flaw now KEV)* | Initial Access / Defense Impairment | Sentinel + Defender + CrowdStrike |
| [CD-060](CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain *(reused; KEV deadline passed Nov 30)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-061](CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover *(reused; KEV deadline passed Nov 30)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-075](CD-075-abb-relion-relay-engineering-access-cve-2026-4641.md) | ABB Relion Relays and SMU615 Engineering Access *(reused; still no fix)* | OT / ICS | Defender + CrowdStrike |
| [CD-073](CD-073-plant-wellfield-control-host-os-integrity-recommissioning-lance.md) | Control-System Host OS Integrity Before Re-Commissioning *(reused; Lance restart under way)* | OT / ICS | Defender + CrowdStrike |
| [CD-074](CD-074-booba-ransomware-ot-to-it-spread-remote-encryption.md) | Booba Ransomware Plant-to-IT Spread *(reused)* | Impact / Lateral Movement | Defender + Sentinel + CrowdStrike |

### Monday, Nov 30, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-076](CD-076-cve-exposure-2026-11-30.md) | CVE Exposure Check: Nov 30 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-075](CD-075-abb-relion-relay-engineering-access-cve-2026-4641.md) | ABB Relion Protection Relays and SMU615: Engineering Access From Unexpected Hosts (CVE-2026-4641) | OT / ICS | Defender + CrowdStrike |
| [CD-074](CD-074-booba-ransomware-ot-to-it-spread-remote-encryption.md) | Booba Ransomware: Spread From a Utility Plant Network Into IT, .booba Files and Remote Encryption From Unmanaged Hosts | Impact / Lateral Movement | Defender + Sentinel + CrowdStrike |
| [CD-073](CD-073-plant-wellfield-control-host-os-integrity-recommissioning-lance.md) | Plant and Wellfield Control-System Hosts: Windows OS Integrity Before Re-Commissioning (Peninsula Energy Lance) | OT / ICS | Defender + CrowdStrike |
| [CD-060](CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain *(reused; KEV due today)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-061](CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover *(reused; KEV due today)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-071](CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse ("FortiBleed") *(reused; tanker reporting continues, Telegraph Nov 29)* | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-069](CD-069-losttrust-eclipse-streamer-mpcmdrun-mpclient-sideload.md) | LostTrust / Eclipse "Streamer" *(reused; C2 domains still resolve)* | Defense Evasion / Command and Control | Defender + CrowdStrike |
| [CD-065](CD-065-cacti-4http2shell-guest-sqli-poller-command-execution.md) | Cacti 4HTTP2SHELL Zero-Day *(reused; still no CVE or patch)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: Lance restart under way)* | OT / ICS | Defender + CrowdStrike |

### Sunday, Nov 29, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-072](CD-072-cve-exposure-2026-11-29.md) | CVE Exposure Check: Nov 29 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-071](CD-071-fortigate-credential-reuse-admin-vpn-fortibleed-tankers.md) | FortiGate Credential Reuse ("FortiBleed"): Spray-then-Success on Admin and SSL VPN, New Admin Accounts and Config Pulls | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-070](CD-070-rhysida-ransomware-mining-supplier-precursors-multotec.md) | Rhysida Ransomware Precursors at Mining Suppliers and Sites: PsExec, AnyDesk, NTDS Dump, Log Clearing, Shadow-Copy Deletion and .rhysida Impact | Impact / Lateral Movement | Defender + CrowdStrike |
| [CD-069](CD-069-losttrust-eclipse-streamer-mpcmdrun-mpclient-sideload.md) | LostTrust / Eclipse "Streamer": MpCmdRun.exe Side-Loading MpClient.dll, TmAsEngine.exe Masquerade, HTSOCKS Tunnel and OneDrive C2 | Defense Evasion / Command and Control | Defender + CrowdStrike |
| [CD-060](CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain *(reused; KEV due Nov 30)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-061](CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover *(reused; KEV due Nov 30, EPSS now 0.055)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-065](CD-065-cacti-4http2shell-guest-sqli-poller-command-execution.md) | Cacti 4HTTP2SHELL Zero-Day *(reused; still no CVE or patch)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-066](CD-066-utility-gis-arcgis-bulk-data-theft-whitearmor.md) | Utility GIS Data Theft *(reused; WhiteArmor Eversource deadline Dec 16)* | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: Lance still suspended)* | OT / ICS | Defender + CrowdStrike |

### Saturday, Nov 28, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-068](CD-068-cve-exposure-2026-11-28.md) | CVE Exposure Check: Nov 28 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-067](CD-067-bravox-ransomware-tor-rdp-onion-ssh-socks-edr-killer.md) | BravoX Ransomware: Tor Onion-Service RDP, dmw.exe SSH/SOCKS Tunnel, Warsaw_PM EDR Killer, Rclone and .bx-0000 Encryption | Impact / Command and Control | Defender + Sentinel + CrowdStrike |
| [CD-066](CD-066-utility-gis-arcgis-bulk-data-theft-whitearmor.md) | Utility GIS Data Theft: Bulk ArcGIS / GeoServer Extraction from Internet-Facing Web Servers (WhiteArmor Eversource Claim) | Collection / Exfiltration | Sentinel + Defender + CrowdStrike |
| [CD-065](CD-065-cacti-4http2shell-guest-sqli-poller-command-execution.md) | Cacti 4HTTP2SHELL Zero-Day: Guest-Session Second-Order SQL Injection to Poller Command Execution | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-060](CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain *(reused; now KEV, due Nov 30)* | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-061](CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover *(reused; CVE-2026-136716 now KEV, due Nov 30)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-055](CD-055-danfoss-ak-sm-800a-xml-cgi-abuse-kev-cve-2025-41450.md) | Danfoss AK-SM 800A Supervisory Controllers *(reused; KEV due today)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-056](CD-056-xen-orchestra-auth-bypass-cve-2026-133469-ustar-persistence.md) | Xen Orchestra Authentication Bypass *(reused; KEV due today)* | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-057](CD-057-juniper-ssc-salt-and-mitel-micollab-awv-appliance-rce.md) | Juniper SSC and Mitel MiCollab *(reused; KEV due today)* | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-058](CD-058-vpn-intrusion-to-cloud-exfil-smart-meter-utility-vendors.md) | VPN Intrusion to Cloud-Storage Exfiltration *(reused: Eversource, Elektro-Ruppen, Uplight)* | Initial Access / Exfiltration | Defender + Sentinel + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: Lance still suspended)* | OT / ICS | Defender + CrowdStrike |

### Friday, Nov 27, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-064](CD-064-cve-exposure-2026-11-27.md) | CVE Exposure Check: Nov 27 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-063](CD-063-volant-manticore-kuboshell-pinata-ipfs-rogue-rmm.md) | Volant Manticore: KuboShell IPFS/Pinata Backdoor, Rogue NetLock / N-able / MeshCentral RMM and Published IOCs | Initial Access / Command and Control | Defender + CrowdStrike |
| [CD-062](CD-062-nfs2root-linux-nfsd-pre-auth-root-cve-2026-99362.md) | NFS2ROOT: Linux nfsd Pre-Auth Remote Root Exposure and Post-Exploit Signs (CVE-2026-99362) | Exposure / Lateral Movement | Defender + CrowdStrike |
| [CD-061](CD-061-drupal-installer-takeover-cve-2026-136716-132165.md) | Drupal Installer Takeover: Exposed install.php and User 1 Changes (CVE-2026-136716, CVE-2026-132165) | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-060](CD-060-geoserver-wfs-stored-query-rce-chain-cve-2026-120705-129243.md) | GeoServer WFS Stored-Query RCE Chain (CVE-2026-120705, CVE-2026-129243, CVE-2026-129245) | Initial Access / Exploitation | Sentinel + Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused: Lance still suspended)* | OT / ICS | Defender + CrowdStrike |
| [CD-058](CD-058-vpn-intrusion-to-cloud-exfil-smart-meter-utility-vendors.md) | VPN Intrusion to Cloud-Storage Exfiltration *(reused: Qilin smart-meter listing, Uplight countdown)* | Initial Access / Exfiltration | Defender + Sentinel + CrowdStrike |
| [CD-039](CD-039-iis-w3wp-idunno-anticsrf-deserialization-cve-2026-131914.md) | IIS Worker Process Exploitation via Idunno.AntiCsrf *(reused; KEV due today)* | Initial Access / Exploitation | Defender + Sentinel + CrowdStrike |
| [CD-055](CD-055-danfoss-ak-sm-800a-xml-cgi-abuse-kev-cve-2025-41450.md) | Danfoss AK-SM 800A Supervisory Controllers *(reused; KEV due Nov 28)* | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-025](CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse (ARMORY CASTLE) *(reused; EPSS rising)* | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-024](CD-024-cve-exposure-2026-11-19-java4shell.md) | CVE Exposure Check incl. Java4Shell *(reused; EPSS now 0.59)* | Exposure / Vulnerability | Defender + CrowdStrike |

### Thursday, Nov 26, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-059](CD-059-cve-exposure-2026-11-26.md) | CVE Exposure Check: Nov 26 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-058](CD-058-vpn-intrusion-to-cloud-exfil-smart-meter-utility-vendors.md) | VPN Intrusion to Cloud-Storage Exfiltration (Osaki Electric Smart-Meter Ransomware, Uplight Utility Data Claim) | Initial Access / Exfiltration | Defender + Sentinel + CrowdStrike |
| [CD-057](CD-057-juniper-ssc-salt-and-mitel-micollab-awv-appliance-rce.md) | Juniper Session Smart Conductor Salt Injection and Mitel MiCollab AWV Compromise (CVE-2026-103406, CVE-2026-133323 and related) | Initial Access / Network Infrastructure | Sentinel + CrowdStrike NG-SIEM |
| [CD-056](CD-056-xen-orchestra-auth-bypass-cve-2026-133469-ustar-persistence.md) | Xen Orchestra Authentication Bypass and XCP-ng Host Persistence (CVE-2026-133469) | Initial Access / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-055](CD-055-danfoss-ak-sm-800a-xml-cgi-abuse-kev-cve-2025-41450.md) | Danfoss AK-SM 800A Supervisory Controllers: xml.cgi Auth Bypass and Unexpected Access (CVE-2025-41450, CVE-2023-25914/25915, CVE-2026-129713) | OT / ICS | Sentinel + Defender + CrowdStrike |
| [CD-050](CD-050-checkpoint-management-gt13-cve-2026-16232.md) | Check Point Security Management Server Intrusions by GT13 *(reused; EPSS now 0.80)* | Initial Access / Defense Impairment | Sentinel + Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access *(reused)* | OT / ICS | Defender + CrowdStrike |
| [CD-045](CD-045-artex-agentic-framework-user-agents.md) | ARTEX and Agentic Offensive Framework User Agents *(reused: Italy / Switzerland AI-agent warnings)* | Reconnaissance / Initial Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-007](CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused)* | OT / ICS | Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused: Osaki pattern)* | Impact | Defender + CrowdStrike |

### Wednesday, Nov 25, 2026 (daily briefing + healthcare)

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-054](CD-054-healthcare-exploited-cves-30d-redcap-monai-vpn.md) | Healthcare: Actively Exploited CVEs of the Last 30 Days (REDCap, MONAI Label, Remote Access, Firewall Managers) *(ad hoc)* | Exposure / Healthcare | Defender + CrowdStrike |
| [CD-053](CD-053-cve-exposure-2026-11-25.md) | CVE Exposure Check: Nov 25 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-052](CD-052-mining-isr-plant-wellfield-ot-remote-access.md) | Mining / ISR Plant and Wellfield Control Networks: Unexpected Remote Access (Peninsula Energy, Lance) | OT / ICS | Defender + CrowdStrike |
| [CD-051](CD-051-panos-php2shell-fragnesia-mgmt-root-cve-2026-46300.md) | PAN-OS Management Interface: PHP2Shell and Fragnesia Root Chain (CVE-2026-109618, CVE-2026-46300) | Initial Access / Privilege Escalation | Sentinel + CrowdStrike NG-SIEM |
| [CD-050](CD-050-checkpoint-management-gt13-cve-2026-16232.md) | Check Point Security Management Server Intrusions by GT13 (CVE-2026-16232) | Initial Access / Defense Impairment | Sentinel + Defender + CrowdStrike |
| [CD-039](CD-039-iis-w3wp-idunno-anticsrf-deserialization-cve-2026-131914.md) | IIS Worker Process Exploitation via Idunno.AntiCsrf *(reused; now KEV, due Nov 27)* | Initial Access / Exploitation | Defender + Sentinel + CrowdStrike |
| [CD-026](CD-026-checkpoint-php2shell-tsga-esxi-wiper.md) | Check Point Gateway to ESXi Wiper (PHP2Shell) *(reused)* | Initial Access / Impact | Defender + Sentinel + CrowdStrike |
| [CD-042](CD-042-azure-apim-classic-secret-exposure-equinor-skagerak.md) | Azure API Management Classic: Secret Reads *(reused)* | Cloud / Credential Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-007](CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs *(reused: Peninsula Energy)* | OT / ICS | Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Wednesday, Nov 25, 2026 (ARTEX special)

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-045](CD-045-artex-agentic-framework-user-agents.md) | ARTEX and Agentic Offensive Framework User Agents (artex-pentest, artex-audit, norma/0.4, ARTeX-authorized-pentest and related) | Reconnaissance / Initial Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-046](CD-046-artex-agentic-attack-infrastructure-ip-sweep-wiz.md) | ARTEX Agentic-Attack Infrastructure Sweep (Wiz "Agentic attacks in the wild" IPs + Datadog / Corelight) | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-047](CD-047-artex-self-labelled-artifacts-cloud-agent-behaviour.md) | ARTEX Self-Labelled Artifacts (pentest-\*, csai-\*, artex-probe-\*, ArtexProbe) and Agent Cloud Behaviour in AWS / Entra | Persistence / Discovery | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-048](CD-048-artex-kubernetes-node-escape-ld-so-preload-rootkit.md) | Agentic Kubernetes Node Escape and Persistence (root-mount pods, nsenter, kubelet PKI, `ld.so.preload` rootkit) | Privilege Escalation / Persistence | Sentinel + Defender + CrowdStrike |
| [CD-049](CD-049-artex-console-on-your-hosts-ai-key-session-harvesting.md) | ARTEX Running Inside Your Estate and AI Key / Coding-Assistant Session Harvesting | Execution / Credential Access | Defender + CrowdStrike |
| [CD-040](CD-040-autonomous-ai-pentest-framework-intrusion-cairn-iocs-spray.md) | Autonomous AI Pentest-Framework Intrusions *(reused: same spraying and fast-admin logic applies to ARTEX)* | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike |

### Tuesday, Nov 24, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-044](CD-044-cve-exposure-2026-11-24.md) | CVE Exposure Check: Nov 24 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-043](CD-043-n-able-mail-assure-ldap-sync-ssrf-cve-2026-134624.md) | N-able Mail Assure / SpamExperts LDAP Sync Abuse (CVE-2026-134624) | Initial Access / Supply Chain | Defender + CrowdStrike |
| [CD-042](CD-042-azure-apim-classic-secret-exposure-equinor-skagerak.md) | Azure API Management Classic: Secret Reads and Use of Exposed Credentials (Equinor / Skagerak Energi) | Cloud / Credential Access | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-030](CD-030-python-startup-persistence-monai-label-ai-agent.md) | Python Startup-File Persistence and Reverse Shells *(reused: MONAI Label CVE-2026-133968, now KEV)* | Persistence / Execution | Defender + CrowdStrike |
| [CD-040](CD-040-autonomous-ai-pentest-framework-intrusion-cairn-iocs-spray.md) | Autonomous AI Pentest-Framework Intrusions *(reused: Cairn)* | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-039](CD-039-iis-w3wp-idunno-anticsrf-deserialization-cve-2026-131914.md) | IIS Worker Process Exploitation via Idunno.AntiCsrf *(reused; still no patch)* | Initial Access / Exploitation | Defender + Sentinel + CrowdStrike |
| [CD-001](CD-001-outlook-external-smb-ntlm-leak.md) | Outlook Connecting to External SMB *(reused; KEV due today)* | Credential Access | Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Monday, Nov 23, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-041](CD-041-cve-exposure-2026-11-23.md) | CVE Exposure Check: Nov 23 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-040](CD-040-autonomous-ai-pentest-framework-intrusion-cairn-iocs-spray.md) | Autonomous AI Pentest-Framework Intrusions (Cairn / CL-STA-1238 / Operation Snowball): IOCs, Spraying, Fast Admin Creation | Initial Access / Credential Access | Sentinel + Defender + CrowdStrike |
| [CD-039](CD-039-iis-w3wp-idunno-anticsrf-deserialization-cve-2026-131914.md) | IIS Worker Process Exploitation via Idunno.AntiCsrf Deserialization (CVE-2026-131914) | Initial Access / Exploitation | Defender + Sentinel + CrowdStrike |
| [CD-033](CD-033-ghostscript-imagemagick-cups-spawning-shells-upload2shell.md) | Ghostscript / ImageMagick / CUPS Spawning Shells *(reused: Upload2Shell)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-029](CD-029-cisco-expressway-cve-2026-76466-lateral-movement.md) | Cisco Expressway Cluster Takeover *(reused; KEV due today)* | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-025](CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse *(reused; KEV due today)* | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-016](CD-016-java-app-servers-spawning-shells.md) | Java Application Servers Spawning Shells *(reused: SAP NetWeaver EP, Roller; KEV due today)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-014](CD-014-web-server-spawning-shells.md) | Web Server Processes Spawning Shells *(reused: IIS / AntiCsrf)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Sunday, Nov 22, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-038](CD-038-cve-exposure-2026-11-22.md) | CVE Exposure Check: Nov 22 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-037](CD-037-tomcat-tribes-cluster-unknown-node-cve-2026-133325.md) | Apache Tomcat Cluster (Tribes) Connections From Unknown Nodes (CVE-2026-133325) | Initial Access / Credential Access | Defender + CrowdStrike |
| [CD-036](CD-036-entra-connect-health-tenant-contact-admin-changes.md) | Entra Tenant Contact, Connect Health and Admin Changes (Connect Health API Exposure) | Cloud Identity | Sentinel + Defender + CrowdStrike NG-SIEM |
| [CD-035](CD-035-email-bombing-teams-fake-it-support-remote-access.md) | Email Bombing Followed by External Teams "IT Support" and Remote-Access Tools | Initial Access / Social Engineering | Defender + CrowdStrike |
| [CD-034](CD-034-softether-vpn-bridge-webworm-ntmonitor.md) | Rogue SoftEther VPN Bridge (Webworm "NtMonitor VPN") | Command and Control / Persistence | Defender + CrowdStrike |
| [CD-033](CD-033-ghostscript-imagemagick-cups-spawning-shells-upload2shell.md) | Ghostscript / ImageMagick / CUPS Spawning Shells (Upload2Shell, CVE-2026-125396) | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-031](CD-031-ruby-rails-gitlab-spawning-shells-ruby2shell.md) | Ruby / Rails / GitLab Processes Spawning Shells *(reused: GitLab CVE-2026-110264 EPSS spike)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-029](CD-029-cisco-expressway-cve-2026-76466-lateral-movement.md) | Cisco Expressway Cluster Takeover *(reused; KEV due Nov 23)* | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-025](CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse *(reused; KEV due Nov 23)* | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-016](CD-016-java-app-servers-spawning-shells.md) | Java Application Servers Spawning Shells *(reused: Tomcat, Roller, SAP NetWeaver Java)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Saturday, Nov 21, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-032](CD-032-cve-exposure-2026-11-21.md) | CVE Exposure Check: Nov 21 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-031](CD-031-ruby-rails-gitlab-spawning-shells-ruby2shell.md) | Ruby / Rails / GitLab Processes Spawning Shells (Ruby2Shell) | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-030](CD-030-python-startup-persistence-monai-label-ai-agent.md) | Python Startup-File Persistence and Reverse Shells (MONAI Label, Cairn AI agents) | Persistence / Execution | Defender + CrowdStrike |
| [CD-029](CD-029-cisco-expressway-cve-2026-76466-lateral-movement.md) | Cisco Expressway Cluster Takeover and Lateral Movement (CVE-2026-76466) | Initial Access / Lateral Movement | Sentinel + Defender + CrowdStrike |
| [CD-025](CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse *(reused; now in KEV)* | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-016](CD-016-java-app-servers-spawning-shells.md) | Java Application Servers Spawning Shells *(reused: Apache Roller, SAP NetWeaver Java)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Friday, Nov 20, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-028](CD-028-cve-exposure-2026-11-20.md) | CVE Exposure Check: Nov 20 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-027](CD-027-ncentral-cryptominer-4everable2shell.md) | Crypto Miners on RMM Servers (N-central 4EverAble2Shell) | Impact | Defender + CrowdStrike |
| [CD-026](CD-026-checkpoint-php2shell-tsga-esxi-wiper.md) | Check Point Gateway to ESXi Wiper (PHP2Shell, TSGA, destroy_v6) | Initial Access / Impact | Defender + Sentinel + CrowdStrike |
| [CD-025](CD-025-vcenter-vmdir-auth-bypass-armory-castle.md) | vCenter Directory Service Abuse (CVE-2026-123890, ARMORY CASTLE) | Initial Access / Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors *(reused)* | Impact | Defender + CrowdStrike |

### Thursday, Nov 19, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-024](CD-024-cve-exposure-2026-11-19-java4shell.md) | CVE Exposure Check: Nov 19 Briefing (incl. Java4Shell) | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-021](CD-021-as-rep-roasting.md) | AS-REP Roasting After Server Compromise | Credential Access | Defender + Sentinel + CrowdStrike |
| [CD-020](CD-020-identity-device-code-legacy-auth-mfa-registration.md) | Identity: Device-Code and Legacy-Auth Sign-ins, New MFA/Passkey Registrations | Cloud Identity | Sentinel |
| [CD-019](CD-019-rogue-screenconnect-service.md) | Rogue ScreenConnect Client Installed as a Service | Persistence | Defender + CrowdStrike |
| [CD-018](CD-018-agent-framework-pypi-stealer.md) | Malicious agent-framework PyPI Package (1.26.1 / 1.26.2) | Supply Chain | Defender + CrowdStrike |
| [CD-017](CD-017-network-iocs-confluence-ncentral-optimizely.md) | Network Indicators: Confluence/Axis, N-central, Optimizely, SCKit Wave 2 | Command and Control | Defender + CrowdStrike |
| [CD-016](CD-016-java-app-servers-spawning-shells.md) | Java Application Servers Spawning Shells | Initial Access / Exploitation | Defender + CrowdStrike |

### Thursday, Nov 12, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-023](CD-023-cve-exposure-2026-11-12.md) | CVE Exposure Check: Nov 12 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-015](CD-015-aws-third-party-role-assumption-qubole.md) | AWS: Third-Party Role Assumption (Qubole Supply Chain) | Cloud / Supply Chain | Sentinel |
| [CD-014](CD-014-web-server-spawning-shells.md) | Web Server Processes Spawning Shells | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-013](CD-013-sckit-network-iocs-screenconnect-baseline.md) | SCKit Network Indicators and Unknown ScreenConnect Instances | Command and Control | Defender + CrowdStrike |
| [CD-012](CD-012-sckit-host-artifacts.md) | SCKit Host Artifacts (Files, Processes, Scheduled Task, Run Key) | Persistence | Defender + CrowdStrike |

### Wednesday, Nov 11, 2026

| ID | Hunt | Category | Platforms |
|---|---|---|---|
| [CD-022](CD-022-cve-exposure-2026-11-11.md) | CVE Exposure Check: Nov 11 Briefing | Exposure / Vulnerability | Defender + CrowdStrike |
| [CD-011](CD-011-siemens-software-center-dll-sideload.md) | Siemens Software Center DLL Side-Loading | Execution / Defense Evasion | Defender + CrowdStrike |
| [CD-010](CD-010-clickfix-run-dialog-finger.md) | ClickFix: Commands From the Run Dialog and finger.exe Abuse | Execution | Defender + CrowdStrike |
| [CD-009](CD-009-cpguard-supply-chain-script-execution.md) | cPGuard Processes Downloading or Running Scripts | Supply Chain | Defender + CrowdStrike |
| [CD-008](CD-008-ransomware-precursors.md) | Ransomware Precursors (Shadow Copy Deletion, Log Clearing, Recovery Disable) *(reused 11-12, 11-19, 11-20, 11-21)* | Impact | Defender + CrowdStrike |
| [CD-007](CD-007-ot-industrial-protocols-to-public-ip.md) | OT: Industrial Protocols Going to Public IPs | OT / ICS | Defender + CrowdStrike |
| [CD-006](CD-006-sshd-spawning-shells.md) | SSH Sessions Spawning Shells (Rare Accounts) *(reused 11-12)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-005](CD-005-sap-processes-spawning-shells.md) | SAP Kernel Processes Spawning Shells *(reused 11-12)* | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-004](CD-004-service-principal-signin-new-ip.md) | Service Principals Signing In From New IPs | Cloud Identity | Defender |
| [CD-003](CD-003-new-local-accounts-group-additions.md) | New Local Accounts or Local Group Additions (RMM Takeover) *(reused 11-12)* | Persistence | Defender + CrowdStrike |
| [CD-002](CD-002-dc-lsass-unexpected-children.md) | Domain Controller: Unexpected Child Processes of lsass.exe | Initial Access / Exploitation | Defender + CrowdStrike |
| [CD-001](CD-001-outlook-external-smb-ntlm-leak.md) | Outlook Connecting to External SMB (NTLM Hash Leak) | Credential Access | Defender + CrowdStrike |
