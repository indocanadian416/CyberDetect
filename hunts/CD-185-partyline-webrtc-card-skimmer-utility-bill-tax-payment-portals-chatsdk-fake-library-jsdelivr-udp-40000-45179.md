# CD-185 · PartyLine WebRTC Card Skimmer on 300+ Payment Pages Including Utility-Bill Portals (ChatSDK Fake-Library Loader via jsDelivr / Shared Payment Forms, Skimmer Pulled and Cards Sent Over WebRTC Data Channels on UDP 40000 / 45179): Browsers Opening WebRTC to the Skimmer Fleet From Payment Sessions, Web-Root Script Changes on Self-Hosted Payment Pages, Third-Party Script Drift
| | |
|---|---|
| **Hunts for** | The PartyLine card-skimming operation (Guardio Labs, Dec 24; Sansec, Reflectiz, Source Defense, Jscrambler overlaps). One crew planted a 12 KB loader that poses as jQuery / Vue / Bootstrap / Modernizr and calls itself **ChatSDK** on **300+ payment pages in eight countries**, including **utility-bill payment platforms (AdComp Systems TELeasy)**, 14 Alabama county tax portals, parking / toll sites, Guatemala's IGSS, a Canadian inmate phone-credit site and RenCommerce furniture stores; 1.7 million jsDelivr loads in 39 days, re-armed Dec 23. The loader waits for the card form, opens a **WebRTC data channel (ICE-lite, channels `ctrl` / `chat`) to a fixed server on UDP 40000** (also 45179), receives a 2.7 KB stealer and sends card data back, which bypasses CSP `connect-src` and normal web proxies. Fleet fingerprint: management on TCP 8443 with a **self-signed certificate CN=`WebRTC node management`**. Utilities that take bill payments through hosted forms or third-party payment providers are exposed through their providers. |
| **Threat / CVE** | PartyLine / ChatSDK WebRTC skimmer (no CVE; third-party script and shared-form compromise). Sources: Guardio Labs (Dec 24); The Hacker News via GazeWire (Dec 25); Threadlinqs TL-2026-9016; Network Security Magazine; Cloud Security Alliance CISO Daily Briefing (Dec 26). |
| **MITRE ATT&CK** | T1195.002 Compromise Software Supply Chain, T1059.007 JavaScript, T1185 Browser Session Hijacking, T1056.003 Web Portal Capture, T1041 Exfiltration Over C2 Channel |
| **Category** | Collection / Supply Chain (Customer Payment Pages, Utility Billing Portals) |
| **First published** | 2026-12-27 |

> Guardio's full server list is not reproduced here; add the published fleet IPs to `<PARTYLINE_IPS>` (defang/re-fang as needed). The port and certificate fingerprints below work without them. Replace `<PAYMENT_WEB_SERVERS>` with servers that host your own checkout / bill-pay pages.

## Microsoft Sentinel / Defender XDR (KQL)

```kql
// 1. Browsers on managed endpoints opening UDP 40000 / 45179 to public addresses (WebRTC data channel to the skimmer fleet)
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("chrome.exe","msedge.exe","firefox.exe","brave.exe","opera.exe","safari")
| where Protocol == "Udp" and RemotePort in (40000, 45179)
| where not(ipv4_is_private(RemoteIP))
| summarize Devices=dcount(DeviceId), Conns=count(), First=min(Timestamp) by RemoteIP, RemotePort
| order by Devices desc
```

```kql
// 2. Firewall / NGFW: any outbound UDP 40000 / 45179 or TLS 8443 sessions to the published fleet
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where (Protocol =~ "UDP" and DestinationPort in (40000, 45179)) or (DestinationPort == 8443 and DestinationIP in ("<PARTYLINE_IPS>"))
| summarize Sessions=count(), Sources=dcount(SourceIP) by DestinationIP, DestinationPort, DeviceAction
```

```kql
// 3. Self-hosted payment pages: new or changed JavaScript in web roots, especially files named like common libraries
DeviceFileEvents
| where Timestamp > ago(30d)
| where DeviceName in~ ("<PAYMENT_WEB_SERVERS>")
| where FileName endswith ".js" and ActionType in ("FileCreated","FileModified")
| where FileName matches regex @"(?i)(jquery|vue|bootstrap|modernizr|chat|sdk)[\w.\-]*\.js$"
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessAccountName, SHA256
```

## CrowdStrike Falcon (CQL)

```
// Browsers opening UDP 40000 / 45179 to public addresses
#event_simpleName=NetworkConnectIP4 Protocol=17 RemotePort=/^(40000|45179)$/
| ContextBaseFileName=/^(chrome|msedge|firefox|brave|opera)\.exe$/i
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"])
| groupBy([RemoteAddressIP4, RemotePort], function=[count(aid, distinct=true, as=hosts), count(as=conns)])
```

```
// New / modified library-named JavaScript on payment web servers
#event_simpleName=/FileWritten$/ TargetFileName=/(jquery|vue|bootstrap|modernizr|chat|sdk)[\w.\-]*\.js$/i
| ComputerName=/<PAYMENT_WEB_SERVERS>/i
| table([@timestamp, ComputerName, TargetFileName, ContextBaseFileName, SHA256HashData])
```

## Notes

Ask your bill-payment and hosted-form providers whether they use AdComp TELeasy, Everyware, RenCommerce or Capture CAMA and what script-integrity controls they run (PCI DSS 4.0 req. 6.4.3 and 11.6.1). On your own checkout pages: keep a script inventory with SRI hashes, block `RTCPeerConnection` with a Permissions-Policy / script review, and treat any WebRTC from a payment page as an incident. Test in your environment first.
